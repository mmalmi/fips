#![cfg(unix)]
#[path = "wallet/fixture.rs"]
mod fixture;
use fips_core::{
    Config, FipsEndpoint, Identity, PeerIdentity, SimLink, SimNetwork,
    config::{PeerConfig, SimTransportConfig, TransportInstances},
};
use fips_credit::service::RelayCredit;
use fips_credit_link::{CreditLink, LightningPayout, LinkPolicy, PaymentState, ServiceRequest};
use peer_payments::{
    Account, AccountStore, Agreement, Book, Buyer, Controller, Keypair, Limits, PurchaseIntent,
    SpendingLimits,
};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

fn key(n: u8) -> Keypair {
    format!("{n:02x}").repeat(32).parse().unwrap()
}
fn peer(n: u8) -> PeerIdentity {
    PeerIdentity::from_pubkey(Identity::from_secret_bytes(&[n; 32]).unwrap().pubkey())
}
fn public(n: u8) -> String {
    peer(n).pubkey().to_string()
}

fn vpn_claim(a: &mut AccountStore, b: &mut AccountStore) {
    let (ak, bk) = (key(1), key(2));
    let now = fips_credit::service::now().unwrap();
    let terms = Agreement {
        id: "vpn-service".into(),
        payer: public(2),
        provider: public(1),
        service: "vpn.exit.upload_bytes".into(),
        resource: "test".into(),
        max_units: 20,
        price_sat: 1,
        price_per_units: 1,
        max_amount_sat: 20,
        created_at: now,
        expires_at: now + 300,
    };
    let mut seller = Controller::new(a, &ak).unwrap();
    let mut buyer = Controller::new(b, &bk).unwrap();
    let offer = seller.offer(terms.clone(), now).unwrap();
    let intent = PurchaseIntent {
        provider: &terms.provider,
        service: &terms.service,
        resource: &terms.resource,
        units: 20,
        max_price_sat: 1,
        price_per_units: 1,
        max_amount_sat: 20,
        max_duration_secs: 300,
    };
    let accept = buyer.accept_offer(&offer, &intent, now).unwrap();
    let mut window = seller
        .open(&offer, &accept, now)
        .unwrap()
        .allowance
        .unwrap();
    assert!(window.admit(20, now));
    let receipt = buyer.receipt(&terms.id, 20, true).unwrap();
    let ack = seller.receive_receipt(&receipt, 20).unwrap();
    buyer.acknowledge(&ack).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn native_credit_route_settles_one_invoice() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = dir.path().join("cln");
    let fixture = std::env::var_os("FIPS_CREDIT_REGTEST_INVOICE")
        .is_none()
        .then(|| fixture::start(&wallet));
    let (invoice, payer, receiver) = match std::env::var("FIPS_CREDIT_REGTEST_INVOICE") {
        Ok(i) => (
            i,
            PathBuf::from(std::env::var_os("FIPS_CREDIT_REGTEST_PAYER_RPC").unwrap()),
            PathBuf::from(std::env::var_os("FIPS_CREDIT_REGTEST_RECEIVER_RPC").unwrap()),
        ),
        Err(_) => (
            fixture.as_ref().unwrap().invoice.clone(),
            wallet.clone(),
            wallet,
        ),
    };
    let name = format!("wallet-{}", Identity::generate().node_addr());
    let network = SimNetwork::new(2);
    network.set_default_link(SimLink {
        up: false,
        ..Default::default()
    });
    for (a, b) in [("1", "2"), ("2", "3")] {
        network.set_link(a, b, SimLink::default());
    }
    fips_core::register_sim_network(name.clone(), network.clone());
    let mut apps = vec![];
    let mut ends = vec![];
    let mut links = vec![];
    for n in 1..=3 {
        let neighbors: Vec<u8> = if n == 2 { vec![1, 3] } else { vec![2] };
        let account = Account::new(
            Book::new(
                &public(n),
                Limits::default(),
                neighbors.iter().copied().map(public),
            )
            .unwrap(),
            Buyer::new(&public(n), SpendingLimits::default()).unwrap(),
        )
        .unwrap();
        let store = Arc::new(Mutex::new(
            AccountStore::create(dir.path().join(n.to_string()), account).unwrap(),
        ));
        let app = Arc::new(RelayCredit::new(store.clone(), key(n), &peer(n), 1, 128).unwrap());
        let mut cfg = Config::new();
        cfg.node.identity.nsec = Some(format!("{n:02x}").repeat(32));
        cfg.node.control.enabled = false;
        cfg.node.discovery.lan.enabled = false;
        cfg.node.discovery.local.enabled = false;
        cfg.node.discovery.nostr.enabled = false;
        cfg.transports.sim = TransportInstances::Single(SimTransportConfig {
            network: Some(name.clone()),
            addr: Some(n.to_string()),
            mtu: Some(1280),
            auto_connect: Some(false),
            accept_connections: Some(true),
        });
        cfg.peers = neighbors
            .iter()
            .map(|p| PeerConfig::new(peer(*p).npub(), "sim", p.to_string()))
            .collect();
        let end = Arc::new(
            FipsEndpoint::builder()
                .config(cfg)
                .forwarding_policy(app.policy.clone())
                .originated_session_observer(app.sent.clone())
                .bind()
                .await
                .unwrap(),
        );
        let policy = LinkPolicy {
            market: fips_credit_link::MarketPolicy {
                advertise_payout: false,
                forward_fee_sat: 1,
                payout_fee_sat: 2,
                max_invoice_fee_sat: 3,
            },
            forward_existing_credit: n == 2,
            lightning: (n == 3).then(|| LightningPayout {
                rpc_socket: payer.clone(),
                max_amount_sat: 5,
                max_fee_msat: 2,
                max_lifetime_payout_sat: 10,
                max_lifetime_fees_msat: 4,
            }),
        };
        links.push(
            CreditLink::bind(end.clone(), store, key(n), policy, Some(app.clone()))
                .await
                .unwrap(),
        );
        ends.push(end);
        apps.push(app);
    }
    vpn_claim(
        &mut apps[0].store.lock().unwrap(),
        &mut apps[1].store.lock().unwrap(),
    );
    let started = Instant::now();
    // Establish authenticated neighbor sessions before making any financial reservation.
    for (i, n) in [(0, 2), (1, 3), (2, 2)] {
        tokio::time::timeout(Duration::from_secs(25), async {
            loop {
                if ends[i]
                    .peers()
                    .await
                    .unwrap()
                    .iter()
                    .any(|p| p.connected && p.npub == peer(n).npub())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await
            }
        })
        .await
        .unwrap();
    }
    assert!(
        links[0]
            .service_call(
                &public(3),
                ServiceRequest::Usage {
                    agreement_id: "absent".into()
                }
            )
            .await
            .is_err()
    );
    let forward = apps[2]
        .buy(&links[2], peer(2), *peer(1).node_addr(), 12000, 94)
        .await
        .unwrap();
    let reverse = apps[0]
        .buy(&links[0], peer(2), *peer(3).node_addr(), 12000, 94)
        .await
        .unwrap();
    let packets = ends[0].register_service_receiver(41008).await.unwrap();
    let body = vec![91; 750];
    let mut batch = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let _ = ends[2]
                .send_datagram(peer(1), 41008, 41008, body.clone())
                .await;
            if matches!(
                tokio::time::timeout(
                    Duration::from_millis(250),
                    packets.recv_batch_into(&mut batch, 8)
                )
                .await,
                Ok(Some(_))
            ) && batch.iter().any(|p| p.data.as_slice() == body)
            {
                break;
            }
        }
    })
    .await
    .expect("earned forwarding delivery");
    let earned = apps[2].close(&links[2], &forward).await.unwrap();
    assert!(earned >= 7);
    links[2].offer_payout(&public(2)).await.unwrap();
    if invoice == "auto" {
        let policy = fips_credit_link::AutoCashout {
            min_sat: 5,
            max_sat: 5,
            max_fee_sat: 30,
            interval_secs: 86400,
        };
        let connected = fips_credit_link::wallet::detect_wallet(Some(&receiver)).unwrap();
        assert_eq!(connected.network, "regtest");
        let begin = Instant::now();
        let outcome = links[0]
            .auto_cashout_once(&receiver, &policy)
            .await
            .unwrap();
        assert_eq!(outcome, Some(PaymentState::Paid));
        let available = || {
            apps[0]
                .store
                .lock()
                .unwrap()
                .book()
                .available_claims()
                .next()
                .unwrap()
                .1
        };
        assert_eq!(available(), 12);
        assert_eq!(
            links[0]
                .auto_cashout_once(&receiver, &policy)
                .await
                .unwrap(),
            None
        );
        assert_eq!(available(), 12);
        eprintln!(
            "automatic cashout: received 5 sat, total debit 8 sat, repeat debit 0 sat, elapsed {} ms",
            begin.elapsed().as_millis()
        );
        for end in ends {
            end.shutdown().await.unwrap();
        }
        fips_core::unregister_sim_network(&name);
        return;
    }
    let before_quote = network.stats();
    let quoted = Instant::now();
    let quote = links[0].quote_invoice(&invoice).await.unwrap();
    let quote_ms = quoted.elapsed().as_millis();
    assert_eq!(
        (quote.debtor.as_str(), quote.amount_sat),
        (public(2).as_str(), 5)
    );
    assert_eq!((quote.fee_sat, quote.debit_sat().unwrap()), (3, 8));
    let after_quote = network.stats();
    let pay = Instant::now();
    let mut state = links[0]
        .confirm_cashout(&invoice, &quote, &receiver)
        .await
        .unwrap();
    let first = state;
    let mut tries = 0;
    while state == PaymentState::Pending && tries < 5 {
        tokio::time::sleep(Duration::from_millis(1150)).await;
        state = links[0]
            .resume_cashout(&quote.payment_hash, &receiver)
            .await
            .unwrap();
        tries += 1;
    }
    assert_eq!(
        state,
        PaymentState::Paid,
        "after {tries} retries; (reserved incoming, outgoing, paid) {:?}",
        apps.iter()
            .map(|app| {
                let s = app.store.lock().unwrap();
                let a = s.book();
                (
                    a.incoming_redemption(&quote.payment_hash).is_some(),
                    a.outgoing_redemption(&quote.payment_hash).is_some(),
                    a.redemption_paid(&quote.payment_hash),
                )
            })
            .collect::<Vec<_>>()
    );
    assert_eq!(
        links[0]
            .resume_cashout(&quote.payment_hash, &receiver)
            .await
            .unwrap(),
        PaymentState::Paid
    );
    if fixture.is_some() {
        assert_eq!(first, PaymentState::Pending);
    }
    for app in &apps {
        assert!(
            app.store
                .lock()
                .unwrap()
                .book()
                .redemption_paid(&quote.payment_hash)
        );
    }
    assert_eq!(
        apps[0]
            .store
            .lock()
            .unwrap()
            .book()
            .available_claims()
            .next()
            .unwrap()
            .1,
        12
    );
    assert!(links[0].quote_invoice(&invoice).await.is_err());
    eprintln!(
        "native route: earned={earned}sat quote_ms={quote_ms} pay_ms={} service_and_payment_ms={}",
        pay.elapsed().as_millis(),
        started.elapsed().as_millis()
    );
    let quote_io = after_quote.delta_since(&before_quote);
    let pay_io = network.stats().delta_since(&after_quote);
    eprintln!(
        "transport quote packets={} bytes={} settlement packets={} bytes={}",
        quote_io.packets_sent, quote_io.bytes_sent, pay_io.packets_sent, pay_io.bytes_sent
    );
    let reverse_value = apps[0].close(&links[0], &reverse).await.unwrap();
    assert!(reverse_value > 0);
    let (i, n) = if public(1) < public(2) {
        (0, 2)
    } else {
        (1, 1)
    };
    apps[i]
        .net_connected(&links[i], &[public(n)])
        .await
        .unwrap();
    let residual = apps[0]
        .store
        .lock()
        .unwrap()
        .book()
        .available_claims()
        .filter(|(a, _)| a.id == "vpn-service")
        .map(|(_, n)| n)
        .sum::<u64>();
    assert_eq!(residual, 12u64.saturating_sub(reverse_value));
    for end in ends {
        end.shutdown().await.unwrap();
    }
    fips_core::unregister_sim_network(&name);
}
