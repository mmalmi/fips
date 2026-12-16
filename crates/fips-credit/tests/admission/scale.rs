use super::*;
use fips_core::{
    Config, FipsEndpoint, SimLink, SimNetwork,
    config::{PeerConfig, SimTransportConfig, TransportInstances},
};
use std::{sync::Arc, time::Duration};

const HUB: u8 = 1;
const LEAVES: std::ops::RangeInclusive<u8> = 2..=129;
const PORT: u16 = 41003;

/// Fill a single relay's 128 negotiated route slots. Each direction has a
/// different authenticated payer. All 128 grants share the relay's credit cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "large native endpoint acceptance"]
async fn full_relay_delivers_all_128_credit_routes() {
    let name = format!("credit-scale-{}", Identity::generate().node_addr());
    let network = SimNetwork::new(17);
    network.set_default_link(SimLink {
        up: false,
        ..Default::default()
    });
    for leaf in LEAVES {
        network.set_link(HUB.to_string(), leaf.to_string(), SimLink::default());
    }
    fips_core::register_sim_network(name.clone(), network);
    let policy = Arc::new(CreditForwarder::new(&peer(HUB)));
    let mut book = Book::new(
        &peer(HUB).pubkey().to_string(),
        Limits::default(),
        LEAVES.map(|n| peer(n).pubkey().to_string()),
    )
    .unwrap();
    for leaf in LEAVES {
        let destination = *peer(leaf ^ 1).node_addr();
        let route = Route {
            ingress_pubkey: peer(leaf).pubkey().serialize(),
            next_hop: destination,
            destination,
        };
        let grant = reserve(&mut book, leaf, HUB, &route, 100_000);
        policy.install(route, grant).unwrap();
    }
    assert_eq!(book.exposure().unwrap().reserved_sat, 128);

    let mut endpoints = Vec::new();
    for node in HUB..=129 {
        let mut config = Config::new();
        config.node.identity.nsec = Some(format!("{node:02x}").repeat(32));
        config.node.identity.persistent = false;
        config.node.control.enabled = false;
        config.node.discovery.nostr.enabled = false;
        config.node.discovery.lan.enabled = false;
        config.node.discovery.local.enabled = false;
        config.tun.enabled = false;
        config.dns.enabled = false;
        config.node.rate_limit.handshake_burst = 512;
        config.node.rate_limit.handshake_rate = 512.0;
        config.transports.sim = TransportInstances::Single(SimTransportConfig {
            network: Some(name.clone()),
            addr: Some(node.to_string()),
            mtu: Some(1280),
            auto_connect: Some(false),
            accept_connections: Some(true),
        });
        let neighbors = if node == HUB { LEAVES } else { HUB..=HUB };
        config.peers = neighbors
            .map(|n| PeerConfig::new(peer(n).npub(), "sim", n.to_string()))
            .collect();
        let builder = FipsEndpoint::builder().config(config).without_system_tun();
        let builder = if node == HUB {
            builder.forwarding_policy(policy.clone())
        } else {
            builder
        };
        endpoints.push(Arc::new(builder.bind().await.unwrap()));
    }
    let mut probes = tokio::task::JoinSet::new();
    for leaf in LEAVES {
        let sender = endpoints[usize::from(leaf - 1)].clone();
        let dest = leaf ^ 1;
        let receiver = endpoints[usize::from(dest - 1)]
            .register_service_receiver(PORT)
            .await
            .unwrap();
        let target = peer(dest);
        probes.spawn(async move {
            let mut batch = Vec::new();
            let marker = [leaf, dest];
            let delivery = tokio::time::timeout(Duration::from_secs(75), async {
                loop {
                    let _ = sender
                        .send_datagram(target, PORT, PORT, marker.to_vec())
                        .await;
                    if matches!(
                        tokio::time::timeout(
                            Duration::from_millis(500),
                            receiver.recv_batch_into(&mut batch, 8),
                        )
                        .await,
                        Ok(Some(_))
                    ) && batch.iter().any(|d| d.data.as_slice() == marker)
                    {
                        return;
                    }
                }
            })
            .await;
            delivery.is_ok()
        });
    }
    let mut delivered = 0;
    while let Some(probe) = probes.join_next().await {
        delivered += usize::from(probe.unwrap());
    }
    while let Some(endpoint) = endpoints.pop() {
        endpoint.shutdown().await.unwrap();
    }
    fips_core::unregister_sim_network(&name);
    assert_eq!(book.exposure().unwrap().reserved_sat, 128);
    assert_eq!(delivered, 128, "endpoint-confirmed directional deliveries");
}
