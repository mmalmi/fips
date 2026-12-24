//! A full session table must not lock a configured peer out after it restarts.
#![cfg(feature = "sim-transport")]
use fips_core::config::{IdentityConfig, PeerConfig, SimTransportConfig, TransportInstances};
use fips_core::{Config, FipsEndpoint, Identity, PeerIdentity, SimNetwork};
use std::time::Duration;

const NETWORK: &str = "session-table-full";

async fn boot(id: &Identity, addr: &str, peer: (&Identity, &str)) -> FipsEndpoint {
    let mut config = Config::new();
    config.node.identity = IdentityConfig {
        nsec: Some(fips_core::encode_nsec(&id.keypair().secret_key())),
        persistent: false,
    };
    config.node.control.enabled = false;
    config.node.system_files_enabled = false;
    config.node.discovery.lan.enabled = false;
    config.node.discovery.local.enabled = false;
    config.node.discovery.nostr.enabled = false;
    config.dns.enabled = false;
    config.node.limits.max_sessions = 1;
    config.node.session.idle_timeout_secs = 0;
    config.transports.sim = TransportInstances::Single(SimTransportConfig {
        network: Some(NETWORK.into()),
        addr: Some(addr.into()),
        mtu: Some(1280),
        auto_connect: Some(false),
        accept_connections: Some(true),
    });
    config.peers = vec![PeerConfig::new(peer.0.npub(), "sim", peer.1)];
    FipsEndpoint::builder()
        .config(config)
        .without_system_tun()
        .bind()
        .await
        .unwrap()
}

/// Send from `from` until `to` receives the payload.
async fn delivers(from: &FipsEndpoint, to: &FipsEndpoint, to_id: &Identity, tag: &[u8]) -> bool {
    let peer = PeerIdentity::from_npub(&to_id.npub()).unwrap();
    let mut inbox = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let _ = from.send_batch_to_peer(peer, vec![tag.to_vec()]).await;
            if let Ok(Some(_)) = tokio::time::timeout(
                Duration::from_millis(200),
                to.recv_batch_into(&mut inbox, 32),
            )
            .await
                && inbox.drain(..).any(|m| m.data.as_slice() == tag)
            {
                return;
            }
        }
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn restarted_configured_peer_regains_its_session() {
    fips_core::register_sim_network(NETWORK, SimNetwork::new(1));
    let [hub_id, peer_id, stranger_id] = std::array::from_fn(|_| Identity::generate());

    let hub = boot(&hub_id, "hub", (&peer_id, "peer")).await;
    let peer = boot(&peer_id, "peer", (&hub_id, "hub")).await;
    assert!(delivers(&peer, &hub, &hub_id, b"first").await);
    peer.shutdown().await.unwrap();

    // Whoever knocks next takes the freed slot, then sits idle without leaving.
    let stranger = boot(&stranger_id, "stranger", (&hub_id, "hub")).await;
    assert!(delivers(&stranger, &hub, &hub_id, b"stranger").await);

    let peer = boot(&peer_id, "peer", (&hub_id, "hub")).await;
    assert!(
        delivers(&peer, &hub, &hub_id, b"again").await,
        "configured peer stayed locked out of a full session table"
    );
    assert!(delivers(&hub, &peer, &peer_id, b"reply").await);

    peer.shutdown().await.unwrap();
    stranger.shutdown().await.unwrap();
    hub.shutdown().await.unwrap();
    fips_core::unregister_sim_network(NETWORK);
}
