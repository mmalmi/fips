use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::Identity;
use mdns_sd::ScopedIp;

use super::{LanDiscovery, LanDiscoveryConfig, LanEvent};

fn advert(npub: &str, port: u16) -> super::LanDiscoveredPeer {
    super::LanDiscoveredPeer {
        npub: npub.to_owned(),
        scope: Some("crowded-lan".into()),
        addr: SocketAddr::from(([192, 168, 1, 10], port)),
        observed_at: std::time::Instant::now(),
    }
}

#[test]
fn crowded_lan_retains_distinct_peers_and_coalesces_duplicate_paths() {
    let mut pending = super::PendingAdverts::default();
    let peers: Vec<_> = (0..100).map(|_| Identity::generate().npub()).collect();
    for _ in 0..10 {
        for peer in &peers {
            pending.push(advert(peer, 61001));
            pending.push(advert(peer, 61002));
        }
    }
    assert_eq!(pending.queue.len(), 200);
    let mut observed = std::collections::HashMap::new();
    while !pending.queue.is_empty() {
        let batch = pending.drain_batch();
        assert!(batch.len() <= super::MAX_ADVERTS_PER_TICK);
        for LanEvent::Discovered(peer) in batch {
            *observed.entry(peer.npub).or_insert(0) += 1;
        }
    }
    assert_eq!(observed.len(), 100);
    assert!(observed.values().all(|count| *count == 2));
    assert!(pending.paths.is_empty());
    assert!(pending.peers.is_empty());
}

#[test]
fn advert_limits_bound_memory_and_allow_retry_after_drain() {
    let mut pending = super::PendingAdverts::default();
    let noisy = Identity::generate().npub();
    for port in 1..1000 {
        pending.push(advert(&noisy, port));
    }
    assert_eq!(pending.queue.len(), super::MAX_PENDING_ADDRS_PER_PEER);
    for _ in 0..1000 {
        pending.push(advert(&Identity::generate().npub(), 61000));
    }
    assert_eq!(pending.queue.len(), super::MAX_PENDING_ADVERTS);
    assert_eq!(pending.paths.len(), super::MAX_PENDING_ADVERTS);
    assert!(pending.peers.len() <= super::MAX_PENDING_ADVERTS);
    let overflow = Identity::generate().npub();
    pending.push(advert(&overflow, 61000));
    assert!(!pending.peers.contains_key(&overflow));
    pending.drain_batch();
    pending.push(advert(&overflow, 61000));
    assert!(pending.peers.contains_key(&overflow));
    while !pending.queue.is_empty() {
        pending.drain_batch();
    }
    assert!(pending.paths.is_empty());
    assert!(pending.peers.is_empty());
    pending.push(advert(&noisy, 1));
    assert_eq!(pending.queue.len(), 1);
}

#[test]
fn browse_windows_align_across_independent_processes() {
    assert_eq!(
        super::browse_window_delay_at(61_500),
        Duration::from_millis(58_500)
    );
    assert_eq!(
        super::browse_window_delay_at(120_000),
        Duration::from_secs(60)
    );
}

/// Distinct service type per test run so concurrent cargo-test workers
/// on the same machine don't cross-feed each other's adverts via the
/// shared 224.0.0.251 multicast group. The trailing `.local.` is
/// required by RFC 6763 — mdns-sd will reject anything else.
fn isolated_service_type(_tag: &str) -> String {
    let rand: u32 = rand::random();
    // DNS-SD service names are limited to 15 bytes excluding the underscore.
    // A longer name is rejected asynchronously after register() returns Ok,
    // making negative discovery tests pass without any advert on the wire.
    format!("_ft-{rand:08x}._udp.local.")
}

fn config_for(service_type: String) -> LanDiscoveryConfig {
    LanDiscoveryConfig {
        enabled: true,
        service_type,
        scope: None,
    }
}

#[tokio::test]
async fn lan_discovery_uses_low_wakeup_interface_refresh() {
    let discovery = LanDiscovery::start(
        &Identity::generate(),
        None,
        61000,
        config_for(isolated_service_type("refresh-cadence")),
    )
    .await
    .expect("start LAN discovery");

    assert_eq!(super::IP_CHECK_INTERVAL_SECS, 30);
    assert!(discovery.daemon_active.load(Ordering::Acquire));
    discovery.shutdown().await;
}

#[tokio::test]
async fn lan_discovery_stops_daemon_between_scan_windows() {
    let discovery = LanDiscovery::start(
        &Identity::generate(),
        None,
        61000,
        config_for(isolated_service_type("browse-cadence")),
    )
    .await
    .expect("start LAN discovery");

    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            while !discovery.browse_paused.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            if super::next_browse_window_delay() >= Duration::from_secs(4) {
                break;
            }
            while discovery.browse_paused.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    })
    .await
    .expect("mDNS browse should enter a pause with an observable interval");
    assert!(discovery.browse_paused.load(Ordering::Acquire));
    assert!(
        !discovery.daemon_active.load(Ordering::Acquire),
        "the mDNS thread and multicast sockets must be absent between scans"
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(discovery.browse_paused.load(Ordering::Acquire));
    assert!(!discovery.daemon_active.load(Ordering::Acquire));

    discovery.shutdown().await;
}

#[test]
fn parse_advert_properties_checks_version_and_case_insensitive_keys() {
    let own_npub = Identity::generate().npub();
    let peer_npub = Identity::generate().npub();

    let props_from = |entries: &[(&str, &str)]| {
        let map: std::collections::HashMap<String, String> = entries
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        mdns_sd::ServiceInfo::new(
            "_fips._udp.local.",
            "fips-peer",
            "fips-peer.local.",
            "127.0.0.1",
            2121,
            Some(map),
        )
        .unwrap()
        .get_properties()
        .clone()
    };

    // Matching version and uppercase TXT keys are accepted.
    let upper = props_from(&[("NPUB", &peer_npub), ("SCOPE", "mesh-a"), ("V", "1")]);
    assert_eq!(
        super::parse_advert_properties(&upper, &own_npub, Some("mesh-a"), "fips-peer"),
        Some((peer_npub.clone(), Some("mesh-a".to_string())))
    );

    // Missing `v` is still accepted for backwards compatibility.
    let no_v = props_from(&[("npub", &peer_npub)]);
    assert_eq!(
        super::parse_advert_properties(&no_v, &own_npub, None, "fips-peer"),
        Some((peer_npub.clone(), None))
    );

    // Adverts for another protocol version (e.g., future v2) are skipped.
    let v2 = props_from(&[("npub", &peer_npub), ("v", "2")]);
    assert_eq!(
        super::parse_advert_properties(&v2, &own_npub, None, "fips-peer"),
        None
    );

    // Own npub in uppercase is still recognized as our own advert.
    let own_upper = props_from(&[("npub", &own_npub.to_ascii_uppercase()), ("v", "1")]);
    assert_eq!(
        super::parse_advert_properties(&own_upper, &own_npub, None, "fips-self"),
        None
    );
}

#[test]
fn scoped_ipv4_advert_becomes_socket_addr() {
    let scoped = ScopedIp::from(IpAddr::V4(Ipv4Addr::new(192, 168, 178, 91)));
    let addr = super::socket_addr_from_scoped_ip(&scoped, 51820);

    assert_eq!(addr, Some(SocketAddr::from(([192, 168, 178, 91], 51820))));
}

#[test]
fn scope_less_ipv6_link_local_advert_is_skipped() {
    let scoped = ScopedIp::from(IpAddr::V6("fe80::32c5:99ff:fea7:5fe9".parse().unwrap()));

    assert!(super::socket_addr_from_scoped_ip(&scoped, 51820).is_none());
}

#[test]
fn non_link_local_ipv6_advert_is_preserved() {
    let scoped = ScopedIp::from(IpAddr::V6(Ipv6Addr::LOCALHOST));
    let addr = super::socket_addr_from_scoped_ip(&scoped, 51820);

    assert_eq!(addr, Some("[::1]:51820".parse().unwrap()));
}

async fn wait_for_peer(
    discovery: &LanDiscovery,
    expected_npub: &str,
    timeout: Duration,
) -> Option<super::LanDiscoveredPeer> {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        for event in discovery.drain_events().await {
            let LanEvent::Discovered(peer) = event;
            if peer.npub == expected_npub {
                return Some(peer);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

/// Two LanDiscovery instances on isolated service types — `a` browses
/// only its own type and never sees `b`, and vice versa. Sanity check
/// that the scope-isolation defense works (we'd lose isolation if mdns-
/// sd ever leaked across service types).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolated_service_types_do_not_cross_feed() {
    let identity_a = Identity::generate();
    let identity_b = Identity::generate();

    let service_a = isolated_service_type("isolated-a");
    let service_b = isolated_service_type("isolated-b");

    let lan_a = LanDiscovery::start(
        &identity_a,
        Some("scope-x".to_string()),
        61001,
        config_for(service_a.clone()),
    )
    .await
    .expect("start a");
    let lan_b = LanDiscovery::start(
        &identity_b,
        Some("scope-x".to_string()),
        61002,
        config_for(service_b.clone()),
    )
    .await
    .expect("start b");

    // Give mDNS multicast time to settle, then confirm neither side saw
    // the other (different service type isolates them).
    tokio::time::sleep(Duration::from_secs(2)).await;
    let saw_b_from_a = wait_for_peer(
        &lan_a,
        identity_b.npub().as_str(),
        Duration::from_millis(500),
    )
    .await
    .is_some();
    let saw_a_from_b = wait_for_peer(
        &lan_b,
        identity_a.npub().as_str(),
        Duration::from_millis(500),
    )
    .await
    .is_some();

    lan_a.shutdown().await;
    lan_b.shutdown().await;

    assert!(!saw_b_from_a, "isolated service types must not cross-feed");
    assert!(!saw_a_from_b, "isolated service types must not cross-feed");
}

/// Two LanDiscovery instances on the same service type and the same
/// scope: each should observe the other's advert within a few seconds.
/// Exercises the responder + browser + TXT plumbing end-to-end.
///
/// Ignored by default: relies on multicast-loopback semantics that
/// vary across macOS/Linux/Windows when two `ServiceDaemon` instances
/// run in the same process. This does not prove cross-host discovery
/// or an authenticated FIPS connection. Run with `cargo test -- --ignored
/// matched_scope_peers_observe_each_other` on a setup where this
/// matters, or via end-to-end integration with two daemons.
#[ignore]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn matched_scope_peers_observe_each_other() {
    let identity_a = Identity::generate();
    let identity_b = Identity::generate();

    let service = isolated_service_type("matched");

    let lan_a = LanDiscovery::start(
        &identity_a,
        Some("scope-shared".to_string()),
        61101,
        config_for(service.clone()),
    )
    .await
    .expect("start a");
    let lan_b = LanDiscovery::start(
        &identity_b,
        Some("scope-shared".to_string()),
        61102,
        config_for(service.clone()),
    )
    .await
    .expect("start b");

    // Loopback mDNS resolution on macOS/Linux takes a moment.
    let observed_b =
        wait_for_peer(&lan_a, identity_b.npub().as_str(), Duration::from_secs(10)).await;
    let observed_a =
        wait_for_peer(&lan_b, identity_a.npub().as_str(), Duration::from_secs(10)).await;

    lan_a.shutdown().await;
    lan_b.shutdown().await;

    let observed_b = observed_b.expect("a must see b");
    let observed_a = observed_a.expect("b must see a");

    assert_eq!(observed_b.scope.as_deref(), Some("scope-shared"));
    assert_eq!(observed_a.scope.as_deref(), Some("scope-shared"));
    assert_eq!(observed_b.addr.port(), 61102);
    assert_eq!(observed_a.addr.port(), 61101);
}

/// Different scopes on the same service type must be filtered out by
/// the browser — peer in scope X does not surface to a browser in
/// scope Y, even if both adverts arrive on the same multicast group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_scope_advert_is_filtered() {
    let identity_a = Identity::generate();
    let identity_b = Identity::generate();

    let service = isolated_service_type("cross-scope");

    let lan_a = LanDiscovery::start(
        &identity_a,
        Some("scope-a".to_string()),
        61201,
        config_for(service.clone()),
    )
    .await
    .expect("start a");
    let lan_b = LanDiscovery::start(
        &identity_b,
        Some("scope-b".to_string()),
        61202,
        config_for(service.clone()),
    )
    .await
    .expect("start b");

    tokio::time::sleep(Duration::from_secs(3)).await;
    let saw_b = wait_for_peer(
        &lan_a,
        identity_b.npub().as_str(),
        Duration::from_millis(500),
    )
    .await;

    lan_a.shutdown().await;
    lan_b.shutdown().await;

    assert!(saw_b.is_none(), "cross-scope advert must be filtered");
}
