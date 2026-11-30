use crate::bloom::{BloomError, BloomFilter};
use crate::config::{Config, IdentityConfig, RoutingMode, TorConfig};
use crate::control::queries::show_stats_all_history;
use crate::discovery::nostr::{OverlayAdvert, OverlayEndpointAdvert, OverlayTransportKind};
use crate::mmp::OwdTrendDetector;
use crate::proto::protocol::session::{MAX_WIRE_COORD_DEPTH, decode_coords, decode_optional_coords};
use crate::protocol::{FilterAnnounce, TreeAnnounce};
use crate::transport::tor::control::ControlAuth;
use crate::tree::{CoordEntry, ParentDeclaration, TreeCoordinate, TreeError, TreeState};
use crate::upper::dns::handle_dns_packet;
use crate::upper::hosts::HostMap;
use crate::upper::icmp_rate_limit::IcmpRateLimiter;
use crate::upper::ipv6_shim::decompress_ipv6;
use crate::upper::tcp_mss::clamp_tcp_mss;
use crate::{FipsEndpointBuilder, Identity, Node, NodeAddr};
use serde_json::json;
use std::net::Ipv6Addr;

#[test]
fn bloom_rejects_high_hash_count_antipoison_bypass_and_mismatched_merge() {
    let forged = BloomFilter::from_bytes(vec![0xFF; 1024], 255).unwrap();
    let announce = FilterAnnounce::new(forged.clone(), 1);
    assert!(!announce.is_v1_compliant());

    let mut honest = BloomFilter::new();
    let err = honest.merge(&forged).unwrap_err();
    assert!(matches!(
        err,
        BloomError::HashCountMismatch {
            expected: 5,
            got: 255
        }
    ));
}

#[test]
fn coord_and_tree_decoders_enforce_depth_and_cycle_limits() {
    let over_depth = (MAX_WIRE_COORD_DEPTH + 1) as u16;
    let mut raw = Vec::with_capacity(2 + usize::from(over_depth) * 16);
    raw.extend_from_slice(&over_depth.to_le_bytes());
    raw.resize(2 + usize::from(over_depth) * 16, 0xAA);
    assert!(decode_coords(&raw).is_err());
    assert!(decode_optional_coords(&raw).is_err());

    let root = NodeAddr::from_bytes([0u8; 16]);
    let mid = NodeAddr::from_bytes([1u8; 16]);
    let node = NodeAddr::from_bytes([2u8; 16]);
    let decl = ParentDeclaration::new(node, mid, 1, 100);
    let cyclic = TreeCoordinate::new(vec![
        CoordEntry::new(node, 1, 100),
        CoordEntry::new(mid, 1, 100),
        CoordEntry::new(mid, 1, 100),
        CoordEntry::new(root, 1, 100),
    ])
    .unwrap();
    let announce = TreeAnnounce::new(decl, cyclic);
    assert!(matches!(
        announce.validate_semantics(),
        Err(TreeError::AncestryCycle { node: dup }) if dup == mid
    ));
}

#[test]
fn flap_dampening_can_reengage_after_expiry() {
    let mut state = TreeState::new(NodeAddr::from_bytes([7u8; 16]));
    state.set_flap_dampening(2, 60, 0);
    assert!(!state.record_parent_switch());
    assert!(state.record_parent_switch());
    // 0s dampening duration expires immediately; subsequent threshold breach must re-engage.
    assert!(state.record_parent_switch());
}

#[test]
fn clamp_tcp_mss_rejects_truncated_ipv6_payload_without_panic() {
    let mut pkt = vec![0u8; 64];
    pkt[0] = 0x60; // IPv6
    pkt[4..6].copy_from_slice(&200u16.to_be_bytes()); // claims 200 bytes, only 24 present
    pkt[6] = 6; // TCP
    pkt[40 + 12] = 0x60; // data offset = 24 bytes (20 + 4 bytes MSS opt)
    pkt[40 + 13] = 0x02; // SYN
    pkt[60] = 2; // MSS option kind
    pkt[61] = 4; // MSS option len
    pkt[62..64].copy_from_slice(&1460u16.to_be_bytes());
    let before = pkt.clone();
    assert!(!clamp_tcp_mss(&mut pkt, 1200));
    assert_eq!(pkt, before);
}

#[test]
fn decompress_ipv6_rejects_payload_overflowing_u16() {
    let mut shim = vec![0u8; 1 + 6 + (u16::MAX as usize) + 1];
    shim[0] = 0x00;
    assert!(decompress_ipv6(&shim, [0xFD; 16], [0xFD; 16]).is_none());
}

#[test]
fn stats_parse_duration_handles_multibyte_utf8_and_overflow_without_panic() {
    let node = Node::with_identity(Identity::generate(), Config::new()).unwrap();
    let utf8_resp = show_stats_all_history(&node, Some(&json!({ "window": "1\u{00e9}" })));
    assert_eq!(utf8_resp.status, "error");
    let overflow_resp =
        show_stats_all_history(&node, Some(&json!({ "window": "10000000000000000000h" })));
    assert_eq!(overflow_resp.status, "error");
}

#[test]
fn tor_control_auth_blocks_crlf_injection_and_redacts_secrets() {
    assert!(ControlAuth::from_config("password:good\r\nSIGNAL SHUTDOWN", "/tmp/c").is_err());
    assert!(ControlAuth::from_config("password:good\nSETCONF", "/tmp/c").is_err());
    let err = ControlAuth::from_config("passwrod:topsecret123", "/tmp/c").unwrap_err();
    assert!(!err.to_string().contains("topsecret123"));

    let auth = ControlAuth::from_config("password:supersecret", "/tmp/c").unwrap();
    assert!(!format!("{auth:?}").contains("supersecret"));

    let tor = TorConfig {
        control_auth: Some("password:supersecret".to_string()),
        ..TorConfig::default()
    };
    assert!(!format!("{tor:?}").contains("supersecret"));
}

#[test]
fn secrets_redacted_in_debug_and_cleared_from_node_config() {
    let id = Identity::generate();
    let secret = crate::encode_nsec(&id.keypair().secret_key());
    let id_cfg = IdentityConfig {
        nsec: Some(secret.clone()),
        persistent: false,
    };
    assert!(!format!("{id_cfg:?}").contains(&secret));

    let builder = FipsEndpointBuilder::default().identity_nsec(secret.clone());
    assert!(!format!("{builder:?}").contains(&secret));

    let mut cfg = Config::new();
    cfg.node.identity.nsec = Some(secret.clone());
    cfg.node.strict_client_only = true;
    let node = Node::new(cfg).unwrap();
    assert!(node.config().node.identity.nsec.is_none());
    assert_eq!(node.config().node.routing.mode, RoutingMode::ReplyLearned);

    let mut cfg2 = Config::new();
    cfg2.node.identity.nsec = Some(secret);
    cfg2.node.strict_client_only = true;
    let node2 = Node::with_identity(Identity::generate(), cfg2).unwrap();
    assert!(node2.config().node.identity.nsec.is_none());
    assert_eq!(node2.config().node.routing.mode, RoutingMode::ReplyLearned);
}

#[test]
fn config_validate_rejects_nan_zero_and_overflow_values() {
    let mut c = Config::new();
    c.node.bloom.max_inbound_fpr = f64::NAN;
    assert!(c.validate().is_err());

    let mut c = Config::new();
    c.node.bloom.max_inbound_fpr = 1.0;
    assert!(c.validate().is_err());

    let mut c = Config::new();
    c.node.rate_limit.handshake_burst = 0;
    assert!(c.validate().is_err());

    let mut c = Config::new();
    c.node.rate_limit.handshake_rate = f64::INFINITY;
    assert!(c.validate().is_err());

    let mut c = Config::new();
    c.node.discovery.nostr.max_concurrent_incoming_offers = 0;
    assert!(c.validate().is_err());

    let mut c = Config::new();
    c.node.tick_interval_secs = 0;
    assert!(c.validate().is_err());

    let mut c = Config::new();
    c.node.buffers.dns_channel = 0;
    assert!(c.validate().is_err());

    let mut c = Config::new();
    c.node.mmp.owd_window_size = 0;
    assert!(c.validate().is_err());

    let mut c = Config::new();
    c.node.discovery.nostr.replay_window_secs = u64::MAX;
    assert!(c.validate().is_err());

    let mut det = OwdTrendDetector::new(0);
    det.push(1, 100);
    det.push(2, 200);
    assert_eq!(det.trend_us_per_sec(), 0);
}

#[test]
fn nostr_advert_blocks_wss_ssrf_and_invalid_tor_endpoints() {
    let advert = OverlayAdvert {
        identifier: "fips.overlay.v1".to_string(),
        version: 1,
        endpoints: vec![
            OverlayEndpointAdvert {
                transport: OverlayTransportKind::WebSocket,
                addr: "wss://127.0.0.1:8443/fips".to_string(),
            },
            OverlayEndpointAdvert {
                transport: OverlayTransportKind::WebSocket,
                addr: "wss://localhost:8443/fips".to_string(),
            },
            OverlayEndpointAdvert {
                transport: OverlayTransportKind::Tor,
                addr: "not-an-onion-host".to_string(),
            },
        ],
        stun_servers: None,
    };
    assert!(
        crate::discovery::nostr::NostrDiscovery::validate_overlay_advert(advert).is_err()
    );
}

#[test]
fn dns_rejects_embedded_dot_label_boundary_confusion() {
    let id = Identity::generate();
    let mut hosts = HostMap::new();
    hosts.insert("gateway", &id.npub()).unwrap();

    // Build a raw DNS query with a SINGLE label containing an embedded dot: "\x0cgateway.fips\x00"
    let mut query = Vec::new();
    query.extend_from_slice(&0x1234u16.to_be_bytes()); // ID
    query.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query
    query.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    query.extend_from_slice(&[0u8; 6]); // AN/NS/AR = 0
    query.push(12);
    query.extend_from_slice(b"gateway.fips");
    query.push(0);
    query.extend_from_slice(&28u16.to_be_bytes()); // AAAA
    query.extend_from_slice(&1u16.to_be_bytes()); // IN

    let (_reply, resolved) = handle_dns_packet(&query, 60, &hosts).expect("reply");
    assert!(resolved.is_none());
}

#[test]
fn icmp_rate_limiter_enforces_hard_entry_cap() {
    let mut limiter = IcmpRateLimiter::new();
    for i in 0..5000u32 {
        let addr = Ipv6Addr::from(0xfd00_0000_0000_0000_0000_0000_0000_0000u128 + u128::from(i));
        let _ = limiter.should_send(addr);
    }
    assert!(limiter.len() <= 4096);
}

#[cfg(unix)]
#[test]
fn remove_stale_unix_socket_refuses_to_unlink_regular_files() {
    let dir = tempfile::tempdir().unwrap();
    let victim = dir.path().join("important.txt");
    std::fs::write(&victim, b"do not delete").unwrap();
    let err = crate::utils::sockperm::remove_stale_unix_socket(&victim, "control socket")
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(victim.exists());
}
