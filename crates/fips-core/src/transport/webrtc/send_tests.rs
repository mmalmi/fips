use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

#[tokio::test]
async fn stalled_webrtc_send_times_out_and_starts_cleanup() {
    let cleanup_started = Arc::new(AtomicBool::new(false));
    let cleanup_flag = Arc::clone(&cleanup_started);
    let started = tokio::time::Instant::now();

    let result = bounded_webrtc_send(
        Duration::from_millis(10),
        std::future::pending::<Result<usize, std::io::Error>>(),
        move || async move {
            cleanup_flag.store(true, Ordering::SeqCst);
            std::future::pending::<()>().await;
        },
    )
    .await;

    assert!(matches!(result, Err(TransportError::Timeout)));
    assert!(cleanup_started.load(Ordering::SeqCst));
    assert!(started.elapsed() < Duration::from_millis(100));
}

#[tokio::test]
async fn failed_webrtc_send_runs_bounded_cleanup_and_preserves_error() {
    let cleanup_started = Arc::new(AtomicBool::new(false));
    let cleanup_flag = Arc::clone(&cleanup_started);
    let started = tokio::time::Instant::now();

    let result = bounded_webrtc_send(
        Duration::from_millis(10),
        async { Err::<usize, _>(std::io::Error::other("carrier send failed")) },
        move || async move {
            cleanup_flag.store(true, Ordering::SeqCst);
            std::future::pending::<()>().await;
        },
    )
    .await;

    assert!(matches!(
        result,
        Err(TransportError::SendFailed(error)) if error == "carrier send failed"
    ));
    assert!(cleanup_started.load(Ordering::SeqCst));
    assert!(started.elapsed() < Duration::from_millis(100));
}

#[test]
fn canonical_webrtc_pubkey_hex_matches_even_parity_for_both_parities() {
    let mut saw_even = false;
    let mut saw_odd = false;
    for _ in 0..64 {
        let identity = crate::Identity::generate();
        let pubkey = identity.pubkey_full();
        let (xonly, parity) = pubkey.x_only_public_key();
        match parity {
            secp256k1::Parity::Even => saw_even = true,
            secp256k1::Parity::Odd => saw_odd = true,
        }
        let expected = hex::encode(xonly.public_key(secp256k1::Parity::Even).serialize());
        let actual = canonical_webrtc_pubkey_hex(pubkey);
        assert_eq!(actual, expected);
        assert!(is_canonical_webrtc_hex(&TransportAddr::from_string(&actual)));
    }
    assert!(saw_even && saw_odd);

    let odd_hex = format!("03{}", "11".repeat(32));
    assert!(!is_canonical_webrtc_hex(&TransportAddr::from_string(&odd_hex)));
    let upper_hex = format!("02{}", "AA".repeat(32));
    assert!(!is_canonical_webrtc_hex(&TransportAddr::from_string(&upper_hex)));
}

#[tokio::test]
async fn connection_state_sync_fast_path_preserves_canonical_and_validation_semantics() {
    let local = crate::Identity::generate();
    let remote = crate::Identity::generate();
    let (packet_tx, _packet_rx) = crate::packet_channel(1);
    let transport = WebRtcTransport::new(
        TransportId::new(699),
        None,
        WebRtcConfig::default(),
        packet_tx,
        &local,
        &NostrDiscoveryConfig::default(),
    )
    .expect("WebRTC transport");

    let canonical_hex = canonical_webrtc_pubkey_hex(remote.pubkey_full());
    let canonical_addr = TransportAddr::from_string(&canonical_hex);
    let odd_addr = TransportAddr::from_string(&format!("03{}", &canonical_hex[2..]));
    let invalid_curve_addr = TransportAddr::from_string(&format!("02{}", "ff".repeat(32)));

    assert!(matches!(
        transport.connection_state_sync(&canonical_addr),
        ConnectionState::None
    ));
    assert!(matches!(
        transport.connection_state_sync(&odd_addr),
        ConnectionState::None
    ));
    assert!(matches!(
        transport.connection_state_sync(&invalid_curve_addr),
        ConnectionState::Failed(_)
    ));

    transport
        .failed
        .lock()
        .await
        .insert(canonical_addr.clone(), "timed out".into());
    assert!(matches!(
        transport.connection_state_sync(&canonical_addr),
        ConnectionState::Failed(reason) if reason == "timed out"
    ));
    assert!(matches!(
        transport.connection_state_sync(&odd_addr),
        ConnectionState::Failed(reason) if reason == "timed out"
    ));
}
