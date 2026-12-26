//! UDP socket wrapper with platform-specific receive implementations.
//!
//! On Linux, provides `SO_RXQ_OVFL` kernel drop counter support and
//! `UDP_GRO` receive segment-size metadata via `recvmsg()` ancillary
//! data parsing. The async wrapper uses
//! `tokio::io::unix::AsyncFd` for integration with the tokio runtime.
//!
//! On macOS, uses the same `recvmsg()` path but without `SO_RXQ_OVFL`
//! (kernel drop counting is not available; the drops field returns 0).
//!
//! On Windows, uses `tokio::net::UdpSocket` directly (kernel drop
//! counting is not available; the drops field always returns 0).
//!
//! Follows the pattern established by `transport/ethernet/socket.rs`.

use crate::transport::TransportError;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(unix)]
use tracing::warn;

/// Maximum number of ready datagrams drained in one receive turn.
#[cfg(any(
    all(test, unix),
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "openbsd"
))]
const RECV_BATCH_SIZE: usize = super::UDP_RECV_BATCH_SIZE;

#[cfg(any(test, target_os = "linux", windows))]
const UDP_GSO_MAX_SEGMENTS: usize = 64;
#[cfg(any(test, target_os = "linux", windows))]
const UDP_GSO_MAX_PAYLOAD: usize = u16::MAX as usize - 8;

#[cfg(any(test, target_os = "linux", windows))]
fn udp_gso_prefix_len<B>(payloads: &B, offset: usize, candidate: usize) -> usize
where
    B: crate::transport::udp::UdpPayloadBatch + ?Sized,
{
    let max = payloads
        .len()
        .saturating_sub(offset)
        .min(candidate)
        .min(UDP_GSO_MAX_SEGMENTS);
    if max < 2 {
        return 0;
    }

    let segment_size = payloads.payload_len(offset);
    if segment_size == 0 || segment_size > u16::MAX as usize {
        return 0;
    }
    let mut total_payload = 0usize;
    let mut count = 0usize;

    for i in 0..max {
        let len = payloads.payload_len(offset + i);
        if len == 0 || len > segment_size {
            break;
        }
        if count > 0 && total_payload.saturating_add(len) > UDP_GSO_MAX_PAYLOAD {
            break;
        }
        total_payload = total_payload.saturating_add(len);
        count += 1;
        if len < segment_size {
            break;
        }
    }

    if count > 1 { count } else { 0 }
}

// ============================================================================
// Unix implementation
// ============================================================================

#[cfg(unix)]
mod platform {
    include!("socket_unix_types.rs");
    include!("socket_unix_raw.rs");
    include!("socket_unix_portable.rs");
    include!("socket_unix_io.rs");
}

include!("socket_windows.rs");
