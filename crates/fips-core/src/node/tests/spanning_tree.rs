//! Spanning tree convergence integration tests.
//!
//! Tests that multi-node networks converge to a consistent spanning tree
//! with the correct root (smallest NodeAddr). Includes helper infrastructure
//! reused by bloom filter tests.

use super::*;
use crate::mmp::ReceiverReport;
use crate::protocol::TreeAnnounce;
use crate::transport::ReceivedPacket;
use crate::tree::{CoordEntry, ParentDeclaration, TreeCoordinate};

static LARGE_NETWORK_TEST_LOCK: std::sync::LazyLock<tokio::sync::RwLock<()>> =
    std::sync::LazyLock::new(|| tokio::sync::RwLock::new(()));
static SMALL_NETWORK_TEST_PERMITS: std::sync::LazyLock<tokio::sync::Semaphore> =
    std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(6));

pub(super) struct NetworkTestGuard {
    _read: tokio::sync::RwLockReadGuard<'static, ()>,
    _permit: tokio::sync::SemaphorePermit<'static>,
}

/// Shared concurrency guard for small multi-node localhost UDP tests.
/// Allows up to 6 small UDP topologies concurrently while staying mutually
/// exclusive with heavy 100-node tests (`lock_exclusive_network_test`).
pub(super) async fn lock_large_network_test() -> NetworkTestGuard {
    let read = LARGE_NETWORK_TEST_LOCK.read().await;
    let permit = SMALL_NETWORK_TEST_PERMITS
        .acquire()
        .await
        .expect("network test semaphore open");
    NetworkTestGuard {
        _read: read,
        _permit: permit,
    }
}

/// Exclusive guard for heavy 100-node mesh tests.
pub(super) async fn lock_exclusive_network_test() -> tokio::sync::RwLockWriteGuard<'static, ()> {
    LARGE_NETWORK_TEST_LOCK.write().await
}

mod bootstrap_loss;
#[cfg(feature = "sim-transport")]
mod cancellation;
mod cases;
mod drain;
#[cfg(unix)]
mod first_rtt;
mod fixture;
mod reachability_wakeup;
mod repair;
mod snapshot;
mod synthetic;
mod topology;
mod unchanged_refresh;

pub(super) use drain::{
    collect_dataplane_ready_turn, drain_all_packets, poll_available_packets, poll_node_packets,
    process_available_packets, process_dataplane_completions, process_dataplane_packet,
    process_dataplane_packet_once, process_node_packets,
};
pub(super) use fixture::{TestNode, initiate_handshake, make_test_node, make_test_node_with_mtu};
pub(super) use synthetic::refresh_synthetic_filter_announces;
pub(super) use synthetic::repair_synthetic_tree_announces;
pub(super) use synthetic::run_synthetic_node_work;
pub(super) use topology::{
    cleanup_nodes, generate_random_edges, run_tree_test, run_tree_test_with_mtus,
    verify_tree_convergence, verify_tree_convergence_components,
};

use drain::drain_initial_handshake_burst;
pub(super) use fixture::complete_direct_handshake;
use repair::repair_missing_edge_handshakes;
use snapshot::print_tree_snapshot;
use synthetic::{drain_synthetic_packets_until_idle, has_synthetic_pending_work};
