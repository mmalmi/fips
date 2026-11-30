use super::*;
use crate::node::tests::bloom::{get_tree_edges, verify_filter_exchange, verify_tree_propagation};

/// 100-node random graph: unified scale test covering spanning tree convergence,
/// bloom filter exchange & tree propagation, source-only coord routing boundary,
/// and all-pairs routing reachability on a single converged mesh.
#[tokio::test]
async fn test_routing_reachability_100_nodes() {
    let _guard = lock_exclusive_network_test().await;

    const NUM_NODES: usize = 100;
    const TARGET_EDGES: usize = 250;
    const SEED: u64 = 42;

    let edges = generate_random_edges(NUM_NODES, TARGET_EDGES, SEED);
    let mut nodes = run_tree_test(NUM_NODES, &edges, false).await;

    // 1. Spanning tree convergence and Bloom filter propagation at 100-node scale.
    verify_tree_convergence(&nodes);
    verify_filter_exchange(&nodes, &edges);
    let tree_edges = get_tree_edges(&nodes);
    verify_tree_propagation(&nodes, &tree_edges);

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let all_coords: Vec<(NodeAddr, TreeCoordinate)> = nodes
        .iter()
        .map(|tn| {
            (
                *tn.node.node_addr(),
                tn.node.tree_state().my_coords().clone(),
            )
        })
        .collect();
    let addr_index = build_addr_index(&nodes);

    // 2. Source-only coords boundary check on a 10x10 sample: zero loops and
    // direct peers still deliver without transit coord caches.
    let mut source_only_delivered = 0usize;
    for src in (0..NUM_NODES).step_by(10) {
        for dst in (0..NUM_NODES).step_by(10) {
            if src == dst {
                continue;
            }
            for node in &mut nodes {
                node.node.coord_cache_mut().clear();
            }
            let (dest_addr, dest_coords) = &all_coords[dst];
            nodes[src]
                .node
                .coord_cache_mut()
                .insert(*dest_addr, dest_coords.clone(), now_ms);
            match simulate_forwarding(&mut nodes, &addr_index, src, dst) {
                ForwardResult::Delivered(_) => source_only_delivered += 1,
                ForwardResult::NoRoute { .. } => {}
                ForwardResult::Loop { .. } => {
                    panic!("Routing loop detected with source-only coords: {src} -> {dst}");
                }
            }
        }
    }
    assert!(
        source_only_delivered > 0,
        "At least some direct-peer pairs should be delivered with source-only coords"
    );

    // 3. Populate full coord caches and verify 100% all-pairs routing with zero loops.
    for node in &mut nodes {
        for (addr, coords) in &all_coords {
            if addr != node.node.node_addr() {
                node.node
                    .coord_cache_mut()
                    .insert(*addr, coords.clone(), now_ms);
            }
        }
    }

    let mut total_pairs = 0;
    let mut failures = Vec::new();
    let mut loops = Vec::new();

    for src in 0..NUM_NODES {
        for dst in 0..NUM_NODES {
            if src == dst {
                continue;
            }
            total_pairs += 1;
            match simulate_forwarding(&mut nodes, &addr_index, src, dst) {
                ForwardResult::Delivered(_) => {}
                ForwardResult::NoRoute { at_node, hops } => {
                    failures.push((src, dst, at_node, hops));
                }
                ForwardResult::Loop { at_node, hops } => {
                    loops.push((src, dst, at_node, hops));
                }
            }
        }
    }

    assert!(
        loops.is_empty(),
        "Detected {} routing loops out of {} pairs (first: {:?})",
        loops.len(),
        total_pairs,
        loops.first()
    );
    assert!(
        failures.is_empty(),
        "Detected {} routing failures out of {} pairs (first: {:?})",
        failures.len(),
        total_pairs,
        failures.first()
    );

    cleanup_nodes(&mut nodes).await;
}
