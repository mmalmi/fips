use super::*;

/// Poll one bounded, nonwaiting dataplane turn for every supplied node.
///
/// Readiness is advisory: a timed multi-node fixture must revisit ready work
/// without spending another node's deadline waiting for one crypto wakeup.
/// Real endpoint and TUN queues participate in the same production turn.
///
/// Returns the number of active turns, not a completion fence.
pub(in crate::node::tests) async fn poll_available_packets(nodes: &mut [TestNode]) -> usize {
    let mut count = 0;
    for node in nodes {
        count += poll_node_packets(&mut node.node, &mut node.packet_rx).await;
    }
    count
}

pub(in crate::node::tests) async fn poll_node_packets(
    node: &mut Node,
    packet_rx: &mut PacketRx,
) -> usize {
    let mut count = 0;
    for _ in 0..64 {
        let Ok(packet) = packet_rx.try_recv() else {
            break;
        };
        count += Box::pin(process_dataplane_turn(node, Some(packet), 64, false)).await;
    }
    count + Box::pin(process_dataplane_turn(node, None, 64, false)).await
}

/// Await crypto work in the selected order for ordered fixture steps.
/// Timed polling loops should use `poll_available_packets` instead.
pub(in crate::node::tests) async fn process_available_packets(nodes: &mut [TestNode]) -> usize {
    let mut count = 0;
    for node in nodes.iter_mut() {
        count += process_node_packets(&mut node.node, &mut node.packet_rx).await;
    }
    count
}

pub(in crate::node::tests) async fn process_node_packets(
    node: &mut Node,
    packet_rx: &mut PacketRx,
) -> usize {
    let mut count = 0;
    while let Ok(packet) = packet_rx.try_recv() {
        count += Box::pin(process_dataplane_turn(node, Some(packet), 64, true)).await;
    }
    // A control turn may promote a handshake and defer its original frame.
    // Use the ordinary ingress budget to drain that node-owned queue too.
    count + Box::pin(process_dataplane_turn(node, None, 64, true)).await
}

pub(in crate::node::tests) async fn process_dataplane_packet(
    node: &mut TestNode,
    packet: ReceivedPacket,
) -> usize {
    // Keep the synthetic topology harness from embedding the complete live
    // dataplane future in every caller. In unoptimized test builds that
    // future's nested poll frames can exhaust libtest's 2 MiB thread stack.
    Box::pin(process_dataplane_turn(
        &mut node.node,
        Some(packet),
        64,
        true,
    ))
    .await
}

/// Drain one ordinary completion turn without receiving another raw packet.
/// A caller awaiting an exact outcome must poll again: readiness also covers
/// deferred control work and is not a fence for a particular crypto operation.
pub(in crate::node::tests) async fn process_dataplane_completions(node: &mut Node) -> usize {
    process_dataplane_ready_turn(node, None).await
}

/// Dispatch one raw packet without serially waiting for a crypto notification.
/// Timed multi-node fixtures must keep driving other nodes and their deadlines.
pub(in crate::node::tests) async fn process_dataplane_packet_once(
    node: &mut Node,
    packet: ReceivedPacket,
) -> usize {
    process_dataplane_ready_turn(node, Some(packet)).await
}

async fn process_dataplane_ready_turn(node: &mut Node, packet: Option<ReceivedPacket>) -> usize {
    let mut turn = collect_dataplane_ready_turn(node, packet).await;
    let had_activity = turn.has_activity();
    let processed = finish_synthetic_dataplane_turn(node, &mut turn).await;
    usize::from(had_activity || processed > 0)
}

/// Collect real receive/crypto work without running its control handlers yet.
pub(in crate::node::tests) async fn collect_dataplane_ready_turn(
    node: &mut Node,
    packet: Option<ReceivedPacket>,
) -> crate::dataplane::DataplaneLiveNodeTurn {
    let (_packet_tx, mut packet_rx) = crate::transport::packet_channel(1);
    let (_fast_tx, mut fast_rx) = tokio::sync::mpsc::channel(1);
    let (_endpoint_tx, mut endpoint_rx) = crate::node::endpoint_data_batch_channel(1);
    let (_tun_tx, mut tun_rx) = crate::upper::tun::tun_outbound_channel(1);
    let (dummy_tx, _dummy_rx) = crate::node::EndpointEventSender::channel(1);
    let endpoint_tx = node.endpoint_events.sender().unwrap_or(dummy_tx);
    let mut io = crate::node::handlers::rx_loop_dataplane_io(
        &mut packet_rx,
        &mut fast_rx,
        &mut endpoint_rx,
        &mut tun_rx,
        &endpoint_tx,
    );
    if let Some(packet) = packet {
        Box::pin(node.drain_dataplane_turn_with_firsts(
            &mut io,
            crate::dataplane::DataplaneLiveTurnFirsts {
                raw_packet: Some(packet),
                ..Default::default()
            },
            crate::node::handlers::RxLoopDataplaneTurnLimits::new(1, 64, 64, 64),
        ))
        .await
    } else {
        Box::pin(node.drain_dataplane_completion_turn(&mut io, 64)).await
    }
}

async fn process_dataplane_turn(
    node: &mut Node,
    first_packet: Option<ReceivedPacket>,
    packet_limit: usize,
    wait_for_readiness: bool,
) -> usize {
    let (_packet_tx, mut empty_packet_rx) = crate::transport::packet_channel(1);
    let (_endpoint_tx, mut dummy_endpoint_rx) = crate::node::endpoint_data_batch_channel(1);
    let (_tun_outbound_tx, mut dummy_tun_outbound_rx) = crate::upper::tun::tun_outbound_channel(1);
    let (_fast_tx, mut dummy_fast_ingress_rx) = tokio::sync::mpsc::channel(1);
    let (dummy_endpoint_tx, _dummy_endpoint_rx) = crate::node::EndpointEventSender::channel(1);

    let mut endpoint_rx_slot = node.endpoint_data_rx.take();
    let mut tun_outbound_rx_slot = node.tun_outbound_rx.take();

    let endpoint_rx = match endpoint_rx_slot.as_mut() {
        Some(rx) => rx,
        None => &mut dummy_endpoint_rx,
    };
    let tun_outbound_rx = match tun_outbound_rx_slot.as_mut() {
        Some(rx) => rx,
        None => &mut dummy_tun_outbound_rx,
    };
    let endpoint_tx = node.endpoint_events.sender().unwrap_or(dummy_endpoint_tx);

    let mut turn = {
        let mut dataplane_io = crate::node::handlers::rx_loop_dataplane_io(
            &mut empty_packet_rx,
            &mut dummy_fast_ingress_rx,
            endpoint_rx,
            tun_outbound_rx,
            &endpoint_tx,
        );
        node.drain_dataplane_turn_with_firsts(
            &mut dataplane_io,
            crate::dataplane::DataplaneLiveTurnFirsts {
                raw_packet: first_packet,
                ..Default::default()
            },
            crate::node::handlers::RxLoopDataplaneTurnLimits::new(packet_limit, 64, 64, 64),
        )
        .await
    };
    let mut active_turns = 0usize;
    let had_activity = turn.has_activity();
    let processed = finish_synthetic_dataplane_turn(node, &mut turn).await;
    if had_activity || processed > 0 {
        active_turns = active_turns.saturating_add(1);
    }

    for _ in 0..8 {
        if !wait_for_readiness
            || (!node.dataplane.has_in_flight_crypto() && !node.dataplane.has_runnable_work())
        {
            break;
        }
        let timed_out = if node.dataplane.has_runnable_work() {
            false
        } else {
            let notify = node.dataplane.readiness_notify();
            tokio::time::timeout(std::time::Duration::from_secs(1), notify.notified())
                .await
                .is_err()
        };

        let mut completion_turn = {
            let mut dataplane_io = crate::node::handlers::rx_loop_dataplane_io(
                &mut empty_packet_rx,
                &mut dummy_fast_ingress_rx,
                endpoint_rx,
                tun_outbound_rx,
                &endpoint_tx,
            );
            node.drain_dataplane_turn_with_firsts(
                &mut dataplane_io,
                crate::dataplane::DataplaneLiveTurnFirsts::default(),
                crate::node::handlers::RxLoopDataplaneTurnLimits::new(0, 64, 64, 64),
            )
            .await
        };
        let completion_had_activity = completion_turn.has_activity();
        let completion_processed =
            finish_synthetic_dataplane_turn(node, &mut completion_turn).await;
        if completion_had_activity || completion_processed > 0 {
            active_turns = active_turns.saturating_add(1);
        } else if timed_out || !node.dataplane.has_in_flight_crypto() {
            break;
        }
    }

    node.endpoint_data_rx = endpoint_rx_slot.take();
    node.tun_outbound_rx = tun_outbound_rx_slot.take();

    active_turns
}

async fn finish_synthetic_dataplane_turn(
    node: &mut Node,
    turn: &mut crate::dataplane::DataplaneLiveNodeTurn,
) -> usize {
    // Mirror the live RX loop: control handlers can enqueue a nested turn, and
    // leaving that turn behind can strand an otherwise established FSP flow.
    node.process_dataplane_control_ingress(turn)
        .await
        .saturating_add(node.drain_deferred_dataplane_control_turns().await)
}

/// Drain all packet channels across all nodes until quiescence.
///
/// Processes msg1, msg2, and encrypted frames (including TreeAnnounce)
/// through the appropriate handlers. Handles rate-limited TreeAnnounce
/// messages by waiting for the rate limit window to expire and then
/// flushing pending announces. Returns total packets processed.
///
/// If `verbose` is true, prints tree state snapshots after each phase.
pub(in crate::node::tests) async fn drain_all_packets(
    nodes: &mut [TestNode],
    verbose: bool,
) -> usize {
    let mut total = 0;

    // Phase 1: Fast drain — process packets as fast as they arrive.
    // This handles handshakes (msg1/msg2) and the first wave of TreeAnnounce.
    let mut idle_rounds = 0;
    for _round in 0..200 {
        tokio::time::sleep(Duration::from_millis(2)).await;
        run_synthetic_node_work(nodes).await;

        let count = process_available_packets(nodes).await;
        total += count;
        if count == 0 {
            idle_rounds += 1;
            if idle_rounds >= 3 {
                break;
            }
        } else {
            idle_rounds = 0;
        }
    }

    if verbose {
        print_tree_snapshot(
            &format!("After handshakes + initial announces ({} packets)", total),
            nodes,
        );
    }

    // Phase 2: Rate-limit flush cycles sized to the nodes' configured announce
    // and debounce intervals rather than sleeping a hardcoded 550ms when tests
    // configure shorter synthetic convergence intervals.
    let max_interval_ms = nodes
        .iter()
        .map(|tn| {
            tn.node
                .config
                .node
                .tree
                .announce_min_interval_ms
                .max(tn.node.bloom_state.update_debounce_ms())
        })
        .max()
        .unwrap_or(500);
    let flush_wait_ms = max_interval_ms.saturating_add(15).clamp(25, 550);

    for flush in 0..20 {
        if flush > 0 && !has_synthetic_pending_work(nodes) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(flush_wait_ms)).await;

        // Flush pending rate-limited handshakes, tree announces, and filter announces.
        run_synthetic_node_work(nodes).await;

        // Allow flushed packets to arrive
        tokio::time::sleep(Duration::from_millis(5)).await;

        let mut flush_total = process_available_packets(nodes).await;

        // Do a few more quick rounds in case packet processing above
        // triggered non-rate-limited sends (to different peers)
        for _sub in 0..20 {
            tokio::time::sleep(Duration::from_millis(3)).await;
            run_synthetic_node_work(nodes).await;
            let count = process_available_packets(nodes).await;
            flush_total += count;
            if count == 0 {
                break;
            }
        }

        total += flush_total;
        if flush_total == 0 && !has_synthetic_pending_work(nodes) {
            break;
        }

        if verbose {
            print_tree_snapshot(
                &format!("After flush cycle {} ({} packets)", flush + 1, flush_total),
                nodes,
            );
        }
    }

    total
}

pub(in crate::node::tests) async fn drain_initial_handshake_burst(nodes: &mut [TestNode]) -> usize {
    let mut total = 0;
    let mut idle_rounds = 0;

    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(2)).await;
        run_synthetic_node_work(nodes).await;

        let count = process_available_packets(nodes).await;
        total += count;
        if count == 0 {
            idle_rounds += 1;
            if idle_rounds >= 3 {
                break;
            }
        } else {
            idle_rounds = 0;
        }
    }

    total
}
