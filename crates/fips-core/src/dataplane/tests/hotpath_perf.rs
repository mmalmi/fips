use super::*;
use crate::test_allocations::{Counts, measure, measure_future};
use std::time::{Duration, Instant};

fn median_u128(values: &mut [u128]) -> u128 {
    values.sort_unstable();
    values[values.len() / 2]
}

fn make_fsp_wrap_route(next_hop: OwnerId, dest: OwnerId) -> DataplaneFspWrapRoute {
    DataplaneFspWrapRoute::new(
        next_hop,
        1,
        test_receiver_idx(next_hop),
        test_node_addr(1),
        dest.node_addr(),
    )
}

#[test]
#[ignore = "bounded before/after performance benchmark"]
fn hotpath_bench_outbound_seal_and_wrap() {
    const PACKETS: usize = 2_000;
    const TRIALS: usize = 5;
    const PAYLOAD_LEN: usize = 1200;

    let fmp_id = fmp_owner(101);
    let fsp_id = fsp_owner(102);
    let fmp_cipher = test_cipher(11);
    let fsp_cipher = test_cipher(22);
    let wrap_route = make_fsp_wrap_route(fmp_id, fsp_id);

    // 1. Direct FMP seal (1200B payload)
    let mut fmp_nanos = Vec::with_capacity(TRIALS);
    let mut fmp_counts = Counts::default();
    for trial in 0..=TRIALS {
        let mut owner = OwnerState::new(
            fmp_id,
            OwnerConfig::new(1, PACKETS + 8).with_fmp_session_start_ms(0),
        );
        let mut work = Vec::with_capacity(PACKETS);
        for i in 0..PACKETS {
            let mut pkt = OutboundPacket::fmp(
                fmp_id,
                1,
                PacketClass::Bulk,
                test_receiver_idx(fmp_id),
                0,
                PacketBuffer::new(vec![0xAB; PAYLOAD_LEN]),
            )
            .with_activity_tick(ActivityTick::new(100 + i as u64));
            let res = owner.reserve_outbound(&mut pkt, i as u64).unwrap();
            work.push((pkt, res));
        }
        let mut out = Vec::with_capacity(PACKETS);
        let t0 = Instant::now();
        let (_, counts) = measure(|| {
            for (pkt, res) in work {
                out.push(execute_seal_crypto_work(pkt, &res, &fmp_cipher));
            }
        });
        let elapsed = t0.elapsed().as_nanos();
        assert_eq!(out.len(), PACKETS);
        assert!(matches!(out[0], CryptoResult::Sealed(_)));
        drop(out);
        if trial > 0 {
            fmp_nanos.push(elapsed);
            fmp_counts = counts;
        }
    }
    let med = median_u128(&mut fmp_nanos);
    let mib_s = (PACKETS * PAYLOAD_LEN) as f64 / (med as f64 / 1e9) / (1024.0 * 1024.0);
    println!(
        "HOTPATH_BENCH {{\"case\":\"fmp_direct_seal\",\"packets\":{PACKETS},\"payload\":{PAYLOAD_LEN},\"median_ns\":{med},\"ns_per_pkt\":{:.1},\"mib_per_s\":{mib_s:.1},\"allocs\":{},\"allocs_per_pkt\":{:.2},\"bytes\":{},\"bytes_per_pkt\":{:.1},\"frees\":{}}}",
        med as f64 / PACKETS as f64,
        fmp_counts.allocations,
        fmp_counts.allocations as f64 / PACKETS as f64,
        fmp_counts.bytes,
        fmp_counts.bytes as f64 / PACKETS as f64,
        fmp_counts.frees
    );

    // 2. Wrapped FSP -> FMP endpoint seal (exact-sized Vec<u8> like FipsEndpoint::send_batch_to_peer)
    let mut wrap_nanos = Vec::with_capacity(TRIALS);
    let mut wrap_counts = Counts::default();
    for trial in 0..=TRIALS {
        let mut fsp_owner_state = OwnerState::new(
            fsp_id,
            OwnerConfig::new(1, PACKETS + 8).with_fsp_session_start_ms(0),
        );
        fsp_owner_state.set_fsp_wrap_route(Some(wrap_route));
        let mut fmp_owner_state = OwnerState::new(
            fmp_id,
            OwnerConfig::new(1, PACKETS + 8).with_fmp_session_start_ms(0),
        );
        let mut work = Vec::with_capacity(PACKETS);
        for i in 0..PACKETS {
            let mut pkt = OutboundPacket::fsp(
                fsp_id,
                1,
                PacketClass::Bulk,
                0,
                PacketBuffer::new(vec![0xCD; PAYLOAD_LEN]),
            )
            .with_fsp_inner_header(
                crate::protocol::SessionMessageType::EndpointData.to_byte(),
                0,
            )
            .with_activity_tick(ActivityTick::new(100 + i as u64));
            let fsp_res = fsp_owner_state
                .reserve_outbound(&mut pkt, i as u64)
                .unwrap();
            let mut dummy_fmp = OutboundPacket::fmp(
                fmp_id,
                1,
                PacketClass::Bulk,
                test_receiver_idx(fmp_id),
                0,
                PacketBuffer::default(),
            )
            .with_activity_tick(ActivityTick::new(100 + i as u64));
            let fmp_res = fmp_owner_state
                .reserve_outbound(&mut dummy_fmp, i as u64)
                .unwrap();
            work.push((pkt, fsp_res, fmp_res));
        }
        let mut out = Vec::with_capacity(PACKETS);
        let t0 = Instant::now();
        let (_, counts) = measure(|| {
            for (pkt, fsp_res, fmp_res) in work {
                let CryptoResult::Outbound(fmp_pkt) =
                    execute_seal_crypto_work(pkt, &fsp_res, &fsp_cipher)
                else {
                    panic!("expected wrapped FMP outbound");
                };
                out.push(execute_seal_crypto_work(fmp_pkt, &fmp_res, &fmp_cipher));
            }
        });
        let elapsed = t0.elapsed().as_nanos();
        assert_eq!(out.len(), PACKETS);
        let CryptoResult::Sealed(ref first) = out[0] else {
            panic!("expected sealed FMP output");
        };
        assert_eq!(
            first.payload().len(),
            FMP_ESTABLISHED_HEADER_SIZE
                + 4
                + crate::protocol::SESSION_DATAGRAM_HEADER_SIZE
                + FSP_HEADER_SIZE
                + FSP_INNER_HEADER_SIZE
                + PAYLOAD_LEN
                + AEAD_TAG_SIZE
                + AEAD_TAG_SIZE
        );
        drop(out);
        if trial > 0 {
            wrap_nanos.push(elapsed);
            wrap_counts = counts;
        }
    }
    let med = median_u128(&mut wrap_nanos);
    let mib_s = (PACKETS * PAYLOAD_LEN) as f64 / (med as f64 / 1e9) / (1024.0 * 1024.0);
    println!(
        "HOTPATH_BENCH {{\"case\":\"fsp_fmp_wrap_seal\",\"packets\":{PACKETS},\"payload\":{PAYLOAD_LEN},\"median_ns\":{med},\"ns_per_pkt\":{:.1},\"mib_per_s\":{mib_s:.1},\"allocs\":{},\"allocs_per_pkt\":{:.2},\"bytes\":{},\"bytes_per_pkt\":{:.1},\"frees\":{}}}",
        med as f64 / PACKETS as f64,
        wrap_counts.allocations,
        wrap_counts.allocations as f64 / PACKETS as f64,
        wrap_counts.bytes,
        wrap_counts.bytes as f64 / PACKETS as f64,
        wrap_counts.frees
    );

    // 3. TUN IPv6 compression + wrapped FSP -> FMP seal
    let tun_route = DataplaneTunOutboundRoute::fsp_ipv6_shim(fsp_id, 1, PacketClass::Bulk, 0, 0);
    let mut tun_nanos = Vec::with_capacity(TRIALS);
    let mut tun_counts = Counts::default();
    for trial in 0..=TRIALS {
        let mut fsp_owner_state = OwnerState::new(
            fsp_id,
            OwnerConfig::new(1, PACKETS + 8).with_fsp_session_start_ms(0),
        );
        fsp_owner_state.set_fsp_wrap_route(Some(wrap_route));
        let mut fmp_owner_state = OwnerState::new(
            fmp_id,
            OwnerConfig::new(1, PACKETS + 8).with_fmp_session_start_ms(0),
        );
        let mut work = Vec::with_capacity(PACKETS);
        for i in 0..PACKETS {
            let raw_ipv6 = tun_ipv6_packet(fsp_id.node_addr(), PAYLOAD_LEN);
            let mut dummy_fsp =
                OutboundPacket::fsp(fsp_id, 1, PacketClass::Bulk, 0, PacketBuffer::default())
                    .with_fsp_inner_header(
                        crate::protocol::SessionMessageType::DataPacket.to_byte(),
                        0,
                    )
                    .with_activity_tick(ActivityTick::new(100 + i as u64));
            let fsp_res = fsp_owner_state
                .reserve_outbound(&mut dummy_fsp, i as u64)
                .unwrap();
            let mut dummy_fmp = OutboundPacket::fmp(
                fmp_id,
                1,
                PacketClass::Bulk,
                test_receiver_idx(fmp_id),
                0,
                PacketBuffer::default(),
            )
            .with_activity_tick(ActivityTick::new(100 + i as u64));
            let fmp_res = fmp_owner_state
                .reserve_outbound(&mut dummy_fmp, i as u64)
                .unwrap();
            work.push((raw_ipv6, fsp_res, fmp_res));
        }
        let mut out = Vec::with_capacity(PACKETS);
        let t0 = Instant::now();
        let (_, counts) = measure(|| {
            for (raw_ipv6, fsp_res, fmp_res) in work {
                let mut pkt = tun_route.to_outbound_packet(raw_ipv6);
                pkt.apply_fsp_owner_wrap_route(wrap_route);
                let CryptoResult::Outbound(fmp_pkt) =
                    execute_seal_crypto_work(pkt, &fsp_res, &fsp_cipher)
                else {
                    panic!("expected wrapped FMP outbound");
                };
                out.push(execute_seal_crypto_work(fmp_pkt, &fmp_res, &fmp_cipher));
            }
        });
        let elapsed = t0.elapsed().as_nanos();
        assert_eq!(out.len(), PACKETS);
        assert!(matches!(out[0], CryptoResult::Sealed(_)));
        drop(out);
        if trial > 0 {
            tun_nanos.push(elapsed);
            tun_counts = counts;
        }
    }
    let med = median_u128(&mut tun_nanos);
    let mib_s = (PACKETS * PAYLOAD_LEN) as f64 / (med as f64 / 1e9) / (1024.0 * 1024.0);
    println!(
        "HOTPATH_BENCH {{\"case\":\"tun_ipv6_wrap_seal\",\"packets\":{PACKETS},\"payload\":{PAYLOAD_LEN},\"median_ns\":{med},\"ns_per_pkt\":{:.1},\"mib_per_s\":{mib_s:.1},\"allocs\":{},\"allocs_per_pkt\":{:.2},\"bytes\":{},\"bytes_per_pkt\":{:.1},\"frees\":{}}}",
        med as f64 / PACKETS as f64,
        tun_counts.allocations,
        tun_counts.allocations as f64 / PACKETS as f64,
        tun_counts.bytes,
        tun_counts.bytes as f64 / PACKETS as f64,
        tun_counts.frees
    );
}

#[test]
#[ignore = "bounded before/after performance benchmark"]
fn hotpath_bench_fast_ingress_and_admission() {
    const BATCH_SIZE: usize = 64;
    const ITERATIONS: usize = 256;
    const TRIALS: usize = 5;
    const PAYLOAD_LEN: usize = 1200;

    let transport_id = TransportId::new(401);
    let remote = TransportAddr::from_string("198.51.100.10:2121");
    let owner = fmp_owner(401);
    let receiver_idx = test_receiver_idx(owner);
    let snapshot = DataplaneEstablishedFastIngressSnapshot::default();
    snapshot.register_fmp(
        transport_id,
        receiver_idx,
        DataplaneIngressRoute::new(owner, 1, OutputTarget::Transport),
    );
    let (sink, mut rx) = DataplaneEstablishedFastIngressSink::channel(snapshot, 4096);
    let mut driver = DataplaneTurnDriver::new(AdmissionConfig::new(1024, 4096));
    driver.register_owner(owner, OwnerConfig::new(1, 512));
    driver
        .owner_mut(owner)
        .unwrap()
        .set_crypto_keys(OwnerCryptoKeys::new(test_key(7), test_key(7)));

    let pool = test_aead_worker_pool(256);
    let mut prepared = Vec::with_capacity(64);
    let mut ready_slots = Vec::with_capacity(64);
    let mut deferred = VecDeque::new();
    let mut batch_buf: Vec<ReceivedPacket> = Vec::with_capacity(128);
    let mut summary = DataplaneRuntimeSummary::default();

    let mut template = fmp_encrypted_wire(receiver_idx, 0, 0, &vec![0x55; PAYLOAD_LEN], 7);
    let mut counter = 1u64;

    let mut trial_nanos = Vec::with_capacity(TRIALS);
    let mut last_counts = Counts::default();
    let mut ptr_preserved = 0usize;

    for trial in 0..=TRIALS {
        let mut total_nanos = 0u128;
        let mut total_counts = Counts::default();
        let mut preserved = 0usize;

        for _ in 0..ITERATIONS {
            batch_buf.clear();
            for _ in 0..BATCH_SIZE {
                template[8..16].copy_from_slice(&counter.to_le_bytes());
                counter += 1;
                batch_buf.push(ReceivedPacket::with_trace_timestamp(
                    transport_id,
                    remote.clone(),
                    PacketBuffer::new(template.clone()),
                    1000,
                    None,
                ));
            }
            let ptr_before = batch_buf.as_ptr();
            let t0 = Instant::now();
            let ((accepted, dispatched), counts) = measure(|| {
                let accepted = sink.try_ingest_batch(&mut batch_buf);
                let fast_batch = rx.try_recv().expect("fast ingress batch");
                driver.admit_fast_ingress_runs(fast_batch, &mut deferred, &mut summary);
                let dispatched = driver.mover.prepare_aead_available_into(
                    BATCH_SIZE,
                    &mut prepared,
                    &mut ready_slots,
                    &pool,
                );
                (accepted, dispatched)
            });
            total_nanos += t0.elapsed().as_nanos();
            assert_eq!(accepted, BATCH_SIZE);
            assert_eq!(dispatched, BATCH_SIZE);
            assert!(batch_buf.is_empty());
            if batch_buf.as_ptr() == ptr_before && batch_buf.capacity() >= 128 {
                preserved += 1;
            }
            total_counts.allocations += counts.allocations;
            total_counts.bytes += counts.bytes;
            total_counts.frees += counts.frees;

            // Reset owner in-flight state outside measured window.
            prepared.clear();
            ready_slots.clear();
            let owner_state = driver.owner_mut(owner).unwrap();
            owner_state.in_flight = 0;
            owner_state.bulk_in_flight = 0;
            owner_state.pending_replay_counters.clear();
            owner_state.pending.clear();
            if batch_buf.capacity() < 128 {
                batch_buf = Vec::with_capacity(128);
            }
        }
        if trial > 0 {
            trial_nanos.push(total_nanos);
            last_counts = total_counts;
            ptr_preserved = preserved;
        }
    }
    let med = median_u128(&mut trial_nanos);
    let total_pkts = BATCH_SIZE * ITERATIONS;
    println!(
        "HOTPATH_BENCH {{\"case\":\"fast_ingress_admit_dispatch\",\"batches\":{ITERATIONS},\"batch_size\":{BATCH_SIZE},\"median_ns\":{med},\"ns_per_batch\":{:.1},\"ns_per_pkt\":{:.1},\"allocs\":{},\"allocs_per_batch\":{:.2},\"bytes\":{},\"bytes_per_batch\":{:.1},\"frees\":{},\"pooled_vec_preserved\":\"{ptr_preserved}/{ITERATIONS}\"}}",
        med as f64 / ITERATIONS as f64,
        med as f64 / total_pkts as f64,
        last_counts.allocations,
        last_counts.allocations as f64 / ITERATIONS as f64,
        last_counts.bytes,
        last_counts.bytes as f64 / ITERATIONS as f64,
        last_counts.frees,
    );
}

#[tokio::test]
#[ignore = "bounded before/after performance benchmark"]
async fn hotpath_bench_live_udp_output_turn() {
    const TURNS: usize = 64;
    const PACKETS_PER_TURN: usize = 64;
    const TRIALS: usize = 5;
    const PAYLOAD_LEN: usize = 1200;

    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = TransportAddr::from_string(&listener.local_addr().unwrap().to_string());
    let drain_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while listener.recv(&mut buf).await.is_ok() {}
    });

    let id = TransportId::new(985);
    let mut transport = unstarted_udp_transport(id);
    transport.start().await.unwrap();
    let mut transports = HashMap::from([(id, transport)]);
    let mut node = crate::Node::new(crate::Config::new()).expect("node");
    let endpoint_io = node.attach_endpoint_data_io(64).expect("endpoint io");
    let endpoint_tx = &endpoint_io.event_tx;
    let mut pool = test_aead_worker_pool(16);
    let mut routes = DataplaneLiveRouteTable::default();
    let mut deferred = VecDeque::new();
    let mut driver = DataplaneTurnDriver::new(AdmissionConfig::new(64, 512));

    for group_count in [1usize, 4usize] {
        let mut trial_nanos = Vec::with_capacity(TRIALS);
        let mut last_counts = Counts::default();
        for trial in 0..=TRIALS {
            let mut total_nanos = 0u128;
            let mut total_counts = Counts::default();
            for turn_idx in 0..TURNS {
                driver.reset_turn_buffers();
                for i in 0..PACKETS_PER_TURN {
                    let grp = i / (PACKETS_PER_TURN / group_count);
                    let lane = match grp % 3 {
                        0 => Lane::Bulk,
                        1 => Lane::Priority,
                        _ => Lane::Background,
                    };
                    let mut out = transport_output(
                        fmp_owner(985 + grp as u64),
                        (turn_idx * PACKETS_PER_TURN + i) as u64,
                        (turn_idx * PACKETS_PER_TURN + i) as u64,
                        id,
                        remote.clone(),
                        vec![0x77; PAYLOAD_LEN],
                    );
                    out.lane = lane;
                    driver.outputs.push(out);
                }
                let t0 = Instant::now();
                let (report, counts) = measure_future(driver.finish_aead_live_node_output_turn(
                    DataplaneLiveOutputRequest {
                        summary: DataplaneRuntimeSummary::default(),
                        routes: &mut routes,
                        endpoint_tx,
                        transports: &transports,
                        deferred_raw_ingress: &mut deferred,
                        crypto_limit: 64,
                        collect_transport_sent_receipts: false,
                        crypto_worker: &mut pool,
                        transport_send_batch_packets: DATAPLANE_TRANSPORT_SEND_BATCH_PACKETS,
                    },
                ))
                .await;
                total_nanos += t0.elapsed().as_nanos();
                assert_eq!(report.transport_sent, PACKETS_PER_TURN);
                assert_eq!(report.transport_dropped, 0);
                total_counts.allocations += counts.allocations;
                total_counts.bytes += counts.bytes;
                total_counts.frees += counts.frees;
            }
            if trial > 0 {
                trial_nanos.push(total_nanos);
                last_counts = total_counts;
            }
        }
        let med = median_u128(&mut trial_nanos);
        let total_pkts = TURNS * PACKETS_PER_TURN;
        let mib_s = (total_pkts * PAYLOAD_LEN) as f64 / (med as f64 / 1e9) / (1024.0 * 1024.0);
        println!(
            "HOTPATH_BENCH {{\"case\":\"live_udp_output_turn\",\"groups\":{group_count},\"turns\":{TURNS},\"packets_per_turn\":{PACKETS_PER_TURN},\"median_ns\":{med},\"us_per_turn\":{:.1},\"mib_per_s\":{mib_s:.1},\"allocs\":{},\"allocs_per_turn\":{:.2},\"bytes\":{},\"bytes_per_turn\":{:.1},\"frees\":{}}}",
            med as f64 / TURNS as f64 / 1e3,
            last_counts.allocations,
            last_counts.allocations as f64 / TURNS as f64,
            last_counts.bytes,
            last_counts.bytes as f64 / TURNS as f64,
            last_counts.frees
        );
    }

    transports.get_mut(&id).unwrap().stop().await.unwrap();
    drain_task.abort();
}

#[tokio::test]
#[ignore = "bounded before/after stability probe"]
async fn hotpath_probe_udp_oversized_datagram_resilience() {
    let (packet_tx, mut packet_rx) = crate::transport::packet_channel(64);
    let mut transport = crate::transport::udp::UdpTransport::new(
        TransportId::new(990),
        None,
        crate::config::UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            mtu: Some(1280),
            ..Default::default()
        },
        packet_tx,
    );
    transport.start_async().await.unwrap();
    let dst = transport.local_addr().unwrap();

    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let oversized = vec![0xEE; 2000];
    let make_valid = |seq: u8| {
        let mut p = vec![0x42; 200];
        p[0] = seq;
        p
    };

    // Send 10 valid datagrams interleaved with 3 oversized (> mtu + 100 = 1380) datagrams.
    let t0 = Instant::now();
    for seq in 0..3u8 {
        sender.send_to(&make_valid(seq), dst).unwrap();
    }
    sender.send_to(&oversized, dst).unwrap();
    for seq in 3..6u8 {
        sender.send_to(&make_valid(seq), dst).unwrap();
    }
    sender.send_to(&oversized, dst).unwrap();
    for seq in 6..8u8 {
        sender.send_to(&make_valid(seq), dst).unwrap();
    }
    sender.send_to(&oversized, dst).unwrap();
    for seq in 8..10u8 {
        sender.send_to(&make_valid(seq), dst).unwrap();
    }

    let mut received_seqs = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
    while received_seqs.len() < 10 {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        match tokio::time::timeout(remaining, packet_rx.recv()).await {
            Ok(Some(pkt)) => received_seqs.push(pkt.data.as_slice()[0]),
            _ => break,
        }
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let stats = transport.stats().snapshot();
    println!(
        "STABILITY_PROBE {{\"case\":\"udp_interleaved_oversized\",\"valid_sent\":10,\"oversized_sent\":3,\"valid_received\":{},\"received_seqs\":{received_seqs:?},\"elapsed_ms\":{elapsed_ms:.2},\"recv_errors\":{},\"packets_recv\":{}}}",
        received_seqs.len(),
        stats.recv_errors,
        stats.packets_recv,
    );
    transport.stop_async().await.unwrap();
}

#[test]
fn wrapped_fsp_to_fmp_seal_uses_single_allocation_and_roundtrips_wire_bytes() {
    let fmp_id = fmp_owner(701);
    let fsp_id = fsp_owner(702);
    let fmp_cipher = test_cipher(31);
    let fsp_cipher = test_cipher(41);
    let wrap_route = make_fsp_wrap_route(fmp_id, fsp_id);

    let mut fsp_state =
        OwnerState::new(fsp_id, OwnerConfig::new(1, 8).with_fsp_session_start_ms(0));
    fsp_state.set_fsp_wrap_route(Some(wrap_route));
    let mut fmp_state =
        OwnerState::new(fmp_id, OwnerConfig::new(1, 8).with_fmp_session_start_ms(0));

    let payload_bytes: Vec<u8> = (0..1200u16).map(|n| (n % 251) as u8).collect();
    let mut pkt = OutboundPacket::fsp(
        fsp_id,
        1,
        PacketClass::Bulk,
        0,
        PacketBuffer::new(payload_bytes.clone()),
    )
    .with_fsp_inner_header(
        crate::protocol::SessionMessageType::EndpointData.to_byte(),
        0,
    )
    .with_activity_tick(ActivityTick::new(500));
    let fsp_res = fsp_state.reserve_outbound(&mut pkt, 1).unwrap();
    let mut dummy_fmp = OutboundPacket::fmp(
        fmp_id,
        1,
        PacketClass::Bulk,
        test_receiver_idx(fmp_id),
        0,
        PacketBuffer::default(),
    )
    .with_activity_tick(ActivityTick::new(500));
    let fmp_res = fmp_state.reserve_outbound(&mut dummy_fmp, 1).unwrap();

    let (sealed, counts) = measure(|| {
        let CryptoResult::Outbound(fmp_pkt) = execute_seal_crypto_work(pkt, &fsp_res, &fsp_cipher)
        else {
            panic!("expected wrapped FMP outbound");
        };
        execute_seal_crypto_work(fmp_pkt, &fmp_res, &fmp_cipher)
    });
    assert_eq!(
        counts.allocations, 1,
        "FSP->FMP wrap + double AEAD seal must allocate at most once per packet"
    );

    let CryptoResult::Sealed(output) = sealed else {
        panic!("expected sealed FMP output");
    };
    let wire = output.payload();
    let fmp_hdr = FmpWireHeader::parse_encrypted(wire).unwrap();
    let mut fmp_ct = wire[usize::from(fmp_hdr.ciphertext_offset())..].to_vec();
    let fmp_pt = fmp_cipher
        .open_in_place(
            aead_nonce(fmp_hdr.counter()),
            Aad::from(&wire[..FMP_ESTABLISHED_HEADER_SIZE]),
            &mut fmp_ct,
        )
        .unwrap();
    assert_eq!(
        fmp_pt[4],
        crate::protocol::LinkMessageType::SessionDatagram.to_byte()
    );
    let env = crate::protocol::SessionDatagramRef::decode(&fmp_pt[5..]).unwrap();
    let fsp_hdr = FspWireHeader::parse_encrypted(env.payload).unwrap();
    let mut fsp_ct = env.payload[usize::from(fsp_hdr.ciphertext_offset())..].to_vec();
    let fsp_pt = fsp_cipher
        .open_in_place(
            aead_nonce(fsp_hdr.counter()),
            Aad::from(&env.payload[..FSP_HEADER_SIZE]),
            &mut fsp_ct,
        )
        .unwrap();
    assert_eq!(
        fsp_pt[4],
        crate::protocol::SessionMessageType::EndpointData.to_byte()
    );
    assert_eq!(&fsp_pt[FSP_INNER_HEADER_SIZE..], payload_bytes.as_slice());
}

#[test]
fn tun_ipv6_packet_buffer_compression_matches_in_place_and_seals_in_one_alloc() {
    let fmp_id = fmp_owner(703);
    let fsp_id = fsp_owner(704);
    let wrap_route = make_fsp_wrap_route(fmp_id, fsp_id);
    let tun_route = DataplaneTunOutboundRoute::fsp_ipv6_shim(fsp_id, 1, PacketClass::Bulk, 0, 0);
    let mut raw_ipv6 = tun_ipv6_packet(fsp_id.node_addr(), 1200);
    for (i, b) in raw_ipv6[40..].iter_mut().enumerate() {
        *b = (i % 239) as u8;
    }

    let mut expected = raw_ipv6.clone();
    assert!(
        crate::upper::ipv6_shim::compress_ipv6_with_port_header_in_place(
            &mut expected,
            crate::node::session_wire::FSP_PORT_IPV6_SHIM,
            crate::node::session_wire::FSP_PORT_IPV6_SHIM,
        )
    );
    let compressed = crate::upper::ipv6_shim::compress_ipv6_with_port_header_packet_buffer(
        raw_ipv6.clone(),
        crate::node::session_wire::FSP_PORT_IPV6_SHIM,
        crate::node::session_wire::FSP_PORT_IPV6_SHIM,
    )
    .unwrap();
    assert_eq!(compressed.as_slice(), expected.as_slice());
    assert_eq!(compressed.headroom(), 29);

    let mut fsp_state =
        OwnerState::new(fsp_id, OwnerConfig::new(1, 8).with_fsp_session_start_ms(0));
    fsp_state.set_fsp_wrap_route(Some(wrap_route));
    let mut fmp_state =
        OwnerState::new(fmp_id, OwnerConfig::new(1, 8).with_fmp_session_start_ms(0));
    let mut dummy_fsp =
        OutboundPacket::fsp(fsp_id, 1, PacketClass::Bulk, 0, PacketBuffer::default())
            .with_fsp_inner_header(crate::protocol::SessionMessageType::DataPacket.to_byte(), 0)
            .with_activity_tick(ActivityTick::new(500));
    let fsp_res = fsp_state.reserve_outbound(&mut dummy_fsp, 1).unwrap();
    let mut dummy_fmp = OutboundPacket::fmp(
        fmp_id,
        1,
        PacketClass::Bulk,
        test_receiver_idx(fmp_id),
        0,
        PacketBuffer::default(),
    )
    .with_activity_tick(ActivityTick::new(500));
    let fmp_res = fmp_state.reserve_outbound(&mut dummy_fmp, 1).unwrap();
    let fsp_cipher = test_cipher(51);
    let fmp_cipher = test_cipher(61);

    let (sealed, counts) = measure(|| {
        let mut pkt = tun_route.to_outbound_packet(raw_ipv6);
        pkt.apply_fsp_owner_wrap_route(wrap_route);
        let CryptoResult::Outbound(fmp_pkt) = execute_seal_crypto_work(pkt, &fsp_res, &fsp_cipher)
        else {
            panic!("expected wrapped FMP outbound");
        };
        execute_seal_crypto_work(fmp_pkt, &fmp_res, &fmp_cipher)
    });
    assert!(matches!(sealed, CryptoResult::Sealed(_)));
    assert_eq!(counts.allocations, 1);
}

#[test]
fn fast_ingress_preserves_pooled_vec_and_miss_order() {
    let transport_id = TransportId::new(710);
    let remote = TransportAddr::from_string("198.51.100.70:2121");
    let owner = fmp_owner(710);
    let receiver_idx = test_receiver_idx(owner);
    let snapshot = DataplaneEstablishedFastIngressSnapshot::default();
    snapshot.register_fmp(
        transport_id,
        receiver_idx,
        DataplaneIngressRoute::new(owner, 1, OutputTarget::Transport),
    );
    let (sink, mut rx) = DataplaneEstablishedFastIngressSink::channel(snapshot, 256);

    let mut batch: Vec<ReceivedPacket> = Vec::with_capacity(128);
    let original_ptr = batch.as_ptr();
    for counter in 1..=64u64 {
        batch.push(ReceivedPacket::with_trace_timestamp(
            transport_id,
            remote.clone(),
            PacketBuffer::new(fmp_encrypted_wire(receiver_idx, counter, 0, &[1; 64], 7)),
            1000,
            None,
        ));
    }
    let (accepted, counts) = measure(|| sink.try_ingest_batch(&mut batch));
    assert_eq!(accepted, 64);
    assert!(batch.is_empty());
    assert_eq!(batch.as_ptr(), original_ptr, "pooled Vec must be retained");
    assert_eq!(batch.capacity(), 128);
    assert!(
        counts.allocations <= 2,
        "steady-state single-owner fast ingress should allocate at most runs + packets vec, got {}",
        counts.allocations
    );
    let fast_batch = rx.try_recv().unwrap();
    assert_eq!(fast_batch.len(), 64);
    drop(fast_batch);

    // Mixed hits + misses must preserve exact FIFO miss order AND pooled Vec pointer.
    let miss_pkt = |tag: u8| {
        ReceivedPacket::with_trace_timestamp(
            transport_id,
            remote.clone(),
            PacketBuffer::new(vec![tag; 8]),
            1000,
            None,
        )
    };
    batch.push(miss_pkt(10));
    batch.push(ReceivedPacket::with_trace_timestamp(
        transport_id,
        remote.clone(),
        PacketBuffer::new(fmp_encrypted_wire(receiver_idx, 65, 0, &[2; 64], 7)),
        1000,
        None,
    ));
    batch.push(miss_pkt(20));
    batch.push(miss_pkt(30));
    let accepted = sink.try_ingest_batch(&mut batch);
    assert_eq!(accepted, 1);
    assert_eq!(batch.as_ptr(), original_ptr);
    let remaining: Vec<u8> = batch.iter().map(|p| p.data.as_slice()[0]).collect();
    assert_eq!(remaining, vec![10, 20, 30]);
}

#[test]
fn priority_transport_groups_coalesce_without_splitting_batches() {
    let mut groups = DataplaneTransportSendGroups::new();
    let transport = TransportId::new(720);
    let remote = TransportAddr::from_string("127.0.0.1:4200");
    let bulk_owner = fmp_owner(720);
    let prio_owner = fmp_owner(721);

    let mut drops = Vec::new();
    for counter in 0..8u64 {
        let mut out = transport_output(
            bulk_owner,
            counter,
            counter,
            transport,
            remote.clone(),
            vec![1],
        );
        out.lane = Lane::Bulk;
        assert!(groups.push_transport_output(out, &mut drops));
    }
    for counter in 0..8u64 {
        let mut out = transport_output(
            prio_owner,
            counter,
            counter,
            transport,
            remote.clone(),
            vec![2],
        );
        out.lane = Lane::Priority;
        assert!(groups.push_transport_output(out, &mut drops));
    }
    assert!(drops.is_empty());

    assert_eq!(
        groups.groups.len(),
        2,
        "priority packets for the same peer must coalesce into one group ahead of bulk"
    );
    assert_eq!(groups.groups[0].lane, Lane::Priority);
    assert_eq!(groups.groups[0].outputs.len(), 8);
    assert_eq!(groups.groups[1].lane, Lane::Bulk);
    assert_eq!(groups.groups[1].outputs.len(), 8);
}

#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "ios",
    target_os = "android"
))]
#[tokio::test]
async fn udp_transport_skips_interleaved_oversized_datagrams_without_dropping_or_stalling() {
    let (packet_tx, mut packet_rx) = crate::transport::packet_channel(64);
    let mut transport = crate::transport::udp::UdpTransport::new(
        TransportId::new(730),
        None,
        crate::config::UdpConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            mtu: Some(1280),
            ..Default::default()
        },
        packet_tx,
    );
    transport.start_async().await.unwrap();
    let dst = transport.local_addr().unwrap();

    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let oversized_2000 = vec![0xEE; 2000];
    let oversized_1381 = vec![0xDD; 1381]; // 1 byte above mtu + 100 = 1380
    let max_valid_1380 = {
        let mut p = vec![0x42; 1380];
        p[0] = 99;
        p
    };
    let make_valid = |seq: u8| {
        let mut p = vec![0x42; 200];
        p[0] = seq;
        p
    };

    let t0 = Instant::now();
    for seq in 0..3u8 {
        sender.send_to(&make_valid(seq), dst).unwrap();
    }
    sender.send_to(&oversized_2000, dst).unwrap();
    for seq in 3..6u8 {
        sender.send_to(&make_valid(seq), dst).unwrap();
    }
    sender.send_to(&oversized_1381, dst).unwrap();
    sender.send_to(&max_valid_1380, dst).unwrap();
    sender.send_to(&[], dst).unwrap(); // 0-byte empty datagram
    sender.send_to(&oversized_2000, dst).unwrap();
    for seq in 6..10u8 {
        sender.send_to(&make_valid(seq), dst).unwrap();
    }

    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while received.len() < 12 {
        let remaining = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .expect("timed out waiting for valid datagrams");
        let pkt = tokio::time::timeout(remaining, packet_rx.recv())
            .await
            .expect("receive must not stall on oversized datagrams")
            .expect("packet channel open");
        received.push((pkt.data.len(), pkt.data.as_slice().first().copied()));
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(250),
        "oversized datagrams must not trigger receive-loop backoff stall, elapsed={elapsed:?}"
    );
    let expected = vec![
        (200, Some(0)),
        (200, Some(1)),
        (200, Some(2)),
        (200, Some(3)),
        (200, Some(4)),
        (200, Some(5)),
        (1380, Some(99)),
        (0, None),
        (200, Some(6)),
        (200, Some(7)),
        (200, Some(8)),
        (200, Some(9)),
    ];
    assert_eq!(received, expected);
    let stats = transport.stats().snapshot();
    assert_eq!(
        stats.recv_errors, 3,
        "each oversized datagram counts as a recv_error"
    );
    assert_eq!(
        stats.packets_recv, 12,
        "only valid datagrams count as received"
    );
    transport.stop_async().await.unwrap();
}

fn multipath_test_pair() -> FspPaths {
    FspPaths {
        paths: [1, 2]
            .into_iter()
            .map(|id| FspPath {
                route: make_fsp_wrap_route(fmp_owner(id), fsp_owner(3)).with_path_mtu(1400),
                bytes_per_second: if id == 1 { 1_000_000 } else { 500_000 },
                delay_us: 8000,
                free_us: 0,
            })
            .collect(),
        ..Default::default()
    }
}

#[test]
fn multipath_estimates_wire_time_without_allocating_or_requiring_order() {
    let mut paths = multipath_test_pair();
    let mut counts = [0; 2];
    let (_, allocations) = measure(|| {
        for _ in 0..3000 {
            let (idx, finish) = paths.choose(Some(ActivityTick::new(0)), 1000).unwrap();
            paths.paths[idx].free_us = finish;
            counts[idx] += 1;
        }
    });
    assert_eq!(counts, [2000, 1000]);
    assert_eq!(allocations.allocations, 0);
    paths.paths[0].route.path_mtu = 900;
    assert_eq!(paths.choose(None, 1000).unwrap().0, 1);
    assert_eq!(paths.choose(None, 1500), None);
    paths.paths[0].route.path_mtu = 1400;
    paths.paths[0].free_us = 10_000_000;
    paths.report(100, 40, 100, 2500);
    assert_eq!(
        paths.choose(Some(ActivityTick::new(3000)), 1000).unwrap().0,
        0
    );
    paths.report(50, 20, 50, 6000);
    paths.report(100, 40, 100, 7000);
    assert_eq!(
        paths.choose(Some(ActivityTick::new(7500)), 1000).unwrap().0,
        1
    );
    assert_eq!(
        paths
            .choose(Some(ActivityTick::new(11000)), 1000)
            .unwrap()
            .0,
        0
    );
}

#[test]
#[ignore = "CPU microbenchmark, run with --ignored --nocapture"]
fn multipath_bench_reservations() {
    const N: usize = 4096;
    for (n, adaptive) in [(1, false), (2, true), (2, false), (4, false)] {
        let mut trials = Vec::new();
        for _ in 0..11 {
            let dest = fsp_owner(100);
            let mut owner = OwnerState::new(dest, OwnerConfig::new(1, N + 1));
            owner.set_fsp_wrap_route(Some(make_fsp_wrap_route(fmp_owner(1), dest)));
            if adaptive {
                owner.adaptive = Some(Box::new(AdaptiveRoute {
                    alternate: make_fsp_wrap_route(fmp_owner(2), dest),
                    expires_ms: u64::MAX,
                    controller: AdaptiveController {
                        share: 2,
                        last: Some(DeliverySample {
                            time: 0,
                            packets: 0,
                            bytes: 0,
                            highest: 0,
                            reordered: 0,
                            ce: 0,
                        }),
                        ..Default::default()
                    },
                }));
            } else if n > 1 {
                owner.install_source_paths(
                    (1..=n)
                        .map(|id| FspPath {
                            route: make_fsp_wrap_route(fmp_owner(id), dest),
                            bytes_per_second: 1_000_000,
                            delay_us: 8_000,
                            free_us: 0,
                        })
                        .collect(),
                );
            }
            let mut packets: Vec<_> = (0..N)
                .map(|i| {
                    OutboundPacket::fsp(
                        dest,
                        1,
                        PacketClass::Bulk,
                        0,
                        PacketBuffer::new(vec![0; 1000]),
                    )
                    .with_fsp_inner_header(
                        crate::protocol::SessionMessageType::EndpointData.to_byte(),
                        0,
                    )
                    .with_activity_tick(ActivityTick::new((i / 8) as u64))
                })
                .collect();
            let start = Instant::now();
            let (_, allocs) = measure(|| {
                for (i, packet) in packets.iter_mut().enumerate() {
                    std::hint::black_box(owner.reserve_outbound(packet, i as u64).unwrap());
                }
            });
            trials.push(start.elapsed().as_nanos());
            assert_eq!(allocs.allocations, 0);
        }
        println!(
            "multipath {n} paths, adaptive={adaptive}, {} ns/reservation, zero allocations",
            median_u128(&mut trials) / N as u128
        );
    }
}

#[test]
fn adaptive_multipath_reservations_grow_only_after_delivery_gain() {
    let dest = fsp_owner(100);
    let mut owner = OwnerState::new(dest, OwnerConfig::new(1, 2000));
    let primary = make_fsp_wrap_route(fmp_owner(1), dest);
    let alternate = make_fsp_wrap_route(fmp_owner(2), dest);
    owner.set_fsp_wrap_route(Some(primary));
    owner.adaptive = Some(Box::new(AdaptiveRoute {
        alternate,
        expires_ms: 10_000,
        controller: AdaptiveController::default(),
    }));
    let mut rr = crate::mmp::report::ReceiverReport::decode(&[0; 67]).unwrap();
    let mut sent = 0;
    for (second, (packets, expected)) in [
        (100, 0),
        (100, 0),
        (100, 0),
        (120, 15),
        (140, 35),
        (162, 54),
        (200, 100),
        (100, 50),
        (100, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let start = second as u64 * 1000;
        let mut other = 0;
        for i in 1..=packets {
            let mut packet = OutboundPacket::fsp(
                dest,
                1,
                PacketClass::Bulk,
                0,
                PacketBuffer::new(vec![0; 1000]),
            )
            .with_fsp_inner_header(
                crate::protocol::SessionMessageType::EndpointData.to_byte(),
                0,
            )
            .with_activity_tick(ActivityTick::new(start + 1000 * i / packets));
            owner.reserve_outbound(&mut packet, sent).unwrap();
            other += usize::from(packet.fsp_next_hop() == Some(alternate.next_hop_addr()));
            sent += 1;
        }
        assert_eq!(other, expected, "window {second}");
        let time = start + 1000;
        rr.cumulative_packets_recv = sent;
        rr.cumulative_bytes_recv = sent * 1000;
        rr.highest_counter = sent;
        rr.timestamp_echo = time as u32 - 20;
        let controller = &mut owner.adaptive.as_mut().unwrap().controller;
        controller.report(&rr, time, time as u32);
        controller.report(&rr, time + 30, time as u32 + 30);
    }
}

#[test]
fn adaptive_multipath_no_gain_loss_latency_or_disorder_cools_down() {
    for case in 0..4 {
        let mut c = AdaptiveController::default();
        let mut rr = crate::mmp::report::ReceiverReport::decode(&[0; 67]).unwrap();
        for n in 1..=4 {
            let time = n * 1000;
            let packets = if n == 4 && case != 0 { 140 } else { 100 };
            for i in 1..=packets {
                let t = time - 1000 + i * 1000 / packets;
                let (alternate, debt) = c.reserve(t, 1000);
                c.commit(t, 1000, alternate, debt);
            }
            rr.timestamp_echo = time as u32 - 20;
            rr.cumulative_packets_recv += packets;
            rr.cumulative_bytes_recv += packets * 1000;
            rr.highest_counter += packets;
            if n == 4 {
                assert_eq!(c.share, 1);
                match case {
                    1 => rr.highest_counter += 20,
                    2 => rr.cumulative_reorder_count = 45,
                    3 => rr.timestamp_echo -= 100,
                    _ => {}
                }
            }
            c.report(&rr, time, time as u32);
        }
        assert_eq!(c.share, 0);
        assert_eq!(c.until, 34000);
    }
}
