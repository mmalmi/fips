use super::*;
use crate::config::{
    ConnectPolicy, NostrDiscoveryConfig, PeerAddress, PeerConfig, WebRtcConfig, WebSocketConfig,
};
use crate::transport::webrtc::WebRtcTransport;
use crate::transport::websocket::WebSocketTransport;
use crate::transport::{ConnectionState, TransportHandle, packet_channel};

const WEBSOCKET_TRANSPORT_NUMBER: u32 = 1;
const WEBRTC_TRANSPORT_NUMBER: u32 = 2;

mod retried_bootstrap;
mod terminal_candidate;

#[test]
fn outbound_creation_keeps_node_preparation_on_immediate_poll() {
    run_large_stack_async_test("fips-webrtc-creation-poll", || async {
        let mut nodes = vec![make_dual_transport_node(fixed_identity(6, 0x03)).await];
        let peer = Identity::generate();
        let identity = PeerIdentity::from_pubkey_full(peer.pubkey_full());
        nodes[0]
            .node
            .initiate_connection(
                TransportId::new(WEBRTC_TRANSPORT_NUMBER),
                identity_transport_addr(&peer),
                identity,
            )
            .await
            .unwrap();
        assert_eq!(nodes[0].node.pending_connects.len(), 1);

        // Poll before the spawned physical setup can publish a pending dial.
        nodes[0].node.poll_pending_connects().await;
        let preparations = nodes[0].node.pending_connects.len();
        cleanup_nodes(&mut nodes).await;
        assert_eq!(
            preparations, 1,
            "Node must retain the in-flight setup owner"
        );
    });
}

#[test]
fn webrtc_fmp_recovery_stages_direct_payload_validation() {
    run_large_stack_async_test("fips-webrtc-fmp-recovery-validation", || async {
        let mut nodes = vec![make_dual_transport_node(fixed_identity(6, 0x03)).await];
        let node = &mut nodes[0].node;
        node.config.node.routing.mode = crate::config::RoutingMode::ReplyLearned;

        let fallback = Identity::generate();
        let fallback_addr = *fallback.node_addr();
        let fallback_link = LinkId::new(10);
        let (fallback_conn, fallback_identity) = make_completed_connection_for_identity(
            node,
            fallback_link,
            TransportId::new(WEBSOCKET_TRANSPORT_NUMBER),
            1_000,
            &fallback,
        );
        node.add_connection(fallback_conn).unwrap();
        node.promote_connection(fallback_link, fallback_identity, 2_000)
            .unwrap();

        let remote = Identity::generate();
        let remote_addr = *remote.node_addr();
        let webrtc_link = LinkId::new(11);
        let (webrtc_conn, webrtc_identity) = make_completed_connection_for_identity(
            node,
            webrtc_link,
            TransportId::new(WEBRTC_TRANSPORT_NUMBER),
            2_500,
            &remote,
        );
        node.add_connection(webrtc_conn).unwrap();
        node.promote_connection(webrtc_link, webrtc_identity, 3_000)
            .unwrap();
        assert!(node.active_peer_uses_webrtc(&remote_addr));

        install_established_session_with_mmp(node, &remote);
        node.learn_reverse_route(remote_addr, fallback_addr);
        assert!(node.sync_dataplane_fsp_owner_from_current_session_via(
            &remote_addr,
            Some(fallback_addr),
            0,
        ));
        let now_ms = Node::now_ms();
        seed_dataplane_fsp_data_sent_for_test(node, remote_addr, fallback_addr, now_ms);
        node.mark_session_direct_path_degraded(remote_addr, now_ms);
        assert_eq!(
            node.dataplane.fsp_owner_next_hop(&remote_addr),
            Some(fallback_addr)
        );

        node.make_direct_payload_eligible_for_validation_after_fmp_recovery(&remote_addr);

        assert_eq!(
            node.dataplane.fsp_owner_next_hop(&remote_addr),
            Some(remote_addr),
            "WebRTC FMP recovery must stage direct FSP validation just like UDP"
        );
        cleanup_nodes(&mut nodes).await;
    });
}

async fn take_webrtc_signal(
    node: &mut Node,
) -> crate::transport::link_negotiation::OutboundLinkNegotiation {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            node.poll_pending_connects().await;
            let signals = node
                .transports
                .get_mut(&TransportId::new(WEBRTC_TRANSPORT_NUMBER))
                .unwrap()
                .drain_link_negotiations(1);
            if let Some(signal) = signals.into_iter().next() {
                return signal;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("fresh offer must be queued before the original five-second deadline")
}

#[test]
fn ordinary_fsp_rekey_preserves_an_unanswered_webrtc_offer() {
    run_large_stack_async_test("fips-webrtc-signaling-normal-rekey", || async {
        let mut nodes = vec![
            make_dual_transport_node(fixed_identity(6, 0x03)).await,
            make_dual_transport_node(fixed_identity(1, 0x02)).await,
        ];
        establish_websocket_adjacency(&mut nodes).await;
        let identity_a = PeerIdentity::from_pubkey_full(nodes[0].node.identity().pubkey_full());
        let identity_b = PeerIdentity::from_pubkey_full(nodes[1].node.identity().pubkey_full());
        let addr_b = identity_transport_addr(nodes[1].node.identity());
        let mut endpoint_b = nodes[1].node.attach_endpoint_data_io(8).unwrap();
        send_endpoint_data_via_dataplane(&mut nodes[0].node, identity_b, b"initial".to_vec())
            .await
            .unwrap();
        let _ = recv_endpoint_event_while_draining(
            &mut nodes,
            &mut endpoint_b.event_rx,
            Duration::from_secs(5),
            "initial session",
        )
        .await;
        nodes[0]
            .node
            .initiate_connection(
                TransportId::new(WEBRTC_TRANSPORT_NUMBER),
                addr_b.clone(),
                identity_b,
            )
            .await
            .unwrap();
        let _ = take_webrtc_signal(&mut nodes[0].node).await;
        assert!(
            nodes[0]
                .node
                .initiate_session_rekey(identity_b.node_addr())
                .await
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                process_available_packets(&mut nodes).await;
                let left = nodes[0].node.get_session(identity_b.node_addr()).unwrap();
                let right = nodes[1].node.get_session(identity_a.node_addr()).unwrap();
                if left.pending_new_session().is_some() && right.pending_new_session().is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("ordinary same-startup-epoch rekey completed on both peers");
        let transport = nodes[0]
            .node
            .transports
            .get_mut(&TransportId::new(WEBRTC_TRANSPORT_NUMBER))
            .unwrap();
        assert_eq!(
            transport.connection_state(&addr_b),
            ConnectionState::Connecting
        );
        assert!(
            transport.drain_link_negotiations(8).is_empty(),
            "ordinary renewal must not queue another offer"
        );
        match transport {
            TransportHandle::WebRtc(transport) => {
                assert_eq!(transport.resource_snapshot().created_total, 1);
                assert_eq!(transport.resource_snapshot().closed_total, 0);
            }
            _ => unreachable!(),
        }
        cleanup_nodes(&mut nodes).await;
    });
}

#[test]
fn authenticated_fsp_restart_retries_a_lost_webrtc_offer_before_its_deadline() {
    run_large_stack_async_test("fips-webrtc-signaling-restart", || async {
        use crate::SessionMessageType;
        use crate::transport::link_negotiation::{
            LINK_NEGOTIATION_SERVICE_PORT, LinkNegotiationMessage,
        };

        let mut nodes = vec![
            make_dual_transport_node(fixed_identity(6, 0x03)).await,
            make_dual_transport_node(fixed_identity(1, 0x02)).await,
        ];
        establish_websocket_adjacency(&mut nodes).await;
        let identity_a = PeerIdentity::from_pubkey_full(nodes[0].node.identity().pubkey_full());
        let identity_b = PeerIdentity::from_pubkey_full(nodes[1].node.identity().pubkey_full());
        let addr_a = identity_transport_addr(nodes[0].node.identity());
        let addr_b = identity_transport_addr(nodes[1].node.identity());
        let mut endpoint_b = nodes[1].node.attach_endpoint_data_io(8).unwrap();
        send_endpoint_data_via_dataplane(
            &mut nodes[0].node,
            identity_b,
            b"before-restart".to_vec(),
        )
        .await
        .unwrap();
        let _ = recv_endpoint_event_while_draining(
            &mut nodes,
            &mut endpoint_b.event_rx,
            Duration::from_secs(5),
            "initial session",
        )
        .await;
        let old_hash = *nodes[0]
            .node
            .get_session(identity_b.node_addr())
            .unwrap()
            .handshake_hash()
            .unwrap();
        nodes[0]
            .node
            .initiate_connection(
                TransportId::new(WEBRTC_TRANSPORT_NUMBER),
                addr_b.clone(),
                identity_b,
            )
            .await
            .expect("start direct upgrade");

        // The original encrypted offer was sent through stale FSP state and
        // never reached the reloaded peer. No SDP answer was received.
        let lost = take_webrtc_signal(&mut nodes[0].node).await;
        let lost = LinkNegotiationMessage::decode(&lost.payload).unwrap();
        nodes[1]
            .node
            .remove_dataplane_fsp_owner(identity_a.node_addr());
        assert!(
            nodes[1]
                .node
                .remove_session(identity_a.node_addr())
                .is_some()
        );
        nodes[1].node.startup_epoch[0] ^= 0xff;
        assert!(
            nodes[0]
                .node
                .initiate_session_rekey(identity_b.node_addr())
                .await
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                process_available_packets(&mut nodes).await;
                if nodes[0]
                    .node
                    .get_session(identity_b.node_addr())
                    .and_then(|session| session.handshake_hash())
                    .is_some_and(|hash| hash != &old_hash)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("authenticated FSP restart");
        let fresh = take_webrtc_signal(&mut nodes[0].node).await;
        let fresh_message = LinkNegotiationMessage::decode(&fresh.payload).unwrap();
        assert_ne!(fresh_message.negotiation_id, lost.negotiation_id);
        assert!(
            fresh_message.expires_at_ms <= lost.expires_at_ms + 2,
            "recovery preserves the original negotiation deadline"
        );

        let mut payload = Vec::new();
        payload.extend_from_slice(&LINK_NEGOTIATION_SERVICE_PORT.to_le_bytes());
        payload.extend_from_slice(&LINK_NEGOTIATION_SERVICE_PORT.to_le_bytes());
        payload.extend_from_slice(&fresh.payload);
        nodes[0]
            .node
            .send_session_msg(
                identity_b.node_addr(),
                SessionMessageType::DataPacket.to_byte(),
                &payload,
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                drive_webrtc_negotiation(&mut nodes).await;
                if physical_path_is_connected(&nodes[0].node, &addr_b)
                    && physical_path_is_connected(&nodes[1].node, &addr_a)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("direct carrier opens promptly over the recovered session");
        let created = match nodes[0]
            .node
            .transports
            .get(&TransportId::new(WEBRTC_TRANSPORT_NUMBER))
            .unwrap()
        {
            TransportHandle::WebRtc(transport) => transport.resource_snapshot().created_total,
            _ => unreachable!(),
        };
        nodes[0]
            .node
            .transports
            .get(&TransportId::new(WEBRTC_TRANSPORT_NUMBER))
            .unwrap()
            .authenticated_session_restarted(identity_b.pubkey_full())
            .await;
        assert!(physical_path_is_connected(&nodes[0].node, &addr_b));
        match nodes[0]
            .node
            .transports
            .get(&TransportId::new(WEBRTC_TRANSPORT_NUMBER))
            .unwrap()
        {
            TransportHandle::WebRtc(transport) => {
                assert_eq!(transport.resource_snapshot().created_total, created)
            }
            _ => unreachable!(),
        }
        for node in &mut nodes {
            node.node.poll_pending_connects().await;
        }
        process_available_packets(&mut nodes).await;
        send_endpoint_data_via_dataplane(&mut nodes[0].node, identity_b, b"after-restart".to_vec())
            .await
            .unwrap();
        let event = recv_endpoint_event_while_draining(
            &mut nodes,
            &mut endpoint_b.event_rx,
            Duration::from_secs(5),
            "data after recovered negotiation",
        )
        .await;
        assert_eq!(
            expect_single_endpoint_data_event(event).payload.as_slice(),
            b"after-restart"
        );
        cleanup_nodes(&mut nodes).await;
    });
}

#[test]
fn authenticated_webrtc_upgrade_survives_exhausted_stranger_admission() {
    run_large_stack_async_test("fips-webrtc-admission", || async {
        use crate::node::rate_limit::{HandshakeRateLimiter, Msg1Class, TokenBucket};

        let mut nodes = vec![
            make_dual_transport_node(fixed_identity(6, 0x03)).await,
            make_dual_transport_node(fixed_identity(1, 0x02)).await,
        ];
        configure_fallback_and_direct_paths(&mut nodes).await;
        establish_websocket_adjacency(&mut nodes).await;
        let identity_a = PeerIdentity::from_pubkey_full(nodes[0].node.identity().pubkey_full());
        let identity_b = PeerIdentity::from_pubkey_full(nodes[1].node.identity().pubkey_full());
        let webrtc_addr_a = identity_transport_addr(nodes[0].node.identity());
        let webrtc_addr_b = identity_transport_addr(nodes[1].node.identity());
        let mut endpoint_a = nodes[0].node.attach_endpoint_data_io(8).unwrap();
        let mut endpoint_b = nodes[1].node.attach_endpoint_data_io(8).unwrap();
        // Public WebRTC negotiation already has an FSP session over WSS.
        // Exercise an existing application session, not only a fresh session
        // created after the direct carrier has finished upgrading.
        send_endpoint_data_via_dataplane(
            &mut nodes[0].node,
            identity_b,
            b"before-direct-upgrade".to_vec(),
        )
        .await
        .unwrap();
        let event = recv_endpoint_event_while_draining(
            &mut nodes,
            &mut endpoint_b.event_rx,
            Duration::from_secs(10),
            "endpoint data over initial WSS carrier",
        )
        .await;
        assert_eq!(
            expect_single_endpoint_data_event(event).payload.as_slice(),
            b"before-direct-upgrade"
        );

        // Only A dials: B has no pending outbound WebRTC address-index entry.
        // The production failure is B treating this already-authenticated
        // peer's new carrier as a stranger while public UDP consumes that bucket.
        nodes[1].node.msg1_rate_limiter = HandshakeRateLimiter::with_params(
            TokenBucket::with_params(0, 0.0),
            TokenBucket::with_params(2, 0.0),
            2,
        );
        nodes[0]
            .node
            .initiate_connection(
                TransportId::new(WEBRTC_TRANSPORT_NUMBER),
                webrtc_addr_b.clone(),
                identity_b,
            )
            .await
            .expect("start one-sided WebRTC upgrade");
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                drive_webrtc_negotiation(&mut nodes).await;
                // As in the simultaneous-upgrade fixture, let asynchronous
                // ICE dialing run before polling logical FMP establishment.
                if physical_path_is_connected(&nodes[0].node, &webrtc_addr_b)
                    && physical_path_is_connected(&nodes[1].node, &webrtc_addr_a)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("physical WebRTC carrier should open");
        for node in &mut nodes {
            node.node.poll_pending_connects().await;
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                process_available_packets_for_node(&mut nodes[0]).await;
                // A closes the old WSS carrier after authenticating Msg2.
                // Let B's ordinary liveness maintenance observe that closure
                // before B receives the first data on the new WebRTC carrier.
                nodes[1].node.check_link_heartbeats().await;
                process_available_packets_for_node(&mut nodes[1]).await;
                if active_path_is_webrtc(&nodes[0].node, identity_b.node_addr(), &webrtc_addr_b)
                    && active_path_is_webrtc(&nodes[1].node, identity_a.node_addr(), &webrtc_addr_a)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "authenticated WebRTC upgrade must not need stranger tokens: A={}; B={}",
                upgrade_diagnostic(&nodes[0].node, identity_b.node_addr(), &webrtc_addr_b),
                upgrade_diagnostic(&nodes[1].node, identity_a.node_addr(), &webrtc_addr_a),
            )
        });

        send_endpoint_data_via_dataplane(
            &mut nodes[0].node,
            identity_b,
            b"authenticated-upgrade-under-load".to_vec(),
        )
        .await
        .unwrap();
        let event = recv_endpoint_event_while_draining(
            &mut nodes,
            &mut endpoint_b.event_rx,
            Duration::from_secs(10),
            "endpoint data after admission under load",
        )
        .await;
        assert_eq!(
            expect_single_endpoint_data_event(event).payload.as_slice(),
            b"authenticated-upgrade-under-load"
        );
        send_endpoint_data_via_dataplane(
            &mut nodes[1].node,
            identity_a,
            b"reverse-existing-session-after-upgrade".to_vec(),
        )
        .await
        .unwrap();
        let event = recv_endpoint_event_while_draining(
            &mut nodes,
            &mut endpoint_a.event_rx,
            Duration::from_secs(10),
            "reverse existing-session data over promoted WebRTC carrier",
        )
        .await;
        assert_eq!(
            expect_single_endpoint_data_event(event).payload.as_slice(),
            b"reverse-existing-session-after-upgrade"
        );
        assert!(
            !nodes[1]
                .node
                .msg1_rate_limiter
                .can_start_handshake(Msg1Class::Stranger)
        );
        assert_eq!(nodes[1].node.msg1_rate_limiter.pending_count(), 0);
        cleanup_nodes(&mut nodes).await;
    });
}

#[test]
fn authenticated_webrtc_carrier_rejects_a_different_noise_identity() {
    run_large_stack_async_test("fips-webrtc-admission-identity", || async {
        use crate::node::wire::build_msg1;
        use crate::transport::{PacketBuffer, ReceivedPacket};

        let mut nodes = vec![
            make_dual_transport_node(fixed_identity(6, 0x03)).await,
            make_dual_transport_node(fixed_identity(1, 0x02)).await,
        ];
        configure_fallback_and_direct_paths(&mut nodes).await;
        establish_websocket_adjacency(&mut nodes).await;
        let carrier_peer = *nodes[0].node.node_addr();
        let carrier_addr = identity_transport_addr(nodes[0].node.identity());
        let other_identity = Identity::generate();
        let other_addr = *other_identity.node_addr();
        let mut handshake = crate::noise::HandshakeState::new_initiator(
            other_identity.keypair(),
            nodes[1].node.identity().pubkey_full(),
        );
        handshake.set_local_epoch([123; 8]);
        let msg1 = PacketBuffer::new(build_msg1(
            SessionIndex::new(71),
            &handshake.write_message_1().unwrap(),
        ));
        let previous_links = nodes[1].node.link_count();
        nodes[1]
            .node
            .handle_msg1(ReceivedPacket::with_timestamp(
                TransportId::new(WEBRTC_TRANSPORT_NUMBER),
                carrier_addr,
                msg1,
                crate::time::now_ms(),
            ))
            .await;
        assert!(nodes[1].node.get_peer(&other_addr).is_none());
        assert_eq!(nodes[1].node.peer_count(), 1);
        assert_eq!(nodes[1].node.link_count(), previous_links);
        assert_eq!(nodes[1].node.connection_count(), 0);
        assert_eq!(
            nodes[1]
                .node
                .get_peer(&carrier_peer)
                .unwrap()
                .transport_id(),
            Some(TransportId::new(WEBSOCKET_TRANSPORT_NUMBER))
        );
        cleanup_nodes(&mut nodes).await;
    });
}

#[test]
fn websocket_carried_simultaneous_webrtc_upgrade_preserves_shared_physical_carrier() {
    run_large_stack_async_test("fips-native-webrtc-shared-carrier", || async {
        let mut nodes = vec![
            make_dual_transport_node(fixed_identity(6, 0x03)).await,
            make_dual_transport_node(fixed_identity(1, 0x02)).await,
        ];
        configure_fallback_and_direct_paths(&mut nodes).await;

        establish_websocket_adjacency(&mut nodes).await;

        let identity_a = PeerIdentity::from_pubkey_full(nodes[0].node.identity().pubkey_full());
        let identity_b = PeerIdentity::from_pubkey_full(nodes[1].node.identity().pubkey_full());
        let node_a_addr = *identity_a.node_addr();
        let node_b_addr = *identity_b.node_addr();
        assert_eq!(
            nodes[0]
                .node
                .get_peer(&node_b_addr)
                .and_then(|peer| peer.transport_id()),
            Some(TransportId::new(WEBSOCKET_TRANSPORT_NUMBER))
        );
        assert_eq!(
            nodes[1]
                .node
                .get_peer(&node_a_addr)
                .and_then(|peer| peer.transport_id()),
            Some(TransportId::new(WEBSOCKET_TRANSPORT_NUMBER))
        );

        let webrtc_addr_a = identity_transport_addr(nodes[0].node.identity());
        let webrtc_addr_b = identity_transport_addr(nodes[1].node.identity());
        assert!(nodes[0].node.alternate_path_priority_allows_replace(
            &node_b_addr,
            TransportId::new(WEBRTC_TRANSPORT_NUMBER),
            &webrtc_addr_b,
        ));
        assert!(nodes[1].node.alternate_path_priority_allows_replace(
            &node_a_addr,
            TransportId::new(WEBRTC_TRANSPORT_NUMBER),
            &webrtc_addr_a,
        ));
        nodes[0]
            .node
            .initiate_connection(
                TransportId::new(WEBRTC_TRANSPORT_NUMBER),
                webrtc_addr_b.clone(),
                identity_b,
            )
            .await
            .expect("node A starts WebRTC upgrade");
        nodes[1]
            .node
            .initiate_connection(
                TransportId::new(WEBRTC_TRANSPORT_NUMBER),
                webrtc_addr_a.clone(),
                identity_a,
            )
            .await
            .expect("node B starts WebRTC upgrade");

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                drive_webrtc_negotiation(&mut nodes).await;
                if physical_path_is_connected(&nodes[0].node, &webrtc_addr_b)
                    && physical_path_is_connected(&nodes[1].node, &webrtc_addr_a)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "simultaneous ordinary port-257 offers should establish one shared WebRTC carrier: A={}; B={}",
                upgrade_diagnostic(&nodes[0].node, &node_b_addr, &webrtc_addr_b),
                upgrade_diagnostic(&nodes[1].node, &node_a_addr, &webrtc_addr_a),
            )
        });

        // Hold logical FMP establishment until both physical data channels are
        // ready, then launch both directions in the same turn. This makes the
        // shared-carrier cross-connection teardown deterministic.
        for node in nodes.iter_mut() {
            node.node.poll_pending_connects().await;
            assert!(!node.node.pending_outbound.is_empty());
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                process_available_packets(&mut nodes).await;
                if active_path_is_webrtc(&nodes[0].node, &node_b_addr, &webrtc_addr_b)
                    && active_path_is_webrtc(&nodes[1].node, &node_a_addr, &webrtc_addr_a)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "simultaneous logical FMP handshakes should preserve the winning shared carrier: A={}; B={}",
                upgrade_diagnostic(&nodes[0].node, &node_b_addr, &webrtc_addr_b),
                upgrade_diagnostic(&nodes[1].node, &node_a_addr, &webrtc_addr_a),
            )
        });

        let mut endpoint_b = nodes[1]
            .node
            .attach_endpoint_data_io(8)
            .expect("node B endpoint I/O");
        let endpoint_identity_b =
            PeerIdentity::from_pubkey_full(nodes[1].node.identity().pubkey_full());
        send_endpoint_data_via_dataplane(
            &mut nodes[0].node,
            endpoint_identity_b,
            b"survives-cross-connection-resolution".to_vec(),
        )
        .await
        .expect("queue endpoint data after WebRTC promotion");
        let event = recv_endpoint_event_while_draining(
            &mut nodes,
            &mut endpoint_b.event_rx,
            Duration::from_secs(10),
            "endpoint data over promoted WebRTC carrier",
        )
        .await;
        assert_eq!(
            expect_single_endpoint_data_event(event).payload.as_slice(),
            b"survives-cross-connection-resolution"
        );

        let mut endpoint_a = nodes[0]
            .node
            .attach_endpoint_data_io(8)
            .expect("node A endpoint I/O");
        let endpoint_identity_a =
            PeerIdentity::from_pubkey_full(nodes[0].node.identity().pubkey_full());
        send_endpoint_data_via_dataplane(
            &mut nodes[1].node,
            endpoint_identity_a,
            b"survives-reverse-cross-connection-resolution".to_vec(),
        )
        .await
        .expect("queue reverse endpoint data after WebRTC promotion");
        let event = recv_endpoint_event_while_draining(
            &mut nodes,
            &mut endpoint_a.event_rx,
            Duration::from_secs(10),
            "reverse endpoint data over promoted WebRTC carrier",
        )
        .await;
        assert_eq!(
            expect_single_endpoint_data_event(event).payload.as_slice(),
            b"survives-reverse-cross-connection-resolution"
        );
        assert!(active_path_is_webrtc(
            &nodes[0].node,
            &node_b_addr,
            &webrtc_addr_b
        ));
        assert!(active_path_is_webrtc(
            &nodes[1].node,
            &node_a_addr,
            &webrtc_addr_a
        ));

        cleanup_nodes(&mut nodes).await;
    });
}

async fn configure_fallback_and_direct_paths(nodes: &mut [TestNode]) {
    let identity_a = nodes[0].node.identity();
    let identity_b = nodes[1].node.identity();
    let websocket_addr_a = nodes[0].addr.to_string();
    let websocket_addr_b = nodes[1].addr.to_string();
    let webrtc_addr_a = identity_transport_addr(identity_a).to_string();
    let webrtc_addr_b = identity_transport_addr(identity_b).to_string();

    let peer_b = test_peer_config(identity_b.npub(), websocket_addr_b, webrtc_addr_b);
    let peer_a = test_peer_config(identity_a.npub(), websocket_addr_a, webrtc_addr_a);
    nodes[0]
        .node
        .update_peers(vec![peer_b])
        .await
        .expect("configure node B fallback and direct paths");
    nodes[1]
        .node
        .update_peers(vec![peer_a])
        .await
        .expect("configure node A fallback and direct paths");
}

fn test_peer_config(npub: String, websocket_addr: String, webrtc_addr: String) -> PeerConfig {
    PeerConfig {
        npub,
        alias: None,
        addresses: vec![
            PeerAddress::with_priority("websocket", websocket_addr, 200),
            PeerAddress::with_priority("webrtc", webrtc_addr, 100),
        ],
        connect_policy: ConnectPolicy::Manual,
        auto_reconnect: false,
        discovery_fallback_transit: true,
    }
}

fn fixed_identity(secret_scalar: u8, expected_parity: u8) -> Identity {
    let mut secret = [0u8; 32];
    secret[31] = secret_scalar;
    let identity = Identity::from_secret_bytes(&secret).expect("fixed test identity");
    assert_eq!(identity.pubkey_full().serialize()[0], expected_parity);
    identity
}

async fn make_dual_transport_node(identity: Identity) -> TestNode {
    let mut config = Config::new();
    config.node.discovery.nostr.enabled = false;
    config.node.discovery.lan.enabled = false;
    config.node.rate_limit.handshake_burst = 1_000;
    config.node.rate_limit.handshake_rate = 1_000.0;
    config.node.bloom.update_debounce_ms = 50;
    let mut node = Node::with_identity(identity, config).expect("dual-transport test node");

    let (packet_tx, packet_rx) = packet_channel(256);
    let (tun_outbound_tx, tun_outbound_rx) = crate::upper::tun::tun_outbound_channel(256);
    node.tun_outbound_rx = Some(tun_outbound_rx);

    let mut websocket = WebSocketTransport::new(
        TransportId::new(WEBSOCKET_TRANSPORT_NUMBER),
        None,
        WebSocketConfig {
            bind_addr: Some("127.0.0.1:0".to_string()),
            ..Default::default()
        },
        packet_tx.clone(),
        node.identity(),
    );
    websocket
        .start_async()
        .await
        .expect("loopback WebSocket transport");
    let websocket_addr = TransportAddr::from_string(&format!(
        "ws://{}/fips",
        websocket.local_addr().expect("loopback WebSocket address")
    ));

    let mut webrtc = WebRtcTransport::new(
        TransportId::new(WEBRTC_TRANSPORT_NUMBER),
        None,
        WebRtcConfig {
            accept_connections: Some(true),
            max_connections: Some(1),
            connect_timeout_ms: Some(5_000),
            ice_gather_timeout_ms: Some(2_000),
            stun_servers: Some(Vec::new()),
            resolve_mdns_candidates: Some(false),
            ..Default::default()
        },
        packet_tx,
        node.identity(),
        &NostrDiscoveryConfig::default(),
    )
    .expect("loopback WebRTC transport");
    webrtc
        .use_canonical_loopback_candidate_profile()
        .expect("one real UDP4 loopback ICE candidate");
    webrtc.start_async().await.expect("start WebRTC transport");

    node.transports.insert(
        TransportId::new(WEBSOCKET_TRANSPORT_NUMBER),
        TransportHandle::WebSocket(Box::new(websocket)),
    );
    node.transports.insert(
        TransportId::new(WEBRTC_TRANSPORT_NUMBER),
        TransportHandle::WebRtc(Box::new(webrtc)),
    );

    TestNode {
        node,
        transport_id: TransportId::new(WEBSOCKET_TRANSPORT_NUMBER),
        packet_rx,
        tun_outbound_tx,
        addr: websocket_addr,
    }
}

async fn establish_websocket_adjacency(nodes: &mut [TestNode]) {
    let identity_b = PeerIdentity::from_pubkey_full(nodes[1].node.identity().pubkey_full());
    nodes[0]
        .node
        .initiate_connection(
            TransportId::new(WEBSOCKET_TRANSPORT_NUMBER),
            nodes[1].addr.clone(),
            identity_b,
        )
        .await
        .expect("start WebSocket seed adjacency");
    let node_a = *nodes[0].node.node_addr();
    let node_b = *nodes[1].node.node_addr();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            for node in nodes.iter_mut() {
                node.node.poll_pending_connects().await;
            }
            process_available_packets(nodes).await;
            if nodes[0].node.get_peer(&node_b).is_some()
                && nodes[1].node.get_peer(&node_a).is_some()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("WebSocket seed adjacency should authenticate");
}

async fn drive_webrtc_negotiation(nodes: &mut [TestNode]) {
    for node in nodes.iter_mut() {
        node.node.poll_nostr_discovery().await;
    }
    process_available_packets(nodes).await;
}

fn identity_transport_addr(identity: &Identity) -> TransportAddr {
    TransportAddr::from_string(&hex::encode(identity.pubkey_full().serialize()))
}

fn active_path_is_webrtc(
    node: &Node,
    peer_addr: &NodeAddr,
    transport_addr: &TransportAddr,
) -> bool {
    node.get_peer(peer_addr)
        .is_some_and(|peer| peer.transport_id() == Some(TransportId::new(WEBRTC_TRANSPORT_NUMBER)))
        && node
            .transports
            .get(&TransportId::new(WEBRTC_TRANSPORT_NUMBER))
            .is_some_and(|transport| {
                transport.connection_state(transport_addr) == ConnectionState::Connected
            })
}

fn physical_path_is_connected(node: &Node, transport_addr: &TransportAddr) -> bool {
    node.transports
        .get(&TransportId::new(WEBRTC_TRANSPORT_NUMBER))
        .is_some_and(|transport| {
            transport.connection_state(transport_addr) == ConnectionState::Connected
        })
}

fn upgrade_diagnostic(node: &Node, peer_addr: &NodeAddr, transport_addr: &TransportAddr) -> String {
    let peer_transport = node
        .get_peer(peer_addr)
        .and_then(|peer| peer.transport_id());
    let Some(TransportHandle::WebRtc(transport)) = node
        .transports
        .get(&TransportId::new(WEBRTC_TRANSPORT_NUMBER))
    else {
        return "missing WebRTC transport".to_string();
    };
    format!(
        "peerTransport={peer_transport:?} connection={:?} resources={:?} links={} pendingConnects={} pendingOutbound={} sessions={}",
        transport.connection_state_sync(transport_addr),
        transport.resource_snapshot(),
        node.links.len(),
        node.pending_connects.len(),
        !node.pending_outbound.is_empty(),
        node.sessions.len(),
    )
}
