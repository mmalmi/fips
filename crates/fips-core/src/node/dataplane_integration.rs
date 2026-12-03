use super::endpoint_traffic::fmp_plaintext_is_bulk_session_datagram;
use super::*;
use crate::dataplane::{
    ActivityTick, DataplaneDirectFspSource, DataplaneEndpointDataRoute, DataplaneFspWrapRoute,
    DataplaneIngressRoute, DataplaneLiveNodeTurn, DataplaneLiveOutboundFirsts,
    DataplaneLiveOwnerRoutes, DataplaneLiveTurnIo, DataplaneOutputDrop, DataplaneOutputError,
    DataplaneReceiveEpoch, DataplaneTransportSentReceipt, DataplaneTunOutboundDropReason,
    DataplaneTunOutboundRoute, OutboundPacket, OutputTarget, OwnerConfig, OwnerCryptoKeys, OwnerId,
    PacketClass, TransportPath,
};
use crate::protocol::SessionMessageType;
use std::sync::atomic::{AtomicU64, Ordering};

const DATAPLANE_PENDING_OUTBOUND_FAST_CONTINUATION_TURNS: usize = 2;
const DATAPLANE_PENDING_OUTBOUND_CONTROL_CONTINUATION_TURNS: usize = 8;
const DATAPLANE_PENDING_OUTBOUND_COMPLETION_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(100);
const DATAPLANE_DEFERRED_CONTROL_TURN_DRAIN_LIMIT: usize = 64;
static DATAPLANE_SEND_TOKEN: AtomicU64 = AtomicU64::new(1);

fn dataplane_static_udp_port_wildcard_addrs(
    addr: &str,
) -> Option<[crate::transport::TransportAddr; 2]> {
    if addr.parse::<std::net::SocketAddr>().is_ok() {
        return None;
    }
    let (host, port) = addr.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    let port = port.parse::<u16>().ok()?;

    Some([
        crate::transport::TransportAddr::from_string(&format!("0.0.0.0:{port}")),
        crate::transport::TransportAddr::from_string(&format!("[::]:{port}")),
    ])
}
struct DataplaneFmpOwnerSeed {
    owner: OwnerId,
    config: OwnerConfig,
    keys: OwnerCryptoKeys,
    path: TransportPath,
    routes: DataplaneLiveOwnerRoutes,
}

struct DataplaneFspOwnerSeed {
    owner: OwnerId,
    config: OwnerConfig,
    keys: OwnerCryptoKeys,
    routes: DataplaneLiveOwnerRoutes,
    wrap: Option<DataplaneFspWrapRoute>,
    path: Option<TransportPath>,
    direct_path_mtu: Option<u16>,
}

struct DataplaneFspOwnerSessionSnapshot {
    open: ring::aead::LessSafeKey,
    seal: ring::aead::LessSafeKey,
    counter_authority: crate::noise::SendCounterAuthority,
    session_start_ms: u64,
    session_generation: u64,
    current_k_bit: bool,
    previous_draining_k_bit: Option<bool>,
    source_peer: PeerIdentity,
    is_initiator: bool,
}

struct DataplaneFspOwnerRouteUpdate {
    routes: DataplaneLiveOwnerRoutes,
    wrap: Option<DataplaneFspWrapRoute>,
    path: Option<TransportPath>,
    direct_path_mtu: Option<u16>,
    next_hop: Option<NodeAddr>,
}

enum DataplanePendingOutboundFailure {
    TurnFailed(DataplaneLiveNodeTurn),
    Stopped {
        turn: DataplaneLiveNodeTurn,
        reason: &'static str,
    },
    Exhausted(DataplaneLiveNodeTurn),
}

#[derive(Debug)]
pub(in crate::node) struct CachedEndpointSendFailure {
    pub(in crate::node) error: NodeError,
    // Only actual deferred payloads are safe to retry. A generic failure may
    // follow successful submissions from the same batch.
    pub(in crate::node) unsent: Vec<EndpointDataPayload>,
}

impl DataplanePendingOutboundFailure {
    fn into_turn(self) -> DataplaneLiveNodeTurn {
        match self {
            Self::TurnFailed(turn) | Self::Stopped { turn, .. } | Self::Exhausted(turn) => turn,
        }
    }

    fn source_policy_rejected(&self, send_token: u64) -> bool {
        let turn = match self {
            Self::TurnFailed(turn) | Self::Stopped { turn, .. } | Self::Exhausted(turn) => turn,
        };
        turn.drops().iter().any(|drop| {
            drop.send_token() == Some(send_token)
                && drop.reason() == crate::dataplane::PacketDropReason::SourcePolicy
        })
    }
}

#[derive(Clone, Copy)]
struct DataplanePendingOutboundPolicy {
    continuation_turns: usize,
}

struct DataplanePendingSendTokenReceipts {
    send_token: u64,
    remaining: usize,
}

impl DataplanePendingSendTokenReceipts {
    fn new(send_token: u64, expected: usize) -> Self {
        Self {
            send_token,
            remaining: expected,
        }
    }

    fn consume(
        &mut self,
        receipts: impl IntoIterator<Item = DataplaneTransportSentReceipt>,
    ) -> Option<DataplaneTransportSentReceipt> {
        // Receipt collection is enabled only for the synchronous caller's turns.
        // Non-matching receipts are observational bookkeeping for unrelated
        // background output, so consume them without acknowledging this batch.
        let mut completed_receipt = None;
        for receipt in receipts {
            if receipt.send_token == Some(self.send_token) {
                self.remaining = self.remaining.saturating_sub(1);
                completed_receipt = Some(receipt);
            }
        }
        (self.remaining == 0).then_some(completed_receipt).flatten()
    }
}

const DATAPLANE_PENDING_OUTBOUND_FAST_POLICY: DataplanePendingOutboundPolicy =
    DataplanePendingOutboundPolicy {
        continuation_turns: DATAPLANE_PENDING_OUTBOUND_FAST_CONTINUATION_TURNS,
    };
const DATAPLANE_PENDING_OUTBOUND_PATIENT_CONTROL_POLICY: DataplanePendingOutboundPolicy =
    DataplanePendingOutboundPolicy {
        continuation_turns: DATAPLANE_PENDING_OUTBOUND_CONTROL_CONTINUATION_TURNS,
    };

impl Node {
    pub(in crate::node) async fn send_dataplane_fmp_link_plaintext(
        &mut self,
        node_addr: &NodeAddr,
        plaintext: &[u8],
        ce_flag: bool,
    ) -> Result<(), NodeError> {
        self.send_dataplane_fmp_link_plaintext_with_class(node_addr, plaintext, ce_flag, None)
            .await
    }

    pub(in crate::node) async fn send_dataplane_fmp_link_plaintext_with_class(
        &mut self,
        node_addr: &NodeAddr,
        plaintext: &[u8],
        ce_flag: bool,
        class: Option<PacketClass>,
    ) -> Result<(), NodeError> {
        let buffer = crate::transport::PacketBuffer::from_headroom_slices(
            crate::node::wire::ESTABLISHED_HEADER_SIZE + std::mem::size_of::<u32>(),
            &[plaintext],
            crate::noise::TAG_SIZE,
        );
        self.send_dataplane_fmp_link_buffer_with_class(node_addr, buffer, ce_flag, class)
            .await
    }

    pub(in crate::node) async fn send_dataplane_fmp_link_buffer_with_class(
        &mut self,
        node_addr: &NodeAddr,
        plaintext: crate::transport::PacketBuffer,
        ce_flag: bool,
        class: Option<PacketClass>,
    ) -> Result<(), NodeError> {
        let first_byte = plaintext.as_slice().first().copied();
        let pending_policy = match class {
            Some(PacketClass::Bulk | PacketClass::Paid(_) | PacketClass::Background) => {
                DATAPLANE_PENDING_OUTBOUND_FAST_POLICY
            }
            _ => dataplane_fmp_link_pending_policy(plaintext.as_slice()),
        };
        let (outbound, send_token) = self.prepare_dataplane_fmp_link_outbound(
            *node_addr,
            plaintext,
            ce_flag,
            ActivityTick::new(Self::now_ms()),
            class,
        )?;
        let firsts = DataplaneLiveOutboundFirsts {
            initial_outbound: Some(outbound),
            collect_transport_sent_receipts: true,
            ..Default::default()
        };
        let turn = self
            .pump_dataplane_pending_outbound_firsts(firsts, 0, 0, 1)
            .await;
        let (receipt, pending_turn) = match self
            .drive_dataplane_pending_outbound_token_receipts(
                turn,
                send_token,
                1,
                pending_policy.continuation_turns,
                self.dataplane_pending_outbound_crypto_limit(),
            )
            .await
        {
            Ok(turn) => turn,
            Err(failure) => {
                let failure_turn = match &failure {
                    DataplanePendingOutboundFailure::TurnFailed(turn)
                    | DataplanePendingOutboundFailure::Exhausted(turn) => turn,
                    DataplanePendingOutboundFailure::Stopped { turn, .. } => turn,
                };
                let error = if let Some(drop) = failure_turn
                    .output_drops()
                    .iter()
                    .find(|drop| drop.send_token() == Some(send_token))
                {
                    self.dataplane_fmp_output_drop_error(*node_addr, drop)
                } else {
                    NodeError::SendFailed {
                        node_addr: *node_addr,
                        reason: Self::dataplane_pending_outbound_failure_from_stop(
                            "FMP link send",
                            &failure,
                        ),
                    }
                };
                self.defer_dataplane_control_turn(failure.into_turn());
                return Err(error);
            }
        };
        self.defer_dataplane_control_turn(pending_turn);
        let timestamp_ms = receipt
            .fmp_timestamp_ms
            .ok_or_else(|| NodeError::SendFailed {
                node_addr: *node_addr,
                reason: "dataplane FMP timestamp missing".into(),
            })?;
        let bytes_sent = receipt.payload_len;
        self.dataplane.record_fmp_mmp_send_result(
            node_addr,
            receipt.counter,
            timestamp_ms,
            bytes_sent,
            crate::mmp::link_message_elicits_sender_report(first_byte),
        );
        let _ = self
            .peers
            .record_fmp_send_bookkeeping(node_addr, bytes_sent);
        let send_result: Result<usize, TransportError> = Ok(bytes_sent);
        self.note_local_send_outcome(node_addr, &send_result);
        Ok(())
    }

    pub(in crate::node) fn prepare_dataplane_fmp_link_outbound(
        &self,
        node_addr: NodeAddr,
        plaintext: crate::transport::PacketBuffer,
        ce_flag: bool,
        activity_tick: ActivityTick,
        class: Option<PacketClass>,
    ) -> Result<(OutboundPacket, u64), NodeError> {
        if !self.dataplane_has_fmp_owner(&node_addr) {
            return if self.peers.get(&node_addr).is_none() {
                Err(NodeError::PeerNotFound(node_addr))
            } else {
                Err(NodeError::SendFailed {
                    node_addr,
                    reason: "dataplane FMP owner not registered".into(),
                })
            };
        }
        let Some(send_context) = self.dataplane.fmp_owner_send_context(&node_addr) else {
            return Err(NodeError::SendFailed {
                node_addr,
                reason: "dataplane FMP send context unavailable".into(),
            });
        };
        if self.peers.get(&node_addr).is_none() {
            return Err(NodeError::PeerNotFound(node_addr));
        }

        let mut flags = send_context.flags();
        if ce_flag {
            flags |= FLAG_CE;
        }
        let send_token = DATAPLANE_SEND_TOKEN.fetch_add(1, Ordering::Relaxed);
        let packet = OutboundPacket::fmp(
            OwnerId::fmp_node(node_addr),
            send_context.generation(),
            class.unwrap_or_else(|| dataplane_fmp_link_class(plaintext.as_slice())),
            send_context.receiver_idx(),
            flags,
            plaintext,
        )
        .with_activity_tick(activity_tick)
        .with_send_token(send_token);
        Ok((packet, send_token))
    }

    pub(in crate::node) fn prepare_dataplane_cached_tun_packet(
        &self,
        dest_addr: &NodeAddr,
        packet: &[u8],
    ) -> Result<DataplaneTunOutboundRoute, DataplaneTunOutboundDropReason> {
        if !self.dataplane_has_fsp_owner(dest_addr)
            || !self.dataplane_application_route_ready(dest_addr)
        {
            return Err(DataplaneTunOutboundDropReason::NoRoute);
        }
        self.dataplane.prepare_tun_outbound_route(packet)
    }

    pub(in crate::node) async fn send_dataplane_prepared_tun_packet(
        &mut self,
        dest_addr: &NodeAddr,
        route: DataplaneTunOutboundRoute,
        packet: Vec<u8>,
    ) -> Result<(), NodeError> {
        let send_token = DATAPLANE_SEND_TOKEN.fetch_add(1, Ordering::Relaxed);
        let packet = route
            .to_outbound_packet(packet)
            .with_activity_tick(ActivityTick::new(Self::now_ms()))
            .with_send_token(send_token);
        let turn = self
            .pump_dataplane_pending_outbound_firsts(
                DataplaneLiveOutboundFirsts {
                    initial_outbound: Some(packet),
                    collect_transport_sent_receipts: true,
                    ..Default::default()
                },
                0,
                0,
                1,
            )
            .await;
        let result = self
            .drive_dataplane_pending_outbound_token_receipts(
                turn,
                send_token,
                1,
                DATAPLANE_PENDING_OUTBOUND_FAST_POLICY.continuation_turns,
                1,
            )
            .await;
        self.requeue_deferred_dataplane_endpoint_batches();
        // These are local transport receipts, not end-to-end delivery proofs.
        // Failure or cancellation after admission cannot authorize a replay.
        let (turn, result) = match result {
            Ok((_, turn)) => (turn, Ok(())),
            Err(failure) => {
                let error = NodeError::SendFailed {
                    node_addr: *dest_addr,
                    reason: Self::dataplane_pending_outbound_failure_from_stop(
                        "queued TUN packet",
                        &failure,
                    ),
                };
                (failure.into_turn(), Err(error))
            }
        };
        // This completion may also contain unrelated control ingress.
        self.defer_dataplane_control_turn(turn);
        result
    }

    pub(in crate::node) async fn send_dataplane_cached_endpoint_payloads(
        &mut self,
        dest_addr: &NodeAddr,
        payloads: Vec<EndpointDataPayload>,
        enqueued_at_ms: u64,
    ) -> Result<(), NodeError> {
        if payloads.is_empty() {
            return Ok(());
        }
        let remote = self.prepare_dataplane_cached_endpoint_send(dest_addr)?;
        self.send_dataplane_prepared_endpoint_payloads(remote, payloads)
            .await
            .map_err(|failure| {
                self.queue_pending_endpoint_data_batch_with_enqueued_at_ms(
                    *dest_addr,
                    failure.unsent,
                    enqueued_at_ms,
                );
                failure.error
            })
    }

    pub(in crate::node) fn prepare_dataplane_cached_endpoint_send(
        &mut self,
        dest_addr: &NodeAddr,
    ) -> Result<PeerIdentity, NodeError> {
        if !self.dataplane_has_fsp_owner(dest_addr) {
            return Err(NodeError::SendFailed {
                node_addr: *dest_addr,
                reason: "dataplane FSP owner not registered for queued endpoint data".into(),
            });
        }
        let Some(remote) = self.dataplane_peer_identity(dest_addr) else {
            return Err(NodeError::SendFailed {
                node_addr: *dest_addr,
                reason: "dataplane endpoint identity unavailable for queued endpoint data".into(),
            });
        };

        // A carrier can reconnect before discovery restores its routed
        // destinations. The session survives that gap, but its dataplane route
        // may still be empty when pending traffic retries. Refresh this slow
        // path from current routing evidence without displacing a healthy hop.
        self.refresh_dataplane_fsp_owner_routes_retaining_current(dest_addr);

        if !self.dataplane_application_route_ready(dest_addr) {
            return Err(NodeError::SendFailed {
                node_addr: *dest_addr,
                reason: "application route coordinates unavailable".into(),
            });
        }

        Ok(remote)
    }

    pub(in crate::node) async fn send_dataplane_prepared_endpoint_payloads(
        &mut self,
        remote: PeerIdentity,
        payloads: Vec<EndpointDataPayload>,
    ) -> Result<(), CachedEndpointSendFailure> {
        if payloads.is_empty() {
            return Ok(());
        }
        let dest_addr = *remote.node_addr();
        let payload_count = payloads.len();
        // Pending session traffic waited outside dataplane while first-contact or
        // route recovery completed. Start the dataplane endpoint queue age when the
        // batch enters dataplane so session establishment latency does not trip the
        // live endpoint stale-bulk guard.
        let send_token = DATAPLANE_SEND_TOKEN.fetch_add(1, Ordering::Relaxed);
        let batch = NodeEndpointDataBatch::from_payloads(remote, payloads, None)
            .expect("checked pending endpoint payload batch")
            .with_send_token(send_token);
        let firsts = DataplaneLiveOutboundFirsts {
            endpoint_data_batch: Some(batch),
            collect_transport_sent_receipts: true,
            ..Default::default()
        };
        let turn = self
            .pump_dataplane_pending_outbound_firsts(firsts, payload_count, 0, payload_count)
            .await;
        let result = self
            .drive_dataplane_pending_outbound_token_receipts(
                turn,
                send_token,
                payload_count,
                DATAPLANE_PENDING_OUTBOUND_PATIENT_CONTROL_POLICY.continuation_turns,
                self.dataplane_pending_outbound_crypto_limit(),
            )
            .await;
        let unsent = self.take_deferred_pending_endpoint_payloads(send_token);
        self.requeue_deferred_dataplane_endpoint_batches();
        let reason = match result {
            Ok((_, turn)) => {
                // Sending can retire unrelated receives from the same worker.
                // Keep their dispatch ownership after the send receipt arrives.
                self.defer_dataplane_control_turn(turn);
                if unsent.is_empty() {
                    return Ok(());
                }
                "queued endpoint data deferred without transport output".into()
            }
            Err(failure) => {
                let reason = Self::dataplane_pending_outbound_failure_from_stop(
                    "queued endpoint data",
                    &failure,
                );
                self.defer_dataplane_control_turn(failure.into_turn());
                reason
            }
        };
        Err(CachedEndpointSendFailure {
            error: NodeError::SendFailed {
                node_addr: dest_addr,
                reason,
            },
            unsent,
        })
    }

    pub(in crate::node) async fn send_dataplane_fsp_session_msg(
        &mut self,
        dest_addr: &NodeAddr,
        msg_type: u8,
        payload: &[u8],
    ) -> Result<(), NodeError> {
        self.send_dataplane_fsp_control_outbound(dest_addr, msg_type, 0, payload, None, false)
            .await
    }

    pub(in crate::node) async fn send_dataplane_fsp_coords_warmup(
        &mut self,
        dest_addr: &NodeAddr,
    ) -> Result<(), NodeError> {
        let coords_prefix = self.dataplane_fsp_coords_prefix_for_dest(dest_addr);
        self.send_dataplane_fsp_control_outbound(
            dest_addr,
            SessionMessageType::CoordsWarmup.to_byte(),
            crate::node::session_wire::FSP_FLAG_CP,
            &[],
            Some(coords_prefix),
            false,
        )
        .await
    }

    pub(in crate::node) async fn send_dataplane_fsp_pending_epoch_probe(
        &mut self,
        dest_addr: &NodeAddr,
    ) -> Result<(), NodeError> {
        self.send_dataplane_fsp_control_outbound(
            dest_addr,
            SessionMessageType::CoordsWarmup.to_byte(),
            0,
            &[],
            None,
            true,
        )
        .await
    }

    pub(in crate::node) async fn pump_dataplane_pending_outbound_firsts(
        &mut self,
        firsts: DataplaneLiveOutboundFirsts,
        endpoint_limit: usize,
        tun_limit: usize,
        crypto_limit: usize,
    ) -> DataplaneLiveNodeTurn {
        let endpoint_tx = self.endpoint_events.sender().unwrap_or_else(|| {
            let (tx, rx) = EndpointEventSender::channel(1);
            drop(rx);
            tx
        });
        let mut empty_raw_ingress = std::collections::VecDeque::new();
        let mut turn = self
            .dataplane
            .pump_turn_with_firsts_and_transport_batch(
                None,
                &mut empty_raw_ingress,
                0,
                firsts,
                DataplaneLiveTurnIo {
                    endpoint_data_rx: None,
                    endpoint_limit,
                    tun_outbound_rx: None,
                    tun_limit,
                    endpoint_tx: &endpoint_tx,
                    transports: &self.transports,
                    crypto_limit,
                    transport_send_batch_packets: self.dataplane_transport_send_batch_packets,
                },
            )
            .await;
        self.observe_dataplane_turn(&turn);
        self.collect_deferred_session_forward_terminals(&mut turn);
        turn
    }

    pub(in crate::node) fn defer_dataplane_control_turn(&mut self, turn: DataplaneLiveNodeTurn) {
        if Self::dataplane_turn_has_control_side_effects(&turn) {
            self.deferred_dataplane_control_turns.push_back(turn);
        }
    }

    pub(in crate::node) async fn drain_deferred_dataplane_control_turns(&mut self) -> usize {
        let mut processed = 0usize;
        let mut turns = 0usize;
        while turns < DATAPLANE_DEFERRED_CONTROL_TURN_DRAIN_LIMIT {
            let Some(mut turn) = self.deferred_dataplane_control_turns.pop_front() else {
                break;
            };
            processed =
                processed.saturating_add(self.process_dataplane_control_ingress(&mut turn).await);
            turns = turns.saturating_add(1);
        }
        // The recovery future is large; allocate it only when root traffic is queued.
        if self.pending_root_traffic.is_some() {
            processed = processed.saturating_add(usize::from(
                Box::pin(self.flush_pending_root_traffic()).await,
            ));
        }
        if !self.deferred_dataplane_control_turns.is_empty() {
            self.dataplane.readiness_notify().notify_one();
        }
        processed
    }

    fn dataplane_turn_has_control_side_effects(turn: &DataplaneLiveNodeTurn) -> bool {
        !turn.fmp_control_ingress().is_empty()
            || !turn.fmp_link_ingress().is_empty()
            || !turn.fsp_coord_warmups().is_empty()
            || !turn.fsp_local_session_ingress().is_empty()
            || turn.endpoint_data_packet_count() > 0
            || turn.fsp_session_ingress_count() > 0
            || !turn.raw_ingress_drops().is_empty()
            || !turn.tun_outbound_drops().is_empty()
            || !turn.endpoint_data_drops().is_empty()
            || !turn.output_drops().is_empty()
            || !turn.drops().is_empty()
    }

    async fn send_dataplane_fsp_control_outbound(
        &mut self,
        dest_addr: &NodeAddr,
        msg_type: u8,
        extra_fsp_flags: u8,
        payload: &[u8],
        coords_prefix: Option<Vec<u8>>,
        pending_epoch: bool,
    ) -> Result<(), NodeError> {
        let label = if pending_epoch {
            "FSP pending-epoch probe"
        } else {
            "FSP control message"
        };
        if !self.dataplane_has_fsp_owner(dest_addr) {
            return Err(NodeError::SendFailed {
                node_addr: *dest_addr,
                reason: format!("dataplane FSP owner not registered for {label}"),
            });
        }
        let Some(next_hop) = self.dataplane.fsp_owner_next_hop(dest_addr) else {
            return Err(NodeError::SendFailed {
                node_addr: *dest_addr,
                reason: format!("dataplane FSP owner route unavailable for {label}"),
            });
        };
        let Some(send_context) = self.dataplane.fsp_owner_send_context(dest_addr) else {
            return Err(NodeError::SendFailed {
                node_addr: *dest_addr,
                reason: format!("dataplane FSP owner send context unavailable for {label}"),
            });
        };
        let coords_prefix_len = coords_prefix.as_ref().map_or(0, Vec::len);
        // Coordinate metadata must preserve the epoch bit matching the owner key.
        let fsp_flags = send_context.fsp_flags() | extra_fsp_flags;
        let inner_flags = send_context.inner_flags();
        let activity_tick = ActivityTick::new(Self::now_ms());

        let send_token = DATAPLANE_SEND_TOKEN.fetch_add(1, Ordering::Relaxed);
        let fsp_headroom = crate::node::wire::ESTABLISHED_HEADER_SIZE
            + std::mem::size_of::<u32>()
            + crate::protocol::SESSION_DATAGRAM_HEADER_SIZE
            + crate::node::session_wire::FSP_HEADER_SIZE
            + coords_prefix_len
            + crate::node::session_wire::FSP_INNER_HEADER_SIZE;
        let mut outbound = OutboundPacket::fsp(
            OwnerId::fsp_node(*dest_addr),
            send_context.generation(),
            dataplane_fsp_control_class(msg_type),
            fsp_flags,
            crate::transport::PacketBuffer::from_headroom_slices(
                fsp_headroom,
                &[payload],
                crate::noise::TAG_SIZE * 2,
            ),
        )
        .with_fsp_inner_header(msg_type, inner_flags)
        .with_activity_tick(activity_tick)
        .with_send_token(send_token);
        if pending_epoch {
            outbound = outbound.with_pending_fsp_epoch();
        }
        if let Some(prefix) = coords_prefix {
            outbound = outbound.with_fsp_cleartext_prefix(prefix);
        } else {
            outbound = outbound.without_fsp_auto_coords_warmup();
        }

        let firsts = DataplaneLiveOutboundFirsts {
            initial_outbound: Some(outbound),
            collect_transport_sent_receipts: true,
            ..Default::default()
        };
        let turn = self
            .pump_dataplane_pending_outbound_firsts(firsts, 0, 0, 2)
            .await;
        let result = self
            .drive_dataplane_pending_outbound_token_receipts(
                turn,
                send_token,
                1,
                DATAPLANE_PENDING_OUTBOUND_PATIENT_CONTROL_POLICY.continuation_turns,
                self.dataplane_pending_outbound_crypto_limit(),
            )
            .await;
        self.requeue_deferred_dataplane_endpoint_batches();
        let (_, turn) = match result {
            Ok(completed) => completed,
            Err(failure) => {
                let error = NodeError::SendFailed {
                    node_addr: *dest_addr,
                    reason: Self::dataplane_pending_outbound_failure_from_stop(label, &failure),
                };
                // A local allowance refusal says nothing about carrier health.
                // Only the drop belonging to this control send can exempt it.
                if !failure.source_policy_rejected(send_token) {
                    self.record_route_failure(*dest_addr, next_hop);
                    self.recover_direct_payload_send_failure(*dest_addr, next_hop, &error);
                }
                self.defer_dataplane_control_turn(failure.into_turn());
                return Err(error);
            }
        };
        self.defer_dataplane_control_turn(turn);
        let frame_bytes = crate::node::session_wire::FSP_INNER_HEADER_SIZE
            .saturating_add(payload.len())
            .saturating_add(crate::noise::TAG_SIZE);
        let datagram_bytes = crate::protocol::SESSION_DATAGRAM_HEADER_SIZE
            .saturating_add(crate::node::session_wire::FSP_HEADER_SIZE)
            .saturating_add(coords_prefix_len)
            .saturating_add(frame_bytes);
        self.stats_mut()
            .forwarding
            .record_originated(datagram_bytes);
        Ok(())
    }

    fn dataplane_pending_outbound_crypto_limit(&self) -> usize {
        // A priority packet can be dispatched behind a full owner window and
        // cannot retire before every lower counter. Drain that same configured
        // window while awaiting its exact terminal receipt; a smaller fixed
        // budget abandons live heartbeats/MMP in the queue under bulk load.
        self.config.node.limits.max_pending_inbound.max(1)
    }

    async fn drive_dataplane_pending_outbound_token_receipts(
        &mut self,
        mut turn: DataplaneLiveNodeTurn,
        send_token: u64,
        expected_receipts: usize,
        continuation_turns: usize,
        continuation_crypto_limit: usize,
    ) -> Result<
        (DataplaneTransportSentReceipt, DataplaneLiveNodeTurn),
        DataplanePendingOutboundFailure,
    > {
        let mut pending = DataplanePendingSendTokenReceipts::new(send_token, expected_receipts);
        for continuation in 0..=continuation_turns {
            if let Some(receipt) = pending.consume(turn.take_transport_sent_receipts()) {
                return Ok((receipt, turn));
            }

            let summary = turn.summary();
            let deferred = turn.deferred_endpoint_data_batches_count() > 0;
            let failed = turn
                .drops()
                .iter()
                .any(|drop| drop.send_token() == Some(send_token))
                || turn
                    .output_drops()
                    .iter()
                    .any(|drop| drop.send_token() == Some(send_token));

            if failed {
                return Err(DataplanePendingOutboundFailure::TurnFailed(turn));
            }
            if deferred {
                return Err(DataplanePendingOutboundFailure::Stopped {
                    turn,
                    reason: "deferred without transport output",
                });
            }
            if continuation == continuation_turns {
                return Err(DataplanePendingOutboundFailure::Exhausted(turn));
            }

            if summary.outputs() == 0 {
                self.wait_for_dataplane_completion().await;
            }
            self.defer_dataplane_control_turn(turn);
            turn = self
                .pump_dataplane_pending_outbound_firsts(
                    DataplaneLiveOutboundFirsts {
                        collect_transport_sent_receipts: true,
                        ..Default::default()
                    },
                    0,
                    0,
                    pending.remaining.max(continuation_crypto_limit),
                )
                .await;
        }

        unreachable!("bounded pending outbound token receipt loop must return")
    }

    pub(in crate::node) async fn wait_for_dataplane_completion(&self) {
        let notify = self.dataplane.readiness_notify();
        let deadline = tokio::time::Instant::now() + DATAPLANE_PENDING_OUTBOUND_COMPLETION_TIMEOUT;
        // Nested sends have no raw-ingress budget. Retained handshake proofs
        // wake the outer receive turn but cannot advance this send's receipt.
        while !self.dataplane.has_runnable_output_work() {
            if tokio::time::Instant::now() >= deadline
                || tokio::time::timeout_at(deadline, notify.notified())
                    .await
                    .is_err()
            {
                break;
            }
        }
    }

    fn dataplane_pending_outbound_failure(label: &str, turn: &DataplaneLiveNodeTurn) -> String {
        let summary = turn.summary();
        if let Some(drop) = turn.tun_outbound_drops().first() {
            return format!(
                "dataplane {label} TUN route drop: {:?} ({summary:?})",
                drop.reason()
            );
        }
        if let Some(drop) = turn.endpoint_data_drops().first() {
            return format!(
                "dataplane {label} endpoint route drop: {:?} ({summary:?})",
                drop.reason()
            );
        }
        if let Some(drop) = turn.output_drops().first() {
            return format!(
                "dataplane {label} output drop: {:?} ({summary:?})",
                drop.reason()
            );
        }
        if let Some(drop) = turn.drops().first() {
            return format!(
                "dataplane {label} packet drop: {:?} ({summary:?})",
                drop.reason()
            );
        }
        format!("dataplane {label} failed: {summary:?}")
    }

    fn dataplane_pending_outbound_failure_from_stop(
        label: &str,
        failure: &DataplanePendingOutboundFailure,
    ) -> String {
        match failure {
            DataplanePendingOutboundFailure::TurnFailed(turn) => {
                Self::dataplane_pending_outbound_failure(label, turn)
            }
            DataplanePendingOutboundFailure::Stopped { turn, reason } => {
                format!("dataplane {label} {reason}: {:?}", turn.summary())
            }
            DataplanePendingOutboundFailure::Exhausted(turn) => {
                format!(
                    "dataplane {label} exhausted pending outbound continuation turns: {:?}",
                    turn.summary()
                )
            }
        }
    }
}

include!("dataplane_pending.rs");
include!("dataplane_owner_sync.rs");
include!("dataplane_helpers.rs");

#[cfg(test)]
mod pending_send_token_receipt_tests {
    use super::*;

    fn receipt(send_token: u64) -> DataplaneTransportSentReceipt {
        DataplaneTransportSentReceipt {
            owner: OwnerId::fmp_node(NodeAddr::from_bytes([7; 16])),
            counter: 0,
            fmp_timestamp_ms: None,
            payload_len: 1,
            fsp_send_receipt: None,
            send_token: Some(send_token),
        }
    }

    fn wrapped_receipt(send_token: u64) -> DataplaneTransportSentReceipt {
        DataplaneTransportSentReceipt {
            owner: OwnerId::fmp_node(NodeAddr::from_bytes([7; 16])),
            counter: 1,
            fmp_timestamp_ms: None,
            payload_len: 1,
            fsp_send_receipt: Some(crate::dataplane::DataplaneFspSendReceipt {
                owner: OwnerId::fsp_node(NodeAddr::from_bytes([8; 16])),
                counter: 2,
            }),
            send_token: Some(send_token),
        }
    }

    #[test]
    fn unrelated_receipt_does_not_acknowledge_endpoint_batch() {
        let mut pending = DataplanePendingSendTokenReceipts::new(41, 1);

        assert!(pending.consume([receipt(40)]).is_none());
        assert_eq!(pending.remaining, 1);
        assert_eq!(pending.consume([receipt(41)]).unwrap().send_token, Some(41));
    }

    #[test]
    fn endpoint_batch_requires_every_matching_receipt() {
        let mut pending = DataplanePendingSendTokenReceipts::new(41, 2);

        assert!(pending.consume([receipt(41), receipt(40)]).is_none());
        assert_eq!(pending.remaining, 1);
        assert_eq!(pending.consume([receipt(41)]).unwrap().send_token, Some(41));
    }

    #[test]
    fn wrapped_same_owner_receipt_requires_the_matching_send_token() {
        let mut pending = DataplanePendingSendTokenReceipts::new(41, 1);

        assert!(pending.consume([wrapped_receipt(40)]).is_none());
        assert_eq!(pending.remaining, 1);
        let matched = pending.consume([wrapped_receipt(41)]).unwrap();
        assert_eq!(matched.send_token, Some(41));
        assert_eq!(
            matched.fsp_send_receipt.unwrap().owner,
            OwnerId::fsp_node(NodeAddr::from_bytes([8; 16]))
        );
    }
}
