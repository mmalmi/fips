use super::*;
use tokio::sync::mpsc::error::TryRecvError;

// Endpoint data admitted by the app-facing queue should survive normal
// routed-transit control cadence and dataplane turn jitter. Capacity still
// bounds backlog; this is only a last-ditch stale-burst guard.
pub(crate) const ENDPOINT_STALE_DATA_DROP_MS: u64 = 2_000;

const ENDPOINT_DATA_BATCH_DRAIN_QUANTUM: usize = 8;

fn endpoint_data_batch_drain_cost(packet_count: usize) -> usize {
    packet_count
        .max(1)
        .saturating_add(ENDPOINT_DATA_BATCH_DRAIN_QUANTUM - 1)
        / ENDPOINT_DATA_BATCH_DRAIN_QUANTUM
}

#[derive(Clone, Debug)]
pub(crate) struct EndpointDataBatchTx {
    tx: tokio::sync::mpsc::UnboundedSender<NodeEndpointDataBatch>,
    queued_drain_cost: Arc<AtomicUsize>,
    drain_cost_capacity: usize,
}

#[derive(Debug)]
pub(crate) struct EndpointDataBatchRx {
    rx: tokio::sync::mpsc::UnboundedReceiver<NodeEndpointDataBatch>,
    queued_drain_cost: Arc<AtomicUsize>,
}

pub(crate) fn endpoint_data_batch_channel(
    capacity: usize,
) -> (EndpointDataBatchTx, EndpointDataBatchRx) {
    let queued_drain_cost = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    (
        EndpointDataBatchTx {
            tx,
            queued_drain_cost: Arc::clone(&queued_drain_cost),
            drain_cost_capacity: capacity.max(1),
        },
        EndpointDataBatchRx {
            rx,
            queued_drain_cost,
        },
    )
}

fn try_reserve_endpoint_data_batch_drain_cost(
    counter: &AtomicUsize,
    capacity: usize,
    cost: usize,
) -> bool {
    if cost == 0 {
        return true;
    }

    counter
        .fetch_update(Relaxed, Relaxed, |current| {
            current.checked_add(cost).filter(|next| *next <= capacity)
        })
        .is_ok()
}

fn release_endpoint_data_batch_drain_cost(counter: &AtomicUsize, cost: usize) {
    if cost > 0 {
        counter.fetch_sub(cost, Relaxed);
    }
}

impl EndpointDataBatchTx {
    pub(crate) fn send_or_drop(&self, batch: NodeEndpointDataBatch) -> Result<(), ()> {
        let packet_count = batch.packet_count();
        let drain_cost = batch.drain_cost();
        if !try_reserve_endpoint_data_batch_drain_cost(
            &self.queued_drain_cost,
            self.drain_cost_capacity,
            drain_cost,
        ) {
            crate::perf_profile::record_event_count(
                crate::perf_profile::Event::EndpointDataBatchDropped,
                packet_count as u64,
            );
            return Ok(());
        }

        match self.tx.send(batch) {
            Ok(()) => Ok(()),
            Err(error) => {
                release_endpoint_data_batch_drain_cost(&self.queued_drain_cost, drain_cost);
                drop(error);
                Err(())
            }
        }
    }
}

impl EndpointDataBatchRx {
    pub(crate) async fn recv(&mut self) -> Option<NodeEndpointDataBatch> {
        let batch = self.rx.recv().await?;
        release_endpoint_data_batch_drain_cost(&self.queued_drain_cost, batch.drain_cost());
        Some(batch)
    }

    pub(crate) fn try_recv(&mut self) -> Result<NodeEndpointDataBatch, TryRecvError> {
        let batch = self.rx.try_recv()?;
        release_endpoint_data_batch_drain_cost(&self.queued_drain_cost, batch.drain_cost());
        Ok(batch)
    }
}

/// Fire-and-forget endpoint data batch accepted by the node endpoint data service.
#[derive(Debug)]
pub(crate) struct NodeEndpointDataBatch {
    remote: PeerIdentity,
    payloads: Vec<EndpointDataPayload>,
    queued_at: Option<crate::perf_profile::TraceStamp>,
    enqueued_at_ms: u64,
    send_token: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct EndpointDataPayload {
    msg_type: u8,
    body: crate::transport::PacketBuffer,
    service_carrier: Option<crate::endpoint::ServiceCarrierDiagnostics>,
}

pub(crate) const FSP_ENDPOINT_OUTBOUND_HEADROOM: usize =
    crate::node::wire::ESTABLISHED_HEADER_SIZE
        + std::mem::size_of::<u32>()
        + crate::protocol::SESSION_DATAGRAM_HEADER_SIZE
        + crate::node::session_wire::FSP_HEADER_SIZE
        + crate::node::session_wire::FSP_INNER_HEADER_SIZE;
pub(crate) const FSP_ENDPOINT_OUTBOUND_TAILROOM: usize = crate::noise::TAG_SIZE * 2;

impl EndpointDataPayload {
    #[cfg(test)]
    pub(crate) fn from_packet_payload(payload: Vec<u8>) -> Option<Self> {
        (payload.len() <= crate::node::session_wire::fsp_endpoint_data_max_body_len()).then(|| {
            Self {
                msg_type: crate::protocol::SessionMessageType::EndpointData.to_byte(),
                body: crate::transport::PacketBuffer::from_headroom_slices(
                    FSP_ENDPOINT_OUTBOUND_HEADROOM,
                    &[payload.as_slice()],
                    FSP_ENDPOINT_OUTBOUND_TAILROOM,
                ),
                service_carrier: None,
            }
        })
    }

    pub(crate) fn from_packet_payload_pooled(
        payload: Vec<u8>,
        pool: &crate::transport::PacketBufferPool,
    ) -> Option<Self> {
        (payload.len() <= crate::node::session_wire::fsp_endpoint_data_max_body_len()).then(|| {
            let mut body = pool.take_with_headroom(
                FSP_ENDPOINT_OUTBOUND_HEADROOM,
                payload.len(),
                FSP_ENDPOINT_OUTBOUND_TAILROOM,
            );
            body.extend_from_slice(&payload);
            Self {
                msg_type: crate::protocol::SessionMessageType::EndpointData.to_byte(),
                body,
                service_carrier: None,
            }
        })
    }

    pub(crate) fn from_packet_buffer(body: crate::transport::PacketBuffer) -> Option<Self> {
        (body.len() <= crate::node::session_wire::fsp_endpoint_data_max_body_len()).then(|| Self {
            msg_type: crate::protocol::SessionMessageType::EndpointData.to_byte(),
            body,
            service_carrier: None,
        })
    }

    pub(crate) fn from_service_datagram(
        source_port: u16,
        destination_port: u16,
        payload: Vec<u8>,
    ) -> Option<Self> {
        if payload.len() > crate::node::session_wire::fsp_service_datagram_max_body_len() {
            return None;
        }
        let src = source_port.to_le_bytes();
        let dst = destination_port.to_le_bytes();
        Some(Self {
            msg_type: crate::protocol::SessionMessageType::DataPacket.to_byte(),
            body: crate::transport::PacketBuffer::from_headroom_slices(
                FSP_ENDPOINT_OUTBOUND_HEADROOM,
                &[&src, &dst, payload.as_slice()],
                FSP_ENDPOINT_OUTBOUND_TAILROOM,
            ),
            service_carrier: None,
        })
    }

    pub(crate) fn body_len(&self) -> usize {
        self.body.len()
    }

    pub(crate) fn into_body(self) -> crate::transport::PacketBuffer {
        self.body
    }

    pub(crate) fn with_service_carrier(
        mut self,
        counters: Option<crate::endpoint::ServiceCarrierDiagnostics>,
    ) -> Self {
        self.service_carrier = counters;
        self
    }

    pub(crate) fn into_fsp_payload(
        self,
    ) -> (
        u8,
        crate::transport::PacketBuffer,
        Option<crate::endpoint::ServiceCarrierDiagnostics>,
    ) {
        (self.msg_type, self.body, self.service_carrier)
    }
}

impl NodeEndpointDataBatch {
    pub(crate) fn from_payloads(
        remote: PeerIdentity,
        payloads: Vec<EndpointDataPayload>,
        queued_at: Option<crate::perf_profile::TraceStamp>,
    ) -> Option<Self> {
        Self::from_payloads_with_enqueued_at_ms(remote, payloads, queued_at, crate::time::now_ms())
    }

    pub(crate) fn from_payloads_with_enqueued_at_ms(
        remote: PeerIdentity,
        payloads: Vec<EndpointDataPayload>,
        queued_at: Option<crate::perf_profile::TraceStamp>,
        enqueued_at_ms: u64,
    ) -> Option<Self> {
        if payloads.is_empty() {
            return None;
        }
        Some(Self {
            remote,
            payloads,
            queued_at,
            enqueued_at_ms,
            send_token: None,
        })
    }

    pub(crate) fn with_send_token(mut self, send_token: u64) -> Self {
        self.send_token = Some(send_token);
        self
    }

    pub(crate) fn send_token(&self) -> Option<u64> {
        self.send_token
    }

    pub(crate) fn drain_cost(&self) -> usize {
        endpoint_data_batch_drain_cost(self.packet_count())
    }

    pub(crate) fn packet_count(&self) -> usize {
        self.payloads.len()
    }

    pub(crate) fn enqueued_at_ms(&self) -> u64 {
        self.enqueued_at_ms
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        PeerIdentity,
        Vec<EndpointDataPayload>,
        Option<crate::perf_profile::TraceStamp>,
        u64,
    ) {
        (
            self.remote,
            self.payloads,
            self.queued_at,
            self.enqueued_at_ms,
        )
    }
}

/// Control commands accepted by the node endpoint data service.
#[derive(Debug)]
pub(crate) enum NodeEndpointControlCommand {
    SetSourcePaths {
        destination: PeerIdentity,
        paths: Vec<crate::endpoint::SourcePath>,
        response_tx: tokio::sync::oneshot::Sender<Result<(), NodeError>>,
    },
    SetSourceRoute {
        destination: PeerIdentity,
        next_hop: Option<PeerIdentity>,
        response_tx: tokio::sync::oneshot::Sender<Result<(), NodeError>>,
    },
    SourceRouteQuality {
        destination: NodeAddr,
        feedback_window_ms: u64,
        response_tx: tokio::sync::oneshot::Sender<crate::endpoint::SourceRouteQuality>,
    },
    ResolveNextHop {
        destination: PeerIdentity,
        previous_hop: Option<NodeAddr>,
        response_tx: tokio::sync::oneshot::Sender<Option<PeerIdentity>>,
    },
    PeerSnapshot {
        response_tx: tokio::sync::oneshot::Sender<Vec<NodeEndpointPeer>>,
    },
    RoutingStatus {
        response_tx: tokio::sync::oneshot::Sender<crate::endpoint::FipsEndpointRoutingStatus>,
    },
    PeerRatingEvents {
        scope: String,
        response_tx: tokio::sync::oneshot::Sender<Result<Vec<nostr::Event>, NodeError>>,
    },
    LocalAdvertSnapshot {
        response_tx:
            tokio::sync::oneshot::Sender<Vec<crate::discovery::nostr::OverlayEndpointAdvert>>,
    },
    WebSocketConnectionCounts {
        response_tx:
            tokio::sync::oneshot::Sender<Option<crate::endpoint::WebSocketConnectionCounts>>,
    },
    BoundUdpListenAddrs {
        response_tx: tokio::sync::oneshot::Sender<Vec<std::net::SocketAddr>>,
    },
    AuthenticatedLocalUdpListenAddrs {
        peer: crate::PeerIdentity,
        response_tx: tokio::sync::oneshot::Sender<(Vec<std::net::SocketAddr>, bool)>,
    },
    LocalNostrDiscoveryAdvertEvent {
        response_tx: tokio::sync::oneshot::Sender<Result<Option<nostr::Event>, NodeError>>,
    },
    RelaySnapshot {
        response_tx: tokio::sync::oneshot::Sender<Vec<NodeEndpointRelayStatus>>,
    },
    UpdateRelays {
        advert_relays: Vec<String>,
        response_tx: tokio::sync::oneshot::Sender<Result<(), NodeError>>,
    },
    UpdatePeers {
        peers: Vec<crate::config::PeerConfig>,
        response_tx: tokio::sync::oneshot::Sender<Result<UpdatePeersOutcome, NodeError>>,
    },
    UpdatePeerAdmission {
        policy: crate::config::PeerAdmissionConfig,
        response_tx: tokio::sync::oneshot::Sender<Result<(), NodeError>>,
    },
    RefreshPeerPaths {
        peers: Vec<PeerIdentity>,
        response_tx: tokio::sync::oneshot::Sender<Result<usize, NodeError>>,
    },
    RebindNetworkTransports {
        bind_interface: Option<String>,
        response_tx: tokio::sync::oneshot::Sender<Result<usize, NodeError>>,
    },
    RegisterIdentity {
        identity: crate::PeerIdentity,
        response_tx: tokio::sync::oneshot::Sender<bool>,
    },
    RegisterService {
        port: u16,
        sender: EndpointServiceEventSender,
        capability: Option<crate::discovery::local::LocalInstanceCapability>,
        response_tx: tokio::sync::oneshot::Sender<bool>,
    },
    IngestNostrEvent {
        event: nostr::Event,
        response_tx: tokio::sync::oneshot::Sender<bool>,
    },
}
