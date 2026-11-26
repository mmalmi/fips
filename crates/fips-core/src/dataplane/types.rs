pub(crate) type AeadKey = Arc<LessSafeKey>;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum PacketProtocol {
    Fmp,
    Fsp,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct OwnerId {
    node_addr: NodeAddr,
    protocol: PacketProtocol,
}

impl OwnerId {
    pub(crate) fn fmp_node(node_addr: NodeAddr) -> Self {
        Self {
            node_addr,
            protocol: PacketProtocol::Fmp,
        }
    }

    pub(crate) fn fsp_node(node_addr: NodeAddr) -> Self {
        Self {
            node_addr,
            protocol: PacketProtocol::Fsp,
        }
    }

    pub(crate) fn protocol(self) -> PacketProtocol {
        self.protocol
    }

    pub(crate) fn node_addr(self) -> NodeAddr {
        self.node_addr
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PacketClass {
    Control,
    Mmp,
    Liveness,
    Bulk,
    Paid(std::num::NonZeroU64),
    Background,
}

impl PacketClass {
    fn lane(self) -> Lane {
        match self {
            Self::Control | Self::Mmp | Self::Liveness => Lane::Priority,
            Self::Bulk | Self::Paid(_) => Lane::Bulk,
            Self::Background => Lane::Background,
        }
    }
}

pub(crate) fn dataplane_fsp_message_is_application_data(msg_type: u8, body: &[u8]) -> bool {
    if msg_type == crate::protocol::SessionMessageType::EndpointData.to_byte() {
        return true;
    }
    if msg_type != crate::protocol::SessionMessageType::DataPacket.to_byte() {
        return false;
    }
    // Optional capability exchange must not create application demand, select
    // a data path, or supply delivery evidence for one. Keep all other service
    // datagrams, including existing JSON negotiation, unchanged.
    !crate::node::session::capabilities::SessionCapabilities::is_service_datagram(body)
}

fn dataplane_fsp_message_elicits_report(msg_type: u8) -> bool {
    msg_type != crate::protocol::SessionMessageType::SenderReport.to_byte()
        && msg_type != crate::protocol::SessionMessageType::ReceiverReport.to_byte()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Lane {
    Priority,
    Bulk,
    Background,
}

impl Lane {
    fn priority(self) -> u8 {
        match self {
            Self::Priority => 0,
            Self::Bulk => 1,
            Self::Background => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OutputTarget {
    Transport,
    SessionIngress { local_addr: NodeAddr },
    SessionPayload { local_addr: NodeAddr },
}

/// Authenticated FSP receive metadata produced by dataplane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FspReceiveSync {
    pub(crate) counter: u64,
    pub(crate) received_k_bit: bool,
    pub(crate) timestamp: u32,
    pub(crate) plaintext_len: usize,
    pub(crate) ce_flag: bool,
    pub(crate) path_mtu: u16,
    pub(crate) spin_bit: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DataplaneAuthenticatedFmpMmpReceive {
    pub(crate) owner: OwnerId,
    pub(crate) counter: u64,
    pub(crate) timestamp_ms: u32,
    pub(crate) packet_len: usize,
    pub(crate) ce_flag: bool,
    pub(crate) spin_bit: bool,
    pub(crate) elicits_report: bool,
    pub(crate) now: std::time::Instant,
}

impl DataplaneAuthenticatedFmpMmpReceive {
    pub(crate) fn new(
        node_addr: NodeAddr,
        counter: u64,
        timestamp_ms: u32,
        packet_len: usize,
        ce_flag: bool,
        spin_bit: bool,
        now: std::time::Instant,
    ) -> Self {
        Self {
            owner: OwnerId::fmp_node(node_addr),
            counter,
            timestamp_ms,
            packet_len,
            ce_flag,
            spin_bit,
            elicits_report: true,
            now,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct DataplaneAuthenticatedFspSession {
    pub(crate) owner: OwnerId,
    pub(crate) previous_hop: NodeAddr,
    pub(crate) msg_type: u8,
    pub(crate) body_len: usize,
    application_data: bool,
    pub(crate) sync: FspReceiveSync,
    pub(crate) activity_tick: Option<ActivityTick>,
    pub(crate) now: std::time::Instant,
}

impl DataplaneAuthenticatedFspSession {
    pub(crate) fn new(
        source_addr: NodeAddr,
        previous_hop: NodeAddr,
        msg_type: u8,
        body_len: usize,
        sync: FspReceiveSync,
        activity_tick: Option<ActivityTick>,
        now: std::time::Instant,
    ) -> Self {
        Self {
            owner: OwnerId::fsp_node(source_addr),
            previous_hop,
            msg_type,
            body_len,
            application_data: dataplane_fsp_message_is_application_data(msg_type, &[]),
            sync,
            activity_tick,
            now,
        }
    }

    /// Real port-multiplexed ingress must classify the authenticated body.
    /// Observations without a body retain the message-type-only classification.
    pub(crate) fn with_payload(mut self, body: &[u8]) -> Self {
        self.application_data = dataplane_fsp_message_is_application_data(self.msg_type, body);
        self
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct TransportPath {
    pub(crate) transport_id: TransportId,
    pub(crate) remote_addr: TransportAddr,
}

impl TransportPath {
    pub(crate) fn live(transport_id: TransportId, remote_addr: TransportAddr) -> Self {
        Self {
            transport_id,
            remote_addr,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct ActivityTick(u64);

impl ActivityTick {
    pub(crate) fn new(tick: u64) -> Self {
        Self(tick)
    }

    pub(crate) fn age_ms(self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.0)
    }

    fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SocketPacket {
    owner: OwnerId,
    generation: u64,
    counter: u64,
    class: PacketClass,
    output: OutputTarget,
    source_path: Option<TransportPath>,
    previous_hop: Option<NodeAddr>,
    ce_flag: bool,
    path_mtu: u16,
    ciphertext_offset: u16,
    wire_flags: u8,
    receive_epoch: DataplaneReceiveEpoch,
    activity_tick: Option<ActivityTick>,
    payload: PacketBuffer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OutboundWire {
    Fmp { receiver_idx: u32, flags: u8 },
    Fsp { flags: u8 },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum OutboundSendEpoch {
    #[default]
    Current,
    Pending,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OutboundPostSeal {
    Transport,
    FmpWrap(DataplaneFspWrapRoute),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct CryptoPlaintextPrefix {
    bytes: [u8; 10],
    len: usize,
}

impl CryptoPlaintextPrefix {
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn len(&self) -> usize {
        self.len
    }

    fn extend_from_slice(&mut self, src: &[u8]) {
        let end = self.len + src.len();
        self.bytes[self.len..end].copy_from_slice(src);
        self.len = end;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OutboundPayloadTransform {
    None,
    FspInnerHeader { msg_type: u8, inner_flags: u8 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct OutboundPacket {
    originated_observation: Option<OriginatedSessionObservation>,
    service_carrier: Option<crate::endpoint::ServiceCarrierDiagnostics>,
    originated_preparation: Option<OriginatedSessionPreparation>,
    originated_prepared: bool,
    owner: OwnerId,
    generation: u64,
    class: PacketClass,
    wire: OutboundWire,
    post_seal: OutboundPostSeal,
    payload_transform: OutboundPayloadTransform,
    fsp_cleartext_prefix: Vec<u8>,
    fsp_auto_coords_warmup: bool,
    fsp_send_receipt: Option<DataplaneFspSendReceipt>,
    send_token: Option<u64>,
    activity_tick: Option<ActivityTick>,
    send_epoch: OutboundSendEpoch,
    payload: PacketBuffer,
}

impl OutboundPacket {
    pub(crate) fn fmp(
        owner: OwnerId,
        generation: u64,
        class: PacketClass,
        receiver_idx: u32,
        flags: u8,
        payload: PacketBuffer,
    ) -> Self {
        Self {
            owner,
            generation,
            class,
            wire: OutboundWire::Fmp {
                receiver_idx,
                flags,
            },
            post_seal: OutboundPostSeal::Transport,
            payload_transform: OutboundPayloadTransform::None,
            fsp_cleartext_prefix: Vec::new(),
            fsp_auto_coords_warmup: true,
            fsp_send_receipt: None,
            originated_observation: None,
            service_carrier: None,
            originated_preparation: None,
            originated_prepared: false,
            send_token: None,
            activity_tick: None,
            send_epoch: OutboundSendEpoch::Current,
            payload,
        }
    }

    pub(crate) fn fsp(
        owner: OwnerId,
        generation: u64,
        class: PacketClass,
        flags: u8,
        payload: PacketBuffer,
    ) -> Self {
        Self {
            owner,
            generation,
            class,
            wire: OutboundWire::Fsp { flags },
            post_seal: OutboundPostSeal::Transport,
            payload_transform: OutboundPayloadTransform::None,
            fsp_cleartext_prefix: Vec::new(),
            fsp_auto_coords_warmup: true,
            fsp_send_receipt: None,
            originated_observation: None,
            service_carrier: None,
            originated_preparation: None,
            originated_prepared: false,
            send_token: None,
            activity_tick: None,
            send_epoch: OutboundSendEpoch::Current,
            payload,
        }
    }

    pub(crate) fn with_pending_fsp_epoch(mut self) -> Self {
        if let OutboundWire::Fsp { flags } = &mut self.wire {
            *flags ^= crate::node::session_wire::FSP_FLAG_K;
            self.send_epoch = OutboundSendEpoch::Pending;
        }
        self
    }

    pub(crate) fn with_fsp_inner_header(mut self, msg_type: u8, inner_flags: u8) -> Self {
        self.payload_transform = OutboundPayloadTransform::FspInnerHeader {
            msg_type,
            inner_flags,
        };
        self
    }

    fn refresh_fsp_inner_flags(&mut self, refreshed_inner_flags: u8) {
        if let OutboundPayloadTransform::FspInnerHeader { inner_flags, .. } =
            &mut self.payload_transform
        {
            *inner_flags = refreshed_inner_flags;
        }
    }

    fn apply_fsp_owner_wrap_route(&mut self, route: DataplaneFspWrapRoute) {
        if self.owner.protocol() != PacketProtocol::Fsp
            || !matches!(self.post_seal, OutboundPostSeal::Transport)
        {
            return;
        }
        self.post_seal = OutboundPostSeal::FmpWrap(route);
    }

    pub(crate) fn with_fsp_cleartext_prefix(mut self, prefix: Vec<u8>) -> Self {
        self.fsp_cleartext_prefix = prefix;
        self
    }

    pub(crate) fn without_fsp_auto_coords_warmup(mut self) -> Self {
        self.fsp_auto_coords_warmup = false;
        self
    }

    fn with_fsp_send_receipt(mut self, receipt: DataplaneFspSendReceipt) -> Self {
        self.fsp_send_receipt = Some(receipt);
        self
    }

    pub(crate) fn has_fsp_send_receipt(&self) -> bool {
        self.fsp_send_receipt.is_some()
    }

    pub(crate) fn with_send_token(mut self, send_token: u64) -> Self {
        self.send_token = Some(send_token);
        self
    }

    pub(crate) fn refresh_fmp_send_context(
        &mut self,
        generation: u64,
        receiver_idx: u32,
        flags: u8,
    ) -> bool {
        if self.owner.protocol() != PacketProtocol::Fmp {
            return false;
        }
        self.generation = generation;
        self.wire = OutboundWire::Fmp {
            receiver_idx,
            flags,
        };
        true
    }

    fn crypto_plaintext_prefix(
        &mut self,
        fmp_timestamp_ms: Option<u32>,
        fsp_timestamp_ms: Option<u32>,
    ) -> Result<CryptoPlaintextPrefix, WireBuildError> {
        let mut prefix = CryptoPlaintextPrefix::default();
        if self.owner.protocol == PacketProtocol::Fmp
            && let Some(timestamp_ms) = fmp_timestamp_ms
        {
            prefix.extend_from_slice(&timestamp_ms.to_le_bytes());
        }

        if let OutboundPayloadTransform::FspInnerHeader {
            msg_type,
            inner_flags,
        } = self.payload_transform
        {
            let timestamp_ms = fsp_timestamp_ms.ok_or(WireBuildError::MissingFspTimestamp)?;
            prefix.extend_from_slice(&timestamp_ms.to_le_bytes());
            prefix.extend_from_slice(&[msg_type, inner_flags]);
            self.payload_transform = OutboundPayloadTransform::None;
        }
        Ok(prefix)
    }

    pub(crate) fn with_activity_tick(mut self, tick: ActivityTick) -> Self {
        self.activity_tick = Some(tick);
        self
    }

    fn fsp_next_hop(&self) -> Option<NodeAddr> {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return None;
        }
        match self.post_seal {
            OutboundPostSeal::FmpWrap(route) => Some(route.next_hop_addr()),
            OutboundPostSeal::Transport => Some(self.owner.node_addr()),
        }
    }

    fn fsp_application_data_len(&self) -> Option<usize> {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return None;
        }
        match self.payload_transform {
            OutboundPayloadTransform::FspInnerHeader { msg_type, .. } => {
                dataplane_fsp_message_is_application_data(msg_type, self.payload.as_slice())
                    .then_some(self.payload.len())
            }
            OutboundPayloadTransform::None => None,
        }
    }

    fn fsp_session_wire_len(&self) -> Option<usize> {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return None;
        }
        let inner_prefix_len = match self.payload_transform {
            OutboundPayloadTransform::FspInnerHeader { .. } => FSP_INNER_HEADER_SIZE,
            OutboundPayloadTransform::None => 0,
        };
        Some(
            FSP_HEADER_SIZE
                .saturating_add(self.fsp_cleartext_prefix.len())
                .saturating_add(inner_prefix_len)
                .saturating_add(self.payload.len())
                .saturating_add(AEAD_TAG_SIZE),
        )
    }

    /// Full outer FMP wire length for an FSP packet carried through the mesh.
    fn fsp_wrapped_wire_len(&self) -> Option<usize> {
        if !matches!(self.post_seal, OutboundPostSeal::FmpWrap(_)) {
            return None;
        }
        Some(
            FMP_ESTABLISHED_HEADER_SIZE
                .saturating_add(std::mem::size_of::<u32>())
                .saturating_add(crate::protocol::SESSION_DATAGRAM_HEADER_SIZE)
                .saturating_add(self.fsp_session_wire_len()?)
                .saturating_add(AEAD_TAG_SIZE),
        )
    }

    fn lane(&self) -> Lane {
        self.class.lane()
    }
}

impl SocketPacket {
    pub(crate) fn new(
        owner: OwnerId,
        generation: u64,
        counter: u64,
        ciphertext_offset: u16,
        class: PacketClass,
        output: OutputTarget,
        payload: PacketBuffer,
    ) -> Self {
        Self {
            owner,
            generation,
            counter,
            class,
            output,
            source_path: None,
            previous_hop: None,
            ce_flag: false,
            path_mtu: u16::MAX,
            ciphertext_offset,
            wire_flags: 0,
            receive_epoch: DataplaneReceiveEpoch::Current,
            activity_tick: None,
            payload,
        }
    }

    pub(crate) fn with_source_path(mut self, path: TransportPath) -> Self {
        self.source_path = Some(path);
        self
    }

    pub(crate) fn with_previous_hop(mut self, previous_hop: NodeAddr) -> Self {
        self.previous_hop = Some(previous_hop);
        self
    }

    pub(crate) fn with_ce_flag(mut self, ce_flag: bool) -> Self {
        self.ce_flag = ce_flag;
        self
    }

    pub(crate) fn with_path_mtu(mut self, path_mtu: u16) -> Self {
        self.path_mtu = path_mtu;
        self
    }

    pub(crate) fn with_wire_flags(mut self, wire_flags: u8) -> Self {
        self.wire_flags = wire_flags;
        self
    }

    pub(crate) fn with_receive_epoch(mut self, receive_epoch: DataplaneReceiveEpoch) -> Self {
        self.receive_epoch = receive_epoch;
        self
    }

    pub(crate) fn with_activity_tick(mut self, tick: ActivityTick) -> Self {
        self.activity_tick = Some(tick);
        self
    }

    fn lane(&self) -> Lane {
        self.class.lane()
    }

}
