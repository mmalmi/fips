#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct DataplaneEndpointDataBatchRoute {
    routed: Vec<OutboundPacket>,
    dropped: Vec<(usize, DataplaneEndpointDataDropReason)>,
}

#[cfg(test)]
impl DataplaneEndpointDataBatchRoute {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            routed: Vec::with_capacity(capacity),
            ..Default::default()
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DataplaneEndpointDataRoute {
    owner: OwnerId,
    generation: u64,
    flags: u8,
    inner_flags: u8,
    fsp_auto_coords_warmup: bool,
}

impl DataplaneEndpointDataRoute {
    pub(crate) fn fsp(owner: OwnerId, generation: u64, flags: u8, inner_flags: u8) -> Self {
        Self {
            owner,
            generation,
            flags,
            inner_flags,
            fsp_auto_coords_warmup: true,
        }
    }

    pub(crate) fn with_direct_transport(mut self) -> Self {
        self.fsp_auto_coords_warmup = false;
        self
    }

    fn owner(&self) -> OwnerId {
        self.owner
    }

    #[cfg(test)]
    fn route_payloads(
        &self,
        payloads: Vec<EndpointDataPayload>,
        activity_tick: ActivityTick,
        send_token: Option<u64>,
    ) -> DataplaneEndpointDataBatchRoute {
        let mut result = DataplaneEndpointDataBatchRoute::with_capacity(payloads.len());
        self.route_payloads_into(payloads, activity_tick, send_token, &mut result.routed);
        result
    }

    fn route_payloads_into(
        &self,
        payloads: Vec<EndpointDataPayload>,
        activity_tick: ActivityTick,
        send_token: Option<u64>,
        routed: &mut Vec<OutboundPacket>,
    ) {
        routed.reserve(payloads.len());
        for payload in payloads {
            let (msg_type, body, service_carrier) = payload.into_fsp_payload();
            let mut packet = self
                .build_packet(msg_type, body)
                .with_activity_tick(activity_tick);
            packet.service_carrier = service_carrier;
            if let Some(send_token) = send_token {
                packet = packet.with_send_token(send_token);
            }
            routed.push(packet);
        }
    }

    fn build_packet(
        &self,
        msg_type: u8,
        payload: crate::transport::PacketBuffer,
    ) -> OutboundPacket {
        let mut packet = OutboundPacket::fsp(
            self.owner,
            self.generation,
            PacketClass::Bulk,
            self.flags,
            payload,
        )
        .with_fsp_inner_header(msg_type, self.inner_flags);
        if !self.fsp_auto_coords_warmup {
            packet = packet.without_fsp_auto_coords_warmup();
        }
        packet
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DataplaneEndpointDataDropReason {
    StaleQueuedBatch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DataplaneEndpointDataDrop {
    dest_addr: NodeAddr,
    payload_len: usize,
    reason: DataplaneEndpointDataDropReason,
}

impl DataplaneEndpointDataDrop {
    pub(crate) fn dest_addr(&self) -> NodeAddr {
        self.dest_addr
    }

    pub(crate) fn payload_len(&self) -> usize {
        self.payload_len
    }

    pub(crate) fn reason(&self) -> DataplaneEndpointDataDropReason {
        self.reason
    }
}

fn push_endpoint_data_drop(
    remote: PeerIdentity,
    payload_len: usize,
    reason: DataplaneEndpointDataDropReason,
    drops: &mut Vec<DataplaneEndpointDataDrop>,
) {
    drops.push(DataplaneEndpointDataDrop {
        dest_addr: *remote.node_addr(),
        payload_len,
        reason,
    });
}

fn route_endpoint_data_batch_with_route_table<F>(
    batch: NodeEndpointDataBatch,
    routes: &DataplaneLiveRouteTable,
    routed_scratch: &mut Vec<OutboundPacket>,
    deferred_batches: &mut Vec<NodeEndpointDataBatch>,
    activity_tick: ActivityTick,
    mut push: F,
) where
    F: FnMut(&mut Vec<OutboundPacket>),
{
    let send_token = batch.send_token();
    let (remote, payloads, queued_at, enqueued_at_ms) = batch.into_parts();
    routed_scratch.clear();
    let deferred_payloads = routes.route_endpoint_data_batch_into(
        remote,
        payloads,
        activity_tick,
        send_token,
        routed_scratch,
    );
    if !routed_scratch.is_empty() {
        push(routed_scratch);
    }
    if let Some(payloads) = deferred_payloads {
        let mut batch = NodeEndpointDataBatch::from_payloads_with_enqueued_at_ms(
            remote,
            payloads,
            queued_at,
            enqueued_at_ms,
        )
        .expect("deferred endpoint batch should remain non-empty");
        if let Some(send_token) = send_token {
            batch = batch.with_send_token(send_token);
        }
        deferred_batches.push(batch);
    }
}

fn stale_endpoint_data_drop_count(
    batch: &NodeEndpointDataBatch,
    now_ms: u64,
    max_age_ms: u64,
) -> usize {
    if max_age_ms > 0 && now_ms.saturating_sub(batch.enqueued_at_ms()) > max_age_ms {
        batch.packet_count()
    } else {
        0
    }
}

fn drop_stale_endpoint_data_batch(
    batch: NodeEndpointDataBatch,
    drops: &mut Vec<DataplaneEndpointDataDrop>,
) {
    let (remote, payloads, _, _) = batch.into_parts();
    for payload in payloads {
        push_endpoint_data_drop(
            remote,
            payload.body_len(),
            DataplaneEndpointDataDropReason::StaleQueuedBatch,
            drops,
        );
    }
}
