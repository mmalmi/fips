pub(crate) const DATAPLANE_TRANSPORT_SEND_BATCH_PACKETS: usize = 64;
const DATAPLANE_TCP_PRIORITY_SEND_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(100);

#[derive(Debug)]
enum DataplaneTransportPayloadRecord {
    Whole(PacketOutput),
    DirectFspSegments(DataplaneDirectFspTransportSegments),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DataplaneTransportPayloadItem {
    Whole {
        record_index: usize,
    },
    DirectFspSegment {
        record_index: usize,
        segment_index: usize,
    },
}

#[derive(Debug, Default)]
struct DataplaneTransportPayloadBatch {
    records: Vec<DataplaneTransportPayloadRecord>,
    items: Vec<DataplaneTransportPayloadItem>,
}

impl DataplaneTransportPayloadBatch {
    #[cfg(test)]
    fn with_capacity(record_capacity: usize) -> Self {
        Self {
            records: Vec::with_capacity(record_capacity),
            items: Vec::with_capacity(record_capacity),
        }
    }

    fn reserve_records(&mut self, record_capacity: usize) {
        if self.records.capacity() == 0 {
            self.records.reserve_exact(record_capacity);
            self.items.reserve_exact(record_capacity);
        } else {
            self.records.reserve(record_capacity);
            self.items.reserve(record_capacity);
        }
    }

    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn len(&self) -> usize {
        self.items.len()
    }

    fn clear(&mut self) {
        PacketBuffer::recycle_iter(
            self.records
                .iter_mut()
                .map(|record| &mut record.output_mut().payload),
        );
        self.records.clear();
        self.items.clear();
    }

    fn push_whole(&mut self, output: PacketOutput) {
        let record_index = self.records.len();
        self.records
            .push(DataplaneTransportPayloadRecord::Whole(output));
        self.items
            .push(DataplaneTransportPayloadItem::Whole { record_index });
    }

    fn push_direct_fsp_segments(&mut self, segments: DataplaneDirectFspTransportSegments) {
        let record_index = self.records.len();
        let segment_count = segments.len();
        self.records
            .push(DataplaneTransportPayloadRecord::DirectFspSegments(segments));
        self.items.reserve(segment_count);
        for segment_index in 0..segment_count {
            self.items.push(DataplaneTransportPayloadItem::DirectFspSegment {
                record_index,
                segment_index,
            });
        }
    }

    fn finish_send(
        &self,
        sent_items: usize,
        drops: &mut Vec<DataplaneOutputDrop>,
        sent_receipts: &mut Option<&mut Vec<DataplaneTransportSentReceipt>>,
        sent: &mut usize,
    ) {
        let mut item_cursor = 0usize;
        for record in &self.records {
            let item_count = record.item_count();
            record.record_service_carrier_submissions(sent_items.saturating_sub(item_cursor));
            let record_sent = item_cursor.saturating_add(item_count) <= sent_items;
            let output = record.output();
            if record_sent {
                output.record_originated_submission();
                *sent += 1;
                if let Some(sent_receipts) = sent_receipts.as_deref_mut() {
                    sent_receipts.push(DataplaneTransportSentReceipt::from_output(output));
                }
            } else {
                drops.push(DataplaneOutputDrop::from_output(
                    output,
                    DataplaneOutputError::TransportFailed,
                ));
            }
            item_cursor = item_cursor.saturating_add(item_count);
        }
    }
}

impl DataplaneTransportPayloadRecord {
    fn output(&self) -> &PacketOutput {
        match self {
            Self::Whole(output) => output,
            Self::DirectFspSegments(segments) => &segments.output,
        }
    }

    fn output_mut(&mut self) -> &mut PacketOutput {
        match self {
            Self::Whole(output) => output,
            Self::DirectFspSegments(segments) => &mut segments.output,
        }
    }

    fn item_count(&self) -> usize {
        match self {
            Self::Whole(_) => 1,
            Self::DirectFspSegments(segments) => segments.len(),
        }
    }
}

impl crate::transport::udp::UdpPayloadBatch for DataplaneTransportPayloadBatch {
    fn len(&self) -> usize {
        self.items.len()
    }

    fn payload_len(&self, index: usize) -> usize {
        match self.items[index] {
            DataplaneTransportPayloadItem::Whole { record_index } => match &self.records[record_index] {
                DataplaneTransportPayloadRecord::Whole(output) => output.payload_len(),
                DataplaneTransportPayloadRecord::DirectFspSegments(_) => unreachable!(),
            },
            DataplaneTransportPayloadItem::DirectFspSegment {
                record_index,
                segment_index,
            } => match &self.records[record_index] {
                DataplaneTransportPayloadRecord::DirectFspSegments(segments) => {
                    segments.payload_len(segment_index)
                }
                DataplaneTransportPayloadRecord::Whole(_) => unreachable!(),
            },
        }
    }

    #[cfg(any(test, not(any(target_os = "linux", target_os = "macos"))))]
    fn contiguous_payload(&self, index: usize) -> Option<&[u8]> {
        match self.items[index] {
            DataplaneTransportPayloadItem::Whole { record_index } => match &self.records[record_index] {
                DataplaneTransportPayloadRecord::Whole(output) => Some(output.payload()),
                DataplaneTransportPayloadRecord::DirectFspSegments(_) => unreachable!(),
            },
            DataplaneTransportPayloadItem::DirectFspSegment { .. } => None,
        }
    }

    fn payload_slices<'a>(
        &'a self,
        index: usize,
        out: &mut [Option<&'a [u8]>; crate::transport::udp::UDP_PAYLOAD_MAX_SLICES],
    ) -> usize {
        out.fill(None);
        match self.items[index] {
            DataplaneTransportPayloadItem::Whole { record_index } => match &self.records[record_index] {
                DataplaneTransportPayloadRecord::Whole(output) => {
                    out[0] = Some(output.payload());
                    1
                }
                DataplaneTransportPayloadRecord::DirectFspSegments(_) => unreachable!(),
            },
            DataplaneTransportPayloadItem::DirectFspSegment {
                record_index,
                segment_index,
            } => match &self.records[record_index] {
                DataplaneTransportPayloadRecord::DirectFspSegments(segments) => {
                    segments.payload_slices(segment_index, out)
                }
                DataplaneTransportPayloadRecord::Whole(_) => unreachable!(),
            },
        }
    }
}

fn record_dataplane_udp_send_failed(count: usize) {
    if count > 0 {
        crate::perf_profile::record_event_count(
            crate::perf_profile::Event::DataplaneTransportSendFailed,
            count as u64,
        );
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DataplaneTransportPlanGroup {
    lane: Lane,
    transport_id: TransportId,
    remote_addr: TransportAddr,
    outputs: Vec<PacketOutput>,
}

impl DataplaneTransportPlanGroup {
    #[cfg(test)]
    fn new(
        transport_id: TransportId,
        remote_addr: TransportAddr,
        output: PacketOutput,
    ) -> Self {
        let lane = output.lane();
        Self {
            lane,
            transport_id,
            remote_addr,
            outputs: vec![output],
        }
    }

    fn matches(&self, lane: Lane, transport_id: TransportId, remote_addr: &TransportAddr) -> bool {
        self.lane == lane && self.transport_id == transport_id && &self.remote_addr == remote_addr
    }

    fn may_be_preceded_by(&self, lane: Lane, owner: OwnerId) -> bool {
        lane.priority() < self.lane.priority()
            && !self.outputs.iter().any(|other| other.owner() == owner)
    }

    fn push(&mut self, output: PacketOutput) {
        debug_assert_eq!(self.lane, output.lane());
        self.outputs.push(output);
    }
}

const DATAPLANE_RECYCLED_GROUP_OUTPUTS_CAP: usize = 16;
const DATAPLANE_RECYCLED_GROUP_OUTPUTS_MAX_LEN: usize = 256;

#[derive(Debug, Default)]
struct DataplaneTransportSendGroups {
    groups: Vec<DataplaneTransportPlanGroup>,
    recycled_outputs: Vec<Vec<PacketOutput>>,
    payload_batch: DataplaneTransportPayloadBatch,
}

impl DataplaneTransportSendGroups {
    fn new() -> Self {
        Self::default()
    }

    fn clear(&mut self) {
        for mut group in self.groups.drain(..) {
            recycle_group_outputs(&mut self.recycled_outputs, &mut group.outputs);
        }
    }

    fn planned_packets(&self) -> usize {
        self.groups.iter().map(|group| group.outputs.len()).sum()
    }

    #[cfg(test)]
    fn drain_groups(&mut self) -> std::vec::Drain<'_, DataplaneTransportPlanGroup> {
        // The output turn owns this buffer across the send await. Draining
        // consumes every group, including on cancellation, while retaining
        // the outer allocation for the next turn.
        self.groups.drain(..)
    }

    #[cfg(test)]
    fn push_transport(
        &mut self,
        transport_id: TransportId,
        remote_addr: TransportAddr,
        output: PacketOutput,
    ) {
        self.push_transport_inner(transport_id, &remote_addr, output);
    }

    fn push_transport_output(
        &mut self,
        output: PacketOutput,
        drops: &mut Vec<DataplaneOutputDrop>,
    ) -> bool {
        let Some(path) = (output.target == OutputTarget::Transport)
            .then_some(output.path.as_ref())
            .flatten()
        else {
            drops.push(DataplaneOutputDrop::from_output(
                &output,
                DataplaneOutputError::NoRoute,
            ));
            return false;
        };
        let transport_id = path.transport_id;
        let lane = output.lane();
        let pos = self.group_insert_pos(lane, output.owner());
        if pos > 0 && self.groups[pos - 1].matches(lane, transport_id, &path.remote_addr) {
            self.groups[pos - 1].push(output);
            return true;
        }
        let remote_addr = path.remote_addr.clone();
        self.insert_group(pos, lane, transport_id, remote_addr, output);
        true
    }

    #[cfg(test)]
    fn push_transport_inner(
        &mut self,
        transport_id: TransportId,
        remote_addr: &TransportAddr,
        output: PacketOutput,
    ) {
        let lane = output.lane();
        let pos = self.group_insert_pos(lane, output.owner());
        if pos > 0 && self.groups[pos - 1].matches(lane, transport_id, remote_addr) {
            self.groups[pos - 1].push(output);
            return;
        }
        self.insert_group(pos, lane, transport_id, remote_addr.clone(), output);
    }

    fn group_insert_pos(&self, lane: Lane, owner: OwnerId) -> usize {
        let mut pos = self.groups.len();
        while pos > 0 && self.groups[pos - 1].may_be_preceded_by(lane, owner) {
            pos -= 1;
        }
        pos
    }

    fn insert_group(
        &mut self,
        pos: usize,
        lane: Lane,
        transport_id: TransportId,
        remote_addr: TransportAddr,
        output: PacketOutput,
    ) {
        let mut outputs = self.recycled_outputs.pop().unwrap_or_default();
        outputs.clear();
        outputs.push(output);
        self.groups.insert(
            pos,
            DataplaneTransportPlanGroup {
                lane,
                transport_id,
                remote_addr,
                outputs,
            },
        );
    }
}

fn recycle_group_outputs(
    pool: &mut Vec<Vec<PacketOutput>>,
    outputs: &mut Vec<PacketOutput>,
) {
    outputs.clear();
    if pool.len() < DATAPLANE_RECYCLED_GROUP_OUTPUTS_CAP
        && outputs.capacity() > 0
        && outputs.capacity() <= DATAPLANE_RECYCLED_GROUP_OUTPUTS_MAX_LEN
    {
        pool.push(std::mem::take(outputs));
    }
}

struct ClearPayloadBatchOnDrop<'a>(&'a mut DataplaneTransportPayloadBatch);

impl Drop for ClearPayloadBatchOnDrop<'_> {
    fn drop(&mut self) {
        self.0.clear();
    }
}

#[cfg(test)]
async fn send_dataplane_transport_groups(
    transports: &HashMap<TransportId, TransportHandle>,
    groups: impl IntoIterator<Item = DataplaneTransportPlanGroup>,
    drops: &mut Vec<DataplaneOutputDrop>,
    max_batch_packets: usize,
    sent_receipts: Option<&mut Vec<DataplaneTransportSentReceipt>>,
) -> usize {
    let mut payload_batch = DataplaneTransportPayloadBatch::default();
    send_dataplane_transport_groups_into(
        transports,
        groups,
        drops,
        max_batch_packets,
        sent_receipts,
        &mut payload_batch,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_dataplane_transport_groups_into(
    transports: &HashMap<TransportId, TransportHandle>,
    groups: impl IntoIterator<Item = DataplaneTransportPlanGroup>,
    drops: &mut Vec<DataplaneOutputDrop>,
    max_batch_packets: usize,
    mut sent_receipts: Option<&mut Vec<DataplaneTransportSentReceipt>>,
    payload_batch: &mut DataplaneTransportPayloadBatch,
    mut recycled_outputs: Option<&mut Vec<Vec<PacketOutput>>>,
) -> usize {
    let payload_batch = ClearPayloadBatchOnDrop(payload_batch);
    payload_batch.0.clear();
    let mut sent = 0usize;
    for mut group in groups {
        match transports.get(&group.transport_id) {
            None => drop_transport_plan_group(&mut group, drops, DataplaneOutputError::NoRoute),
            Some(TransportHandle::Udp(udp)) => {
                send_udp_transport_plan_group(
                    udp,
                    &mut group,
                    drops,
                    max_batch_packets,
                    &mut sent_receipts,
                    &mut sent,
                    payload_batch.0,
                )
                .await;
            }
            Some(transport) => {
                send_non_udp_transport_plan_group(
                    transport,
                    &mut group,
                    drops,
                    &mut sent_receipts,
                    &mut sent,
                )
                .await;
            }
        }
        if let Some(pool) = recycled_outputs.as_deref_mut() {
            recycle_group_outputs(pool, &mut group.outputs);
        }
    }
    sent
}

async fn send_non_udp_transport_plan_group(
    transport: &TransportHandle,
    group: &mut DataplaneTransportPlanGroup,
    drops: &mut Vec<DataplaneOutputDrop>,
    sent_receipts: &mut Option<&mut Vec<DataplaneTransportSentReceipt>>,
    sent: &mut usize,
) {
    let remote_addr = &group.remote_addr;
    for output in group.outputs.drain(..) {
        let output = if transport.uses_fips_byte_stream_framing() {
            DataplaneDirectFspTransportOutput::Whole(output)
        } else {
            dataplane_direct_fsp_transport_output(output)
        };
        match output {
            DataplaneDirectFspTransportOutput::Whole(output) => {
                match send_non_udp_transport_payload(
                    transport,
                    remote_addr,
                    output.lane(),
                    output.payload(),
                )
                .await
                {
                    Ok(bytes) => {
                        output.record_service_carrier(transport.transport_type().name, bytes);
                        output.record_originated_submission();
                        *sent += 1;
                        if let Some(sent_receipts) = sent_receipts.as_deref_mut() {
                            sent_receipts
                                .push(DataplaneTransportSentReceipt::from_output(&output));
                        }
                    }
                    Err(error) => drops.push(DataplaneOutputDrop::from_output(
                        &output,
                        dataplane_output_error_for_transport(&error),
                    )),
                }
            }
            DataplaneDirectFspTransportOutput::Segments(segments) => {
                let mut send_error = None;
                let lane = segments.output.lane();
                for index in 0..segments.len() {
                    let payload = segments.contiguous_payload(index);
                    match send_non_udp_transport_payload(transport, remote_addr, lane, &payload).await
                    {
                        Ok(bytes) => segments.output.record_service_carrier(
                            transport.transport_type().name, bytes,
                        ),
                        Err(error) => {
                            send_error = Some(dataplane_output_error_for_transport(&error));
                            break;
                        }
                    }
                }
                if let Some(reason) = send_error {
                    drops.push(DataplaneOutputDrop::from_output(
                        &segments.output,
                        reason,
                    ));
                } else {
                    *sent += 1;
                    segments.output.record_originated_submission();
                    if let Some(sent_receipts) = sent_receipts.as_deref_mut() {
                        sent_receipts.push(DataplaneTransportSentReceipt::from_output(
                            &segments.output,
                        ));
                    }
                }
            }
            DataplaneDirectFspTransportOutput::MtuExceeded(output) => {
                let mtu = output.path_mtu();
                drops.push(DataplaneOutputDrop::from_output(
                    &output,
                    DataplaneOutputError::MtuExceeded { mtu },
                ));
            }
        }
    }
}

async fn send_non_udp_transport_payload(
    transport: &TransportHandle,
    remote_addr: &TransportAddr,
    lane: Lane,
    payload: &[u8],
) -> Result<usize, TransportError> {
    if let Some(timeout) = non_udp_transport_send_timeout(transport.transport_type().name, lane) {
        return transport
            .send_existing_with_timeout(remote_addr, payload, timeout)
            .await;
    }
    transport.send_existing(remote_addr, payload).await
}

fn non_udp_transport_send_timeout(
    transport_type: &str,
    lane: Lane,
) -> Option<std::time::Duration> {
    (transport_type == "tcp" && lane == Lane::Priority)
        .then_some(DATAPLANE_TCP_PRIORITY_SEND_TIMEOUT)
}

async fn send_udp_transport_plan_group(
    udp: &crate::transport::udp::UdpTransport,
    group: &mut DataplaneTransportPlanGroup,
    drops: &mut Vec<DataplaneOutputDrop>,
    max_batch_packets: usize,
    sent_receipts: &mut Option<&mut Vec<DataplaneTransportSentReceipt>>,
    sent: &mut usize,
    payload_batch: &mut DataplaneTransportPayloadBatch,
) {
    let snapshot = match udp.send_snapshot() {
        Ok(snapshot) => snapshot,
        Err(error) => {
            drop_transport_plan_group(
                group,
                drops,
                dataplane_output_error_for_transport(&error),
            );
            return;
        }
    };
    let socket_addr = match udp.resolve_for_off_task(&group.remote_addr).await {
        Ok(socket_addr) => socket_addr,
        Err(error) => {
            drop_transport_plan_group(
                group,
                drops,
                dataplane_output_error_for_transport(&error),
            );
            return;
        }
    };

    let max_batch_packets = max_batch_packets.clamp(1, DATAPLANE_TRANSPORT_SEND_BATCH_PACKETS);
    let total_outputs = group.outputs.len();
    let mut packets = DataplaneUdpTransportSendBatch::new(
        &snapshot,
        socket_addr,
        payload_batch,
        total_outputs.min(max_batch_packets),
        max_batch_packets,
    );
    for output in group.outputs.drain(..) {
        packets
            .push_record(output, drops, sent_receipts, sent)
            .await;
    }
    packets.flush(drops, sent_receipts, sent).await;
}

struct DataplaneUdpTransportSendBatch<'a> {
    snapshot: &'a crate::transport::udp::UdpSendSnapshot,
    socket_addr: std::net::SocketAddr,
    packets: &'a mut DataplaneTransportPayloadBatch,
    max_batch_packets: usize,
}

impl<'a> DataplaneUdpTransportSendBatch<'a> {
    fn new(
        snapshot: &'a crate::transport::udp::UdpSendSnapshot,
        socket_addr: std::net::SocketAddr,
        packets: &'a mut DataplaneTransportPayloadBatch,
        record_capacity: usize,
        max_batch_packets: usize,
    ) -> Self {
        packets.clear();
        packets.reserve_records(record_capacity);
        Self {
            snapshot,
            socket_addr,
            packets,
            max_batch_packets,
        }
    }

    async fn push_record(
        &mut self,
        output: PacketOutput,
        drops: &mut Vec<DataplaneOutputDrop>,
        sent_receipts: &mut Option<&mut Vec<DataplaneTransportSentReceipt>>,
        sent: &mut usize,
    ) {
        match dataplane_direct_fsp_transport_output(output) {
            DataplaneDirectFspTransportOutput::Whole(output) => {
                if let Err(reason) =
                    validate_dataplane_udp_payload(self.snapshot, self.socket_addr, output.payload_len())
                {
                    drops.push(DataplaneOutputDrop::from_output(&output, reason));
                    return;
                }
                self.packets.push_whole(output);
            }
            DataplaneDirectFspTransportOutput::Segments(segments) => {
                for index in 0..segments.len() {
                    if let Err(reason) = validate_dataplane_udp_payload(
                        self.snapshot,
                        self.socket_addr,
                        segments.payload_len(index),
                    ) {
                        drops.push(DataplaneOutputDrop::from_output(&segments.output, reason));
                        return;
                    }
                }
                self.packets.push_direct_fsp_segments(segments);
            }
            DataplaneDirectFspTransportOutput::MtuExceeded(output) => {
                let mtu = output.path_mtu();
                drops.push(DataplaneOutputDrop::from_output(
                    &output,
                    DataplaneOutputError::MtuExceeded { mtu },
                ));
                return;
            }
        };

        if self.packets.len() >= self.max_batch_packets {
            self.flush(drops, sent_receipts, sent).await;
        }
    }

    async fn flush(
        &mut self,
        drops: &mut Vec<DataplaneOutputDrop>,
        sent_receipts: &mut Option<&mut Vec<DataplaneTransportSentReceipt>>,
        sent: &mut usize,
    ) {
        if self.packets.is_empty() {
            return;
        }
        let _timer = crate::perf_profile::Timer::start(
            crate::perf_profile::Stage::DataplaneTransportSendBatch,
        );
        let failed = self
            .snapshot
            .send_payload_batch_to(self.packets, self.socket_addr)
            .await;
        record_dataplane_udp_send_failed(failed);
        let sent_items = self.packets.len().saturating_sub(failed);
        self.packets
            .finish_send(sent_items, drops, sent_receipts, sent);
        self.packets.clear();
    }
}

fn validate_dataplane_udp_payload(
    snapshot: &crate::transport::udp::UdpSendSnapshot,
    socket_addr: std::net::SocketAddr,
    data_len: usize,
) -> Result<(), DataplaneOutputError> {
    snapshot
        .validate_packet(data_len, socket_addr)
        .map_err(|error| dataplane_output_error_for_transport(&error))
}

fn drop_transport_plan_group(
    group: &mut DataplaneTransportPlanGroup,
    drops: &mut Vec<DataplaneOutputDrop>,
    reason: DataplaneOutputError,
) {
    for output in group.outputs.drain(..) {
        drops.push(DataplaneOutputDrop::from_output(&output, reason));
    }
}

fn dataplane_output_error_for_transport(error: &TransportError) -> DataplaneOutputError {
    match error {
        TransportError::MtuExceeded { mtu, .. } => DataplaneOutputError::MtuExceeded { mtu: *mtu },
        error if error.is_local_route_unavailable() => DataplaneOutputError::NoRoute,
        TransportError::NotStarted | TransportError::NotSupported(_) => {
            DataplaneOutputError::Unavailable
        }
        _ => DataplaneOutputError::TransportFailed,
    }
}
