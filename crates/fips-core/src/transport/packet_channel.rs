//! Priority-aware packet channel for transport receive paths.

use super::{TransportAddr, TransportId};
use std::mem;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering::Relaxed},
};
use tokio::sync::mpsc::{
    Sender,
    error::{TryRecvError, TrySendError},
};

pub(crate) trait PacketFastIngressSink: std::fmt::Debug + Send + Sync {
    fn try_ingest_batch(&self, packets: &mut Vec<ReceivedPacket>) -> usize;
}

/// A packet received from a transport.
#[derive(Clone, Debug)]
pub struct ReceivedPacket {
    /// Which transport received this packet.
    pub transport_id: TransportId,
    /// Remote peer address.
    pub remote_addr: TransportAddr,
    /// Packet data.
    pub data: PacketBuffer,
    /// Receipt timestamp (Unix milliseconds).
    pub timestamp_ms: u64,
    /// Monotonic timestamp for optional pipeline queue-wait profiling.
    #[doc(hidden)]
    pub trace_enqueued_at: Option<crate::perf_profile::TraceStamp>,
    /// Monotonic timestamp captured when `PacketRx` takes ownership of a
    /// channel item. Distinguishes mpsc/channel residence from rx-loop-owned
    /// batch-tail residence in perf traces.
    #[doc(hidden)]
    pub trace_rx_loop_owned_at: Option<crate::perf_profile::TraceStamp>,
}

impl ReceivedPacket {
    /// Create a received packet with explicit timestamp.
    pub fn with_timestamp(
        transport_id: TransportId,
        remote_addr: TransportAddr,
        data: PacketBuffer,
        timestamp_ms: u64,
    ) -> Self {
        Self::with_trace_timestamp(
            transport_id,
            remote_addr,
            data,
            timestamp_ms,
            crate::perf_profile::stamp(),
        )
    }

    /// Create a received packet with explicit wall-clock and queue timestamps.
    ///
    /// UDP receive paths can drain several datagrams per kernel batch. Those
    /// datagrams arrived close together, so sharing one wall-clock sample and
    /// one queue trace stamp across the batch avoids per-packet clock reads
    /// while preserving arrival order and queue residence visibility.
    pub(crate) fn with_trace_timestamp(
        transport_id: TransportId,
        remote_addr: TransportAddr,
        data: PacketBuffer,
        timestamp_ms: u64,
        trace_enqueued_at: Option<crate::perf_profile::TraceStamp>,
    ) -> Self {
        Self {
            transport_id,
            remote_addr,
            data,
            timestamp_ms,
            trace_enqueued_at,
            trace_rx_loop_owned_at: None,
        }
    }

    pub(crate) fn is_transport_priority(&self) -> bool {
        is_transport_priority_packet(self.data.as_slice())
    }
}

/// Byte storage for a received transport packet.
///
/// Receive/decrypt/drop paths carry this owner so pressure drops and endpoint
/// delivery can recycle kernel receive buffers without an extra packet copy.
#[derive(Debug, Default)]
pub struct PacketBuffer {
    data: Vec<u8>,
    start: usize,
    pool: Option<PacketBufferPool>,
}

impl PacketBuffer {
    fn pooled(data: Vec<u8>, pool: PacketBufferPool) -> Self {
        Self {
            data,
            start: 0,
            pool: Some(pool),
        }
    }

    fn pooled_with_start(data: Vec<u8>, start: usize, pool: PacketBufferPool) -> Self {
        debug_assert!(start <= data.len());
        Self {
            start: start.min(data.len()),
            data,
            pool: Some(pool),
        }
    }

    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            start: 0,
            pool: None,
        }
    }

    pub(crate) fn with_start(data: Vec<u8>, start: usize) -> Self {
        debug_assert!(start <= data.len());
        Self {
            start: start.min(data.len()),
            data,
            pool: None,
        }
    }

    #[inline]
    pub(crate) fn from_headroom_slices(headroom: usize, parts: &[&[u8]], tailroom: usize) -> Self {
        let body_len = parts
            .iter()
            .fold(0usize, |total, part| total.saturating_add(part.len()));
        let mut data =
            Vec::with_capacity(headroom.saturating_add(body_len).saturating_add(tailroom));
        if headroom > 0 {
            data.resize(headroom, 0);
        }
        for part in parts {
            if !part.is_empty() {
                data.extend_from_slice(part);
            }
        }
        Self {
            data,
            start: headroom,
            pool: None,
        }
    }

    pub(crate) fn headroom(&self) -> usize {
        self.start
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data[self.start..]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data[self.start..]
    }

    pub fn len(&self) -> usize {
        self.data.len().saturating_sub(self.start)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn into_vec(mut self) -> Vec<u8> {
        self.pool = None;
        if self.start > 0 {
            self.data.drain(..self.start);
            self.start = 0;
        }
        mem::take(&mut self.data)
    }

    pub(crate) fn trim_front(&mut self, len: usize) -> bool {
        if len > self.len() {
            return false;
        }
        self.start += len;
        true
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        if len < self.len() {
            self.data.truncate(self.start + len);
        }
    }

    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
    }

    /// Fill up to `max_len` payload bytes directly into uninitialized tail
    /// capacity without zeroing the buffer first.
    ///
    /// # Safety
    /// The closure `f` must initialize the first `n` bytes of the provided
    /// `MaybeUninit<u8>` slice when returning `Ok(n)`.
    #[allow(unsafe_code)]
    pub unsafe fn write_payload_uninit<E>(
        &mut self,
        max_len: usize,
        f: impl FnOnce(&mut [std::mem::MaybeUninit<u8>]) -> Result<usize, E>,
    ) -> Result<usize, E> {
        let old_len = self.data.len();
        if self.data.capacity().saturating_sub(old_len) < max_len {
            self.data.reserve(max_len);
        }
        let spare = &mut self.data.spare_capacity_mut()[..max_len];
        let written = f(spare)?;
        let written = written.min(max_len);
        unsafe {
            self.data.set_len(old_len + written);
        }
        Ok(written)
    }

    pub(crate) fn try_prepend_slices(&mut self, parts: &[&[u8]], reserve_tail: usize) -> bool {
        let prefix_len = parts
            .iter()
            .fold(0usize, |total, part| total.saturating_add(part.len()));
        if prefix_len == 0 {
            return self.data.capacity().saturating_sub(self.data.len()) >= reserve_tail;
        }

        let len = self.data.len();
        if self.start >= prefix_len && self.data.capacity().saturating_sub(len) >= reserve_tail {
            let new_start = self.start - prefix_len;
            let mut offset = new_start;
            for part in parts {
                self.data[offset..offset + part.len()].copy_from_slice(part);
                offset += part.len();
            }
            self.start = new_start;
            return true;
        }

        if self.data.capacity().saturating_sub(len) < prefix_len.saturating_add(reserve_tail) {
            return false;
        }

        // Move the packet body right inside the existing allocation, then fill
        // the newly opened header space. This is the Vec equivalent of the
        // fixed headroom WireGuard-go keeps in its message buffers.
        unsafe {
            let ptr = self.data.as_mut_ptr();
            std::ptr::copy(
                ptr.add(self.start),
                ptr.add(self.start + prefix_len),
                self.len(),
            );
            let mut offset = self.start;
            for part in parts {
                std::ptr::copy_nonoverlapping(part.as_ptr(), ptr.add(offset), part.len());
                offset += part.len();
            }
            self.data.set_len(len + prefix_len);
        }
        true
    }

    pub(crate) fn empty_with_same_pool(&self, capacity: usize) -> Self {
        let Some(pool) = self.pool.as_ref() else {
            return Self::new(Vec::with_capacity(capacity));
        };
        let mut data = pool.take(capacity);
        data.clear();
        Self {
            data,
            start: 0,
            pool: Some(pool.clone()),
        }
    }

    pub(crate) fn replace_visible_prefix(&mut self, remove_len: usize, prefix: &[u8]) -> bool {
        if remove_len > self.len() {
            return false;
        }

        let prefix_len = prefix.len();
        let tail_len = self.len() - remove_len;
        if prefix_len >= remove_len {
            let grow = prefix_len - remove_len;
            if grow > 0 && self.start >= grow {
                let new_start = self.start - grow;
                self.data[new_start..new_start + prefix_len].copy_from_slice(prefix);
                self.start = new_start;
                return true;
            }

            let len = self.data.len();
            if grow > 0 {
                self.data.reserve(grow);
                unsafe {
                    let ptr = self.data.as_mut_ptr();
                    std::ptr::copy(
                        ptr.add(self.start + remove_len),
                        ptr.add(self.start + prefix_len),
                        tail_len,
                    );
                    self.data.set_len(len + grow);
                }
            }
            self.data[self.start..self.start + prefix_len].copy_from_slice(prefix);
            return true;
        }

        let shrink = remove_len - prefix_len;
        if tail_len > 0 {
            self.data.copy_within(
                self.start + remove_len..self.start + remove_len + tail_len,
                self.start + prefix_len,
            );
        }
        self.data.truncate(self.data.len() - shrink);
        self.data[self.start..self.start + prefix_len].copy_from_slice(prefix);
        true
    }

    pub(crate) fn recycle_batch(packets: &mut [Self]) {
        let Some(pool) = packets.first().and_then(|packet| packet.pool.clone()) else {
            return;
        };
        if packets.iter().all(|packet| {
            packet
                .pool
                .as_ref()
                .is_some_and(|packet_pool| pool.shares_storage(packet_pool))
        }) {
            for packet in packets.iter_mut() {
                packet.pool = None;
            }
            pool.put_batch(packets);
        }
    }

    pub(crate) fn recycle_iter<'a>(packets: impl IntoIterator<Item = &'a mut Self>) {
        let mut iter = packets.into_iter().peekable();
        let Some(first_pool) = iter
            .peek()
            .and_then(|packet| packet.pool.clone())
        else {
            return;
        };
        first_pool.put_iter(iter);
    }
}

impl Clone for PacketBuffer {
    fn clone(&self) -> Self {
        Self {
            data: self.as_slice().to_vec(),
            start: 0,
            pool: None,
        }
    }
}

impl AsRef<[u8]> for PacketBuffer {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl std::ops::Deref for PacketBuffer {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl std::ops::DerefMut for PacketBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl Drop for PacketBuffer {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.take() {
            pool.put(mem::take(&mut self.data));
        }
    }
}

impl PartialEq for PacketBuffer {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for PacketBuffer {}

/// FMP packet shape that is visible before dataplane authenticates established data.
///
/// Bulk app data is opaque phase-0 data here, so the transport channel only
/// promotes control-shaped frames that can be identified from public wire
/// length: handshakes, link heartbeats, link MMP reports, and discovery.
const FMP_VERSION: u8 = crate::node::wire::FMP_VERSION;
const FMP_PHASE_ESTABLISHED: u8 = crate::node::wire::PHASE_ESTABLISHED;
const FMP_PHASE_MSG1: u8 = crate::node::wire::PHASE_MSG1;
const FMP_PHASE_MSG2: u8 = crate::node::wire::PHASE_MSG2;
const FMP_COMMON_PREFIX_SIZE: usize = crate::node::wire::COMMON_PREFIX_SIZE;
const FMP_MSG1_WIRE_SIZE: usize = crate::node::wire::MSG1_WIRE_SIZE;
const FMP_MSG2_WIRE_SIZE: usize = crate::node::wire::MSG2_WIRE_SIZE;
#[cfg(test)]
const FMP_ESTABLISHED_HEADER_SIZE: usize = crate::node::wire::ESTABLISHED_HEADER_SIZE;
#[cfg(test)]
const AEAD_TAG_SIZE: usize = crate::noise::TAG_SIZE;
#[cfg(test)]
const FMP_HEARTBEAT_PLAINTEXT_SIZE: usize = 4 + 1;
#[cfg(test)]
const FMP_MMP_SENDER_REPORT_PLAINTEXT_SIZE: usize = crate::mmp::SENDER_REPORT_WIRE_SIZE;
#[cfg(test)]
const FMP_MMP_RECEIVER_REPORT_PLAINTEXT_SIZE: usize = crate::mmp::RECEIVER_REPORT_WIRE_SIZE;

fn is_transport_priority_packet(data: &[u8]) -> bool {
    if data.len() < FMP_COMMON_PREFIX_SIZE {
        return false;
    }

    let version = data[0] >> 4;
    let phase = data[0] & 0x0F;
    if version != FMP_VERSION {
        return false;
    }

    match phase {
        FMP_PHASE_MSG1 => data.len() == FMP_MSG1_WIRE_SIZE,
        FMP_PHASE_MSG2 => data.len() == FMP_MSG2_WIRE_SIZE,
        FMP_PHASE_ESTABLISHED => is_fmp_established_priority_packet(data),
        _ => false,
    }
}

fn is_fmp_established_priority_packet(data: &[u8]) -> bool {
    crate::dataplane::FmpWireHeader::parse_encrypted(data)
        .ok()
        .and_then(|header| header.visible_priority_class())
        .is_some()
}

/// Number of receive-batch Vec containers retained for reuse.
const PACKET_BATCH_POOL_LIMIT: usize = 256;
/// Avoid pinning unusually large test/control batches in the hot-path pool.
const PACKET_BATCH_MAX_RETAINED_CAPACITY: usize = 256;
/// Number of packet byte buffers retained after pressure drops.
const PACKET_BUFFER_POOL_LIMIT: usize = 4096;
/// Avoid pinning oversized receive buffers in the hot-path pool.
const PACKET_BUFFER_MAX_RETAINED_CAPACITY: usize = 16 * 1024;
/// Retain whole-TSO/fragmentation buffers without letting them displace small buffers.
const PACKET_BUFFER_MAX_RETAINED_JUMBO_CAPACITY: usize = 72 * 1024;
const PACKET_BUFFER_JUMBO_POOL_LIMIT: usize = 64;

/// Packet count at which the transport receive channel is visibly backlogged.
///
/// This tracks packets still owned by the priority/bulk mpsc channels. Once a
/// batched item is dequeued into `PacketRx`'s pending iterator, it no longer
/// contributes to this counter; those packets are already inside the rx-loop
/// owner's drain budget rather than waiting behind the transport channel.
const TRANSPORT_CHANNEL_BACKLOG_HIGH_WATER: usize = 16_384;

/// Reserved capacity for untrusted control-shaped packets, independent of bulk.
/// Even the largest accepted priority shape has at most 65,566 wire bytes, so
/// this bounds queued wire payload to about 4 MiB. Allocator and receive-buffer
/// capacity overhead are additional; this is not an exact heap-size bound.
const TRANSPORT_PRIORITY_PACKET_CAPACITY: usize = 64;

/// Channel sender for received packets.
///
/// Both lanes have packet-count bounds, including batch tails held by PacketRx.
/// Priority retains its own reserve when bulk is full. Nonblocking overload
/// drops packets without reporting that the transport has closed.
#[derive(Clone, Debug)]
pub struct PacketTx {
    priority: Sender<ReservedPacketQueueItem>,
    bulk: Sender<ReservedPacketQueueItem>,
    fast_ingress: Option<Arc<dyn PacketFastIngressSink>>,
    batch_pool: PacketBatchPool,
    buffer_pool: PacketBufferPool,
    /// Packet-count ready hint for priority lane probes. Bulk batch tails check
    /// this instead of touching an empty priority mpsc once per data packet.
    priority_queued_packets: Arc<AtomicUsize>,
    // Reservations cover channel-owned packets and pending receive-batch tails.
    priority_reserved_packets: Arc<AtomicUsize>,
    priority_space: Arc<tokio::sync::Notify>,
    priority_stream_turn: Arc<tokio::sync::Mutex<()>>,
    queued_packets: Arc<AtomicUsize>,
    bulk_reserved_packets: Arc<AtomicUsize>,
    bulk_packet_capacity: usize,
    track_backlog: bool,
}

/// Channel receiver for received packets.
pub struct PacketRx {
    priority: tokio::sync::mpsc::Receiver<ReservedPacketQueueItem>,
    bulk: tokio::sync::mpsc::Receiver<ReservedPacketQueueItem>,
    priority_queued_packets: Arc<AtomicUsize>,
    #[cfg(test)]
    queued_packets: Arc<AtomicUsize>,
    pending_priority: Option<PendingPackets>,
    pending_bulk: Option<PendingPackets>,
    priority_closed: bool,
    bulk_closed: bool,
}

#[derive(Clone, Debug)]
struct PacketBatchPool {
    inner: Arc<Mutex<Vec<Vec<ReceivedPacket>>>>,
}

#[derive(Clone, Debug)]
pub(crate) struct PacketBufferPool {
    inner: Arc<Mutex<Vec<Vec<u8>>>>,
    available: Arc<AtomicUsize>,
    jumbo_inner: Arc<Mutex<Vec<Vec<u8>>>>,
    jumbo_available: Arc<AtomicUsize>,
}

#[derive(Debug)]
pub(crate) struct PacketBatch {
    packets: Vec<ReceivedPacket>,
    pool: Option<PacketBatchPool>,
}

#[derive(Debug)]
struct ReservedPacketQueueItem {
    item: PacketQueueItem,
    credits: PacketCredits,
}

/// Travels with the queued item and its pending tail. Dropping an item inside
/// the channel (including concurrent receiver teardown) returns its credits.
#[derive(Debug)]
struct PacketCredits {
    reserved: Arc<AtomicUsize>,
    priority_space: Option<Arc<tokio::sync::Notify>>,
    priority_queued: Option<Arc<AtomicUsize>>,
    queued: Option<Arc<AtomicUsize>>,
    remaining: usize,
    channel_owned: bool,
}

#[derive(Debug)]
enum PacketQueueItem {
    One(ReceivedPacket),
    Batch(PacketBatch),
}

#[derive(Clone, Copy)]
enum PacketLane {
    Priority,
    Bulk,
}

#[derive(Clone, Copy)]
enum PacketQueueTx {
    Priority,
    Bulk,
}

enum PacketSendFailure {
    Closed(PacketQueueItem),
    Dropped(usize),
}

struct PendingPackets {
    batch: PacketBatch,
    credits: Option<PacketCredits>,
    rx_loop_owned_at: Option<crate::perf_profile::TraceStamp>,
}

#[derive(Debug, PartialEq, Eq)]
struct PacketQueueDequeueCounts {
    total: usize,
    priority: usize,
    bulk: usize,
}

impl PacketQueueTx {
    fn sender(self, owner: &PacketTx) -> &Sender<ReservedPacketQueueItem> {
        match self {
            Self::Priority => &owner.priority,
            Self::Bulk => &owner.bulk,
        }
    }

    fn reserved(self, owner: &PacketTx) -> &Arc<AtomicUsize> {
        match self {
            Self::Priority => &owner.priority_reserved_packets,
            Self::Bulk => &owner.bulk_reserved_packets,
        }
    }

    fn capacity(self, owner: &PacketTx) -> usize {
        match self {
            Self::Priority => {
                // A stream reader holds its turn while waiting for space.
                // Keep one credit for it so native datagrams cannot refill
                // every released slot before the notified reader runs.
                TRANSPORT_PRIORITY_PACKET_CAPACITY
                    - usize::from(owner.priority_stream_turn.try_lock().is_err())
            }
            Self::Bulk => owner.bulk_packet_capacity,
        }
    }

    fn record_drop(self, count: usize) {
        let event = match self {
            Self::Priority => crate::perf_profile::Event::TransportPriorityDropped,
            Self::Bulk => crate::perf_profile::Event::TransportBulkDropped,
        };
        crate::perf_profile::record_event_count(event, count as u64);
    }

    fn try_send(
        self,
        owner: &PacketTx,
        item: ReservedPacketQueueItem,
    ) -> Result<(), PacketSendFailure> {
        let packet_count = item.item.packet_count();
        match self.sender(owner).try_send(item) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_item)) => Err(PacketSendFailure::Dropped(packet_count)),
            Err(TrySendError::Closed(item)) => Err(PacketSendFailure::Closed(item.item)),
        }
    }
}

impl PacketCredits {
    fn new(tx: PacketQueueTx, owner: &PacketTx, count: usize) -> Self {
        let priority_queued = matches!(tx, PacketQueueTx::Priority)
            .then(|| Arc::clone(&owner.priority_queued_packets));
        if let Some(counter) = &priority_queued {
            counter.fetch_add(count, Relaxed);
        }
        let queued = owner
            .track_backlog
            .then(|| Arc::clone(&owner.queued_packets));
        if let Some(counter) = &queued {
            let previous = counter.fetch_add(count, Relaxed);
            if previous < TRANSPORT_CHANNEL_BACKLOG_HIGH_WATER
                && previous.saturating_add(count) >= TRANSPORT_CHANNEL_BACKLOG_HIGH_WATER
            {
                crate::perf_profile::record_event(
                    crate::perf_profile::Event::TransportChannelBacklogHigh,
                );
            }
        }
        Self {
            reserved: Arc::clone(tx.reserved(owner)),
            priority_space: matches!(tx, PacketQueueTx::Priority)
                .then(|| Arc::clone(&owner.priority_space)),
            priority_queued,
            queued,
            remaining: count,
            channel_owned: true,
        }
    }

    fn leave_channel(&mut self) {
        if !self.channel_owned {
            return;
        }
        self.channel_owned = false;
        for counter in [&self.priority_queued, &self.queued].into_iter().flatten() {
            release_reserved_packets(counter, self.remaining);
        }
    }

    fn consume(&mut self) {
        debug_assert!(!self.channel_owned && self.remaining > 0);
        self.remaining -= 1;
        release_reserved_packets(&self.reserved, 1);
        if let Some(space) = &self.priority_space {
            space.notify_one();
        }
    }
}

impl Drop for PacketCredits {
    fn drop(&mut self) {
        self.leave_channel();
        release_reserved_packets(&self.reserved, self.remaining);
        if let Some(space) = &self.priority_space {
            for _ in 0..self.remaining {
                space.notify_one();
            }
        }
    }
}

impl PacketQueueItem {
    fn packet_count(&self) -> usize {
        match self {
            PacketQueueItem::One(_) => 1,
            PacketQueueItem::Batch(packets) => packets.packets.len(),
        }
    }

    fn dequeue_counts(&self, lane: PacketLane) -> PacketQueueDequeueCounts {
        let total = self.packet_count();
        match lane {
            PacketLane::Priority => PacketQueueDequeueCounts {
                total,
                priority: total,
                bulk: 0,
            },
            PacketLane::Bulk => PacketQueueDequeueCounts {
                total,
                priority: 0,
                bulk: total,
            },
        }
    }

    fn queued_at(&self) -> Option<crate::perf_profile::TraceStamp> {
        match self {
            PacketQueueItem::One(packet) => packet.trace_enqueued_at,
            PacketQueueItem::Batch(packets) => packets
                .packets
                .first()
                .and_then(|packet| packet.trace_enqueued_at),
        }
    }

    fn record_dequeue_wait(&self, lane: PacketLane) {
        let queued_at = self.queued_at();
        if queued_at.is_none() {
            return;
        }
        let counts = self.dequeue_counts(lane);
        crate::perf_profile::record_since_split_count(
            crate::perf_profile::Stage::TransportChannelWait,
            crate::perf_profile::Stage::TransportPriorityChannelWait,
            crate::perf_profile::Stage::TransportBulkChannelWait,
            queued_at,
            counts.total as u64,
            counts.priority as u64,
            counts.bulk as u64,
        );
    }
}

impl PacketBatchPool {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn take(&self, capacity: usize) -> PacketBatch {
        let packets = {
            let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
            guard.pop()
        };
        if let Some(mut packets) = packets {
            crate::perf_profile::record_event(crate::perf_profile::Event::PacketBatchPoolReuse);
            packets.clear();
            if packets.capacity() >= capacity {
                return PacketBatch::pooled(packets, self.clone());
            }
            packets.reserve(capacity.saturating_sub(packets.capacity()));
            return PacketBatch::pooled(packets, self.clone());
        }
        crate::perf_profile::record_event(crate::perf_profile::Event::PacketBatchPoolFresh);
        PacketBatch::pooled(Vec::with_capacity(capacity), self.clone())
    }

    fn put(&self, mut packets: Vec<ReceivedPacket>) {
        packets.clear();
        if packets.capacity() > PACKET_BATCH_MAX_RETAINED_CAPACITY {
            crate::perf_profile::record_event(crate::perf_profile::Event::PacketBatchPoolDiscard);
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if guard.len() < PACKET_BATCH_POOL_LIMIT {
            guard.push(packets);
            crate::perf_profile::record_event(crate::perf_profile::Event::PacketBatchPoolReturn);
        } else {
            crate::perf_profile::record_event(crate::perf_profile::Event::PacketBatchPoolDiscard);
        }
    }
}

impl PacketBufferPool {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Vec::new())),
            available: Arc::new(AtomicUsize::new(0)),
            jumbo_inner: Arc::new(Mutex::new(Vec::new())),
            jumbo_available: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub(crate) fn take(&self, capacity: usize) -> Vec<u8> {
        let (inner, available) = if capacity > PACKET_BUFFER_MAX_RETAINED_CAPACITY {
            (&self.jumbo_inner, &self.jumbo_available)
        } else {
            (&self.inner, &self.available)
        };
        if available.load(Relaxed) > 0 {
            let buffer = {
                let mut guard = inner.lock().unwrap_or_else(|error| error.into_inner());
                guard.pop()
            };
            if let Some(mut buffer) = buffer {
                available.fetch_sub(1, Relaxed);
                crate::perf_profile::record_event(
                    crate::perf_profile::Event::PacketBufferPoolReuse,
                );
                prepare_recv_buffer(&mut buffer, capacity);
                return buffer;
            }
        }

        crate::perf_profile::record_event(crate::perf_profile::Event::PacketBufferPoolFresh);
        fresh_recv_buffer(capacity)
    }

    pub(crate) fn take_with_headroom(
        &self,
        headroom: usize,
        payload_capacity: usize,
        tailroom: usize,
    ) -> PacketBuffer {
        let total_cap = headroom
            .saturating_add(payload_capacity)
            .saturating_add(tailroom);
        let mut data = self.take(total_cap);
        if headroom > 0 {
            data.resize(headroom, 0);
        }
        PacketBuffer::pooled_with_start(data, headroom, self.clone())
    }

    fn put_iter<'a>(&self, packets: impl Iterator<Item = &'a mut PacketBuffer>) {
        let mut returned = 0usize;
        let mut discarded = 0usize;
        let mut jumbo = Vec::new();
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let available_slots = PACKET_BUFFER_POOL_LIMIT.saturating_sub(guard.len());
        for packet in packets {
            let belongs = packet
                .pool
                .as_ref()
                .is_some_and(|packet_pool| self.shares_storage(packet_pool));
            if !belongs {
                continue;
            }
            packet.pool = None;
            packet.start = 0;
            let mut buffer = mem::take(&mut packet.data);
            buffer.clear();
            if buffer.capacity() > PACKET_BUFFER_MAX_RETAINED_CAPACITY {
                if buffer.capacity() <= PACKET_BUFFER_MAX_RETAINED_JUMBO_CAPACITY {
                    jumbo.push(buffer);
                } else {
                    discarded += 1;
                }
                continue;
            }
            if returned < available_slots {
                guard.push(buffer);
                returned += 1;
            } else {
                discarded += 1;
            }
        }
        if returned > 0 {
            self.available.fetch_add(returned, Relaxed);
        }
        drop(guard);
        let mut jumbo_returned = 0usize;
        if !jumbo.is_empty() {
            let mut jguard = self
                .jumbo_inner
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let slots = PACKET_BUFFER_JUMBO_POOL_LIMIT.saturating_sub(jguard.len());
            for buffer in jumbo {
                if jumbo_returned < slots {
                    jguard.push(buffer);
                    jumbo_returned += 1;
                } else {
                    discarded += 1;
                }
            }
            if jumbo_returned > 0 {
                self.jumbo_available.fetch_add(jumbo_returned, Relaxed);
            }
        }
        let returned = returned + jumbo_returned;
        if returned > 0 {
            crate::perf_profile::record_event_count(
                crate::perf_profile::Event::PacketBufferPoolReturn,
                returned as u64,
            );
        }
        if discarded > 0 {
            crate::perf_profile::record_event_count(
                crate::perf_profile::Event::PacketBufferPoolDiscard,
                discarded as u64,
            );
        }
    }

    fn put(&self, mut buffer: Vec<u8>) {
        buffer.clear();
        let capacity = buffer.capacity();
        if capacity > PACKET_BUFFER_MAX_RETAINED_JUMBO_CAPACITY {
            crate::perf_profile::record_event(crate::perf_profile::Event::PacketBufferPoolDiscard);
            return;
        }
        let (inner, available, limit) = if capacity > PACKET_BUFFER_MAX_RETAINED_CAPACITY {
            (
                &self.jumbo_inner,
                &self.jumbo_available,
                PACKET_BUFFER_JUMBO_POOL_LIMIT,
            )
        } else {
            (
                &self.inner,
                &self.available,
                PACKET_BUFFER_POOL_LIMIT,
            )
        };

        let mut guard = inner.lock().unwrap_or_else(|error| error.into_inner());
        if guard.len() < limit {
            guard.push(buffer);
            available.fetch_add(1, Relaxed);
            crate::perf_profile::record_event(crate::perf_profile::Event::PacketBufferPoolReturn);
        } else {
            crate::perf_profile::record_event(crate::perf_profile::Event::PacketBufferPoolDiscard);
        }
    }

    fn shares_storage(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    fn put_batch(&self, packets: &mut [PacketBuffer]) {
        let mut returned = 0usize;
        let mut discarded = 0usize;
        let mut jumbo = Vec::new();
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let available_slots = PACKET_BUFFER_POOL_LIMIT.saturating_sub(guard.len());
        for packet in packets {
            packet.start = 0;
            let mut buffer = mem::take(&mut packet.data);
            buffer.clear();
            if buffer.capacity() > PACKET_BUFFER_MAX_RETAINED_CAPACITY {
                if buffer.capacity() <= PACKET_BUFFER_MAX_RETAINED_JUMBO_CAPACITY {
                    jumbo.push(buffer);
                } else {
                    discarded += 1;
                }
                continue;
            }
            if returned < available_slots {
                guard.push(buffer);
                returned += 1;
            } else {
                discarded += 1;
            }
        }
        if returned > 0 {
            self.available.fetch_add(returned, Relaxed);
        }
        drop(guard);
        let mut jumbo_returned = 0usize;
        if !jumbo.is_empty() {
            let mut jguard = self
                .jumbo_inner
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let slots = PACKET_BUFFER_JUMBO_POOL_LIMIT.saturating_sub(jguard.len());
            for buffer in jumbo {
                if jumbo_returned < slots {
                    jguard.push(buffer);
                    jumbo_returned += 1;
                } else {
                    discarded += 1;
                }
            }
            if jumbo_returned > 0 {
                self.jumbo_available.fetch_add(jumbo_returned, Relaxed);
            }
        }
        let returned = returned + jumbo_returned;
        if returned > 0 {
            crate::perf_profile::record_event_count(
                crate::perf_profile::Event::PacketBufferPoolReturn,
                returned as u64,
            );
        }
        if discarded > 0 {
            crate::perf_profile::record_event_count(
                crate::perf_profile::Event::PacketBufferPoolDiscard,
                discarded as u64,
            );
        }
    }
}

fn fresh_recv_buffer(size: usize) -> Vec<u8> {
    Vec::with_capacity(size)
}

fn prepare_recv_buffer(buffer: &mut Vec<u8>, size: usize) {
    buffer.clear();
    // reserve's argument is additional to length, not existing capacity.
    if buffer.capacity() < size {
        buffer.reserve(size);
    }
}

impl PacketBatch {
    fn pooled(packets: Vec<ReceivedPacket>, pool: PacketBatchPool) -> Self {
        Self {
            packets,
            pool: Some(pool),
        }
    }

    pub(crate) fn push(&mut self, packet: ReceivedPacket) {
        self.packets.push(packet);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "android"
    ))]
    pub(crate) fn as_slice(&self) -> &[ReceivedPacket] {
        &self.packets
    }
}

impl Drop for PacketBatch {
    fn drop(&mut self) {
        let Some(pool) = self.pool.take() else {
            return;
        };
        pool.put(mem::take(&mut self.packets));
    }
}

impl PendingPackets {
    fn new(
        mut batch: PacketBatch,
        rx_loop_owned_at: Option<crate::perf_profile::TraceStamp>,
        credits: Option<PacketCredits>,
    ) -> Self {
        batch.packets.reverse();
        Self {
            batch,
            credits,
            rx_loop_owned_at,
        }
    }

    fn next(&mut self) -> Option<ReceivedPacket> {
        let mut packet = self.batch.packets.pop()?;
        if let Some(credits) = &mut self.credits {
            credits.consume();
        }
        if let Some(rx_loop_owned_at) = self.rx_loop_owned_at {
            packet.trace_rx_loop_owned_at = Some(rx_loop_owned_at);
        }
        Some(packet)
    }
}

include!("packet_channel_io.rs");

#[cfg(test)]
mod packet_buffer_pool_tests {
    use super::*;

    #[test]
    fn small_buffers_stay_in_small_pool() {
        let pool = PacketBufferPool::new();
        pool.put(Vec::with_capacity(PACKET_BUFFER_MAX_RETAINED_CAPACITY));
        assert_eq!(pool.available.load(Relaxed), 1);
        assert_eq!(pool.jumbo_available.load(Relaxed), 0);
    }

    #[test]
    fn jumbo_buffers_use_separate_pool() {
        let pool = PacketBufferPool::new();
        pool.put(Vec::with_capacity(PACKET_BUFFER_MAX_RETAINED_CAPACITY + 1));
        assert_eq!(pool.available.load(Relaxed), 0);
        assert_eq!(pool.jumbo_available.load(Relaxed), 1);
        let buffer = pool.take(PACKET_BUFFER_MAX_RETAINED_CAPACITY + 1);
        assert!(buffer.capacity() > PACKET_BUFFER_MAX_RETAINED_CAPACITY);
        assert_eq!(pool.jumbo_available.load(Relaxed), 0);
    }

    #[test]
    fn jumbo_pool_is_bounded() {
        let pool = PacketBufferPool::new();
        for _ in 0..PACKET_BUFFER_JUMBO_POOL_LIMIT + 4 {
            pool.put(Vec::with_capacity(PACKET_BUFFER_MAX_RETAINED_CAPACITY + 1));
        }
        assert_eq!(pool.jumbo_available.load(Relaxed), PACKET_BUFFER_JUMBO_POOL_LIMIT);
    }

    #[test]
    fn oversized_buffers_are_discarded() {
        let pool = PacketBufferPool::new();
        pool.put(Vec::with_capacity(PACKET_BUFFER_MAX_RETAINED_JUMBO_CAPACITY + 1));
        assert_eq!(pool.available.load(Relaxed), 0);
        assert_eq!(pool.jumbo_available.load(Relaxed), 0);
    }

    #[test]
    fn jumbo_take_does_not_consume_small_buffer() {
        let pool = PacketBufferPool::new();
        pool.put(Vec::with_capacity(PACKET_BUFFER_MAX_RETAINED_CAPACITY));
        let buffer = pool.take(PACKET_BUFFER_MAX_RETAINED_CAPACITY + 1);
        assert!(buffer.capacity() > PACKET_BUFFER_MAX_RETAINED_CAPACITY);
        assert_eq!(pool.available.load(Relaxed), 1);
    }
}
