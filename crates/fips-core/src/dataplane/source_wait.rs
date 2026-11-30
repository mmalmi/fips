// Only original, unsealed source records may wait here. A tracked entry keeps
// charging both the existing admission capacity and these narrower wait bounds,
// including after its packet wakes into the ordinary owner queue.
const SOURCE_ADMISSION_MAX_BYTES: usize = 1024 * 1024;
const SOURCE_ADMISSION_PEER_BYTES: usize = 512 * 1024;
const SOURCE_ADMISSION_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(2);
const SOURCE_ADMISSION_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(50);

#[derive(Debug)]
struct SourceAdmissionCharge {
    owner: OwnerId,
    next_hop: NodeAddr,
    lane: Lane,
    bytes: usize,
    expires: tokio::time::Instant,
}

#[derive(Debug)]
struct WaitingSourceAdmission {
    queued: QueuedOutboundPacket,
    due: tokio::time::Instant,
}

#[derive(Debug, Default)]
struct SourceAdmissionWait {
    limits: LaneLens,
    counts: LaneLens,
    packets: VecDeque<WaitingSourceAdmission>,
    tracked: HashMap<u64, SourceAdmissionCharge>,
    bytes: usize,
    peers: HashMap<NodeAddr, (LaneLens, usize)>,
    next_due: Option<tokio::time::Instant>,
}

impl SourceAdmissionWait {
    fn new(config: AdmissionConfig) -> Self {
        // Reserve at least half of every lane for progressing traffic. FSP
        // control can also wait, so a bulk-only limit could starve Priority.
        Self {
            limits: LaneLens::from_tuple((
                config.priority_capacity / 2,
                config.bulk_capacity / 2,
                config.background_capacity / 2,
            )),
            ..Self::default()
        }
    }

    fn retain(&mut self, queued: QueuedOutboundPacket) -> Option<QueuedOutboundPacket> {
        let now = tokio::time::Instant::now();
        let enqueued_at = queued
            .packet
            .originated_preparation
            .as_ref()
            .map_or(now, OriginatedSessionPreparation::enqueued_at);
        let expires = enqueued_at + SOURCE_ADMISSION_MAX_AGE;
        let Some(next_hop) = queued.packet.fsp_next_hop() else {
            return Some(queued);
        };
        let lane = queued.packet.lane();
        if now >= expires {
            tracing::debug!(target: "fips_core::dataplane::source_wait",
                reason = "expired", packets = 1, "Source admission wait dropped");
            return Some(queued);
        }
        if self
            .tracked
            .get(&queued.ingress_seq)
            .is_some_and(|charge| charge.next_hop != next_hop || charge.lane != lane)
        {
            self.release(queued.ingress_seq);
        }
        if !self.tracked.contains_key(&queued.ingress_seq) {
            let bytes = queued.packet.payload.len();
            let (peer_counts, peer_bytes) = self.peers.get(&next_hop).copied().unwrap_or_default();
            let lane_limit = self.limits.lane(lane);
            let peer_lane_limit = (lane_limit / 2).max(1);
            if self.counts.lane(lane) >= lane_limit
                || bytes > SOURCE_ADMISSION_MAX_BYTES.saturating_sub(self.bytes)
                || peer_counts.lane(lane) >= peer_lane_limit
                || bytes > SOURCE_ADMISSION_PEER_BYTES.saturating_sub(peer_bytes)
            {
                tracing::debug!(target: "fips_core::dataplane::source_wait",
                    reason = "capacity", packets = 1,
                    held_packets = self.tracked.len(), held_bytes = self.bytes,
                    lane = ?lane, lane_packets = self.counts.lane(lane), lane_limit,
                    peer_lane_packets = peer_counts.lane(lane), peer_lane_limit,
                    peer_bytes, "Source admission wait dropped");
                return Some(queued);
            }
            self.bytes += bytes;
            self.counts.increment(lane);
            let peer = self.peers.entry(next_hop).or_default();
            peer.0.increment(lane);
            peer.1 += bytes;
            self.tracked.insert(
                queued.ingress_seq,
                SourceAdmissionCharge {
                    owner: queued.packet.owner,
                    next_hop,
                    lane,
                    bytes,
                    expires,
                },
            );
        }
        let due = (now + SOURCE_ADMISSION_RETRY_DELAY).min(expires);
        self.next_due = Some(self.next_due.map_or(due, |previous| previous.min(due)));
        self.packets
            .push_back(WaitingSourceAdmission { queued, due });
        None
    }

    fn release(&mut self, sequence: u64) {
        let Some(charge) = self.tracked.remove(&sequence) else {
            return;
        };
        let mut removed = LaneLens::default();
        removed.increment(charge.lane);
        self.counts.saturating_sub_assign(removed);
        self.bytes -= charge.bytes;
        if self.tracked.is_empty() {
            self.next_due = None;
        }
        let peer = self
            .peers
            .get_mut(&charge.next_hop)
            .expect("source wait peer charge");
        peer.0.saturating_sub_assign(removed);
        peer.1 -= charge.bytes;
        if peer.0 == LaneLens::default() {
            self.peers.remove(&charge.next_hop);
        }
    }

    fn parked_lens(&self) -> LaneLens {
        let mut lens = LaneLens::default();
        for waiting in &self.packets {
            lens.increment(waiting.queued.packet.lane());
        }
        lens
    }

    fn delay(&self) -> Option<std::time::Duration> {
        self.next_due
            .map(|due| due.saturating_duration_since(tokio::time::Instant::now()))
    }
}

impl Dataplane {
    fn cancel_source_admissions(&mut self, owner: Option<OwnerId>) {
        self.remove_source_admissions("invalidated", |charge| {
            owner.is_none_or(|owner| owner == charge.owner)
        });
    }

    fn remove_source_admissions(
        &mut self,
        reason: &'static str,
        remove: impl Fn(&SourceAdmissionCharge) -> bool,
    ) {
        // Timer and replacement cleanup also visit woken packets that are still
        // queued behind in-flight crypto. Such packets must not outlive the hold.
        let removals: std::collections::HashSet<_> = self
            .source_wait
            .tracked
            .iter()
            .filter_map(|(seq, charge)| remove(charge).then_some(*seq))
            .collect();
        if removals.is_empty() {
            return;
        }
        tracing::debug!(target: "fips_core::dataplane::source_wait",
            reason, packets = removals.len(), "Source admission wait dropped");
        let mut removed = LaneLens::default();
        self.source_wait.packets.retain(|waiting| {
            if !removals.contains(&waiting.queued.ingress_seq) {
                return true;
            }
            removed.increment(waiting.queued.packet.lane());
            self.drops.push(PacketDrop::from_queued_outbound(
                &waiting.queued,
                PacketDropReason::SourcePolicy,
            ));
            false
        });
        for shard in &mut self.shards {
            let queues = &mut shard.outbound_admission.queues;
            let mut shard_removed = LaneLens::default();
            let mut shard_removed_ranked = 0usize;
            queues.owners.retain(|_, lanes| {
                for lane in [Lane::Priority, Lane::Bulk, Lane::Background] {
                    lanes.lane_mut(lane).retain(|queued| {
                        if !removals.contains(&queued.ingress_seq) {
                            return true;
                        }
                        removed.increment(lane);
                        shard_removed.increment(lane);
                        if queued.bid() > 0 {
                            shard_removed_ranked += 1;
                        }
                        self.drops.push(PacketDrop::from_queued_outbound(
                            queued,
                            PacketDropReason::SourcePolicy,
                        ));
                        false
                    });
                }
                !lanes.is_empty()
            });
            queues.priority_len -= shard_removed.priority;
            queues.bulk_len -= shard_removed.bulk;
            queues.background_len -= shard_removed.background;
            queues.ranked_len = queues.ranked_len.saturating_sub(shard_removed_ranked);
        }
        self.outbound_admission_lens.saturating_sub_assign(removed);
        for seq in removals {
            self.source_wait.release(seq);
        }
    }

    fn service_source_admissions(&mut self) {
        if self
            .source_wait
            .delay()
            .is_none_or(|delay| !delay.is_zero())
        {
            return;
        }
        let now = tokio::time::Instant::now();
        self.remove_source_admissions("expired", |charge| charge.expires <= now);
        let count = self.source_wait.packets.len();
        for _ in 0..count {
            let waiting = self
                .source_wait
                .packets
                .pop_front()
                .expect("source wait count");
            if waiting.due > now {
                self.source_wait.packets.push_back(waiting);
                continue;
            }
            let owner = waiting.queued.packet.owner;
            let shard = self.owner_shard_index(owner);
            self.shards[shard]
                .outbound_admission
                .queues
                .push(waiting.queued, false);
            self.shards[shard].outbound_admission.wake_owner(owner);
            self.mark_admission_ready_shard(shard);
        }
        self.source_wait.next_due = self
            .source_wait
            .packets
            .iter()
            .map(|packet| packet.due)
            .chain(
                self.source_wait
                    .tracked
                    .values()
                    .map(|charge| charge.expires),
            )
            .min();
    }
}

impl DataplaneLiveNode {
    pub(crate) fn source_admission_work_delay(&self) -> Option<std::time::Duration> {
        self.driver.mover.source_wait.delay()
    }

    pub(crate) fn service_source_admissions(&mut self) {
        self.driver.mover.service_source_admissions();
    }

    pub(crate) fn cancel_source_admissions(&mut self) {
        self.driver.mover.cancel_source_admissions(None);
    }
}
