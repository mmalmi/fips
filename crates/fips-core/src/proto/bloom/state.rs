//! FIPS-specific Bloom filter announcement state management.

use std::collections::{BTreeSet, HashMap, HashSet, hash_map::Entry};

use super::BloomFilter;
use super::filter::bytes_eq_wordwise;
use crate::NodeAddr;

/// Pre-aggregated Bloom union across tree peers without borrowing or cloning
/// the peer map. Shared bits survive the exclusion of any single peer,
/// including overlap with our local identities.
pub(crate) struct OutgoingBloomAggregate {
    combined: Vec<u8>,
    shared: Vec<u8>,
    hash_count: u8,
    is_leaf_only: bool,
}

impl OutgoingBloomAggregate {
    fn compatible<'a>(&self, excluded: Option<&'a BloomFilter>) -> Option<&'a [u8]> {
        if self.is_leaf_only {
            return None;
        }
        excluded
            .filter(|filter| {
                filter.num_bytes() == self.combined.len() && filter.hash_count() == self.hash_count
            })
            .map(BloomFilter::as_bytes)
    }

    pub(crate) fn for_peer_excluding(&self, excluded: Option<&BloomFilter>) -> BloomFilter {
        let mut bytes = self.combined.clone();
        if let Some(excluded) = self.compatible(excluded) {
            let mut dst_chunks = bytes.chunks_exact_mut(8);
            let mut shared_chunks = self.shared.chunks_exact(8);
            let mut excl_chunks = excluded.chunks_exact(8);
            for ((dst, shared), excl) in dst_chunks
                .by_ref()
                .zip(shared_chunks.by_ref())
                .zip(excl_chunks.by_ref())
            {
                let d = u64::from_ne_bytes(dst.try_into().unwrap());
                let s = u64::from_ne_bytes(shared.try_into().unwrap());
                let e = u64::from_ne_bytes(excl.try_into().unwrap());
                dst.copy_from_slice(&(d & (!e | s)).to_ne_bytes());
            }
            for ((byte, shared), excl) in dst_chunks
                .into_remainder()
                .iter_mut()
                .zip(shared_chunks.remainder())
                .zip(excl_chunks.remainder())
            {
                *byte &= !*excl | *shared;
            }
        }
        BloomFilter::from_bytes(bytes, self.hash_count).expect("valid base filter parameters")
    }

    pub(crate) fn matches_excluding(
        &self,
        excluded: Option<&BloomFilter>,
        last: &BloomFilter,
    ) -> bool {
        if last.num_bytes() != self.combined.len() || last.hash_count() != self.hash_count {
            return false;
        }
        match self.compatible(excluded) {
            Some(excluded) => {
                let mut last_chunks = last.as_bytes().chunks_exact(8);
                let mut all_chunks = self.combined.chunks_exact(8);
                let mut shared_chunks = self.shared.chunks_exact(8);
                let mut excl_chunks = excluded.chunks_exact(8);
                for (((l, a), s), e) in last_chunks
                    .by_ref()
                    .zip(all_chunks.by_ref())
                    .zip(shared_chunks.by_ref())
                    .zip(excl_chunks.by_ref())
                {
                    let lw = u64::from_ne_bytes(l.try_into().unwrap());
                    let aw = u64::from_ne_bytes(a.try_into().unwrap());
                    let sw = u64::from_ne_bytes(s.try_into().unwrap());
                    let ew = u64::from_ne_bytes(e.try_into().unwrap());
                    if lw != (aw & (!ew | sw)) {
                        return false;
                    }
                }
                last_chunks
                    .remainder()
                    .iter()
                    .zip(all_chunks.remainder())
                    .zip(shared_chunks.remainder())
                    .zip(excl_chunks.remainder())
                    .all(|(((l, a), s), e)| *l == (*a & (!*e | *s)))
            }
            None => bytes_eq_wordwise(last.as_bytes(), &self.combined),
        }
    }
}

/// One immutable input view for a recipient fanout. Shared bits survive the
/// exclusion of any one peer, including overlap with our local identities.
pub(crate) struct OutgoingBloomFilters<'a> {
    peers: Option<&'a HashMap<NodeAddr, BloomFilter>>,
    aggregate: OutgoingBloomAggregate,
}

impl OutgoingBloomFilters<'_> {
    fn excluded(&self, peer: &NodeAddr) -> Option<&BloomFilter> {
        self.peers?.get(peer)
    }

    pub(crate) fn for_peer(&self, peer: &NodeAddr) -> BloomFilter {
        self.aggregate.for_peer_excluding(self.excluded(peer))
    }

    fn matches(&self, peer: &NodeAddr, last: &BloomFilter) -> bool {
        self.aggregate.matches_excluding(self.excluded(peer), last)
    }
}

/// State for managing Bloom filter announcements.
///
/// Tracks local filter state and what needs to be sent to peers.
#[derive(Clone, Debug)]
pub struct BloomState {
    /// This node's NodeAddr (always included in outgoing filters).
    own_node_addr: NodeAddr,
    /// Leaf-only nodes we speak for (included in our filter).
    leaf_dependents: HashSet<NodeAddr>,
    /// Whether this node operates in leaf-only mode.
    is_leaf_only: bool,
    /// Rate limiting: minimum interval between outgoing updates (milliseconds).
    update_debounce_ms: u64,
    /// Timestamp of last update sent (per peer, in milliseconds).
    last_update_sent: HashMap<NodeAddr, u64>,
    /// Pending peers and their fast-dispatch retry floors. Periodic maintenance
    /// still uses only the successful-send debounce.
    pending_updates: HashMap<NodeAddr, u64>,
    /// One effective deadline per pending peer, ordered for incremental updates.
    pending_update_deadlines: BTreeSet<(u64, NodeAddr)>,
    /// Cached earliest pending deadline; idle RX turns never scan peer state.
    pending_update_deadline_ms: Option<u64>,
    /// Current sequence number for outgoing filters.
    sequence: u64,
    /// Last outgoing filter sent to each peer (for change detection).
    last_sent_filters: HashMap<NodeAddr, BloomFilter>,
}

impl BloomState {
    /// Create new Bloom state for a node.
    pub fn new(own_node_addr: NodeAddr) -> Self {
        Self {
            own_node_addr,
            leaf_dependents: HashSet::new(),
            is_leaf_only: false,
            update_debounce_ms: 500,
            last_update_sent: HashMap::new(),
            pending_updates: HashMap::new(),
            pending_update_deadlines: BTreeSet::new(),
            pending_update_deadline_ms: None,
            sequence: 0,
            last_sent_filters: HashMap::new(),
        }
    }

    /// Create state for a leaf-only node.
    pub fn leaf_only(own_node_addr: NodeAddr) -> Self {
        let mut state = Self::new(own_node_addr);
        state.is_leaf_only = true;
        state
    }

    pub(crate) fn set_leaf_only(&mut self, leaf_only: bool) {
        self.is_leaf_only = leaf_only;
    }

    /// Get the node's own ID.
    pub fn own_node_addr(&self) -> &NodeAddr {
        &self.own_node_addr
    }

    /// Check if this is a leaf-only node.
    pub fn is_leaf_only(&self) -> bool {
        self.is_leaf_only
    }

    /// Get the current sequence number.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Increment and return the next sequence number.
    pub fn next_sequence(&mut self) -> u64 {
        self.sequence += 1;
        self.sequence
    }

    /// Get the update debounce interval in milliseconds.
    pub fn update_debounce_ms(&self) -> u64 {
        self.update_debounce_ms
    }

    /// Set the update debounce interval.
    pub fn set_update_debounce_ms(&mut self, ms: u64) {
        self.update_debounce_ms = ms;
        self.refresh_pending_deadline();
    }

    /// Add a leaf dependent that we'll include in our filter.
    pub fn add_leaf_dependent(&mut self, node_addr: NodeAddr) {
        self.leaf_dependents.insert(node_addr);
    }

    /// Remove a leaf dependent.
    pub fn remove_leaf_dependent(&mut self, node_addr: &NodeAddr) -> bool {
        self.leaf_dependents.remove(node_addr)
    }

    /// Get the set of leaf dependents.
    pub fn leaf_dependents(&self) -> &HashSet<NodeAddr> {
        &self.leaf_dependents
    }

    /// Number of leaf dependents.
    pub fn leaf_dependent_count(&self) -> usize {
        self.leaf_dependents.len()
    }

    /// Mark that a peer needs an update.
    pub fn mark_update_needed(&mut self, peer_id: NodeAddr) {
        match self.pending_updates.entry(peer_id) {
            Entry::Occupied(_) => return,
            Entry::Vacant(entry) => entry.insert(0),
        };
        self.update_pending_deadline(peer_id, None);
    }

    /// Mark all peers as needing updates.
    pub fn mark_all_updates_needed(&mut self, peer_ids: impl IntoIterator<Item = NodeAddr>) {
        for peer in peer_ids {
            self.mark_update_needed(peer);
        }
    }

    /// Check if a peer needs an update.
    pub fn needs_update(&self, peer_id: &NodeAddr) -> bool {
        self.pending_updates.contains_key(peer_id)
    }

    /// Check if we should send an update to a peer (respecting debounce).
    pub fn should_send_update(&self, peer_id: &NodeAddr, current_time_ms: u64) -> bool {
        if !self.needs_update(peer_id) {
            return false;
        }

        match self.last_update_sent.get(peer_id) {
            Some(&last_time) => {
                current_time_ms >= last_time.saturating_add(self.update_debounce_ms)
            }
            None => true,
        }
    }

    pub(crate) fn pending_update_deadline_ms(&self) -> Option<u64> {
        self.pending_update_deadline_ms
    }

    pub(crate) fn pending_peer_deadline_ms(&self, peer: &NodeAddr) -> Option<u64> {
        let retry = *self.pending_updates.get(peer)?;
        let debounce = self
            .last_update_sent
            .get(peer)
            .map_or(0, |last| last.saturating_add(self.update_debounce_ms));
        Some(retry.max(debounce))
    }

    pub(crate) fn pending_peers_due(&self, now_ms: u64) -> Vec<NodeAddr> {
        self.pending_updates
            .keys()
            .filter(|peer| {
                self.pending_peer_deadline_ms(peer)
                    .is_some_and(|due| due <= now_ms)
            })
            .copied()
            .collect()
    }

    pub(crate) fn defer_update_retry(&mut self, peer: &NodeAddr, retry_at_ms: u64) {
        let previous = self.pending_peer_deadline_ms(peer);
        if let Some(floor) = self.pending_updates.get_mut(peer) {
            if *floor >= retry_at_ms {
                return;
            }
            *floor = (*floor).max(retry_at_ms);
            self.update_pending_deadline(*peer, previous);
        }
    }

    pub(crate) fn defer_pending_retries(&mut self, retry_at_ms: u64) {
        for floor in self.pending_updates.values_mut() {
            *floor = (*floor).max(retry_at_ms);
        }
        self.refresh_pending_deadline();
    }

    fn refresh_pending_deadline(&mut self) {
        self.pending_update_deadlines = self
            .pending_updates
            .keys()
            .filter_map(|peer| self.pending_peer_deadline_ms(peer).map(|due| (due, *peer)))
            .collect();
        self.pending_update_deadline_ms =
            self.pending_update_deadlines.first().map(|(due, _)| *due);
    }

    fn update_pending_deadline(&mut self, peer: NodeAddr, previous: Option<u64>) {
        if let Some(due) = previous {
            self.pending_update_deadlines.remove(&(due, peer));
        }
        if let Some(due) = self.pending_peer_deadline_ms(&peer) {
            self.pending_update_deadlines.insert((due, peer));
        }
        self.pending_update_deadline_ms =
            self.pending_update_deadlines.first().map(|(due, _)| *due);
    }

    /// Whether a previously sent filter needs periodic loss repair. Content
    /// changes and initial announcements remain independently pending/debounced.
    pub(crate) fn refresh_due(&self, peer_id: &NodeAddr, now_ms: u64, interval_ms: u64) -> bool {
        interval_ms > 0
            && self
                .last_update_sent
                .get(peer_id)
                .is_some_and(|last| now_ms.saturating_sub(*last) >= interval_ms)
    }

    /// Record that we sent an update to a peer.
    pub fn record_update_sent(&mut self, peer_id: NodeAddr, current_time_ms: u64) {
        let previous = self.pending_peer_deadline_ms(&peer_id);
        self.last_update_sent.insert(peer_id, current_time_ms);
        self.pending_updates.remove(&peer_id);
        self.update_pending_deadline(peer_id, previous);
    }

    /// Clear all pending updates.
    pub fn clear_pending_updates(&mut self) {
        self.pending_updates.clear();
        self.pending_update_deadlines.clear();
        self.pending_update_deadline_ms = None;
    }

    /// Record the outgoing filter that was sent to a peer.
    pub fn record_sent_filter(&mut self, peer_id: NodeAddr, filter: BloomFilter) {
        self.last_sent_filters.insert(peer_id, filter);
    }

    /// Remove stored filter state for a peer that was removed.
    pub fn remove_peer_state(&mut self, peer_id: &NodeAddr) {
        let previous = self.pending_peer_deadline_ms(peer_id);
        self.leaf_dependents.remove(peer_id);
        self.last_sent_filters.remove(peer_id);
        self.last_update_sent.remove(peer_id);
        self.pending_updates.remove(peer_id);
        self.update_pending_deadline(*peer_id, previous);
    }

    /// Mark only peers whose outgoing filter has actually changed.
    ///
    /// Compare each outgoing filter against what was last sent. Aggregate the
    /// current inputs once; bits contributed more than once survive any single
    /// peer's exclusion. This avoids remerging every tree filter (and rehashing
    /// local identities) for every recipient, without caching mutable inputs.
    pub fn mark_changed_peers(
        &mut self,
        exclude_from: &NodeAddr,
        peer_addrs: &[NodeAddr],
        peer_filters: &HashMap<NodeAddr, BloomFilter>,
    ) {
        let filters = self.prepare_outgoing_filters(peer_filters);

        for peer_addr in peer_addrs {
            if peer_addr == exclude_from {
                continue;
            }
            let changed = self
                .last_sent_filters
                .get(peer_addr)
                .is_none_or(|last| !filters.matches(peer_addr, last));
            if changed {
                self.mark_update_needed(*peer_addr);
            }
        }
    }

    /// Zero-clone variant of [`Self::mark_changed_peers`] that reads inbound
    /// peer filters directly from the node's peer table without allocating an
    /// intermediate `HashMap<NodeAddr, BloomFilter>`.
    pub(crate) fn mark_changed_peers_with<'a, I, F>(
        &mut self,
        exclude_from: &NodeAddr,
        peer_addrs: impl IntoIterator<Item = NodeAddr>,
        tree_filters: I,
        mut excluded_for_peer: F,
    ) where
        I: IntoIterator<Item = &'a BloomFilter>,
        F: FnMut(&NodeAddr) -> Option<&'a BloomFilter>,
    {
        let aggregate = self.prepare_outgoing_aggregate(tree_filters);
        for peer_addr in peer_addrs {
            if peer_addr == *exclude_from {
                continue;
            }
            let excluded = excluded_for_peer(&peer_addr);
            let changed = self
                .last_sent_filters
                .get(&peer_addr)
                .is_none_or(|last| !aggregate.matches_excluding(excluded, last));
            if changed {
                self.mark_update_needed(peer_addr);
            }
        }
    }

    pub(crate) fn prepare_outgoing_aggregate<'a>(
        &self,
        peer_filters: impl IntoIterator<Item = &'a BloomFilter>,
    ) -> OutgoingBloomAggregate {
        let base = self.base_filter();
        let mut combined = base.as_bytes().to_vec();
        let mut shared = vec![0; combined.len()];
        if !self.is_leaf_only {
            for filter in peer_filters.into_iter().filter(|filter| {
                filter.num_bits() == base.num_bits() && filter.hash_count() == base.hash_count()
            }) {
                let mut all_chunks = combined.chunks_exact_mut(8);
                let mut shared_chunks = shared.chunks_exact_mut(8);
                let mut in_chunks = filter.as_bytes().chunks_exact(8);
                for ((all, sh), inc) in all_chunks
                    .by_ref()
                    .zip(shared_chunks.by_ref())
                    .zip(in_chunks.by_ref())
                {
                    let aw = u64::from_ne_bytes(all.try_into().unwrap());
                    let sw = u64::from_ne_bytes(sh.try_into().unwrap());
                    let iw = u64::from_ne_bytes(inc.try_into().unwrap());
                    sh.copy_from_slice(&(sw | (aw & iw)).to_ne_bytes());
                    all.copy_from_slice(&(aw | iw).to_ne_bytes());
                }
                for ((all, sh), inc) in all_chunks
                    .into_remainder()
                    .iter_mut()
                    .zip(shared_chunks.into_remainder())
                    .zip(in_chunks.remainder())
                {
                    *sh |= *all & inc;
                    *all |= inc;
                }
            }
        }
        OutgoingBloomAggregate {
            combined,
            shared,
            hash_count: base.hash_count(),
            is_leaf_only: self.is_leaf_only,
        }
    }

    pub(crate) fn prepare_outgoing_filters<'a>(
        &self,
        peer_filters: &'a HashMap<NodeAddr, BloomFilter>,
    ) -> OutgoingBloomFilters<'a> {
        let aggregate = self.prepare_outgoing_aggregate(peer_filters.values());
        OutgoingBloomFilters {
            peers: (!self.is_leaf_only).then_some(peer_filters),
            aggregate,
        }
    }

    /// Compute the outgoing filter for a specific peer.
    ///
    /// The filter includes:
    /// - This node's own ID
    /// - All leaf dependents
    /// - Entries from other peers' inbound filters (excluding the destination peer)
    ///
    /// The `peer_filters` map contains inbound filters from each peer.
    /// The filter for `exclude_peer` is excluded to prevent routing loops.
    pub fn compute_outgoing_filter(
        &self,
        exclude_peer: &NodeAddr,
        peer_filters: &HashMap<NodeAddr, BloomFilter>,
    ) -> BloomFilter {
        if self.is_leaf_only {
            return self.base_filter();
        }
        let mut filter = BloomFilter::new();

        // Always include ourselves
        filter.insert(&self.own_node_addr);

        // Include leaf dependents
        for dep in &self.leaf_dependents {
            filter.insert(dep);
        }

        // Merge filters from other peers
        for (peer_id, peer_filter) in peer_filters {
            if peer_id != exclude_peer {
                // Ignore merge errors (size mismatches) - just skip that filter
                let _ = filter.merge(peer_filter);
            }
        }

        filter
    }

    /// Create a base filter containing just this node and its dependents.
    pub fn base_filter(&self) -> BloomFilter {
        let mut filter = BloomFilter::new();
        filter.insert(&self.own_node_addr);
        if !self.is_leaf_only {
            for dep in &self.leaf_dependents {
                filter.insert(dep);
            }
        }
        filter
    }
}
