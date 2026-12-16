//! Spanning Tree Announce send/receive logic.
//!
//! Handles building, sending, and receiving TreeAnnounce messages,
//! including periodic root refresh and rate-limited propagation.

use std::collections::HashMap;

use crate::NodeAddr;
use crate::protocol::TreeAnnounce;

use super::{Node, NodeError};
use tracing::{debug, info, trace, warn};

#[cfg(test)]
mod deadlines;

impl Node {
    /// Strict clients retain ancestry for local routing decisions, but expose
    /// only the endpoint named by a coordinate on the wire. Apply this to
    /// lookup, handshake, retry/rekey and established-session coordinate hints.
    pub(in crate::node) fn wire_coordinates(
        &self,
        coordinates: crate::tree::TreeCoordinate,
    ) -> crate::tree::TreeCoordinate {
        if self.config.node.strict_client_only {
            crate::tree::TreeCoordinate::root(*coordinates.node_addrs().next().unwrap())
        } else {
            coordinates
        }
    }

    pub(in crate::node) fn invalidate_tree_coordinates(&mut self) {
        debug!(target: "fips_core::route_recovery",
            node = %self.node_addr(), root = %self.tree_state.root(),
            coords = ?self.tree_state.my_coords(), "Invalidating tree coordinates");
        self.coord_cache.clear();
        self.reset_discovery_backoff();
        self.refresh_tree_application_routes();
    }

    pub(in crate::node) fn refresh_tree_application_routes(&mut self) {
        if self.config.node.routing.mode != crate::config::RoutingMode::Tree {
            return;
        }
        // Refresh the bounded established owner set, not one lookup per idle
        // session. Missing application maps defer demand to normal discovery;
        // ingress, control transport and the chosen carrier remain installed.
        for dest in self.dataplane.fsp_owner_destinations() {
            if self.dataplane.fsp_owner_next_hop(&dest) != Some(dest) {
                self.refresh_dataplane_fsp_owner_routes_retaining_current(&dest);
            }
        }
        // Retain the demand before any topology announcement can suspend.
        // The shared completion path sends one bounded step after controls.
        let root = *self.tree_state.root();
        self.pending_root_traffic = (self.pending_session_traffic.has_traffic_for(&root)
            && self.dataplane_has_fsp_owner(&root)
            && self.dataplane_application_route_ready(&root))
        .then_some(root);
        if self.pending_root_traffic.is_some() {
            self.dataplane.readiness_notify().notify_one();
        }
    }

    pub(in crate::node) fn pending_tree_announce_deadline_ms(&self) -> Option<u64> {
        self.pending_tree_announce_deadline_ms
            .map(|due| due.max(self.tree_announce_retry_at_ms))
    }

    fn note_pending_tree_announce(&mut self, due: Option<u64>) {
        if let Some(due) = due {
            self.pending_tree_announce_deadline_ms = Some(
                self.pending_tree_announce_deadline_ms
                    .map_or(due, |old| old.min(due)),
            );
        }
    }

    pub(in crate::node) fn mark_tree_announce_pending(&mut self, addr: &NodeAddr) {
        let now_ms = Self::now_ms();
        let due = self.peers.get_mut(addr).and_then(|peer| {
            peer.mark_tree_announce_pending();
            peer.pending_tree_announce_due_ms(now_ms)
        });
        self.note_pending_tree_announce(due);
    }

    pub(in crate::node) fn mark_all_tree_announces_pending(&mut self) {
        let now_ms = Self::now_ms();
        let mut due = None;
        for peer in self.peers.values_mut() {
            peer.mark_tree_announce_pending();
            if let Some(next) = peer.pending_tree_announce_due_ms(now_ms) {
                due = Some(due.map_or(next, |old: u64| old.min(next)));
            }
        }
        self.note_pending_tree_announce(due);
    }

    pub(in crate::node) fn defer_tree_announce_retry(&mut self) {
        self.tree_announce_retry_at_ms = Self::now_ms().saturating_add(
            self.config
                .node
                .tick_interval_secs
                .saturating_mul(1000)
                .max(1),
        );
    }

    /// Build a TreeAnnounce from our current tree state.
    pub(super) fn build_tree_announce(&self) -> Result<TreeAnnounce, NodeError> {
        let decl = self.tree_state.my_declaration().clone();
        let ancestry = self.tree_state.my_coords().clone();

        if !decl.is_signed() {
            return Err(NodeError::SendFailed {
                node_addr: *self.identity.node_addr(),
                reason: "declaration not signed".into(),
            });
        }

        Ok(TreeAnnounce::new(decl, ancestry))
    }

    /// A legacy adjacency cannot withdraw a formerly advertised tree role or
    /// advertise a client dependent. Preserve router behavior until every live
    /// neighbor supports the explicit role; never strand older-only networks.
    pub(in crate::node) fn refresh_client_role(&mut self) {
        let client = self.config.node.strict_client_only
            || (self.config.node.leaf_only
                && self
                    .peers
                    .values()
                    .filter(|peer| peer.can_send())
                    .all(|peer| peer.client_only_supported));
        if client == self.is_leaf_only {
            return;
        }
        self.is_leaf_only = client;
        self.tree_state.set_leaf_only(client);
        self.bloom_state.set_leaf_only(client);
        self.tree_state.advance_role_declaration();
        if client {
            // A router's declaration can precede its capability response.
            // Reuse that authenticated ancestry now: a later duplicate will
            // correctly be rejected as stale, so waiting for one would leave
            // the newly active client at its obsolete self root.
            let peer_costs = self.dataplane_fmp_peer_costs();
            if let Some(parent) = self.tree_state.evaluate_parent(&peer_costs) {
                let sequence = self.tree_state.my_declaration().sequence();
                self.tree_state
                    .set_parent(parent, sequence, crate::time::now_secs());
                self.tree_state.recompute_coords();
                self.stats_mut().tree.parent_switches += 1;
            }
        }
        if let Err(error) = self.tree_state.sign_declaration(&self.identity) {
            warn!(%error, "Failed to sign declaration after client role change");
        }
        self.invalidate_tree_coordinates();
        self.mark_all_tree_announces_pending();
        self.bloom_state
            .mark_all_updates_needed(self.peers.keys().copied());
        info!(
            client_only = client,
            "Updated negotiated client routing role"
        );
    }

    /// Send a TreeAnnounce to a specific peer, respecting rate limits.
    ///
    /// Rate-limited or failed announces remain pending. Failed sends retry
    /// on the existing maintenance cadence without advancing the send time.
    pub(super) async fn send_tree_announce_to_peer(
        &mut self,
        peer_addr: &NodeAddr,
    ) -> Result<(), NodeError> {
        self.refresh_client_role();
        let now_ms = Self::now_ms();

        // Check rate limit
        let peer = match self.peers.get_mut(peer_addr) {
            Some(p) => p,
            None => return Err(NodeError::PeerNotFound(*peer_addr)),
        };

        if !peer.can_send_tree_announce(now_ms) {
            self.mark_tree_announce_pending(peer_addr);
            self.stats_mut().tree.rate_limited += 1;
            debug!(
                peer = %self.peer_display_name(peer_addr),
                "TreeAnnounce rate-limited, marking pending"
            );
            return Ok(());
        }

        if self.config.is_leaf_only()
            && !peer.client_only_supported
            && (!peer.client_support_sent || self.config.node.strict_client_only)
        {
            let upstream_announced = self.tree_state.peer_coords(peer_addr).is_some();
            // Give a capable neighbor the first announcement interval to
            // reply before advertising a temporary router/root role. Older
            // peers ignore this capability and get the ordinary declaration
            // at the existing rate-limit deadline. No additional timer is
            // needed, and an incomplete send retains pending negotiation.
            self.mark_tree_announce_pending(peer_addr);
            self.send_client_support(peer_addr, false).await?;
            if let Some(peer) = self.peers.get_mut(peer_addr) {
                // Our first bootstrap can precede the peer's receiver. Only
                // a capability sent after its authenticated tree bootstrap
                // starts the ordinary-router fallback interval.
                peer.client_support_sent = upstream_announced;
                peer.record_tree_announce_sent(Self::now_ms());
            }
            self.mark_tree_announce_pending(peer_addr);
            return Ok(());
        }

        // Clients initiate negotiation. Routers reply only to a capable peer
        // until its client declaration confirms receipt. Ordinary router and
        // legacy adjacencies keep their existing single announcement send.
        let send_support = !self.is_leaf_only
            && !peer.client_only
            && (self.config.node.leaf_only || peer.client_only_supported);

        // Every neighbor of an active client can withdraw its old tree role.
        // Older-only and mixed-adjacency networks retain ordinary routing.
        let encoded = if self.is_leaf_only {
            let sequence = self.tree_state.my_declaration().sequence();
            if peer.namespaced_link_extensions {
                crate::protocol::LinkExtension::ClientOnly(sequence).encode()
            } else {
                let mut message = vec![crate::protocol::LinkMessageType::ClientOnly.to_byte()];
                message.extend_from_slice(&sequence.to_le_bytes());
                message
            }
        } else {
            self.build_tree_announce()?
                .encode()
                .map_err(|e| NodeError::SendFailed {
                    node_addr: *peer_addr,
                    reason: format!("encode failed: {}", e),
                })?
        };

        // Send
        if let Err(e) = self
            .send_dataplane_fmp_link_plaintext(peer_addr, &encoded, false)
            .await
        {
            self.stats_mut().tree.send_failed += 1;
            self.mark_tree_announce_pending(peer_addr);
            self.defer_tree_announce_retry();
            return Err(e);
        }

        self.stats_mut().tree.sent += 1;
        if let Some(peer) = self.peers.get_mut(peer_addr) {
            peer.record_tree_announce_sent(now_ms);
        }

        if send_support {
            // Commit the successful tree send before awaiting capability. A
            // canceled reply stays pending but cannot replay that tree early.
            self.mark_tree_announce_pending(peer_addr);
            if let Err(error) = self.send_client_support(peer_addr, false).await {
                self.stats_mut().tree.send_failed += 1;
                return Err(error);
            }
            if let Some(peer) = self.peers.get_mut(peer_addr) {
                peer.record_tree_announce_sent(now_ms);
            }
        }

        self.send_local_udp_listeners(peer_addr).await?;
        trace!(peer = %self.peer_display_name(peer_addr), "Sent TreeAnnounce");
        Ok(())
    }

    /// Retain a changed tree and its reachability updates before sending.
    /// Cancellation must leave selected and unvisited peers pending.
    pub(super) async fn send_tree_announce_to_all(&mut self) {
        let peer_addrs: Vec<NodeAddr> = self.peers.keys().copied().collect();
        self.mark_all_tree_announces_pending();
        self.bloom_state
            .mark_all_updates_needed(peer_addrs.iter().copied());

        for peer_addr in peer_addrs {
            if let Err(e) = self.send_tree_announce_to_peer(&peer_addr).await {
                debug!(
                    peer = %self.peer_display_name(&peer_addr),
                    error = %e,
                    "Failed to send TreeAnnounce"
                );
            }
        }
    }

    /// Send pending or periodic announces within the per-peer rate limit.
    ///
    /// Refresh independently of parent selection: a successful datagram send
    /// does not prove delivery, and a node with one peer still needs repair.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) async fn send_due_tree_announces(&mut self) {
        // Preserve the existing periodic repair attempt even when the fast
        // pending path is backing off after a failure.
        self.dispatch_tree_announces_bounded(true, None).await;
    }

    /// Flush deferred updates without advancing periodic refresh or re-evaluation.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(in crate::node) async fn send_pending_tree_announces(&mut self) {
        self.send_pending_tree_announces_bounded(None).await;
    }

    pub(in crate::node) async fn send_pending_tree_announces_bounded(
        &mut self,
        deadline: Option<std::time::Instant>,
    ) {
        if Self::now_ms() >= self.tree_announce_retry_at_ms {
            self.dispatch_tree_announces_bounded(false, deadline).await;
        }
    }

    async fn dispatch_tree_announces_bounded(
        &mut self,
        periodic: bool,
        deadline: Option<std::time::Instant>,
    ) {
        let now_ms = Self::now_ms();
        let refresh_ms = self
            .config
            .node
            .tree
            .announce_refresh_interval_secs
            .saturating_mul(1000);

        let ready: Vec<NodeAddr> = self
            .peers
            .iter()
            .filter(|(_, peer)| {
                let refresh_due = periodic
                    && refresh_ms > 0
                    && now_ms.saturating_sub(peer.last_tree_announce_sent_ms()) >= refresh_ms;
                (peer.has_pending_tree_announce() || refresh_due)
                    && peer.can_send_tree_announce(now_ms)
            })
            .map(|(addr, _)| *addr)
            .collect();

        for (sent_attempts, peer_addr) in ready.into_iter().enumerate() {
            if sent_attempts > 0
                && deadline.is_some_and(|limit| std::time::Instant::now() >= limit)
            {
                break;
            }
            if let Err(e) = self.send_tree_announce_to_peer(&peer_addr).await {
                self.defer_tree_announce_retry();
                debug!(
                    peer = %self.peer_display_name(&peer_addr),
                    error = %e,
                    "Failed to send due TreeAnnounce"
                );
            }
        }

        // Successful sends, peer replacement/removal, and wall-clock changes
        // can invalidate a conservative hint. Only retained pending work arms
        // another deadline; periodic repair remains on maintenance ticks.
        let now_ms = Self::now_ms();
        self.pending_tree_announce_deadline_ms = self
            .peers
            .values()
            .filter_map(|peer| peer.pending_tree_announce_due_ms(now_ms))
            .min();
    }

    /// Handle an inbound TreeAnnounce from an authenticated peer.
    ///
    /// 1. Decode the message
    /// 2. Verify the sender's declaration signature (pubkey from handshake)
    /// 3. Update the peer's tree state
    /// 4. Re-evaluate parent selection
    /// 5. If parent changed: increment seq, sign, recompute coords, announce to all
    pub(super) async fn handle_tree_announce(&mut self, from: &NodeAddr, payload: &[u8]) {
        self.stats_mut().tree.received += 1;

        let announce = match TreeAnnounce::decode(payload) {
            Ok(a) => a,
            Err(e) => {
                self.stats_mut().tree.decode_error += 1;
                debug!(from = %self.peer_display_name(from), error = %e, "Malformed TreeAnnounce");
                return;
            }
        };

        // Verify sender's declaration signature using their known pubkey
        let pubkey = match self.peers.get(from) {
            Some(peer) => peer.pubkey(),
            None => {
                self.stats_mut().tree.unknown_peer += 1;
                debug!(from = %self.peer_display_name(from), "TreeAnnounce from unknown peer");
                return;
            }
        };

        // The declaring node_addr in the announce should match the sender
        if announce.declaration.node_addr() != from {
            self.stats_mut().tree.addr_mismatch += 1;
            debug!(
                from = %self.peer_display_name(from),
                declared = %announce.declaration.node_addr(),
                "TreeAnnounce node_addr mismatch"
            );
            return;
        }

        if let Err(e) = announce.declaration.verify(&pubkey) {
            self.stats_mut().tree.sig_failed += 1;
            warn!(
                from = %self.peer_display_name(from),
                error = %e,
                "TreeAnnounce signature verification failed"
            );
            return;
        }

        if let Err(e) = announce.validate_semantics() {
            warn!(
                from = %self.peer_display_name(from),
                error = %e,
                "Rejected TreeAnnounce with invalid ancestry"
            );
            return;
        }

        let peer = self.peers.get_mut(from).expect("authenticated tree peer");
        let sequence = announce.declaration.sequence();
        if peer
            .routing_role_sequence
            .is_some_and(|last| sequence < last || (sequence == last && peer.client_only))
        {
            return;
        }
        peer.routing_role_sequence = Some(sequence);
        self.peers.set_peer_client_only(from, false);

        // A valid router declaration also permits a peer that restarted in
        // router mode to leave its former client role.
        if self.bloom_state.remove_leaf_dependent(from) {
            let peers = self.peers.keys().copied().collect::<Vec<_>>();
            self.bloom_state.mark_all_updates_needed(peers);
        }
        let was_tree_peer = self.is_tree_peer(from);

        // Update peer's tree state in ActivePeer
        if let Some(peer) = self.peers.get_mut(from) {
            peer.update_tree_position(announce.declaration.clone(), announce.ancestry.clone());
        }

        // Update in TreeState
        let updated = self
            .tree_state
            .update_peer(announce.declaration.clone(), announce.ancestry.clone());

        // A duplicate from our current parent can mean our changed child
        // declaration was lost. Repeat the current declaration within the peer
        // rate limit; replies from children do not start a same-root echo.
        // Healthy periodic duplicates must not queue a future extra reply.
        let repeat_to_parent = !updated
            && from == self.tree_state.my_declaration().parent_id()
            && announce.ancestry.root_id() == self.tree_state.root()
            && self
                .peers
                .get(from)
                .is_some_and(|peer| peer.can_send_tree_announce(Self::now_ms()));
        if (*announce.ancestry.root_id() > *self.tree_state.root() || repeat_to_parent)
            && let Err(e) = self.send_tree_announce_to_peer(from).await
        {
            debug!(
                peer = %self.peer_display_name(from),
                error = %e,
                "Failed to re-push TreeAnnounce to repair peer state"
            );
        }

        if !updated {
            self.stats_mut().tree.stale += 1;
            debug!(from = %self.peer_display_name(from), "TreeAnnounce not fresher than existing, ignored");
            return;
        }

        self.stats_mut().tree.accepted += 1;

        debug!(
            from = %self.peer_display_name(from),
            seq = announce.declaration.sequence(),
            depth = announce.ancestry.depth(),
            root = %announce.ancestry.root_id(),
            "Processed TreeAnnounce"
        );

        // TreeAnnounce and FilterAnnounce are independent datagrams. If the
        // accepted declaration changes tree membership, recompute from the new
        // state so a filter received before that transition reaches the other
        // peers. Avoid recomputing on ordinary ancestry/sequence updates.
        if was_tree_peer != self.is_tree_peer(from) {
            self.mark_changed_bloom_peers(from);
        }

        // Re-evaluate parent selection with current link costs.
        // Exclude peers without MMP RTT data — they are not yet eligible
        // as parent candidates (prevents oscillation from optimistic defaults).
        let peer_costs: HashMap<NodeAddr, f64> = self.dataplane_fmp_peer_costs();
        if let Some(new_parent) = self.tree_state.evaluate_parent(&peer_costs) {
            let new_seq = self.tree_state.my_declaration().sequence() + 1;
            let timestamp = crate::time::now_secs();

            let flap_dampened = self.tree_state.set_parent(new_parent, new_seq, timestamp);
            // recompute_coords may demote to self_root if the new path would be
            // invalid; sign AFTER recompute so the signature covers the final
            // declaration.
            self.tree_state.recompute_coords();
            if let Err(e) = self.tree_state.sign_declaration(&self.identity) {
                warn!(error = %e, "Failed to sign declaration after parent switch");
                return;
            }
            self.invalidate_tree_coordinates();

            self.stats_mut().tree.parent_switches += 1;

            info!(
                new_parent = %self.peer_display_name(&new_parent),
                new_seq = new_seq,
                new_root = %self.tree_state.root(),
                depth = self.tree_state.my_coords().depth(),
                "Parent switched, flushed coord cache, announcing to all peers"
            );
            if flap_dampened {
                self.stats_mut().tree.flap_dampened += 1;
                warn!("Flap dampening engaged: excessive parent switches detected");
            }

            self.send_tree_announce_to_all().await;
        } else if !self.tree_state.is_root() && self.tree_state.should_be_root() {
            // Self is the smallest visible NodeAddr — promote to root rather
            // than continuing to advertise a stale ancestry rooted elsewhere.
            self.tree_state.become_root();
            if let Err(e) = self.tree_state.sign_declaration(&self.identity) {
                warn!(error = %e, "Failed to sign self-root declaration");
                return;
            }
            self.invalidate_tree_coordinates();
            self.stats_mut().tree.parent_switches += 1;
            info!(
                new_root = %self.tree_state.root(),
                "Self-promoted to root: smallest visible NodeAddr"
            );
            self.send_tree_announce_to_all().await;
        } else if !self.tree_state.is_root()
            && *self.tree_state.my_declaration().parent_id() == *from
        {
            // Check for loop: if parent's ancestry now contains us, drop parent
            if let Some(parent_coords) = self.tree_state.peer_coords(from)
                && parent_coords.contains(self.identity.node_addr())
            {
                self.stats_mut().tree.loop_detected += 1;
                warn!(
                    parent = %self.peer_display_name(from),
                    "Parent ancestry contains us — loop detected, dropping parent"
                );
                let peer_costs: HashMap<NodeAddr, f64> = self.dataplane_fmp_peer_costs();
                if self.tree_state.handle_parent_lost(&peer_costs) {
                    if let Err(e) = self.tree_state.sign_declaration(&self.identity) {
                        warn!(error = %e, "Failed to sign declaration after loop detection");
                        return;
                    }
                    self.invalidate_tree_coordinates();
                    self.send_tree_announce_to_all().await;
                }
                return;
            }

            // Our parent's ancestry changed but we're keeping the same parent.
            // Recompute our own coordinates (which derive from parent's ancestry)
            // and re-announce so downstream nodes stay current.
            //
            // Compare the full address path (not just root + depth) so that a
            // mid-chain ancestor swap also triggers re-announce. A reroute that
            // replaces an interior ancestor without changing the root or the
            // path length leaves both `root` and `depth` unchanged but still
            // alters our coords; downstream peers must learn the new path or
            // they will route into a phantom intermediate that no longer
            // exists on our parent's tree.
            let old_root = *self.tree_state.root();
            let old_depth = self.tree_state.my_coords().depth();
            let old_addrs: Vec<NodeAddr> =
                self.tree_state.my_coords().node_addrs().copied().collect();

            let new_seq = self.tree_state.my_declaration().sequence() + 1;
            let timestamp = crate::time::now_secs();

            self.tree_state.set_parent(*from, new_seq, timestamp);
            self.tree_state.recompute_coords();
            if let Err(e) = self.tree_state.sign_declaration(&self.identity) {
                warn!(error = %e, "Failed to sign declaration after parent update");
                return;
            }
            let new_addrs: Vec<NodeAddr> =
                self.tree_state.my_coords().node_addrs().copied().collect();

            if old_addrs != new_addrs {
                self.invalidate_tree_coordinates();
                self.stats_mut().tree.ancestry_changed += 1;
                info!(
                    parent = %self.peer_display_name(from),
                    old_root = %old_root,
                    new_root = %self.tree_state.root(),
                    old_depth = old_depth,
                    new_depth = self.tree_state.my_coords().depth(),
                    "Parent ancestry changed, re-announcing"
                );
                self.send_tree_announce_to_all().await;
            }
        }

        // A filter can arrive before the declaration that makes this peer a
        // tree neighbor. Release its first queued lookup after our coordinates
        // are current; requests already sent retain their existing retry timing.
        if !was_tree_peer && self.is_tree_peer(from) {
            self.resume_unsent_lookup_via_peer(from).await;
        }
    }

    /// Periodic tree maintenance, called from the tick handler.
    ///
    /// Sends due rate-limited announces and checks for periodic
    /// parent re-evaluation based on current MMP link costs.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) async fn check_tree_state(&mut self) {
        self.check_tree_state_bounded(None).await;
    }

    pub(super) async fn check_tree_state_bounded(&mut self, deadline: Option<std::time::Instant>) {
        self.dispatch_tree_announces_bounded(true, deadline).await;
        self.check_periodic_parent_reeval().await;
    }

    /// Periodic parent re-evaluation based on current MMP link costs.
    ///
    /// Self-paces using `last_parent_reeval` and the configured
    /// `reeval_interval_secs`. When a better parent is found, follows
    /// the same switch flow as TreeAnnounce-triggered switches.
    async fn check_periodic_parent_reeval(&mut self) {
        let interval_secs = self.config.node.tree.reeval_interval_secs;
        if interval_secs == 0 {
            return;
        }

        // Need at least 2 peers for a meaningful comparison
        if self.peers.len() < 2 {
            return;
        }

        let now = crate::time::instant_now();
        let interval = std::time::Duration::from_secs(interval_secs);

        if let Some(last) = self.last_parent_reeval
            && now.duration_since(last) < interval
        {
            return;
        }

        self.last_parent_reeval = Some(now);

        let peer_costs: HashMap<NodeAddr, f64> = self.dataplane_fmp_peer_costs();

        if let Some(new_parent) = self.tree_state.evaluate_parent(&peer_costs) {
            let new_seq = self.tree_state.my_declaration().sequence() + 1;
            let timestamp = crate::time::now_secs();

            let flap_dampened = self.tree_state.set_parent(new_parent, new_seq, timestamp);
            self.tree_state.recompute_coords();
            if let Err(e) = self.tree_state.sign_declaration(&self.identity) {
                warn!(error = %e, "Failed to sign declaration after periodic parent re-eval");
                return;
            }
            self.invalidate_tree_coordinates();

            self.stats_mut().tree.parent_switches += 1;

            info!(
                new_parent = %self.peer_display_name(&new_parent),
                new_seq = new_seq,
                new_root = %self.tree_state.root(),
                depth = self.tree_state.my_coords().depth(),
                trigger = "periodic",
                "Parent switched via periodic cost re-evaluation"
            );
            if flap_dampened {
                self.stats_mut().tree.flap_dampened += 1;
                warn!("Flap dampening engaged: excessive parent switches detected");
            }

            self.send_tree_announce_to_all().await;
        } else if !self.tree_state.is_root() && self.tree_state.should_be_root() {
            self.tree_state.become_root();
            if let Err(e) = self.tree_state.sign_declaration(&self.identity) {
                warn!(error = %e, "Failed to sign self-root declaration in periodic reeval");
                return;
            }
            self.invalidate_tree_coordinates();
            self.stats_mut().tree.parent_switches += 1;
            info!(
                new_root = %self.tree_state.root(),
                trigger = "periodic",
                "Self-promoted to root in periodic reeval: smallest visible NodeAddr"
            );
            self.send_tree_announce_to_all().await;
        }
    }

    /// Handle tree state cleanup when a peer is removed.
    ///
    /// Called from `remove_active_peer`. If the removed peer was our parent,
    /// attempts to find an alternative or becomes root.
    ///
    /// Returns `true` if our tree state changed (caller should announce).
    pub(super) fn handle_peer_removal_tree_cleanup(&mut self, node_addr: &NodeAddr) -> bool {
        let was_parent =
            !self.tree_state.is_root() && self.tree_state.my_declaration().parent_id() == node_addr;

        self.tree_state.remove_peer(node_addr);

        if was_parent {
            self.stats_mut().tree.parent_losses += 1;
            let peer_costs: HashMap<NodeAddr, f64> = self.dataplane_fmp_peer_costs();
            let changed = self.tree_state.handle_parent_lost(&peer_costs);
            if changed {
                // Re-sign the new declaration
                if let Err(e) = self.tree_state.sign_declaration(&self.identity) {
                    warn!(error = %e, "Failed to sign declaration after parent loss");
                }
                let our_addr = *self.identity.node_addr();
                self.coord_cache.invalidate_via_node(&our_addr);
                self.coord_cache
                    .invalidate_other_roots(self.tree_state.root());
                self.refresh_tree_application_routes();
                info!(
                    new_root = %self.tree_state.root(),
                    is_root = self.tree_state.is_root(),
                    "Tree state updated after parent loss"
                );
            }
            changed
        } else {
            false
        }
    }
}
