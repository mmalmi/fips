const MAX_ROUTE_LOOKUPS_PER_PASS: usize = 16;

impl Node {
    pub(in crate::node) fn pending_lookup_deadline_ms(&self) -> Option<u64> {
        (self.pending_lookups.len() > 0)
            .then_some(self.pending_lookup_deadline_ms)
            .flatten()
    }

    fn note_pending_lookup_deadline(&mut self, target: &NodeAddr) {
        if let Some(entry) = self.pending_lookups.get(target) {
            let due = entry.deadline_ms(&self.config.node.discovery.attempt_timeouts_secs);
            self.pending_lookup_deadline_ms = Some(
                self.pending_lookup_deadline_ms
                    .map_or(due, |previous| previous.min(due)),
            );
        }
    }

    fn refresh_pending_lookup_deadline(&mut self) {
        self.pending_lookup_deadline_ms = self
            .pending_lookups
            .iter()
            .map(|(_, entry)| entry.deadline_ms(&self.config.node.discovery.attempt_timeouts_secs))
            .min();
    }

    #[cfg(test)]
    fn origin_lookup_peer_plan(
        &self,
        target: &NodeAddr,
        candidates: &[LookupPeerCandidate],
    ) -> LookupPeerPlan {
        let reply_learned_fallback_enabled = self.config.node.routing.mode
            == RoutingMode::ReplyLearned
            && self.should_use_reply_learned_lookup_fallback_for_target(target);
        plan_initiate_peers(
            self.config.node.routing.mode,
            reply_learned_fallback_enabled,
            candidates,
            MAX_REPLY_LEARNED_EXTRA_LOOKUP_PEERS,
        )
    }

    fn origin_lookup_sendable_peer_plan(
        &self,
        target: &NodeAddr,
    ) -> (Vec<LookupPeerCandidate>, LookupPeerPlan) {
        let reply_learned_fallback_enabled = self.config.node.routing.mode
            == RoutingMode::ReplyLearned
            && self.should_use_reply_learned_lookup_fallback_for_target(target);
        let candidates = self.lookup_sendable_peer_candidates(
            target,
            0,
            None,
            reply_learned_fallback_enabled,
        );
        let plan = plan_initiate_peers(
            self.config.node.routing.mode,
            reply_learned_fallback_enabled,
            &candidates,
            MAX_REPLY_LEARNED_EXTRA_LOOKUP_PEERS,
        );
        (candidates, plan)
    }

    /// Initiate a discovery lookup for a target node.
    ///
    /// Creates a LookupRequest and sends it to tree peers whose bloom
    /// filters contain the target. Returns the number of peers sent to.
    /// The originator does not record the request ID in `recent_requests`;
    /// `pending_lookups` correlates its responses instead.
    pub(in crate::node) async fn initiate_lookup(&mut self, target: &NodeAddr, ttl: u8) -> usize {
        if self.config.node.peer_admission.denies_address(target) {
            return 0;
        }
        self.stats_mut().discovery.req_initiated += 1;

        let origin = *self.node_addr();
        let origin_coords = self.wire_coordinates(self.tree_state().my_coords().clone());
        let request = LookupRequest::generate(*target, origin, origin_coords, ttl, 0);

        let (candidates, plan) = self.origin_lookup_sendable_peer_plan(target);
        let peer_addrs = plan.peers;

        let peer_count = peer_addrs.len();

        debug!(target: "fips_core::route_recovery",
            node = %self.node_addr(), target = %target, request_id = request.request_id,
            root = %self.tree_state.root(), peers = ?peer_addrs,
            "Initiating coordinate lookup");

        debug!(
            target = %self.peer_display_name(target),
            candidates = ?candidates
                .iter()
                .map(|candidate| (
                    self.peer_display_name(&candidate.addr),
                    candidate.can_send,
                    candidate.is_healthy,
                    candidate.is_tree_peer,
                    candidate.may_reach_target,
                    candidate.reply_learned_fallback_allowed,
                ))
                .collect::<Vec<_>>(),
            selected = ?peer_addrs
                .iter()
                .map(|peer| self.peer_display_name(peer))
                .collect::<Vec<_>>(),
            "Discovery lookup peer plan"
        );

        info!(
                request_id = request.request_id,
                target = %self.peer_display_name(target),
                ttl = ttl,
                peer_count = peer_count,
                total_peers = self.peers.len(),
            fallback = plan.used_fallback,
            "Discovery lookup initiated"
        );

        if peer_count == 0 {
            return 0;
        }

        self.pending_lookups.ensure_and_record_origin_request(
            *target,
            Self::now_ms(),
            request.request_id,
        );
        self.note_pending_lookup_deadline(target);
        let encoded = request.encode();

        for peer_addr in peer_addrs {
            if let Err(e) = self
                .send_dataplane_fmp_link_plaintext(&peer_addr, &encoded, false)
                .await
            {
                debug!(
                    peer = %self.peer_display_name(&peer_addr),
                    error = %e,
                    "Failed to send LookupRequest to peer"
                );
            }
        }

        peer_count
    }

    fn should_use_reply_learned_lookup_fallback_peer(
        &self,
        peer_addr: &NodeAddr,
        peer: &crate::peer::ActivePeer,
        target: &NodeAddr,
    ) -> bool {
        // A full `.fips` name is an explicit, locally authenticated target
        // selection. Let that lookup leave over any established physical
        // adjacency, including an Open-discovery adjacency that is otherwise
        // excluded from ambient fallback transit.
        if self.config.node.discovery.nostr.policy == crate::config::NostrDiscoveryPolicy::Open
            && self.is_explicit_target_identity(target)
        {
            return self.configured_discovery_fallback_transit(peer_addr) == Some(true);
        }

        // An explicitly configured transit peer remains an operator-selected
        // physical router when its direct UDP path was established through
        // authenticated NAT traversal. `bootstrap_transports` distinguishes
        // ephemeral adopted sockets from ordinary listeners, but it must not
        // override an explicit per-peer transit grant.
        if self.configured_discovery_fallback_transit(peer_addr) == Some(true) {
            return true;
        }

        self.discovery_fallback_transit.allows_lookup_fallback_peer(
            peer_addr,
            target,
            peer.transport_id(),
            |transport_id| self.bootstrap_transports.contains(&transport_id),
        )
    }

    fn should_use_reply_learned_lookup_fallback_for_origin_target(
        &self,
        from: &NodeAddr,
        origin: &NodeAddr,
        target: &NodeAddr,
    ) -> bool {
        let nostr = &self.config.node.discovery.nostr;
        match nostr.policy {
            crate::config::NostrDiscoveryPolicy::Open => {
                // An operator-selected public listener is a physical router.
                // Let its authenticated clients find one another without
                // treating ordinary Open-discovery peers as fallback transit.
                (self.configured_discovery_fallback_transit(origin).is_some()
                    && self.configured_discovery_fallback_transit(target).is_some())
                    || self.peer_is_operator_routing_adjacency(from)
            }
            crate::config::NostrDiscoveryPolicy::ConfiguredOnly if nostr.enabled => {
                self.configured_discovery_fallback_transit(origin).is_some()
                    && self.configured_discovery_fallback_transit(target).is_some()
            }
            crate::config::NostrDiscoveryPolicy::ConfiguredOnly
            | crate::config::NostrDiscoveryPolicy::Disabled => true,
        }
    }

    fn should_use_reply_learned_lookup_fallback_for_target(&self, target: &NodeAddr) -> bool {
        let nostr = &self.config.node.discovery.nostr;
        match nostr.policy {
            crate::config::NostrDiscoveryPolicy::Open => {
                self.configured_discovery_fallback_transit(target).is_some()
                    || self.is_explicit_target_identity(target)
            }
            crate::config::NostrDiscoveryPolicy::ConfiguredOnly if nostr.enabled => {
                self.configured_discovery_fallback_transit(target).is_some()
                    || self.is_explicit_target_identity(target)
            }
            crate::config::NostrDiscoveryPolicy::ConfiguredOnly
            | crate::config::NostrDiscoveryPolicy::Disabled => true,
        }
    }

    /// Initiate a discovery lookup if one is not already pending for this target.
    ///
    /// Checks: pending dedup, post-failure backoff, bloom
    /// filter pre-check. If all pass, sends the first attempt's LookupRequest.
    /// Subsequent attempts (with fresh request_ids) are scheduled by
    /// [`Self::check_pending_lookups`] when each attempt's per-attempt timeout
    /// expires, using the sequence in `node.discovery.attempt_timeouts_secs`.
    pub(in crate::node) async fn maybe_initiate_lookup(&mut self, dest: &NodeAddr) {
        self.maybe_initiate_lookup_with_purpose(dest, false, false)
            .await;
    }

    /// An explicit route query needs the bounded first-contact retry ladder even
    /// though it has no queued application packet. Startup bloom convergence is
    /// not evidence that the requested destination is offline.
    pub(in crate::node) async fn maybe_initiate_route_query_lookup(&mut self, dest: &NodeAddr) {
        self.maybe_initiate_lookup_with_purpose(dest, false, true)
            .await;
    }

    async fn maybe_initiate_lookup_with_purpose(
        &mut self,
        dest: &NodeAddr,
        path_recovery: bool,
        route_query: bool,
    ) {
        let now_ms = Self::now_ms();

        let max_pending = self.config.node.session.pending_max_destinations;
        let admission = self.pending_lookups.admission_for(dest, max_pending);
        if admission.deduplicated() {
            if path_recovery {
                self.pending_lookups.mark_path_recovery(dest);
            }
            self.stats_mut().discovery.req_deduplicated += 1;
            debug!(
                node = %self.node_addr(),
                target_node = %self.peer_display_name(dest),
                "Discovery lookup deduplicated, already pending"
            );
            return;
        }

        if admission.queue_full() {
            debug!(
                node = %self.node_addr(),
                target_node = %self.peer_display_name(dest),
                max_pending,
                "Discovery lookup suppressed, pending lookup queue full"
            );
            return;
        }
        if !admission.accepted() {
            return;
        }

        // Post-failure suppression stops offline destinations from triggering
        // a fresh network-wide discovery cycle immediately after timeout.
        // Operators can disable it by setting both backoff values to 0.
        if self.discovery_backoff.is_suppressed(dest) {
            let (_, plan) = self.origin_lookup_sendable_peer_plan(dest);
            // Downstream reachability can return without changing our parent
            // or peers. Retry once if missing reachability delayed the first
            // request beyond the initial attempt. Ordinary unanswered lookups
            // retain their backoff even if their route later disappears.
            if plan.peers.is_empty() || !self.discovery_backoff.retry_delayed_with_route(dest) {
                self.stats_mut().discovery.req_backoff_suppressed += 1;
                debug!(target: "fips_core::route_recovery",
                    node = %self.node_addr(),
                    target_node = %self.peer_display_name(dest),
                    eligible_peers = ?plan.peers,
                    failures = self.discovery_backoff.failure_count(dest),
                    "Discovery lookup suppressed by backoff"
                );
                return;
            }
            debug!(target: "fips_core::route_recovery",
                node = %self.node_addr(), target = %dest, peers = ?plan.peers,
                failures = self.discovery_backoff.failure_count(dest),
                "Retrying delayed discovery on usable reachability");
        }

        // Queued traffic needs bounded lookup retries while reachability
        // converges, including when an existing session loses its route.
        // Lookup exhaustion leaves session-owned traffic to that lifecycle.
        let queued_lookup = route_query || self.pending_session_traffic.has_traffic_for(dest);

        // Bloom filter pre-check: original routing skips if no peer's filter
        // contains the target. Reply-learned mode intentionally allows a
        // first-contact tree flood when bloom reachability is missing.
        if self.config.node.routing.mode != RoutingMode::ReplyLearned
            && !self.peers.values().any(|peer| peer.may_reach(dest))
        {
            self.stats_mut().discovery.req_bloom_miss += 1;
            if queued_lookup {
                self.pending_lookups.insert_new(*dest, now_ms);
                self.note_pending_lookup_deadline(dest);
                if path_recovery {
                    self.pending_lookups.mark_path_recovery(dest);
                }
            } else if !self.sessions.contains_key(dest) {
                // As with lookup exhaustion, an existing FSP owns recovery.
                // Missing Bloom information must not suppress its next data.
                self.discovery_backoff.record_delayed_failure(dest);
            }
            debug!(
                node = %self.node_addr(),
                target_node = %self.peer_display_name(dest),
                queued_lookup,
                "Discovery has no target in any peer bloom filter"
            );
            return;
        }

        self.pending_lookups.insert_new(*dest, now_ms);
        self.note_pending_lookup_deadline(dest);
        if path_recovery {
            self.pending_lookups.mark_path_recovery(dest);
        }
        let ttl = self.config.node.discovery.ttl;
        let sent = self.initiate_lookup(dest, ttl).await;

        // No request left without an eligible peer. Keep bounded retries for
        // queued traffic or degraded-route recovery; other callers stay
        // immediately retryable without creating an orphaned lookup.
        if sent == 0 {
            if !queued_lookup && !self.session_direct_path_degradation_active(dest, now_ms) {
                self.pending_lookups.remove(dest);
            }
            debug!(
                node = %self.node_addr(),
                target_node = %self.peer_display_name(dest),
                "Discovery deferred, no eligible lookup peers"
            );
        }
    }

    /// Initiate discovery after an established payload path becomes suspect.
    ///
    /// This is narrower than first-contact discovery: if there is no alternate
    /// mesh neighbor that could carry a fallback route, asking the direct peer
    /// about itself only churns control traffic and cannot improve routing.
    pub(in crate::node) async fn maybe_initiate_path_recovery_lookup(&mut self, dest: &NodeAddr) {
        if !self.has_sendable_fallback_lookup_peer(dest) {
            debug!(
                node = %self.node_addr(),
                target_node = %self.peer_display_name(dest),
                "Skipping path-recovery lookup, no sendable fallback peer"
            );
            return;
        }

        if self.retry_pending.contains_key(dest) {
            self.maybe_initiate_direct_path_fallback_lookup(dest).await;
        } else {
            self.maybe_initiate_lookup_with_purpose(dest, true, false)
                .await;
        }
    }

    pub(in crate::node) fn has_sendable_fallback_lookup_peer(&self, dest: &NodeAddr) -> bool {
        self.peers
            .keys()
            .any(|addr| self.is_sendable_fallback_lookup_peer(addr, dest))
    }

    fn is_sendable_fallback_lookup_peer(&self, peer_addr: &NodeAddr, dest: &NodeAddr) -> bool {
        *peer_addr != *dest
            && self.peers.get(peer_addr).is_some_and(|peer| {
                peer.is_healthy()
                    && peer.can_send()
                    && (self.config.node.routing.mode != RoutingMode::ReplyLearned
                        || self
                            .should_use_reply_learned_lookup_fallback_peer(peer_addr, peer, dest))
            })
    }

    /// Whether established payload already has a usable indirect owner.
    ///
    /// This gates only periodic discovery. Direct-path degradation and retry
    /// state remain active so direct recovery continues independently.
    fn has_healthy_fallback_fsp_owner(&self, dest: &NodeAddr, now_ms: u64) -> bool {
        if !self
            .sessions
            .get(dest)
            .is_some_and(|session| session.is_established())
        {
            return false;
        }
        let Some(next_hop) = self.dataplane.fsp_owner_next_hop(dest) else {
            return false;
        };

        next_hop != *dest
            && self.dataplane_has_fmp_owner(&next_hop)
            && self
                .peers
                .get(&next_hop)
                .is_some_and(|peer| peer.is_healthy() && peer.can_send())
            && !self
                .learned_routes
                .failed_next_hops(dest, now_ms)
                .contains(&next_hop)
    }

    /// Recover degraded end-to-end sessions as soon as a transit adjacency is healthy.
    ///
    /// Carrier rebinding can invalidate direct NAT tuples and connection-oriented
    /// seed adjacencies at the same instant. The direct retry remains independent;
    /// this pass starts the existing bounded mesh lookup immediately when a seed
    /// or other transit peer authenticates again.
    pub(in crate::node) async fn maybe_recover_degraded_session_routes(&mut self, now_ms: u64) {
        let recovery_candidates: Vec<NodeAddr> = self
            .session_direct_degradation
            .active_destinations(now_ms)
            .filter(|node_addr| !self.pending_lookups.contains_key(node_addr))
            .filter(|node_addr| !self.has_healthy_fallback_fsp_owner(node_addr, now_ms))
            .take(MAX_ROUTE_LOOKUPS_PER_PASS)
            .collect();

        for node_addr in recovery_candidates {
            self.maybe_initiate_direct_path_fallback_lookup(&node_addr)
                .await;
        }
    }

    /// Resend lookups that were launched while a rebound carrier had no usable transit.
    ///
    /// The ordinary lookup timer must remain bounded, but its pre-reauthentication
    /// send cannot be allowed to hold a recovered relay behind the full
    /// `[1, 2, 4, 8]` retry sequence.
    pub(in crate::node) async fn retry_degraded_session_routes_after_peer_authenticated(
        &mut self,
        peer_addr: NodeAddr,
        now_ms: u64,
    ) {
        let recovery_candidates: Vec<NodeAddr> = self
            .session_direct_degradation
            .active_destinations(now_ms)
            .filter(|dest| self.is_sendable_fallback_lookup_peer(&peer_addr, dest))
            .take(MAX_ROUTE_LOOKUPS_PER_PASS)
            .collect();

        for dest in recovery_candidates {
            if !self.pending_lookups.contains_key(&dest) {
                self.maybe_initiate_direct_path_fallback_lookup(&dest).await;
                continue;
            }
            let ttl = self.config.node.discovery.ttl;
            if self.initiate_lookup(&dest, ttl).await == 0 {
                continue;
            }
            if let Some(entry) = self.pending_lookups.get_mut(&dest) {
                entry.last_sent_ms = now_ms;
            }
            self.note_pending_lookup_deadline(&dest);
            debug!(
                node = %self.node_addr(),
                target_node = %self.peer_display_name(&dest),
                transit = %self.peer_display_name(&peer_addr),
                "Retried degraded route lookup after transit authenticated"
            );
        }
    }

    /// Ask existing mesh neighbors for a route after a direct path becomes suspect.
    ///
    /// MMP link-dead is evidence about the selected path, not proof that the
    /// peer is unreachable. Direct retry state is scheduled separately; this
    /// lookup keeps fallback routing warm so traffic can move through a live
    /// transit peer while UDP candidates keep being re-probed.
    pub(in crate::node) async fn maybe_initiate_direct_path_fallback_lookup(
        &mut self,
        dest: &NodeAddr,
    ) {
        if !self.retry_pending.contains_key(dest)
            && !self.session_direct_path_degradation_active(dest, Self::now_ms())
        {
            return;
        }

        if !self.has_sendable_fallback_lookup_peer(dest) {
            debug!(
                node = %self.node_addr(),
                target_node = %self.peer_display_name(dest),
                "Skipping direct-path fallback lookup, no sendable fallback peer"
            );
            return;
        }

        self.discovery_backoff.record_success(dest);

        if self.find_next_hop(dest).is_some()
            && !self
                .sessions
                .get(dest)
                .is_some_and(|entry| entry.is_established() || entry.is_initiating())
        {
            if let Some(pubkey) = self.pubkey_for_node_addr(dest) {
                match self.initiate_session(*dest, pubkey).await {
                    Ok(()) => {
                        debug!(
                            node = %self.node_addr(),
                            target_node = %self.peer_display_name(dest),
                            "Warmed fallback session after suspect direct path"
                        );
                        return;
                    }
                    Err(NodeError::SendFailed { node_addr, reason })
                        if node_addr == *dest && reason == "no route to destination" =>
                    {
                        debug!(
                            node = %self.node_addr(),
                            target_node = %self.peer_display_name(dest),
                            "Fallback route disappeared while warming direct-path fallback session"
                        );
                    }
                    Err(error) => {
                        debug!(
                            node = %self.node_addr(),
                            target_node = %self.peer_display_name(dest),
                            error = %error,
                            "Failed to warm fallback session after suspect direct path"
                        );
                    }
                }
            } else {
                debug!(
                    node = %self.node_addr(),
                    target_node = %self.peer_display_name(dest),
                    "Cannot warm fallback session after suspect direct path without cached identity"
                );
            }
        }

        self.maybe_initiate_lookup_with_purpose(dest, true, false)
            .await;
    }

    /// Check pending lookups for next-attempt or final timeout.
    ///
    /// Called at the cached deadline. The lookup state machine
    /// runs through `node.discovery.attempt_timeouts_secs` (default
    /// `[1, 2, 4, 8]`): each entry is the deadline for one attempt. When the
    /// current attempt's deadline elapses:
    /// - If more entries remain: send the next attempt with a fresh
    ///   `request_id`.
    /// - Otherwise: if an FSP session owns the destination, stop discovery
    ///   and let the session lifecycle retain or time out its queued traffic.
    ///   An established session does not end lookup early: path-recovery
    ///   lookups are created precisely when its routed carrier is broken.
    /// - Without an FSP session: declare the destination unreachable, drop
    ///   queued packets, and emit ICMPv6 destination-unreachable for each.
    pub(in crate::node) async fn check_pending_lookups(&mut self, now_ms: u64) {
        let timeouts = self.config.node.discovery.attempt_timeouts_secs.clone();
        let max_attempts = timeouts.len() as u8;

        // Keep a conservative hint through every await. Cancellation must leave
        // unprocessed due entries runnable without reserving their retry attempts.
        self.pending_lookup_deadline_ms = None;

        // Collect targets needing action
        let mut to_retry: Vec<NodeAddr> = Vec::new();
        let mut to_session_handshake: Vec<NodeAddr> = Vec::new();
        let mut to_timeout: Vec<NodeAddr> = Vec::new();

        for (&target, entry) in self.pending_lookups.iter() {
            let due = entry.deadline_ms(&timeouts);
            self.pending_lookup_deadline_ms = Some(
                self.pending_lookup_deadline_ms
                    .map_or(due, |previous| previous.min(due)),
            );
            if now_ms >= due {
                if entry.attempt >= max_attempts {
                    if self.sessions.get(&target).is_some() {
                        to_session_handshake.push(target);
                    } else {
                        to_timeout.push(target);
                    }
                } else {
                    to_retry.push(target);
                }
            }
        }

        for target in to_session_handshake {
            self.pending_lookups.remove(&target);
            debug!(
                node = %self.node_addr(),
                target_node = %self.peer_display_name(&target),
                "Discovery lookup exhausted while FSP session retains queued traffic"
            );
        }

        // Process retries
        for target in to_retry {
            if let Some(entry) = self.pending_lookups.get_mut(&target) {
                entry.attempt += 1;
                entry.last_sent_ms = now_ms;
                let attempt = entry.attempt;

                let ttl = self.config.node.discovery.ttl;
                let sent = self.initiate_lookup(&target, ttl).await;
                if sent > 0 {
                    info!(
                        node = %self.node_addr(),
                        target_node = %self.peer_display_name(&target),
                        attempt = attempt,
                        "Discovery retry sent"
                    );
                }
            }
        }

        // Process timeouts
        for addr in to_timeout {
            self.stats_mut().discovery.resp_timed_out += 1;
            let delayed_start = self
                .pending_lookups
                .remove(&addr)
                .is_some_and(|entry| entry.first_request_was_delayed());

            if delayed_start {
                self.discovery_backoff.record_delayed_failure(&addr);
            } else {
                self.discovery_backoff.record_failure(&addr);
            }
            let failures = self.discovery_backoff.failure_count(&addr);

            let queued = self.pending_session_traffic.remove_destination(&addr);
            let pkt_count = queued.tun_packets().map_or(0, |p| p.len());
            let endpoint_count = queued.endpoint_data().map_or(0, |p| p.len());
            info!(
                node = %self.node_addr(),
                target_node = %self.peer_display_name(&addr),
                queued_packets = pkt_count,
                queued_endpoint_payloads = endpoint_count,
                failures = failures,
                delayed_start,
                "Discovery lookup timed out, destination unreachable"
            );
            if let Some(packets) = queued.into_tun_packets() {
                for pkt in packets.into_packets() {
                    self.send_icmpv6_dest_unreachable(&pkt);
                }
            }
        }
        self.refresh_pending_lookup_deadline();
    }

    /// Release queued discovery when a peer gains usable tree reachability,
    /// through a filter or tree update. Requests already sent keep their normal
    /// retry cadence and timeout ownership.
    pub(in crate::node) async fn resume_unsent_lookup_via_peer(&mut self, from: &NodeAddr) {
        let Some(peer) = self
            .peers
            .get(from)
            .filter(|peer| self.is_tree_peer(from) && peer.can_send() && peer.is_healthy())
        else {
            return;
        };
        let now_ms = Self::now_ms();
        let targets: Vec<_> = self
            .pending_lookups
            .iter()
            .filter_map(|(target, entry)| {
                let timeout_ms = self
                    .config
                    .node
                    .discovery
                    .attempt_timeouts_secs
                    .get(usize::from(entry.attempt.saturating_sub(1)))
                    .copied()
                    .unwrap_or(0)
                    * 1000;
                (entry.awaiting_first_request()
                    && now_ms.saturating_sub(entry.last_sent_ms) < timeout_ms
                    && self.pending_session_traffic.has_traffic_for(target)
                    && peer.may_reach(target))
                .then_some(*target)
            })
            .take(MAX_ROUTE_LOOKUPS_PER_PASS)
            .collect();
        for target in targets {
            self.initiate_lookup(&target, self.config.node.discovery.ttl)
                .await;
        }
    }

    /// Reset discovery backoff on topology changes.
    pub(in crate::node) fn reset_discovery_backoff(&mut self) {
        if !self.discovery_backoff.is_empty() {
            debug!(
                entries = self.discovery_backoff.entry_count(),
                "Resetting discovery backoff on topology change"
            );
            self.discovery_backoff.reset_all();
        }
    }

    /// Remove expired entries from the recent_requests cache.
    fn purge_expired_requests(&mut self, current_time_ms: u64) {
        let expiry_ms = self.config.node.discovery.recent_expiry_secs * 1000;
        self.recent_requests
            .purge_expired(current_time_ms, expiry_ms);
    }

    fn peer_link_mtu(&self, peer: &crate::peer::ActivePeer) -> u16 {
        let Some(transport) = peer.transport_id().and_then(|id| self.transports.get(&id)) else {
            return 0;
        };
        peer.current_addr()
            .map_or_else(|| transport.mtu(), |addr| transport.link_mtu(addr))
    }

    fn lookup_peer_mtu(&self, addr: &NodeAddr) -> u16 {
        let Some(peer) = self.peers.get(addr) else {
            return 0;
        };
        self.peer_link_mtu(peer)
    }

    /// Min-fold our outgoing-link MTU into a LookupResponse's `path_mtu`.
    ///
    /// Used at both transit-side reverse-path forward and at the target's
    /// own send_lookup_response. The link MTU we apply is the MTU of the
    /// transport+addr we'll use to deliver the response toward `next_hop`.
    /// No-op when `next_hop` is not a directly-connected peer or its
    /// transport is not registered.
    pub(in crate::node) fn apply_outgoing_link_mtu_to_response(
        &self,
        response: &mut LookupResponse,
        next_hop: &NodeAddr,
    ) {
        let link_mtu = self.lookup_peer_mtu(next_hop);
        if link_mtu > 0 {
            response.path_mtu = response.path_mtu.min(link_mtu);
        }
    }

    /// Seed `path_mtu_lookup` for a directly-connected peer.
    ///
    /// Called when an FMP link-layer peer is promoted to active. The seed
    /// value is the local outgoing-link MTU on the peer's transport, which
    /// is the actual link constraint for direct-link traffic. Stored only
    /// when no tighter value exists: discovery's reverse-path bottleneck
    /// or MMP `MtuExceeded` reactive learning take precedence when smaller.
    ///
    /// Without this seed, configured/auto-connect peers (which establish
    /// sessions without going through the discovery Lookup flow) leave
    /// `path_mtu_lookup` empty for their FipsAddress, causing
    /// `per_flow_max_mss` to fall back to the global ceiling and the
    /// SYN-time TCP MSS clamp to over-estimate the effective path.
    pub(in crate::node) fn seed_path_mtu_for_link_peer(
        &mut self,
        peer_addr: &NodeAddr,
        transport_id: TransportId,
        addr: &TransportAddr,
    ) {
        let Some(transport) = self.transports.get(&transport_id) else {
            debug!(
                peer = %self.peer_display_name(peer_addr),
                transport_id = %transport_id,
                "seed_path_mtu_for_link_peer: transport not registered, skipping seed"
            );
            return;
        };
        let link_mtu = transport.link_mtu(addr);
        let fips_addr = crate::FipsAddress::from_node_addr(peer_addr);
        match self.record_seeded_path_mtu(fips_addr, link_mtu, transport_id) {
            PathMtuUpdate::Kept { current } => debug!(
                peer = %self.peer_display_name(peer_addr),
                fips_addr = %fips_addr,
                link_mtu,
                existing = current.mtu,
                transport_id = %transport_id,
                "seed_path_mtu_for_link_peer: keeping tighter existing value"
            ),
            PathMtuUpdate::Updated {
                prior, relinked, ..
            } => debug!(
                peer = %self.peer_display_name(peer_addr),
                fips_addr = %fips_addr,
                link_mtu,
                prior = ?prior,
                prior_transport = ?prior.and_then(|entry| entry.seeded_by()),
                transport_id = %transport_id,
                relinked,
                "seed_path_mtu_for_link_peer: wrote link MTU"
            ),
            PathMtuUpdate::Unavailable => warn!(
                peer = %self.peer_display_name(peer_addr),
                fips_addr = %fips_addr,
                "seed_path_mtu_for_link_peer: path_mtu_lookup unavailable"
            ),
        }
    }
}
