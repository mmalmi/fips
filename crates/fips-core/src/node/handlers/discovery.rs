//! LookupRequest/LookupResponse discovery protocol handlers.
//!
//! Handles coordinate discovery via bloom-filter-guided tree routing.
//! Requests are forwarded only to tree peers (parent + children) whose
//! bloom filter contains the target. TTL and request_id dedup provide
//! safety bounds.

use crate::bloom::BloomFilter;
use crate::config::RoutingMode;
use crate::node::{Node, PathMtuUpdate, RecentResponseForward, SESSION_RECOVERY_QUIET_MS};
use crate::proto::lookup::{
    LookupPeerCandidate, LookupPeerPlan, plan_initiate_peers,
};
#[cfg(test)]
use crate::proto::lookup::plan_forward_peers;
use crate::protocol::{LookupRequest, LookupResponse};
use crate::transport::{TransportAddr, TransportId};
use crate::{NodeAddr, NodeError, PeerIdentity};
use tracing::{debug, info, trace, warn};

pub(in crate::node) const MAX_RECENT_DISCOVERY_REQUESTS: usize = 4096;
const MAX_REPLY_LEARNED_EXTRA_LOOKUP_PEERS: usize = 16;

pub(in crate::node) enum LookupForwardOutcome {
    Forwarded,
    RateLimited,
    SendFailed,
    NoPeer,
}

mod deferred_forward;
mod pending_lookup;
#[cfg(test)]
mod query_tests;

pub(in crate::node) use deferred_forward::DeferredDiscoveryForwards;

pub(crate) use pending_lookup::PendingDiscoveryLookups;
pub use pending_lookup::PendingLookup;

impl Node {
    /// Handle an incoming LookupRequest from a peer.
    ///
    /// Processing steps:
    /// 1. Decode and validate
    /// 2. Check request_id for duplicates (dedup / reverse-path routing)
    /// 3. Record request for reverse-path forwarding
    /// 4. Lazy purge expired entries
    /// 5. If we're the target, generate and send response
    /// 6. If TTL > 0, forward to tree peers whose bloom filter matches
    pub(in crate::node) async fn handle_lookup_request(&mut self, from: &NodeAddr, payload: &[u8]) {
        self.stats_mut().discovery.req_received += 1;

        let request = match LookupRequest::decode(payload) {
            Ok(req) => req,
            Err(e) => {
                self.stats_mut().discovery.req_decode_error += 1;
                debug!(from = %self.peer_display_name(from), error = %e, "Malformed LookupRequest");
                return;
            }
        };

        // A client answers only requests addressed to itself. Do not allocate
        // reverse paths, sign or forward unrelated public-mesh discovery.
        if self.is_leaf_only && request.target != *self.node_addr() {
            return;
        }

        // Reject before dedup: the same request can still arrive on a route
        // whose links are large enough to carry the requested record.
        if self.lookup_peer_mtu(from) < request.min_mtu {
            return;
        }

        let now_ms = Self::now_ms();
        self.purge_expired_requests(now_ms);

        debug!(target: "fips_core::route_recovery",
            node = %self.node_addr(), from = %from, origin = %request.origin,
            target = %request.target, request_id = request.request_id,
            root = %self.tree_state.root(), "Received coordinate lookup");

        // A flooded request can return through a bloom false-positive path.
        // Its unsigned `origin` field is not safe to trust, but the random ID
        // and target pair are locally recorded for every outstanding attempt.
        // Do not file our own ID as transit state: doing so wastes another
        // flood and can poison reverse-path bookkeeping.
        if self
            .pending_lookups
            .matches_origin_request(&request.target, request.request_id)
        {
            self.stats_mut().discovery.req_own_loopback += 1;
            debug!(
                request_id = request.request_id,
                from = %self.peer_display_name(from),
                target = %self.peer_display_name(&request.target),
                "LookupRequest we originated looped back, dropping"
            );
            return;
        }

        // Dedup: drop if we've already seen this request_id.
        // Also serves as loop protection — tree routing is loop-free,
        // but request_id dedup catches edge cases during tree restructuring.
        let admission = self.recent_requests.record_request(
            request.request_id,
            *from,
            request.target,
            now_ms,
            crate::node::RecentDiscoveryRequestLimits::new(
                MAX_RECENT_DISCOVERY_REQUESTS,
                self.peers.len(),
            ),
        );
        if admission.deduplicated() {
            self.stats_mut().discovery.req_duplicate += 1;
            debug!(
                request_id = request.request_id,
                from = %self.peer_display_name(from),
                "Duplicate LookupRequest, dropping"
            );
            return;
        }

        if admission.evicted() {
            self.stats_mut().discovery.req_dedup_evicted += 1;
            debug!(
                request_id = request.request_id,
                from = %self.peer_display_name(from),
                recent_requests = self.recent_requests.len(),
                max_recent_requests = MAX_RECENT_DISCOVERY_REQUESTS,
                "Evicted an older discovery reverse path to admit LookupRequest"
            );
        }
        if !admission.accepted() {
            return;
        }

        // Are we the target?
        if request.target == *self.node_addr() {
            if !self.discovery_sign_limiter.should_sign(from) {
                self.stats_mut().discovery.req_sign_rate_limited += 1;
                debug!(
                    request_id = request.request_id,
                    from = %self.peer_display_name(from),
                    "Lookup response signing budget exhausted for ingress peer"
                );
                return;
            }
            self.stats_mut().discovery.req_target_is_us += 1;
            debug!(
                request_id = request.request_id,
                origin = %self.peer_display_name(&request.origin),
                "We are the lookup target, generating response"
            );
            self.send_lookup_response(&request).await;
            return;
        }

        // Forward if TTL permits
        if request.can_forward() {
            let request_id = request.request_id;
            match self.forward_lookup_request(from, request).await {
                LookupForwardOutcome::Forwarded => {
                    self.stats_mut().discovery.req_forwarded += 1;
                }
                LookupForwardOutcome::RateLimited => {
                    self.stats_mut().discovery.req_forward_rate_limited += 1;
                }
                LookupForwardOutcome::NoPeer => {
                    // No send was attempted or deferred. A later same-ID retry
                    // may find a newly connected capacity-qualified neighbor.
                    self.recent_requests.remove(request_id);
                }
                LookupForwardOutcome::SendFailed => {}
            }
        } else {
            self.stats_mut().discovery.req_ttl_exhausted += 1;
            debug!(
                request_id = request.request_id,
                target = %self.peer_display_name(&request.target),
                "LookupRequest TTL exhausted"
            );
        }
    }

    /// Handle an incoming LookupResponse from a peer.
    ///
    /// Processing steps:
    /// 1. Decode and validate
    /// 2. Prefer a matching locally originated request, then check whether we
    ///    are forwarding it
    /// 3. If originator: verify proof signature, then cache target_coords and path_mtu in coord_cache
    /// 4. If transit: apply path_mtu min(outgoing_link_mtu), reverse-path forward to from_peer
    pub(in crate::node) async fn handle_lookup_response(
        &mut self,
        from: &NodeAddr,
        payload: &[u8],
    ) {
        self.stats_mut().discovery.resp_received += 1;

        let mut response = match LookupResponse::decode(payload) {
            Ok(resp) => resp,
            Err(e) => {
                self.stats_mut().discovery.resp_decode_error += 1;
                debug!(from = %self.peer_display_name(from), error = %e, "Malformed LookupResponse");
                return;
            }
        };

        let now_ms = Self::now_ms();

        // A peer that sees our request also knows its random ID and can reflect
        // it back as a LookupRequest. Local origin correlation must win that
        // collision or the real signed response would be misclassified as
        // transit traffic and forwarded back to the reflecting peer.
        let originated_here = self
            .pending_lookups
            .matches_origin_request(&response.target, response.request_id);
        let reverse_path = if originated_here {
            // Discard both the reflected entry and its per-peer admission index;
            // a later duplicate response must not revive the poisoned path.
            self.recent_requests.remove(response.request_id);
            RecentResponseForward::Missing
        } else {
            self.recent_requests
                .claim_response_forward(response.request_id, response.target)
        };

        match reverse_path {
            RecentResponseForward::Forward { from_peer } => {
                // Reject a peer answering its own LookupRequest (route/cache poisoning).
                if from_peer == *from {
                    debug!(
                        request_id = response.request_id,
                        from = %self.peer_display_name(from),
                        "Ignoring self-answered LookupResponse from requesting peer"
                    );
                    return;
                }
                // Transit node: reverse-path forward
                self.stats_mut().discovery.resp_forwarded += 1;

                // The next end-to-end session follows this response. Retain
                // the target coordinates and the response's incoming next hop
                // so that session traffic can traverse the same learned path
                // instead of immediately eliciting CoordsRequired here.
                if response.target_coords.node_addr() == &response.target {
                    // Coordinates are meaningful only inside our current tree
                    // component. Caching a foreign-root response would make
                    // transit routing reject the freshly learned reply path as
                    // non-progressing and return PathBroken. Keep the response
                    // path, but wait for compatible coordinates before using
                    // strict tree-distance routing.
                    if response.target_coords.root_id() == self.tree_state.my_coords().root_id() {
                        if response.path_mtu >= crate::mmp::MIN_ACTIONABLE_PATH_MTU {
                            self.coord_cache.insert_with_path_mtu(
                                response.target,
                                response.target_coords.clone(),
                                now_ms,
                                response.path_mtu,
                            );
                        } else {
                            self.coord_cache.insert(
                                response.target,
                                response.target_coords.clone(),
                                now_ms,
                            );
                        }
                    }
                    // A claimed reverse-path response is the route proof for
                    // the end-to-end handshake that immediately follows it.
                    // Pin that bounded handshake path; ordinary learned
                    // traffic remains subject to transit loop checks.
                    self.pin_handshake_reverse_route(response.target, *from);
                }

                // Apply path_mtu min() from the outgoing link's transport MTU
                self.apply_outgoing_link_mtu_to_response(&mut response, &from_peer);

                info!(
                    request_id = response.request_id,
                    target = %self.peer_display_name(&response.target),
                    next_hop = %self.peer_display_name(&from_peer),
                    path_mtu = response.path_mtu,
                    "Reverse-path forwarding LookupResponse"
                );

                let encoded = response.encode();
                if let Err(e) = self
                    .send_dataplane_fmp_link_plaintext(&from_peer, &encoded, false)
                    .await
                {
                    debug!(
                        next_hop = %self.peer_display_name(&from_peer),
                        error = %e,
                        "Failed to forward LookupResponse"
                    );
                }
            }
            RecentResponseForward::AlreadyForwarded => {
                debug!(
                    request_id = response.request_id,
                    target = %self.peer_display_name(&response.target),
                    "Response already forwarded for this request, dropping"
                );
            }
            RecentResponseForward::Missing => {
                // We originated this request — verify proof before caching
                let target = response.target;
                let path_mtu = response.path_mtu;
                // A valid proof is replayable. Require both the target and a
                // fresh request ID that this node actually issued before any
                // identity lookup, signature work, cache refresh, backoff
                // reset, route pin, or queued-traffic flush.
                if !self
                    .pending_lookups
                    .matches_origin_request(&target, response.request_id)
                {
                    self.stats_mut().discovery.resp_unsolicited += 1;
                    debug!(
                        request_id = response.request_id,
                        target = %self.peer_display_name(&target),
                        next_hop = %self.peer_display_name(from),
                        "Ignoring lookup response that does not match an outstanding request"
                    );
                    return;
                }
                let session_established = self
                    .sessions
                    .get(&target)
                    .is_some_and(|entry| entry.is_established());

                // Look up the target's public key from identity_cache
                let mut prefix = [0u8; 15];
                prefix.copy_from_slice(&target.as_bytes()[0..15]);
                let target_pubkey = match self.lookup_by_fips_prefix(&prefix) {
                    Some((_addr, pubkey)) => pubkey,
                    None => {
                        self.stats_mut().discovery.resp_identity_miss += 1;
                        warn!(
                            request_id = response.request_id,
                            target = %self.peer_display_name(&target),
                            "identity_cache miss for lookup target, cannot verify proof"
                        );
                        return;
                    }
                };

                // Verify the proof signature
                let (xonly, _parity) = target_pubkey.x_only_public_key();
                let peer_id = PeerIdentity::from_pubkey(xonly);
                let proof_data = LookupResponse::proof_bytes(
                    response.request_id,
                    &target,
                    &response.target_coords,
                );
                if !peer_id.verify(&proof_data, &response.proof) {
                    self.stats_mut().discovery.resp_proof_failed += 1;
                    warn!(
                        request_id = response.request_id,
                        target = %self.peer_display_name(&target),
                        "LookupResponse proof verification failed, discarding"
                    );
                    return;
                }

                // A signature authenticates the target's coordinate view, not
                // its freshness after a tree change. Keep indirect Tree repair
                // pending until its coordinates are usable. Only a direct
                // reply on the selected direct application route can complete
                // without shared-root coordinates. ReplyLearned is independent.
                let cache_coordinates = self.config.node.routing.mode == RoutingMode::ReplyLearned
                    || response.target_coords.root_id() == self.tree_state.root();
                if !cache_coordinates
                    && (*from != target
                        || self
                            .find_next_hop(&target)
                            .is_none_or(|peer| peer.node_addr() != &target))
                {
                    debug!(target: "fips_core::route_recovery",
                        node = %self.node_addr(), from = %from,
                        target = %target, request_id = response.request_id,
                        response_root = %response.target_coords.root_id(),
                        root = %self.tree_state.root(), "Coordinate reply has a foreign root");
                    debug!(
                        target = %self.peer_display_name(&target),
                        response_root = %response.target_coords.root_id(),
                        current_root = %self.tree_state.root(),
                        "Keeping discovery pending after a foreign-root response"
                    );
                    return;
                }

                self.stats_mut().discovery.resp_accepted += 1;

                // Clear backoff on success — target is reachable
                self.discovery_backoff.record_success(&target);

                info!(
                    request_id = response.request_id,
                    target = %self.peer_display_name(&target),
                    next_hop = %self.peer_display_name(from),
                    depth = response.target_coords.depth(),
                    path_mtu = path_mtu,
                    cache_coordinates,
                    "Discovery succeeded, proof verified"
                );

                // `path_mtu` is a hop annotation outside the signed proof.
                // A forwarder may lower it, so values below the minimum that
                // can describe a usable path are treated as absent. Usable
                // signed coordinates can still be cached independently.
                let path_mtu_actionable = path_mtu >= crate::mmp::MIN_ACTIONABLE_PATH_MTU;
                if !path_mtu_actionable {
                    self.stats_mut().errors.lookup_resp_mtu_below_floor += 1;
                    warn!(
                        target = %self.peer_display_name(&target),
                        path_mtu,
                        floor = crate::mmp::MIN_ACTIONABLE_PATH_MTU,
                        "LookupResponse path MTU is below the actionable floor"
                    );
                }
                if cache_coordinates {
                    debug!(target: "fips_core::route_recovery",
                        node = %self.node_addr(), from = %from,
                        target = %target, request_id = response.request_id,
                        coords = ?response.target_coords,
                        "Caching verified coordinate reply");
                    if path_mtu_actionable {
                        self.coord_cache.insert_verified_with_path_mtu(
                            target,
                            response.target_coords,
                            now_ms,
                            path_mtu,
                        );
                    } else {
                        self.coord_cache
                            .insert_verified(target, response.target_coords, now_ms);
                    }
                }
                let response_hop_quarantined = session_established
                    && self
                        .learned_routes
                        .failed_next_hops(&target, now_ms)
                        .contains(from);
                let path_recovery_lookup = self.pending_lookups.is_path_recovery(&target);
                let indirect_recovery_hop_proven = session_established
                    && !response_hop_quarantined
                    && *from != target
                    && (path_recovery_lookup || self.retry_pending.contains_key(&target));
                if response_hop_quarantined {
                    debug!(
                        target = %self.peer_display_name(&target),
                        next_hop = %self.peer_display_name(from),
                        "Keeping established payload route failure after control-plane lookup"
                    );
                } else {
                    // The target signature authenticates this response, and the
                    // FMP ingress authenticates its new transit hop. Reuse the
                    // established FSP session on that proven branch while
                    // retaining any separately quarantined failed branch.
                    self.pin_handshake_reverse_route(target, *from);
                }
                if indirect_recovery_hop_proven {
                    // A path-recovery lookup (or still-pending direct retry)
                    // means direct payload stopped authenticating its return
                    // traffic. The target-signed response and authenticated
                    // FMP ingress prove this indirect branch now. Remembering
                    // the lookup purpose is important because a delayed
                    // receiver report from the previous loaded flow can make
                    // direct delivery evidence look fresh again while this
                    // response is in flight.
                    let replace_stalled_carrier = path_recovery_lookup
                        && self
                            .dataplane
                            .fsp_owner_activity(&target)
                            .and_then(|activity| {
                                activity.stalled_outbound_hop(now_ms, SESSION_RECOVERY_QUIET_MS)
                            })
                            .is_some_and(|hop| {
                                hop != *from
                                    && self.dataplane.fsp_owner_next_hop(&target) == Some(hop)
                            });
                    let newly_degraded = self.mark_session_direct_path_degraded(target, now_ms);
                    if replace_stalled_carrier {
                        // This signed round trip proves a way around the still-silent
                        // carrier. A coordinate refresh alone preserves that carrier.
                        self.refresh_dataplane_fsp_owner_routes_via(&target, Some(*from));
                    }
                    if newly_degraded || !self.retry_pending.contains_key(&target) {
                        self.schedule_link_dead_reprobe(target, now_ms);
                    }
                    debug!(
                        target = %self.peer_display_name(&target),
                        next_hop = %self.peer_display_name(from),
                        newly_degraded,
                        "Adopting authenticated indirect recovery hop for established payload"
                    );
                }

                // Mirror path_mtu into the FipsAddress-keyed read-only lookup
                // map used by the TUN reader/writer at TCP MSS clamp time.
                let fips_addr = crate::FipsAddress::from_node_addr(&target);
                if path_mtu_actionable {
                    match self.record_discovery_path_mtu(fips_addr, path_mtu, now_ms) {
                        PathMtuUpdate::Kept { current } => debug!(
                            target = %self.peer_display_name(&target),
                            fips_addr = %fips_addr,
                            path_mtu,
                            existing = current.mtu,
                            "LookupResponse: keeping tighter existing path_mtu_lookup value"
                        ),
                        PathMtuUpdate::Updated { prior, .. } => debug!(
                            target = %self.peer_display_name(&target),
                            fips_addr = %fips_addr,
                            path_mtu,
                            prior = ?prior,
                            "Wrote path_mtu_lookup from discovery LookupResponse"
                        ),
                        PathMtuUpdate::Unavailable => warn!(
                            target = %self.peer_display_name(&target),
                            fips_addr = %fips_addr,
                            path_mtu,
                            "path_mtu_lookup unavailable; clamp will not see this update"
                        ),
                    }
                }

                // Clean up pending lookup tracking
                self.pending_lookups.remove(&target);

                let has_queued_traffic = self.pending_session_traffic.has_traffic_for(&target);

                // If an established session exists, reset the dataplane owner warmup budget.
                if session_established {
                    let n = self.config.node.session.coords_warmup_packets;
                    self.refresh_dataplane_fsp_owner_routes_with_coords_warmup(&target, n);
                    debug!(
                        dest = %self.peer_display_name(&target),
                        warmup_packets = n,
                        "Reset coords warmup after discovery for existing session"
                    );
                }

                if session_established
                    && !has_queued_traffic
                    && let Err(e) = self.send_coords_warmup(&target).await
                {
                    debug!(
                        dest = %self.peer_display_name(&target),
                        error = %e,
                        "Failed to send immediate fallback coords warmup after discovery"
                    );
                }

                // If we have queued application traffic for this target, or the
                // target is a configured auto-connect peer we are proactively
                // warming, retry session initiation or flush the existing session.
                // The coord_cache now has coords, so find_next_hop() should
                // succeed. Established sessions need a flush, not a re-handshake:
                // retry_session_after_discovery intentionally leaves established
                // sessions alone.
                let should_warm_session = !has_queued_traffic
                    && self.should_warm_auto_connect_session(&target)
                    && self.graph_session_warmup_budget() > 0;
                if has_queued_traffic || should_warm_session {
                    let endpoint_payloads = self
                        .pending_session_traffic
                        .endpoint_data_for(&target)
                        .map_or(0, |p| p.len());
                    let tun_packets = self
                        .pending_session_traffic
                        .tun_packets_for(&target)
                        .map_or(0, |p| p.len());
                    debug!(
                        dest = %self.peer_display_name(&target),
                        queued_tun_packets = tun_packets,
                        queued_endpoint_payloads = endpoint_payloads,
                        proactive_warm = should_warm_session,
                        "Retrying session after discovery"
                    );
                    if has_queued_traffic && session_established {
                        self.flush_pending_packets(&target).await;
                    } else {
                        self.retry_session_after_discovery(target).await;
                    }
                }
            }
        }
    }

    /// Generate and send a LookupResponse when we are the target.
    async fn send_lookup_response(&mut self, request: &LookupRequest) {
        let our_coords = self.wire_coordinates(self.tree_state().my_coords().clone());

        debug!(target: "fips_core::route_recovery",
            node = %self.node_addr(), origin = %request.origin, request_id = request.request_id,
            coords = ?our_coords, "Answering coordinate lookup");

        // Sign proof: Identity::sign hashes with SHA-256 internally
        let proof_data =
            LookupResponse::proof_bytes(request.request_id, &request.target, &our_coords);
        let proof = self.identity().sign(&proof_data);

        let mut response =
            LookupResponse::new(request.request_id, request.target, our_coords, proof);

        // Route toward origin via reverse path.
        let next_hop_addr = if let Some(recent) = self.recent_requests.get(&request.request_id) {
            recent.from_peer
        } else {
            // Fallback: try greedy tree routing toward origin
            match self.find_next_hop(&request.origin) {
                Some(peer) => *peer.node_addr(),
                None => {
                    debug!(
                        origin = %self.peer_display_name(&request.origin),
                        "Cannot route LookupResponse: no reverse path or tree route to origin"
                    );
                    return;
                }
            }
        };

        // Fold our outgoing-link MTU into path_mtu so the target-edge link
        // appears in the bottleneck calculation. Without this, the response
        // leaves the target with path_mtu = u16::MAX and only intermediate
        // transits min-fold; the target's first reverse-path hop is missed.
        self.apply_outgoing_link_mtu_to_response(&mut response, &next_hop_addr);

        info!(
                request_id = request.request_id,
                origin = %self.peer_display_name(&request.origin),
                next_hop = %self.peer_display_name(&next_hop_addr),
                path_mtu = response.path_mtu,
                "Sending LookupResponse"
        );

        let encoded = response.encode();
        if let Err(e) = self
            .send_dataplane_fmp_link_plaintext(&next_hop_addr, &encoded, false)
            .await
        {
            debug!(
                next_hop = %self.peer_display_name(&next_hop_addr),
                error = %e,
                "Failed to send LookupResponse"
            );
        }
    }

    /// Forward a LookupRequest to eligible peers.
    ///
    /// Primary path: tree peers (parent + children) whose bloom filter
    /// contains the target. Restricting to tree peers follows the spanning
    /// tree partition, producing a single directed path.
    ///
    /// Fallback: if no tree peer's bloom matches, original routing tries
    /// non-tree bloom-matching peers. Reply-learned routing floods sendable
    /// peers instead, which avoids trusting reachability claims for first-contact
    /// discovery at the cost of more traffic. Transit forwarding excludes the
    /// previous hop and the originator so request IDs keep their originator vs.
    /// relay meaning.
    pub(in crate::node) async fn forward_lookup_request(
        &mut self,
        from: &NodeAddr,
        mut request: LookupRequest,
    ) -> LookupForwardOutcome {
        if !request.forward() {
            return LookupForwardOutcome::NoPeer;
        }
        self.forward_due_lookup_for_scope(&(*from, request.origin, request.target))
            .await;
        self.forward_ready_lookup_request(from, request, true).await
    }

    // Requests here have already spent this hop's TTL, including deferred ones.
    async fn forward_ready_lookup_request(
        &mut self,
        from: &NodeAddr,
        request: LookupRequest,
        allow_deferral: bool,
    ) -> LookupForwardOutcome {
        let mut forward_limiter_checked = false;

        // Fast path: if the target is a healthy direct active peer with
        // sufficient link MTU, forward directly without scanning the full peer
        // table for fallback/tree candidates.
        let direct_target_state = (request.target != *from)
            .then(|| {
                self.peers.get(&request.target).and_then(|peer| {
                    (peer.can_send() && self.peer_link_mtu(peer) >= request.min_mtu)
                        .then_some(peer.is_healthy())
                })
            })
            .flatten();
        if direct_target_state == Some(true) {
            if !self.should_forward_lookup_for_target(from, &request, allow_deferral) {
                return LookupForwardOutcome::RateLimited;
            }
            forward_limiter_checked = true;
            let encoded = request.encode();
            match self
                .send_dataplane_fmp_link_plaintext(&request.target, &encoded, false)
                .await
            {
                Ok(()) => {
                    info!(
                        request_id = request.request_id,
                        target = %self.peer_display_name(&request.target),
                        "Forwarded LookupRequest to direct target peer"
                    );
                    return LookupForwardOutcome::Forwarded;
                }
                Err(error) => {
                    debug!(
                        request_id = request.request_id,
                        target = %self.peer_display_name(&request.target),
                        error = %error,
                        "Failed to forward LookupRequest to direct target peer"
                    );
                }
            }
        }

        let reply_learned_fallback_enabled = self.config.node.routing.mode
            == RoutingMode::ReplyLearned
            && self.should_use_reply_learned_lookup_fallback_for_origin_target(
                from,
                &request.origin,
                &request.target,
            );
        let plan = self.plan_forward_sendable_peers(
            *from,
            request.origin,
            request.target,
            request.min_mtu,
            reply_learned_fallback_enabled,
        );
        let forward_to = plan.peers;

        // If the target is a stale direct active peer, probe it unless
        // reply-learned routing already has a planned healthy fallback.
        let stale_direct_probe_allowed =
            self.config.node.routing.mode != RoutingMode::ReplyLearned || forward_to.is_empty();
        if direct_target_state == Some(false) && stale_direct_probe_allowed {
            if !self.should_forward_lookup_for_target(from, &request, allow_deferral) {
                return LookupForwardOutcome::RateLimited;
            }
            forward_limiter_checked = true;
            let encoded = request.encode();
            match self
                .send_dataplane_fmp_link_plaintext(&request.target, &encoded, false)
                .await
            {
                Ok(()) => {
                    info!(
                        request_id = request.request_id,
                        target = %self.peer_display_name(&request.target),
                        "Forwarded LookupRequest to direct target peer"
                    );
                    return LookupForwardOutcome::Forwarded;
                }
                Err(error) => {
                    debug!(
                        request_id = request.request_id,
                        target = %self.peer_display_name(&request.target),
                        error = %error,
                        "Failed to forward LookupRequest to direct target peer"
                    );
                }
            }
        }

        if forward_to.is_empty() {
            self.stats_mut().discovery.req_no_tree_peer += 1;
            debug!(target: "fips_core::route_recovery",
                node = %self.node_addr(), from = %from, target = %request.target,
                request_id = request.request_id, "Coordinate lookup has no forwarding peer");
            trace!(
                request_id = request.request_id,
                "No eligible peers to forward LookupRequest"
            );
            // A failed direct send may still own queued dataplane work.
            // Preserve its reverse path and dedup even without a fallback.
            return if forward_limiter_checked {
                LookupForwardOutcome::SendFailed
            } else {
                LookupForwardOutcome::NoPeer
            };
        }

        if !forward_limiter_checked
            && !self.should_forward_lookup_for_target(from, &request, allow_deferral)
        {
            return LookupForwardOutcome::RateLimited;
        }

        if plan.used_fallback {
            self.stats_mut().discovery.req_fallback_forwarded += 1;
            debug!(
                request_id = request.request_id,
                target = %self.peer_display_name(&request.target),
                ttl = request.ttl,
                peer_count = forward_to.len(),
                "Forwarding LookupRequest via fallback discovery"
            );
        } else {
            debug!(
                request_id = request.request_id,
                target = %self.peer_display_name(&request.target),
                ttl = request.ttl,
                peer_count = forward_to.len(),
                "Forwarding LookupRequest"
            );
        }

        let encoded = request.encode();

        for peer_addr in forward_to {
            if let Err(e) = self
                .send_dataplane_fmp_link_plaintext(&peer_addr, &encoded, false)
                .await
            {
                debug!(
                    peer = %self.peer_display_name(&peer_addr),
                    error = %e,
                    "Failed to forward LookupRequest to peer"
                );
            }
        }

        LookupForwardOutcome::Forwarded
    }

    fn should_forward_lookup_for_target(
        &mut self,
        from: &NodeAddr,
        request: &LookupRequest,
        allow_deferral: bool,
    ) -> bool {
        if self.discovery_forward_limiter.should_forward_for_origin(
            from,
            &request.origin,
            &request.target,
        ) {
            self.recent_requests.protect(request.request_id);
            return true;
        }

        if allow_deferral {
            self.defer_lookup_forward(from, request);
        }
        debug!(
            request_id = request.request_id,
            target = %self.peer_display_name(&request.target),
            "Forward rate limited, suppressing immediate LookupRequest"
        );
        debug!(target: "fips_core::route_recovery",
            node = %self.node_addr(), from = %from, target = %request.target,
            request_id = request.request_id, "Coordinate lookup forwarding rate limited");
        false
    }

    #[cfg(test)]
    fn lookup_peer_candidates(&self, target: &NodeAddr) -> Vec<LookupPeerCandidate> {
        let target_hash = BloomFilter::hash_pair(target.as_bytes());
        self.peers
            .iter()
            .map(|(addr, peer)| LookupPeerCandidate {
                addr: *addr,
                can_send: peer.can_send() && (addr == target || !peer.client_only),
                is_healthy: peer.is_healthy(),
                is_tree_peer: self.is_tree_peer(addr),
                may_reach_target: peer
                    .inbound_filter()
                    .is_some_and(|filter| filter.contains_hash_pair(target_hash)),
                reply_learned_fallback_allowed: self
                    .should_use_reply_learned_lookup_fallback_peer(addr, peer, target),
                configured_reply_learned_fallback_transit: self
                    .configured_discovery_fallback_transit(addr)
                    == Some(true),
            })
            .collect()
    }

    fn plan_forward_sendable_peers(
        &self,
        from: NodeAddr,
        origin: NodeAddr,
        target: NodeAddr,
        min_mtu: u16,
        reply_learned_fallback_enabled: bool,
    ) -> LookupPeerPlan {
        let routing_mode = self.config.node.routing.mode;
        let use_reply_learned_fallback =
            routing_mode == RoutingMode::ReplyLearned && reply_learned_fallback_enabled;
        let open_explicit_target = use_reply_learned_fallback
            && self.config.node.discovery.nostr.policy == crate::config::NostrDiscoveryPolicy::Open
            && self.is_explicit_target_identity(&target);
        let has_configured_peers = !self.configured_peers.is_empty();
        let has_unattached_blocks = self.discovery_fallback_transit.has_unattached_blocks();
        let target_hash = BloomFilter::hash_pair(target.as_bytes());

        let mut tree_matches = Vec::new();
        let mut non_tree_matches = Vec::new();
        let mut configured_fallbacks = Vec::new();
        let mut other_fallbacks = Vec::new();

        let mut consider = |addr: &NodeAddr, peer: &crate::peer::ActivePeer| {
            if *addr == from || !peer.can_send() || (peer.client_only && *addr != target) {
                return;
            }
            let target_unhealthy_in_reply_learned =
                routing_mode == RoutingMode::ReplyLearned && *addr == target && !peer.is_healthy();
            let may_reach_target = peer
                .inbound_filter()
                .is_some_and(|filter| filter.contains_hash_pair(target_hash));

            if may_reach_target {
                if min_mtu > 0 && self.peer_link_mtu(peer) < min_mtu {
                    return;
                }
                if self.is_tree_peer(addr) {
                    if !target_unhealthy_in_reply_learned {
                        tree_matches.push(*addr);
                    }
                    return;
                }
                if !use_reply_learned_fallback {
                    if tree_matches.is_empty() {
                        non_tree_matches.push(*addr);
                    }
                    return;
                }
            } else if !use_reply_learned_fallback {
                return;
            }

            if !use_reply_learned_fallback
                || *addr == origin
                || target_unhealthy_in_reply_learned
                || configured_fallbacks.len() >= MAX_REPLY_LEARNED_EXTRA_LOOKUP_PEERS
            {
                return;
            }

            let configured = has_configured_peers
                && self.configured_discovery_fallback_transit(addr) == Some(true);
            if !configured {
                if open_explicit_target
                    || other_fallbacks.len() >= MAX_REPLY_LEARNED_EXTRA_LOOKUP_PEERS
                {
                    return;
                }
                let allowed = if !has_unattached_blocks {
                    *addr == target
                        || (!peer.discovery_fallback_transit_blocked
                            && peer.transport_id().is_none_or(|transport_id| {
                                !self.bootstrap_transports.contains(&transport_id)
                            }))
                } else {
                    self.discovery_fallback_transit.allows_lookup_fallback_peer(
                        addr,
                        &target,
                        peer.transport_id(),
                        |transport_id| self.bootstrap_transports.contains(&transport_id),
                    )
                };
                if !allowed {
                    return;
                }
            }
            if !may_reach_target && min_mtu > 0 && self.peer_link_mtu(peer) < min_mtu {
                return;
            }
            if configured {
                configured_fallbacks.push(*addr);
            } else {
                other_fallbacks.push(*addr);
            }
        };

        for (addr, peer) in self.peers.router_peers() {
            consider(addr, peer);
        }
        if let Some(target_peer) = self.peers.get(&target)
            && target_peer.client_only
        {
            consider(&target, target_peer);
        }

        let tree_match_count = tree_matches.len();
        let mut peers = tree_matches;
        if use_reply_learned_fallback {
            let fallback_budget =
                MAX_REPLY_LEARNED_EXTRA_LOOKUP_PEERS.saturating_sub(tree_match_count);
            for addr in configured_fallbacks
                .into_iter()
                .chain(other_fallbacks)
                .take(fallback_budget)
            {
                peers.push(addr);
            }
        } else if peers.is_empty() {
            peers = non_tree_matches;
        }

        let used_fallback = !peers.is_empty()
            && ((routing_mode == RoutingMode::ReplyLearned && peers.len() > tree_match_count)
                || (routing_mode != RoutingMode::ReplyLearned && tree_match_count == 0));

        LookupPeerPlan {
            peers,
            tree_match_count,
            used_fallback,
        }
    }

    fn lookup_sendable_peer_candidates(
        &self,
        target: &NodeAddr,
        min_mtu: u16,
        exclude_from: Option<&NodeAddr>,
        include_fallback: bool,
    ) -> Vec<LookupPeerCandidate> {
        let target_hash = BloomFilter::hash_pair(target.as_bytes());
        let open_explicit_target = include_fallback
            && self.config.node.discovery.nostr.policy == crate::config::NostrDiscoveryPolicy::Open
            && self.is_explicit_target_identity(target);
        let mut candidates = Vec::new();
        let mut push_candidate = |addr: &NodeAddr, peer: &crate::peer::ActivePeer| {
            if !peer.can_send() || (peer.client_only && addr != target) {
                return;
            }
            if exclude_from.is_some_and(|from| addr == from) {
                return;
            }
            let may_reach_target = peer
                .inbound_filter()
                .is_some_and(|filter| filter.contains_hash_pair(target_hash));
            if !may_reach_target && !include_fallback {
                return;
            }
            let (reply_learned_fallback_allowed, configured_reply_learned_fallback_transit) =
                if include_fallback {
                    let configured = self.configured_discovery_fallback_transit(addr) == Some(true);
                    let allowed = if open_explicit_target {
                        configured
                    } else if configured {
                        true
                    } else {
                        self.discovery_fallback_transit.allows_lookup_fallback_peer(
                            addr,
                            target,
                            peer.transport_id(),
                            |transport_id| self.bootstrap_transports.contains(&transport_id),
                        )
                    };
                    (allowed, configured)
                } else {
                    (false, false)
                };
            if !may_reach_target && !reply_learned_fallback_allowed {
                return;
            }
            if min_mtu > 0 && self.peer_link_mtu(peer) < min_mtu {
                return;
            }
            candidates.push(LookupPeerCandidate {
                addr: *addr,
                can_send: true,
                is_healthy: peer.is_healthy(),
                is_tree_peer: self.is_tree_peer(addr),
                may_reach_target,
                reply_learned_fallback_allowed,
                configured_reply_learned_fallback_transit,
            });
        };
        for (addr, peer) in self.peers.router_peers() {
            push_candidate(addr, peer);
        }
        if let Some(target_peer) = self.peers.get(target)
            && target_peer.client_only
        {
            push_candidate(target, target_peer);
        }
        candidates
    }
}

include!("discovery_lookup.rs");
