use super::*;

type OpenDiscoveryCandidate = ([u8; 32], String, Vec<OverlayEndpointAdvert>, u64);

fn node_addr_from_pubkey_bytes(pubkey_bytes: &[u8; 32]) -> NodeAddr {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(pubkey_bytes);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    NodeAddr::from_bytes(bytes)
}

impl Node {
    pub(in crate::node) fn static_peer_addresses(
        &self,
        peer_config: &PeerConfig,
    ) -> Vec<PeerAddress> {
        peer_config
            .addresses_by_priority()
            .into_iter()
            .cloned()
            .collect()
    }

    pub(super) async fn nostr_peer_fallback_addresses(
        &self,
        peer_config: &PeerConfig,
        existing: &[PeerAddress],
    ) -> Vec<PeerAddress> {
        if !self.config.node.discovery.nostr.enabled
            || self.config.node.discovery.nostr.policy
                == crate::config::NostrDiscoveryPolicy::Disabled
        {
            return Vec::new();
        }

        let Some(bootstrap) = self.nostr_discovery.clone() else {
            return Vec::new();
        };
        if self.nostr_cooldown_applies_to_peer_config(peer_config)
            && bootstrap
                .cooldown_until(&peer_config.npub, Self::now_ms())
                .is_some()
        {
            debug!(
                npub = %peer_config.npub,
                "Skipping cached Nostr fallback endpoints while peer is in traversal cooldown"
            );
            return Vec::new();
        }
        let (endpoints, created_at_secs) = match bootstrap
            .cached_advert_endpoints_with_created_at_for_peer(&peer_config.npub)
            .await
        {
            Some(cached) => cached,
            None => {
                debug!(
                    npub = %peer_config.npub,
                    "No cached Nostr advert endpoints for configured peer"
                );
                return Vec::new();
            }
        };

        let mut fallback = Vec::new();
        let fallback_priority = Self::overlay_fallback_priority(existing);
        // Preserve the advert event timestamp as the candidate freshness
        // signal. Restamping cached adverts on every read makes stale LAN
        // endpoints look fresh forever after a peer roams.
        let seen_at_ms = created_at_secs.saturating_mul(1000);
        for endpoint in endpoints {
            if !self.overlay_endpoint_auto_connect_allowed(&endpoint) {
                continue;
            }
            let Some(candidate) =
                Self::overlay_endpoint_to_peer_address(&endpoint, fallback_priority, seen_at_ms)
            else {
                continue;
            };
            if existing
                .iter()
                .any(|addr| addr.transport == candidate.transport && addr.addr == candidate.addr)
                || fallback.iter().any(|addr: &PeerAddress| {
                    addr.transport == candidate.transport && addr.addr == candidate.addr
                })
            {
                continue;
            }
            fallback.push(candidate);
        }
        fallback
    }

    pub(in crate::node) fn overlay_fallback_priority(existing: &[PeerAddress]) -> u8 {
        const DEFAULT_ADDRESS_PRIORITY: u8 = 100;

        let best_existing = existing
            .iter()
            .map(|addr| addr.priority)
            .min()
            .unwrap_or(DEFAULT_ADDRESS_PRIORITY);

        if let Some(best_static) = existing
            .iter()
            .filter(|addr| addr.is_configured())
            .map(|addr| addr.priority)
            .min()
            .filter(|priority| *priority < DEFAULT_ADDRESS_PRIORITY)
        {
            return best_static.saturating_add(1);
        }

        best_existing.min(DEFAULT_ADDRESS_PRIORITY)
    }

    pub(in crate::node) async fn request_nostr_bootstrap(
        &mut self,
        peer_config: &PeerConfig,
    ) -> bool {
        if !self.config.node.discovery.nostr.enabled
            || self.config.node.discovery.nostr.policy
                == crate::config::NostrDiscoveryPolicy::Disabled
        {
            return false;
        }
        let Some(bootstrap) = self.nostr_discovery.clone() else {
            return false;
        };
        let now_ms = Self::now_ms();
        if self.nostr_cooldown_applies_to_peer_config(peer_config)
            && let Some(cooldown_until_ms) = bootstrap.cooldown_until(&peer_config.npub, now_ms)
        {
            debug!(
                npub = %peer_config.npub,
                cooldown_secs = cooldown_until_ms.saturating_sub(now_ms) / 1000,
                "Skipping Nostr traversal request while peer is in cooldown"
            );
            return false;
        }
        bootstrap.set_outbound_admission(self.open_discovery_outbound_admission_check());
        bootstrap.set_direct_refresh_admission(self.outbound_direct_refresh_admission_check());
        if !self.mesh_signaling_authorized_for_peer(peer_config) {
            debug!(
                npub = %peer_config.npub,
                "Rejecting NAT traversal without an authorized FIPS signaling peer"
            );
            return false;
        }
        let Ok(peer_identity) = PeerIdentity::from_pubkey_str(&peer_config.npub) else {
            return false;
        };
        if self.find_next_hop(peer_identity.node_addr()).is_none() {
            debug!(
                npub = %peer_config.npub,
                "Deferring NAT traversal until an authenticated FIPS signaling route exists"
            );
            self.maybe_initiate_lookup(peer_identity.node_addr()).await;
            return false;
        }
        let started = bootstrap
            .request_connect_with_mesh_signaling(peer_config.clone(), true)
            .await;
        if started {
            info!(
                npub = %peer_config.npub,
                "Started background UDP NAT traversal attempt"
            );
        } else {
            debug!(
                npub = %peer_config.npub,
                "Background UDP NAT traversal attempt already in progress"
            );
        }
        true
    }

    pub(super) fn nostr_cooldown_applies_to_peer_config(&self, peer_config: &PeerConfig) -> bool {
        !peer_config.auto_reconnect || !self.mesh_signaling_authorized_for_peer(peer_config)
    }

    pub(in crate::node) fn mesh_signaling_authorized_for_peer(
        &self,
        peer_config: &PeerConfig,
    ) -> bool {
        self.configured_peers
            .peer_addr_for_npub(&peer_config.npub)
            .is_some()
            || PeerIdentity::from_pubkey_str(&peer_config.npub).is_ok_and(|identity| {
                self.peers.contains_key(identity.node_addr())
                    && self.dataplane_has_fsp_owner(identity.node_addr())
            })
    }

    pub(super) fn overlay_endpoint_to_peer_address(
        endpoint: &OverlayEndpointAdvert,
        priority: u8,
        seen_at_ms: u64,
    ) -> Option<PeerAddress> {
        let transport = match endpoint.transport {
            OverlayTransportKind::Udp => "udp",
            OverlayTransportKind::Tcp => "tcp",
            OverlayTransportKind::Tor => "tor",
            OverlayTransportKind::WebRtc => "webrtc",
            OverlayTransportKind::WebSocket => "websocket",
        };
        let priority = if endpoint.transport == OverlayTransportKind::WebSocket {
            200
        } else {
            priority
        };
        Some(
            PeerAddress::with_priority(transport, endpoint.addr.clone(), priority)
                .learned()
                .with_seen_at_ms(seen_at_ms),
        )
    }

    pub(crate) fn overlay_endpoint_auto_connect_allowed(
        &self,
        endpoint: &OverlayEndpointAdvert,
    ) -> bool {
        match endpoint.transport {
            OverlayTransportKind::WebRtc => self
                .config
                .transports
                .webrtc
                .iter()
                .any(|(_, config)| config.auto_connect()),
            OverlayTransportKind::WebSocket => {
                self.config.transports.websocket.iter().next().is_some()
            }
            _ => true,
        }
    }

    pub(super) async fn attempt_peer_address_list(
        &mut self,
        peer_config: &PeerConfig,
        peer_identity: PeerIdentity,
        allow_bootstrap_nat: bool,
        addresses: &[PeerAddress],
    ) -> Result<(), NodeError> {
        let mut attempted = false;
        let mut local_route_error = None;
        let peer_node_addr = *peer_identity.node_addr();
        let mut concrete_budget = self.path_candidate_attempt_budget(&peer_node_addr);
        let mut started_candidate_this_pass = false;

        for addr in addresses {
            if addr.transport == "udp" && addr.addr.eq_ignore_ascii_case("nat") {
                if !allow_bootstrap_nat {
                    continue;
                }
                if self.request_nostr_bootstrap(peer_config).await {
                    attempted = true;
                    continue;
                }
                debug!(npub = %peer_config.npub, "No Nostr overlay runtime for udp:nat address");
                continue;
            }

            if addr.transport == "webrtc" && self.find_next_hop(&peer_node_addr).is_none() {
                debug!(
                    npub = %peer_config.npub,
                    "Deferring WebRTC upgrade until a FIPS route can carry link negotiation"
                );
                self.maybe_initiate_lookup(&peer_node_addr).await;
                continue;
            }

            let (transport_id, remote_addr) = if addr.transport == "ethernet" {
                match self.resolve_ethernet_addr(&addr.addr) {
                    Ok(result) => result,
                    Err(e) => {
                        debug!(
                            transport = %addr.transport,
                            addr = %addr.addr,
                            error = %e,
                            "Failed to resolve Ethernet address"
                        );
                        continue;
                    }
                }
            } else if addr.transport == "ble" {
                #[cfg(bluer_available)]
                {
                    match self.resolve_ble_addr(&addr.addr) {
                        Ok(result) => result,
                        Err(e) => {
                            debug!(
                                transport = %addr.transport,
                                addr = %addr.addr,
                                error = %e,
                                "Failed to resolve BLE address"
                            );
                            continue;
                        }
                    }
                }
                #[cfg(not(bluer_available))]
                {
                    debug!(transport = %addr.transport, "BLE transport not available on this build");
                    continue;
                }
            } else {
                let tid = if addr.transport == "udp"
                    && let Ok(remote_socket_addr) = addr.addr.parse::<SocketAddr>()
                {
                    match self
                        .find_udp_transport_for_remote_addr(remote_socket_addr, addr.provenance)
                    {
                        Some((id, _)) => id,
                        None => {
                            debug!(
                                transport = %addr.transport,
                                addr = %addr.addr,
                                "No compatible operational UDP transport for address"
                            );
                            continue;
                        }
                    }
                } else {
                    match self.find_transport_for_type(&addr.transport) {
                        Some(id) => id,
                        None => {
                            debug!(
                                transport = %addr.transport,
                                addr = %addr.addr,
                                "No operational transport for address type"
                            );
                            continue;
                        }
                    }
                };
                (tid, TransportAddr::from_string(&addr.addr))
            };

            let remote_addr = match self.canonical_transport_addr(transport_id, remote_addr) {
                Ok(remote_addr) => remote_addr,
                Err(error) => {
                    debug!(
                        transport = %addr.transport,
                        addr = %addr.addr,
                        error = %error,
                        "Invalid transport address"
                    );
                    continue;
                }
            };

            if self.is_connecting_to_peer_on_path(&peer_node_addr, transport_id, &remote_addr) {
                attempted = true;
                let rearmed = self
                    .session_direct_degradation
                    .has_pending_validation(&peer_node_addr)
                    && self.rearm_pending_outbound_handshake_on_path(
                        &peer_node_addr,
                        transport_id,
                        &remote_addr,
                        Self::now_ms(),
                    );
                if rearmed {
                    debug!(
                        npub = %peer_config.npub,
                        transport_id = %transport_id,
                        remote_addr = %remote_addr,
                        "Re-armed in-flight candidate for direct-path recovery"
                    );
                } else {
                    debug!(
                        npub = %peer_config.npub,
                        transport_id = %transport_id,
                        remote_addr = %remote_addr,
                        "Skipping duplicate in-flight candidate path"
                    );
                }
                continue;
            }

            if concrete_budget == 0 && self.active_peer_matches_candidate(&peer_node_addr, addr) {
                debug!(
                    npub = %peer_config.npub,
                    transport_id = %transport_id,
                    remote_addr = %remote_addr,
                    "Skipping active current path while candidate race budget is exhausted"
                );
                continue;
            }

            if concrete_budget == 0
                && !started_candidate_this_pass
                && self.reclaim_lower_priority_inflight_candidate_for_peer(&peer_node_addr, addr)
            {
                concrete_budget = self.path_candidate_attempt_budget(&peer_node_addr);
            }

            if concrete_budget == 0 {
                debug!(
                    npub = %peer_config.npub,
                    max_candidates = MAX_PARALLEL_PATH_CANDIDATES_PER_PEER,
                    "Path candidate race budget exhausted"
                );
                break;
            }

            match self
                .initiate_connection(transport_id, remote_addr, peer_identity)
                .await
            {
                Ok(()) => {
                    attempted = true;
                    started_candidate_this_pass = true;
                    concrete_budget = concrete_budget.saturating_sub(1);
                }
                Err(e @ NodeError::AccessDenied(_)) => return Err(e),
                Err(e) => {
                    if e.is_local_route_unavailable() && local_route_error.is_none() {
                        local_route_error = Some(e.to_string());
                    }
                    debug!(
                        npub = %peer_config.npub,
                        transport_id = %transport_id,
                        error = %e,
                        "Connection attempt failed, trying next address"
                    );
                }
            }
        }

        if attempted {
            return Ok(());
        }

        if let Some(error) = local_route_error {
            return Err(NodeError::LocalRouteUnavailable(error));
        }

        Err(NodeError::NoTransportForType(format!(
            "no operational transport for any of {}'s addresses",
            peer_config.npub
        )))
    }

    pub(super) async fn queue_open_discovery_retries(
        &mut self,
        bootstrap: &std::sync::Arc<NostrDiscovery>,
    ) {
        self.run_open_discovery_sweep(bootstrap, None, "per-tick")
            .await;
    }

    pub(in crate::node) fn queue_active_fallback_direct_retries(&mut self) {
        let now_ms = Self::now_ms();
        let peer_configs = self
            .configured_peers
            .auto_connect_peer_configs()
            .filter(|(node_addr, peer_config)| {
                !self.retry_pending.contains_key(node_addr)
                    && self.peers.contains_key(node_addr)
                    && !self.is_connecting_to_peer(node_addr)
                    && self.active_peer_should_keep_direct_retry(node_addr, peer_config)
            })
            .map(|(node_addr, peer_config)| (*node_addr, peer_config.clone()))
            .collect::<Vec<_>>();

        for (node_addr, peer_config) in peer_configs {
            let mut state = crate::node::retry::RetryState::new(peer_config);
            state.reconnect = true;
            state.retry_after_ms = now_ms;
            self.retry_pending.insert(node_addr, state);

            debug!(
                peer = %self.peer_display_name(&node_addr),
                "Queued direct-path retry for active fallback peer"
            );
        }
    }

    /// Open-discovery cache sweep. Iterates the cached overlay adverts and
    /// queues retries for non-configured, not-yet-connected peers.
    ///
    /// `max_age_secs`, if set, filters out adverts whose `created_at` is
    /// older than `now - max_age_secs`. The per-tick sweep passes `None`
    /// (relies on the cache's own `valid_until_ms` filter); the one-shot
    /// startup sweep passes `Some(startup_sweep_max_age_secs)`.
    ///
    /// `caller` is a short label included in log lines so per-tick and
    /// startup sweeps are distinguishable in operator-facing logs.
    pub(in crate::node) async fn run_open_discovery_sweep(
        &mut self,
        bootstrap: &std::sync::Arc<NostrDiscovery>,
        max_age_secs: Option<u64>,
        caller: &'static str,
    ) {
        if !self.config.node.discovery.nostr.enabled
            || self.config.node.discovery.nostr.policy != crate::config::NostrDiscoveryPolicy::Open
        {
            return;
        }

        // Requested clients stop ambient growth once a router is sendable,
        // including a legacy router that requires compatibility fallback.
        // Isolated clients still need discovery to bootstrap or recover; a
        // client-only neighbor cannot provide that forwarding path.
        // A WebSocket listener is an operator-selected public adjacency: its
        // open-discovery budget exists to admit authenticated inbound clients,
        // not to turn every ambient relay advert into an outbound connection.
        // Keep scanning adverts so configured-peer retries can be expedited,
        // while leaving ambient peers to dial the advertised listener URL.
        let client_has_uplink = self.config.is_leaf_only()
            && self
                .peers
                .values()
                .any(|peer| peer.can_send() && !peer.client_only);
        let allow_ambient_outbound = !client_has_uplink
            && !self.transports.values().any(|transport| {
                matches!(transport, crate::transport::TransportHandle::WebSocket(_))
                    && transport.accept_connections()
            });

        let now_ms = Self::now_ms();
        let now_secs = now_ms / 1000;
        if !allow_ambient_outbound {
            // Only configured auto-reconnect peers waiting on a future retry
            // can be expedited when ambient outbound discovery is disabled.
            // Skip scanning/decoding ambient relay adverts entirely when none
            // are waiting (the steady-state idle path for mobile clients and
            // WebSocket listeners).
            let expeditable: Vec<(NodeAddr, [u8; 32])> = self
                .retry_pending
                .iter()
                .filter_map(|(node_addr, state)| {
                    if !state.peer_config.auto_reconnect || state.retry_after_ms <= now_ms {
                        return None;
                    }
                    let (identity, _) = self.configured_peers.peer_identity(node_addr)?;
                    Some((*node_addr, identity.pubkey_bytes()))
                })
                .collect();
            if expeditable.is_empty() {
                return;
            }
            for (configured_addr, pubkey_bytes) in expeditable {
                if bootstrap
                    .cooldown_until_pubkey_bytes(pubkey_bytes, now_ms)
                    .is_some()
                {
                    continue;
                }
                let Some((_, created_at_secs)) = bootstrap
                    .cached_advert_endpoints_with_created_at_for_pubkey_bytes(pubkey_bytes)
                    .await
                else {
                    continue;
                };
                if let Some(max_age) = max_age_secs
                    && now_secs.saturating_sub(created_at_secs) > max_age
                {
                    continue;
                }
                if let Some(state) = self.retry_pending.get_mut(&configured_addr)
                    && state.peer_config.auto_reconnect
                    && state.retry_after_ms > now_ms
                {
                    state.retry_after_ms = now_ms;
                    debug!(
                        caller = %caller,
                        peer = %self.peer_display_name(&configured_addr),
                        advert_age_secs = now_secs.saturating_sub(created_at_secs),
                        "Expediting configured-peer retry after fresh overlay advert"
                    );
                }
            }
            return;
        }

        let mut enqueue_budget = self.open_discovery_enqueue_budget_configured();
        if enqueue_budget == 0 {
            debug!(
                caller = %caller,
                "open-discovery sweep: enqueue budget is 0, skipping"
            );
            return;
        }

        let mut candidates = bootstrap.cached_open_discovery_candidates_with_keys(64).await;
        if self
            .config
            .node
            .discovery
            .nostr
            .open_discovery_trust_ratings_enabled
        {
            let candidate_npubs = candidates
                .iter()
                .map(|(_, npub, _, _)| npub.clone())
                .collect::<Vec<_>>();
            let trust_scores = bootstrap.trust_scores_for_npubs(&candidate_npubs).await;
            candidates = order_open_discovery_candidates(
                candidates,
                &trust_scores,
                enqueue_budget,
                self.config
                    .node
                    .discovery
                    .nostr
                    .open_discovery_newcomer_probe_slots,
            );
        }
        let cached_count = candidates.len();
        let mut enqueued = 0usize;
        let mut skipped_age = 0usize;
        let mut skipped_configured = 0usize;
        let mut skipped_self = 0usize;
        let mut skipped_connected = 0usize;
        let mut skipped_retry_pending = 0usize;
        let mut skipped_connecting = 0usize;
        let skipped_ambient_outbound = 0usize;
        let mut skipped_no_endpoints = 0usize;
        let mut skipped_invalid_npub = 0usize;
        let mut skipped_cooldown = 0usize;

        for (pubkey_bytes, npub, endpoints, created_at_secs) in candidates {
            if enqueue_budget == 0 {
                break;
            }

            if let Some(max_age) = max_age_secs
                && now_secs.saturating_sub(created_at_secs) > max_age
            {
                skipped_age = skipped_age.saturating_add(1);
                continue;
            }

            let node_addr = node_addr_from_pubkey_bytes(&pubkey_bytes);
            if self.configured_peers.contains(&node_addr) {
                // Configured peers don't go through the open-discovery
                // enqueue path — their `PeerConfig` is already in
                // `self.config.peers()`, so the regular retry queue is
                // what drives their reconnect. But on cold start with
                // NAT'd peers, every initial `initiate_peer_connection`
                // fails (no overlay data yet, static cache hints empty
                // or stale), each pushes the peer into `retry_pending`
                // with exponential backoff (5/10/20/40/80s), and by the
                // time the next backoff slot fires the Nostr advert is
                // already cached — we just don't act on it for ~80s.
                //
                // The arrival of an advert (which this sweep sees) means
                // we now have a path to dial. If the peer's retry is
                // scheduled in the future, pull it forward to "now" so
                // the next `process_pending_retries` tick fires it
                // immediately. The retry path (`initiate_peer_retry_
                // connection` → `try_peer_addresses`) then refetches
                // the advert and dials it — no behavioral change
                // beyond schedule timing.
                if bootstrap
                    .cooldown_until_pubkey_bytes(pubkey_bytes, now_ms)
                    .is_some()
                {
                    skipped_cooldown = skipped_cooldown.saturating_add(1);
                    skipped_configured = skipped_configured.saturating_add(1);
                    continue;
                }
                if let Some(state) = self.retry_pending.get_mut(&node_addr)
                    && state.peer_config.auto_reconnect
                    && state.retry_after_ms > now_ms
                {
                    state.retry_after_ms = now_ms;
                    debug!(
                        caller = %caller,
                        peer = %self.peer_display_name(&node_addr),
                        advert_age_secs = now_secs.saturating_sub(created_at_secs),
                        "Expediting configured-peer retry after fresh overlay advert"
                    );
                }
                skipped_configured = skipped_configured.saturating_add(1);
                continue;
            }

            if node_addr == *self.identity.node_addr() {
                skipped_self = skipped_self.saturating_add(1);
                continue;
            }
            if self.peers.contains_key(&node_addr) {
                // An authenticated physical adjacency is already usable.
                // Better paths may still arrive through ordinary link
                // negotiation, but cached ambient adverts must not turn every
                // WSS client into permanent direct-upgrade retry work.
                skipped_connected = skipped_connected.saturating_add(1);
                continue;
            }
            if self.retry_pending.contains_key(&node_addr) {
                skipped_retry_pending = skipped_retry_pending.saturating_add(1);
                continue;
            }
            if bootstrap
                .cooldown_until_pubkey_bytes(pubkey_bytes, now_ms)
                .is_some()
            {
                skipped_cooldown = skipped_cooldown.saturating_add(1);
                continue;
            }
            let connecting = self.peers.connection_values().any(|conn| {
                conn.expected_identity()
                    .map(|id| id.node_addr() == &node_addr)
                    .unwrap_or(false)
            });
            if connecting {
                skipped_connecting = skipped_connecting.saturating_add(1);
                continue;
            }

            let mut addresses = Vec::new();
            let mut priority = 120u8;
            let seen_at_ms = Self::now_ms();
            for endpoint in endpoints {
                if !self.overlay_endpoint_auto_connect_allowed(&endpoint) {
                    continue;
                }
                let Some(candidate) =
                    Self::overlay_endpoint_to_peer_address(&endpoint, priority, seen_at_ms)
                else {
                    continue;
                };
                if addresses.iter().any(|existing: &PeerAddress| {
                    existing.transport == candidate.transport && existing.addr == candidate.addr
                }) {
                    continue;
                }
                addresses.push(candidate);
                priority = priority.saturating_add(1);
            }
            if addresses.is_empty() {
                skipped_no_endpoints = skipped_no_endpoints.saturating_add(1);
                continue;
            }

            let peer_identity = match PeerIdentity::from_slice(&pubkey_bytes) {
                Ok(identity) => identity,
                Err(_) => {
                    skipped_invalid_npub = skipped_invalid_npub.saturating_add(1);
                    continue;
                }
            };

            if !self.application_admits_peer(&peer_identity)
                || !self.peer_acl.acl().check(&peer_identity).allowed()
            {
                continue;
            }
            self.register_identity(node_addr, peer_identity.pubkey_full());

            let mut state = crate::node::retry::RetryState::new(PeerConfig {
                npub: npub.clone(),
                alias: None,
                addresses,
                connect_policy: ConnectPolicy::AutoConnect,
                // Cached open-discovery adverts are ambient candidates, not
                // configured peers. Keep their retries finite so failed or
                // stale adverts honor the normal traversal cooldown instead
                // of becoming permanent background reconnect work.
                auto_reconnect: false,
                discovery_fallback_transit: false,
            });
            state.retry_after_ms = now_ms;
            state.expires_at_ms = Some(self.open_discovery_retry_expires_at_ms(now_ms));
            self.retry_pending.insert(node_addr, state);
            info!(
                caller = %caller,
                peer = %peer_identity.short_npub(),
                advert_age_secs = now_secs.saturating_sub(created_at_secs),
                "open-discovery sweep: queued retry for cached advert"
            );
            enqueue_budget = enqueue_budget.saturating_sub(1);
            enqueued = enqueued.saturating_add(1);
        }

        // Always log a one-line summary on the startup sweep so operators
        // can verify it ran. Per-tick sweeps are noisier; only summarize
        // when something happened.
        let total_skipped = skipped_age
            + skipped_configured
            + skipped_self
            + skipped_connected
            + skipped_retry_pending
            + skipped_connecting
            + skipped_ambient_outbound
            + skipped_no_endpoints
            + skipped_invalid_npub
            + skipped_cooldown;
        let should_summarize = caller == "startup" || enqueued > 0;
        if should_summarize {
            info!(
                caller = %caller,
                cached = cached_count,
                queued = enqueued,
                skipped_age = skipped_age,
                skipped_configured = skipped_configured,
                skipped_self = skipped_self,
                skipped_connected = skipped_connected,
                skipped_retry_pending = skipped_retry_pending,
                skipped_connecting = skipped_connecting,
                skipped_ambient_outbound = skipped_ambient_outbound,
                skipped_no_endpoints = skipped_no_endpoints,
                skipped_invalid_npub = skipped_invalid_npub,
                skipped_cooldown = skipped_cooldown,
                skipped_total = total_skipped,
                "open-discovery sweep complete"
            );
        }
    }

    /// One-shot startup sweep: runs once after the configured settle
    /// delay, iterating the cached overlay adverts and queueing retries
    /// for any peer with a recent enough advert that we haven't already
    /// configured statically or established a link to.
    ///
    /// Gated identically to [`run_open_discovery_sweep`]: requires
    /// `node.discovery.nostr.enabled` and `policy == open`.
    pub(super) async fn maybe_run_startup_open_discovery_sweep(
        &mut self,
        bootstrap: &std::sync::Arc<NostrDiscovery>,
    ) {
        if self.startup_open_discovery_sweep_done {
            return;
        }
        if !self.config.node.discovery.nostr.enabled
            || self.config.node.discovery.nostr.policy != crate::config::NostrDiscoveryPolicy::Open
        {
            // Mark done so we don't keep re-checking on every tick.
            self.startup_open_discovery_sweep_done = true;
            return;
        }
        let Some(started_at_ms) = self.nostr_discovery_started_at_ms else {
            return;
        };
        let now_ms = Self::now_ms();
        let delay_ms = self
            .config
            .node
            .discovery
            .nostr
            .startup_sweep_delay_secs
            .saturating_mul(1000);
        if now_ms < started_at_ms.saturating_add(delay_ms) {
            return;
        }

        let max_age_secs = self.config.node.discovery.nostr.startup_sweep_max_age_secs;
        self.run_open_discovery_sweep(bootstrap, Some(max_age_secs), "startup")
            .await;
        self.startup_open_discovery_sweep_done = true;
    }

    pub(super) fn available_outbound_slots(&self) -> usize {
        let connection_used = self
            .peers
            .connection_len()
            .saturating_add(self.pending_connects.len());
        let connection_slots = if self.max_connections == 0 {
            usize::MAX
        } else {
            self.max_connections.saturating_sub(connection_used)
        };

        let peer_slots = if self.max_peers == 0 {
            usize::MAX
        } else if self.has_neighbor_preparation_opportunity(Self::now_ms()) {
            1
        } else {
            self.max_peers.saturating_sub(self.peers.len())
        };

        let link_slots = if self.max_links == 0 {
            usize::MAX
        } else {
            self.max_links.saturating_sub(self.links.len())
        };

        connection_slots.min(peer_slots).min(link_slots)
    }

    pub(in crate::node) fn open_discovery_enqueue_budget_configured(&self) -> usize {
        let current_open_discovery_active = self
            .peers
            .keys()
            .filter(|node_addr| !self.configured_peers.contains(node_addr))
            .count();
        let current_open_discovery_pending = self
            .retry_pending
            .iter()
            .filter(|(node_addr, _)| !self.configured_peers.contains(node_addr))
            .count();

        let cap_remaining = self
            .config
            .node
            .discovery
            .nostr
            .open_discovery_max_pending
            .saturating_sub(current_open_discovery_active)
            .saturating_sub(current_open_discovery_pending);

        cap_remaining.min(self.available_outbound_slots())
    }

    #[cfg(test)]
    pub(in crate::node) fn open_discovery_enqueue_budget(
        &self,
        configured_addrs: &HashSet<NodeAddr>,
    ) -> usize {
        let current_open_discovery_active = self
            .peers
            .keys()
            .filter(|node_addr| !configured_addrs.contains(*node_addr))
            .count();
        let current_open_discovery_pending = self
            .retry_pending
            .iter()
            .filter(|(node_addr, _)| !configured_addrs.contains(*node_addr))
            .count();

        let cap_remaining = self
            .config
            .node
            .discovery
            .nostr
            .open_discovery_max_pending
            .saturating_sub(current_open_discovery_active)
            .saturating_sub(current_open_discovery_pending);

        cap_remaining.min(self.available_outbound_slots())
    }

    pub(super) fn open_discovery_retry_expires_at_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_add(
            self.config
                .node
                .discovery
                .nostr
                .advert_ttl_secs
                .saturating_mul(1000)
                .saturating_mul(OPEN_DISCOVERY_RETRY_LIFETIME_MULTIPLIER),
        )
    }
}

include!("nostr_candidates.rs");
