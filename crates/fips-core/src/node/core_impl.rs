use super::*;

impl Node {
    fn new_dataplane_node() -> DataplaneNode {
        DataplaneLiveNode::new(AdmissionConfig::new(
            1024,
            FIPS_ENDPOINT_DIRECT_PACKET_QUEUE_MAX_PACKETS,
        ))
    }

    fn build_msg1_rate_limiter(config: &Config) -> HandshakeRateLimiter {
        let rate_limit_config = &config.node.rate_limit;
        let (derived_burst, derived_rate) = rate_limit::derive_established_bucket(
            config.node.limits.max_peers,
            config.node.rekey.after_secs,
            rate_limit_config.handshake_max_resends,
            rate_limit_config.handshake_burst,
            rate_limit_config.handshake_rate,
        );
        HandshakeRateLimiter::with_params(
            rate_limit::TokenBucket::with_params(
                rate_limit_config.handshake_burst,
                rate_limit_config.handshake_rate,
            ),
            rate_limit::TokenBucket::with_params(
                rate_limit_config
                    .established_handshake_burst
                    .unwrap_or(derived_burst),
                rate_limit_config
                    .established_handshake_rate
                    .unwrap_or(derived_rate),
            ),
            config.node.limits.max_pending_inbound,
        )
    }

    fn build_setup_rate_limiter(config: &Config) -> SessionSetupRateLimiter {
        let rate_limit = &config.node.rate_limit;
        let established = rate_limit::derive_established_bucket(
            config.node.limits.max_sessions,
            config.node.rekey.after_secs,
            rate_limit.handshake_max_resends,
            rate_limit.session_setup_burst,
            rate_limit.session_setup_rate,
        );
        SessionSetupRateLimiter::with_params(
            (
                rate_limit.session_setup_burst,
                rate_limit.session_setup_rate,
            ),
            established,
        )
    }

    pub(crate) fn set_host_network(
        &mut self,
        network: Option<Arc<dyn crate::host_network::HostNetwork>>,
    ) {
        self.host_network = network;
    }

    /// Create a new node from configuration.
    pub fn new(mut config: Config) -> Result<Self, NodeError> {
        config.validate()?;
        // Strict clients deliberately omit usable tree ancestry. Their own
        // sessions therefore use the existing authenticated reply-path mode.
        // Transit routers still require an explicit ReplyLearned deployment.
        if config.node.strict_client_only {
            config.node.routing.mode = RoutingMode::ReplyLearned;
        }
        let identity = config.create_identity()?;
        config.node.identity.replace_nsec(None);
        let node_addr = *identity.node_addr();
        let is_leaf_only = config.is_leaf_only();

        let mut startup_epoch = [0u8; 8];
        rand::rng().fill_bytes(&mut startup_epoch);

        let mut bloom_state = if is_leaf_only {
            BloomState::leaf_only(node_addr)
        } else {
            BloomState::new(node_addr)
        };
        bloom_state.set_update_debounce_ms(config.node.bloom.update_debounce_ms);

        let tun_state = if config.tun.enabled {
            TunState::Configured
        } else {
            TunState::Disabled
        };

        // Initialize tree state with signed self-declaration
        let mut tree_state = TreeState::new(node_addr);
        tree_state.set_leaf_only(is_leaf_only);
        tree_state.set_parent_hysteresis(config.node.tree.parent_hysteresis);
        tree_state.set_hold_down(config.node.tree.hold_down_secs);
        tree_state.set_flap_dampening(
            config.node.tree.flap_threshold,
            config.node.tree.flap_window_secs,
            config.node.tree.flap_dampening_secs,
        );
        tree_state
            .sign_declaration(&identity)
            .expect("signing own declaration should never fail");

        let coord_cache = CoordCache::new(
            config.node.cache.coord_size,
            config.node.cache.coord_ttl_secs.saturating_mul(1000),
        );
        let msg1_rate_limiter = Self::build_msg1_rate_limiter(&config);
        let setup_rate_limiter = Self::build_setup_rate_limiter(&config);

        let max_connections = config.node.limits.max_connections;
        let max_peers = config.node.limits.max_peers;
        let max_links = config.node.limits.max_links;
        let coords_response_interval_ms = config.node.session.coords_response_interval_ms;
        let backoff_base_secs = config.node.discovery.backoff_base_secs;
        let backoff_max_secs = config.node.discovery.backoff_max_secs;
        let forward_min_interval_secs = config.node.discovery.forward_min_interval_secs;

        let (host_map, peer_acl) = Self::host_map_and_peer_acl(&config);
        let configured_peers = ConfiguredPeerLookup::from_config(&config);
        let local_rendezvous =
            local_rendezvous::LocalRendezvous::new(&config, &identity, startup_epoch);

        Ok(Self {
            identity,
            startup_epoch,
            started_at: std::time::Instant::now(),
            config,
            host_network: None,
            state: NodeState::Created,
            is_leaf_only,
            tree_state,
            bloom_state,
            coord_cache,
            learned_routes: LearnedRouteTable::default(),
            session_direct_degradation: SessionDirectDegradation::default(),
            recent_requests: RecentDiscoveryRequests::default(),
            deferred_discovery_forwards: handlers::discovery::DeferredDiscoveryForwards::default(),
            transports: HashMap::new(),
            transport_rebind_packet_cutoffs_ms: HashMap::new(),
            #[cfg(feature = "host-ble-transport")]
            host_ble_io: None,
            transport_drops: TransportDropTracker::default(),
            transport_socket_drops: TransportDropTracker::default(),
            transport_namespace_drops: TransportDropTracker::default(),
            links: LinkRegistry::default(),
            packet_tx: None,
            packet_rx: None,
            dataplane: Self::new_dataplane_node(),
            deferred_dataplane_control_turns: VecDeque::new(),
            deferred_session_forwards: Default::default(),
            waiting_admissions: Default::default(),
            forwarding_policy: None,
            source_routes: HashMap::new(),
            source_paths: HashMap::new(),
            originated_session_observer: None,
            dataplane_fast_ingress_rx: None,
            dataplane_direct_fsp_sources: Arc::new(HashMap::new()),
            dataplane_direct_fsp_sources_dirty: true,
            dataplane_direct_fsp_sources_link_revision: 0,
            dataplane_transport_send_batch_packets: DATAPLANE_TRANSPORT_SEND_BATCH_PACKETS,
            peers: PeerLifecycleRegistry::default(),
            sessions: SessionRegistry::default(),
            identity_cache: IdentityCache::default(),
            pending_session_traffic: PendingSessionTrafficQueues::default(),
            pending_root_traffic: None,
            pending_lookups: handlers::discovery::PendingDiscoveryLookups::default(),
            pending_lookup_deadline_ms: None,
            max_connections,
            max_peers,
            max_links,
            neighbor_rotation: neighbor_rotation::NeighborRotation::default(),
            next_link_id: 1,
            next_transport_id: 1,
            stats: stats::NodeStats::new(),
            stats_history: stats_history::StatsHistory::new(),
            tun_state,
            tun_name: None,
            tun_tx: None,
            tun_outbound_rx: None,
            external_packet_tx: None,
            endpoint_control_rx: None,
            pending_endpoint_control: None,
            endpoint_data_rx: None,
            endpoint_events: EndpointEventRuntime::default(),
            endpoint_services: EndpointServiceRuntime::default(),
            tun_reader_handle: None,
            tun_writer_handle: None,
            #[cfg(target_os = "macos")]
            tun_shutdown_fd: None,
            dns_identity_rx: None,
            dns_task: None,
            dns_alias_tx: None,
            control_task: None,
            index_allocator: IndexAllocator::new(),
            pending_outbound: PendingOutboundHandshakes::default(),
            restart_dampener: HashMap::new(),
            msg1_rate_limiter,
            setup_rate_limiter,
            icmp_rate_limiter: IcmpRateLimiter::new(),
            routing_error_rate_limiter: RoutingErrorRateLimiter::new(),
            peer_error_budget: PeerErrorBudget::new(),
            coords_response_rate_limiter: RoutingErrorRateLimiter::with_interval(
                std::time::Duration::from_millis(coords_response_interval_ms),
            ),
            discovery_backoff: DiscoveryBackoff::with_params(backoff_base_secs, backoff_max_secs),
            discovery_forward_limiter: DiscoveryForwardRateLimiter::with_interval(
                std::time::Duration::from_secs(forward_min_interval_secs),
            ),
            discovery_sign_limiter: LookupSignRateLimiter::new(),
            pending_connects: Vec::new(),
            retry_pending: retry::PendingRouteRetries::default(),
            nostr_discovery: None,
            pending_mesh_signals: HashMap::new(),
            nostr_discovery_started_at_ms: None,
            lan_discovery: None,
            local_rendezvous,
            startup_open_discovery_sweep_done: false,
            bootstrap_transports: BootstrapTransports::default(),
            discovery_fallback_transit: DiscoveryFallbackTransit::default(),
            last_parent_reeval: None,
            pending_tree_announce_deadline_ms: None,
            tree_announce_retry_at_ms: 0,
            last_congestion_log: None,
            estimated_mesh_size: None,
            last_mesh_size_log: None,
            last_self_warn: None,
            local_send_failures: LocalSendFailures::default(),
            last_rx_loop_maintenance_timeout_at: None,
            peer_aliases: HashMap::new(),
            configured_peers,
            peer_acl,
            host_map,
            path_mtu_lookup: Arc::new(std::sync::RwLock::new(HashMap::new())),
            path_mtu_provenance: HashMap::new(),
        })
    }

    /// Create a node with a specific identity.
    ///
    /// This constructor validates cross-field config invariants before
    /// constructing the node, same as [`Node::new`].
    pub fn with_identity(identity: Identity, mut config: Config) -> Result<Self, NodeError> {
        config.validate()?;
        if config.node.strict_client_only {
            config.node.routing.mode = RoutingMode::ReplyLearned;
        }
        config.node.identity.replace_nsec(None);
        let node_addr = *identity.node_addr();
        let is_leaf_only = config.is_leaf_only();

        let mut startup_epoch = [0u8; 8];
        rand::rng().fill_bytes(&mut startup_epoch);

        let tun_state = if config.tun.enabled {
            TunState::Configured
        } else {
            TunState::Disabled
        };

        // Initialize tree state with signed self-declaration
        let mut tree_state = TreeState::new(node_addr);
        tree_state.set_leaf_only(is_leaf_only);
        tree_state.set_parent_hysteresis(config.node.tree.parent_hysteresis);
        tree_state.set_hold_down(config.node.tree.hold_down_secs);
        tree_state.set_flap_dampening(
            config.node.tree.flap_threshold,
            config.node.tree.flap_window_secs,
            config.node.tree.flap_dampening_secs,
        );
        tree_state
            .sign_declaration(&identity)
            .expect("signing own declaration should never fail");

        let mut bloom_state = if is_leaf_only {
            BloomState::leaf_only(node_addr)
        } else {
            BloomState::new(node_addr)
        };
        bloom_state.set_update_debounce_ms(config.node.bloom.update_debounce_ms);

        let coord_cache = CoordCache::new(
            config.node.cache.coord_size,
            config.node.cache.coord_ttl_secs.saturating_mul(1000),
        );
        let msg1_rate_limiter = Self::build_msg1_rate_limiter(&config);
        let setup_rate_limiter = Self::build_setup_rate_limiter(&config);

        let max_connections = config.node.limits.max_connections;
        let max_peers = config.node.limits.max_peers;
        let max_links = config.node.limits.max_links;
        let coords_response_interval_ms = config.node.session.coords_response_interval_ms;

        let (host_map, peer_acl) = Self::host_map_and_peer_acl(&config);
        let configured_peers = ConfiguredPeerLookup::from_config(&config);
        let local_rendezvous =
            local_rendezvous::LocalRendezvous::new(&config, &identity, startup_epoch);

        Ok(Self {
            identity,
            startup_epoch,
            started_at: std::time::Instant::now(),
            config,
            host_network: None,
            state: NodeState::Created,
            is_leaf_only,
            tree_state,
            bloom_state,
            coord_cache,
            learned_routes: LearnedRouteTable::default(),
            session_direct_degradation: SessionDirectDegradation::default(),
            recent_requests: RecentDiscoveryRequests::default(),
            deferred_discovery_forwards: handlers::discovery::DeferredDiscoveryForwards::default(),
            transports: HashMap::new(),
            transport_rebind_packet_cutoffs_ms: HashMap::new(),
            #[cfg(feature = "host-ble-transport")]
            host_ble_io: None,
            transport_drops: TransportDropTracker::default(),
            transport_socket_drops: TransportDropTracker::default(),
            transport_namespace_drops: TransportDropTracker::default(),
            links: LinkRegistry::default(),
            packet_tx: None,
            packet_rx: None,
            dataplane: Self::new_dataplane_node(),
            deferred_dataplane_control_turns: VecDeque::new(),
            deferred_session_forwards: Default::default(),
            waiting_admissions: Default::default(),
            forwarding_policy: None,
            source_routes: HashMap::new(),
            source_paths: HashMap::new(),
            originated_session_observer: None,
            dataplane_fast_ingress_rx: None,
            dataplane_direct_fsp_sources: Arc::new(HashMap::new()),
            dataplane_direct_fsp_sources_dirty: true,
            dataplane_direct_fsp_sources_link_revision: 0,
            dataplane_transport_send_batch_packets: DATAPLANE_TRANSPORT_SEND_BATCH_PACKETS,
            peers: PeerLifecycleRegistry::default(),
            sessions: SessionRegistry::default(),
            identity_cache: IdentityCache::default(),
            pending_session_traffic: PendingSessionTrafficQueues::default(),
            pending_root_traffic: None,
            pending_lookups: handlers::discovery::PendingDiscoveryLookups::default(),
            pending_lookup_deadline_ms: None,
            max_connections,
            max_peers,
            max_links,
            neighbor_rotation: neighbor_rotation::NeighborRotation::default(),
            next_link_id: 1,
            next_transport_id: 1,
            stats: stats::NodeStats::new(),
            stats_history: stats_history::StatsHistory::new(),
            tun_state,
            tun_name: None,
            tun_tx: None,
            tun_outbound_rx: None,
            external_packet_tx: None,
            endpoint_control_rx: None,
            pending_endpoint_control: None,
            endpoint_data_rx: None,
            endpoint_events: EndpointEventRuntime::default(),
            endpoint_services: EndpointServiceRuntime::default(),
            tun_reader_handle: None,
            tun_writer_handle: None,
            #[cfg(target_os = "macos")]
            tun_shutdown_fd: None,
            dns_identity_rx: None,
            dns_task: None,
            dns_alias_tx: None,
            control_task: None,
            index_allocator: IndexAllocator::new(),
            pending_outbound: PendingOutboundHandshakes::default(),
            restart_dampener: HashMap::new(),
            msg1_rate_limiter,
            setup_rate_limiter,
            icmp_rate_limiter: IcmpRateLimiter::new(),
            routing_error_rate_limiter: RoutingErrorRateLimiter::new(),
            peer_error_budget: PeerErrorBudget::new(),
            coords_response_rate_limiter: RoutingErrorRateLimiter::with_interval(
                std::time::Duration::from_millis(coords_response_interval_ms),
            ),
            discovery_backoff: DiscoveryBackoff::new(),
            discovery_forward_limiter: DiscoveryForwardRateLimiter::new(),
            discovery_sign_limiter: LookupSignRateLimiter::new(),
            pending_connects: Vec::new(),
            retry_pending: retry::PendingRouteRetries::default(),
            nostr_discovery: None,
            pending_mesh_signals: HashMap::new(),
            nostr_discovery_started_at_ms: None,
            lan_discovery: None,
            local_rendezvous,
            startup_open_discovery_sweep_done: false,
            bootstrap_transports: BootstrapTransports::default(),
            discovery_fallback_transit: DiscoveryFallbackTransit::default(),
            last_parent_reeval: None,
            pending_tree_announce_deadline_ms: None,
            tree_announce_retry_at_ms: 0,
            last_congestion_log: None,
            estimated_mesh_size: None,
            last_mesh_size_log: None,
            last_self_warn: None,
            local_send_failures: LocalSendFailures::default(),
            last_rx_loop_maintenance_timeout_at: None,
            peer_aliases: HashMap::new(),
            configured_peers,
            peer_acl,
            host_map,
            path_mtu_lookup: Arc::new(std::sync::RwLock::new(HashMap::new())),
            path_mtu_provenance: HashMap::new(),
        })
    }

    /// Create a node that negotiates client-only routing with capable peers.
    pub fn leaf_only(mut config: Config) -> Result<Self, NodeError> {
        config.node.leaf_only = true;
        Self::new(config)
    }

    pub(super) fn host_map_and_peer_acl(config: &Config) -> (Arc<HostMap>, acl::PeerAclReloader) {
        let base_host_map = HostMap::from_peer_configs(config.peers());
        if !config.node.system_files_enabled {
            return (
                Arc::new(base_host_map.clone()),
                acl::PeerAclReloader::memory_only(base_host_map),
            );
        }

        let mut host_map = base_host_map.clone();
        let hosts_path = std::path::PathBuf::from(crate::upper::hosts::DEFAULT_HOSTS_PATH);
        let hosts_file = HostMap::load_hosts_file(std::path::Path::new(
            crate::upper::hosts::DEFAULT_HOSTS_PATH,
        ));
        host_map.merge(hosts_file);
        let peer_acl = acl::PeerAclReloader::with_alias_sources(
            std::path::PathBuf::from(acl::DEFAULT_PEERS_ALLOW_PATH),
            std::path::PathBuf::from(acl::DEFAULT_PEERS_DENY_PATH),
            base_host_map,
            hosts_path,
        );
        (Arc::new(host_map), peer_acl)
    }

    /// Create transport instances from configuration.
    ///
    /// Returns a vector of TransportHandles for all configured transports.
    pub(super) async fn create_transports(&mut self, packet_tx: &PacketTx) -> Vec<TransportHandle> {
        let mut transports = Vec::new();

        // Collect UDP configs with optional names to avoid borrow conflicts
        let udp_instances: Vec<_> = self
            .config
            .transports
            .udp
            .iter()
            .map(|(name, config)| (name.map(|s| s.to_string()), config.clone()))
            .collect();
        let ipv4_bindings: HashSet<_> = udp_instances
            .iter()
            .filter(|(name, _)| name.is_some())
            .filter_map(|(_, config)| wildcard_udp_binding(config, false))
            .collect();

        // Create UDP transport instances
        for (name, udp_config) in udp_instances {
            let transport_id = self.allocate_transport_id();
            let ipv6_only = name.is_some()
                && wildcard_udp_binding(&udp_config, true)
                    .is_some_and(|binding| ipv4_bindings.contains(&binding));
            let udp = UdpTransport::new(transport_id, name, udp_config, packet_tx.clone())
                .with_ipv6_only(ipv6_only)
                .with_host_network(self.host_network.clone());
            transports.push(TransportHandle::Udp(udp));
        }

        #[cfg(feature = "sim-transport")]
        {
            let sim_instances: Vec<_> = self
                .config
                .transports
                .sim
                .iter()
                .map(|(name, config)| (name.map(|s| s.to_string()), config.clone()))
                .collect();

            for (name, sim_config) in sim_instances {
                let transport_id = self.allocate_transport_id();
                let mut sim = crate::transport::sim::SimTransport::new(
                    transport_id,
                    name,
                    sim_config,
                    packet_tx.clone(),
                );
                sim.set_local_pubkey(self.identity.pubkey());
                transports.push(TransportHandle::Sim(sim));
            }
        }

        // Create Ethernet transport instances where raw-socket support exists.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let eth_instances: Vec<_> = self
                .config
                .transports
                .ethernet
                .iter()
                .map(|(name, config)| (name.map(|s| s.to_string()), config.clone()))
                .collect();
            let xonly = self.identity.pubkey();
            for (name, eth_config) in eth_instances {
                let mut eth_config = eth_config;
                if eth_config.discovery_scope.is_none() {
                    eth_config.discovery_scope = self.lan_discovery_scope();
                }
                let transport_id = self.allocate_transport_id();
                let mut eth =
                    EthernetTransport::new(transport_id, name, eth_config, packet_tx.clone());
                eth.set_local_pubkey(xonly);
                transports.push(TransportHandle::Ethernet(eth));
            }
        }

        // Create TCP transport instances
        let tcp_instances: Vec<_> = self
            .config
            .transports
            .tcp
            .iter()
            .map(|(name, config)| (name.map(|s| s.to_string()), config.clone()))
            .collect();

        for (name, tcp_config) in tcp_instances {
            let transport_id = self.allocate_transport_id();
            let tcp = TcpTransport::new(transport_id, name, tcp_config, packet_tx.clone())
                .with_host_network(self.host_network.clone());
            transports.push(TransportHandle::Tcp(tcp));
        }

        let websocket_instances: Vec<_> = self
            .config
            .transports
            .websocket
            .iter()
            .map(|(name, config)| (name.map(str::to_string), config.clone()))
            .collect();
        for (name, websocket_config) in websocket_instances {
            let transport_id = self.allocate_transport_id();
            let websocket = WebSocketTransport::new(
                transport_id,
                name,
                websocket_config,
                packet_tx.clone(),
                &self.identity,
            )
            .with_host_network(self.host_network.clone());
            transports.push(TransportHandle::WebSocket(Box::new(websocket)));
        }

        // Create Tor transport instances
        let tor_instances: Vec<_> = self
            .config
            .transports
            .tor
            .iter()
            .map(|(name, config)| (name.map(|s| s.to_string()), config.clone()))
            .collect();

        for (name, tor_config) in tor_instances {
            let transport_id = self.allocate_transport_id();
            let tor = TorTransport::new(transport_id, name, tor_config, packet_tx.clone())
                .with_host_network(self.host_network.clone());
            transports.push(TransportHandle::Tor(tor));
        }

        let webrtc_instances: Vec<_> = self
            .config
            .transports
            .webrtc
            .iter()
            .map(|(name, config)| (name.map(|s| s.to_string()), config.clone()))
            .collect();

        #[cfg(feature = "webrtc-transport")]
        {
            for (name, webrtc_config) in webrtc_instances {
                let transport_id = self.allocate_transport_id();
                match WebRtcTransport::new_with_host_network(
                    transport_id,
                    name,
                    webrtc_config,
                    packet_tx.clone(),
                    &self.identity,
                    &self.config.node.discovery.nostr,
                    self.host_network.clone(),
                ) {
                    Ok(webrtc) => transports.push(TransportHandle::WebRtc(Box::new(webrtc))),
                    Err(err) => {
                        warn!(
                            transport_id = %transport_id,
                            error = %err,
                            "failed to initialize WebRTC transport"
                        );
                    }
                }
            }
        }
        #[cfg(not(feature = "webrtc-transport"))]
        if !webrtc_instances.is_empty() {
            warn!("WebRTC transport configured but this build lacks WebRTC transport support");
        }

        #[cfg(feature = "host-ble-transport")]
        {
            if let Some(io) = self.host_ble_io.take() {
                let (name, ble_config) = self
                    .config
                    .transports
                    .ble
                    .iter()
                    .next()
                    .map(|(name, config)| (name.map(str::to_string), config.clone()))
                    .unwrap_or((None, crate::config::BleConfig::default()));
                let transport_id = self.allocate_transport_id();
                let mut ble = crate::transport::ble::BleTransport::new(
                    transport_id,
                    name,
                    ble_config,
                    io,
                    packet_tx.clone(),
                );
                ble.set_local_pubkey(self.identity.pubkey().serialize());
                transports.push(TransportHandle::Ble(ble));
            } else if !self.config.transports.ble.is_empty() {
                warn!("host BLE configured without a platform adapter");
            }
        }

        // Create BLE transport instances
        #[cfg(all(bluer_available, not(feature = "host-ble-transport")))]
        {
            let ble_instances: Vec<_> = self
                .config
                .transports
                .ble
                .iter()
                .map(|(name, config)| (name.map(|s| s.to_string()), config.clone()))
                .collect();

            #[cfg(all(bluer_available, not(test)))]
            for (name, ble_config) in ble_instances {
                let transport_id = self.allocate_transport_id();
                let adapter = ble_config.adapter().to_string();
                let mtu = ble_config.mtu();
                match crate::transport::ble::io::BluerIo::new(&adapter, mtu).await {
                    Ok(io) => {
                        let mut ble = crate::transport::ble::BleTransport::new(
                            transport_id,
                            name,
                            ble_config,
                            io,
                            packet_tx.clone(),
                        );
                        ble.set_local_pubkey(self.identity.pubkey().serialize());
                        transports.push(TransportHandle::Ble(ble));
                    }
                    Err(e) => {
                        tracing::warn!(adapter = %adapter, error = %e, "failed to initialize BLE adapter");
                    }
                }
            }

            #[cfg(any(not(bluer_available), test))]
            if !ble_instances.is_empty() {
                #[cfg(not(test))]
                tracing::warn!("BLE transport configured but this build lacks BlueZ support");
            }
        }

        transports
    }

    #[cfg(feature = "host-ble-transport")]
    pub(crate) fn set_host_ble_io(&mut self, io: crate::transport::ble::host::HostBleIo) {
        self.host_ble_io = Some(io);
    }

    /// Find an operational transport that matches the given transport type name.
    ///
    /// Adopted UDP bootstrap transports are point-to-point sockets handed off
    /// from Nostr/STUN traversal. They must not be reused for ordinary
    /// `udp host:port` dials discovered through static config, mDNS, or overlay
    /// adverts: on macOS a `send_to` through the wrong adopted socket can fail
    /// with `EINVAL`, and even on platforms that allow it the packet would use
    /// the wrong 5-tuple/NAT mapping. Prefer configured transports and make the
    /// choice deterministic by lowest transport id instead of HashMap order.
    pub(super) fn find_transport_for_type(&self, transport_type: &str) -> Option<TransportId> {
        self.transports
            .iter()
            .filter(|(id, handle)| {
                handle.transport_type().name == transport_type
                    && handle.is_operational()
                    && !self.bootstrap_transports.contains(id)
                    && !self.is_local_rendezvous_transport(id)
            })
            .min_by_key(|(id, _)| id.as_u32())
            .map(|(id, _)| *id)
    }

    /// Resolve an Ethernet peer address ("interface/mac") to a transport ID
    /// and binary TransportAddr.
    ///
    /// Finds the Ethernet transport instance bound to the named interface
    /// and parses the MAC portion into a 6-byte TransportAddr.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn resolve_ethernet_addr(
        &self,
        addr_str: &str,
    ) -> Result<(TransportId, TransportAddr), NodeError> {
        let (iface, mac_str) = addr_str.split_once('/').ok_or_else(|| {
            NodeError::NoTransportForType(format!(
                "invalid Ethernet address format '{}': expected 'interface/mac'",
                addr_str
            ))
        })?;

        // Find the Ethernet transport bound to this interface
        let transport_id = self
            .transports
            .iter()
            .find(|(_, handle)| {
                handle.transport_type().name == "ethernet"
                    && handle.is_operational()
                    && handle.interface_name() == Some(iface)
            })
            .map(|(id, _)| *id)
            .ok_or_else(|| {
                NodeError::NoTransportForType(format!(
                    "no operational Ethernet transport for interface '{}'",
                    iface
                ))
            })?;

        let mac = crate::transport::ethernet::parse_mac_string(mac_str).map_err(|e| {
            NodeError::NoTransportForType(format!("invalid MAC in '{}': {}", addr_str, e))
        })?;

        Ok((transport_id, TransportAddr::from_bytes(&mac)))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(super) fn resolve_ethernet_addr(
        &self,
        _addr_str: &str,
    ) -> Result<(TransportId, TransportAddr), NodeError> {
        Err(NodeError::NoTransportForType(
            "Ethernet transport is not supported on this platform".to_string(),
        ))
    }

    /// Resolve a BLE address string (`"adapter/AA:BB:CC:DD:EE:FF"`) to a
    /// (TransportId, TransportAddr) pair by finding the BLE transport
    /// instance matching the adapter name.
    #[cfg(bluer_available)]
    pub(super) fn resolve_ble_addr(
        &self,
        addr_str: &str,
    ) -> Result<(TransportId, TransportAddr), NodeError> {
        let ta = TransportAddr::from_string(addr_str);
        let adapter = crate::transport::ble::addr::adapter_from_addr(&ta).ok_or_else(|| {
            NodeError::NoTransportForType(format!(
                "invalid BLE address format '{}': expected 'adapter/mac'",
                addr_str
            ))
        })?;

        // Find the BLE transport for this adapter
        let transport_id = self
            .transports
            .iter()
            .find(|(_, handle)| handle.transport_type().name == "ble" && handle.is_operational())
            .map(|(id, _)| *id)
            .ok_or_else(|| {
                NodeError::NoTransportForType(format!(
                    "no operational BLE transport for adapter '{}'",
                    adapter
                ))
            })?;

        // Validate the address format
        crate::transport::ble::addr::BleAddr::parse(addr_str).map_err(|e| {
            NodeError::NoTransportForType(format!("invalid BLE address '{}': {}", addr_str, e))
        })?;

        Ok((transport_id, TransportAddr::from_string(addr_str)))
    }
}

fn wildcard_udp_binding(
    config: &crate::config::UdpConfig,
    ipv6: bool,
) -> Option<(u16, Option<String>)> {
    if config.outbound_only() {
        return None;
    }
    let addr = config
        .bind_addr
        .as_deref()?
        .parse::<std::net::SocketAddr>()
        .ok()?;
    (addr.ip().is_unspecified() && addr.is_ipv6() == ipv6 && addr.port() != 0)
        .then(|| (addr.port(), config.bind_interface.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::rate_limit::Msg1Class;

    #[test]
    fn fsp_setup_maintenance_capacity_tracks_sessions_not_link_peers() {
        let mut config = Config::new();
        config.node.limits.max_peers = 1;
        config.node.limits.max_sessions = 3;
        config.node.rate_limit.session_setup_burst = 1;
        config.node.rate_limit.session_setup_rate = 0.001;

        let mut limiter = Node::build_setup_rate_limiter(&config);
        let link_peer = NodeAddr::from_bytes([0x42; 16]);
        for attempt in 1..=config.node.limits.max_sessions {
            assert!(
                limiter.try_admit(&link_peer, Msg1Class::EstablishedLink),
                "established FSP setup {attempt} must fit the configured session population"
            );
        }
        assert!(
            !limiter.try_admit(&link_peer, Msg1Class::EstablishedLink),
            "derived burst must remain bounded by max_sessions"
        );
    }
}
