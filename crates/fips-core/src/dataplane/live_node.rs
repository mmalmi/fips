#[derive(Clone, Debug, Eq, PartialEq)]
struct DataplaneLiveFmpIngressRoute {
    transport_id: TransportId,
    receiver_idx: u32,
    route: DataplaneIngressRoute,
}

impl DataplaneLiveFmpIngressRoute {
    fn owner(&self) -> OwnerId {
        self.route.owner
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DataplaneLiveFspIngressRoute {
    source_addr: NodeAddr,
    route: DataplaneIngressRoute,
}

impl DataplaneLiveFspIngressRoute {
    fn owner(&self) -> OwnerId {
        self.route.owner
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DataplaneLiveTunRoute {
    dest_addr: NodeAddr,
    route: DataplaneTunOutboundRoute,
}

impl DataplaneLiveTunRoute {
    fn owner(&self) -> OwnerId {
        self.route.owner()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DataplaneLiveEndpointRoute {
    dest_addr: NodeAddr,
    route: DataplaneEndpointDataRoute,
}

impl DataplaneLiveEndpointRoute {
    fn owner(&self) -> OwnerId {
        self.route.owner()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct DataplaneLiveOwnerRoutes {
    fmp_ingress: Vec<DataplaneLiveFmpIngressRoute>,
    fsp_ingress: Vec<DataplaneLiveFspIngressRoute>,
    tun_destinations: Vec<DataplaneLiveTunRoute>,
    endpoint_destinations: Vec<DataplaneLiveEndpointRoute>,
    source_paths: Vec<FspPath>,
}

impl DataplaneLiveOwnerRoutes {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn push_fmp_ingress(
        &mut self,
        transport_id: TransportId,
        receiver_idx: u32,
        route: DataplaneIngressRoute,
    ) {
        self.fmp_ingress.push(DataplaneLiveFmpIngressRoute {
            transport_id,
            receiver_idx,
            route,
        });
    }

    pub(crate) fn push_fsp_ingress(&mut self, source_addr: NodeAddr, route: DataplaneIngressRoute) {
        self.fsp_ingress
            .push(DataplaneLiveFspIngressRoute { source_addr, route });
    }

    pub(crate) fn push_tun_destination(
        &mut self,
        dest_addr: NodeAddr,
        route: DataplaneTunOutboundRoute,
    ) {
        self.tun_destinations
            .push(DataplaneLiveTunRoute { dest_addr, route });
    }

    pub(crate) fn push_endpoint_destination(
        &mut self,
        dest_addr: NodeAddr,
        route: DataplaneEndpointDataRoute,
    ) {
        self.endpoint_destinations
            .push(DataplaneLiveEndpointRoute { dest_addr, route });
    }

    fn has_owner_mismatch(&self, owner: OwnerId) -> bool {
        self.fmp_ingress.iter().any(|route| route.owner() != owner)
            || self.fsp_ingress.iter().any(|route| route.owner() != owner)
            || self
                .tun_destinations
                .iter()
                .any(|route| route.owner() != owner)
            || self
                .endpoint_destinations
                .iter()
                .any(|route| route.owner() != owner)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DataplaneLiveOwnerError {
    UnknownOwner,
    OwnerMismatch,
}

#[derive(Debug, Default)]
pub(crate) struct DataplaneLiveTurnFirsts {
    pub(crate) raw_packet: Option<ReceivedPacket>,
    pub(crate) fast_ingress: Option<DataplaneFastIngressBatch>,
    pub(crate) endpoint_data_batch: Option<NodeEndpointDataBatch>,
    pub(crate) tun_packet: Option<Vec<u8>>,
    pub(crate) raw_ingress_prefetch: bool,
}

#[derive(Debug)]
pub(crate) struct DataplaneLiveNode {
    driver: DataplaneTurnDriver,
    crypto_worker: DataplaneAeadWorkerPool,
    routes: DataplaneLiveRouteTable,
    fmp_handshake_candidates: DataplaneFmpHandshakeCandidates,
    fast_ingress_capacity: usize,
    deferred_endpoint_data_batches: Vec<NodeEndpointDataBatch>,
    deferred_tun_packets: Vec<Vec<u8>>,
    deferred_raw_ingress: VecDeque<DataplaneDeferredRawIngress>,
    empty_raw_ingress: VecDeque<DataplaneRawIngress>,
    direct_fsp_reassembler: DataplaneDirectFspReassembler,
    fmp_report_deadline: Option<std::time::Instant>,
    #[cfg(test)]
    pub(crate) fsp_route_replacements: u64,
    adaptive_hops: HashMap<NodeAddr, NodeAddr>,
    fsp_owner_next_hops: HashMap<NodeAddr, Option<NodeAddr>>,
    fsp_owners_by_next_hop: HashMap<NodeAddr, Vec<NodeAddr>>,
    fsp_owners_without_next_hop: std::collections::HashSet<NodeAddr>,
    fsp_next_hops_missing_fmp: std::collections::HashSet<NodeAddr>,
}

pub(crate) struct DataplaneLiveTurnIo<'a> {
    // First packets remain admissible when there is no live input channel.
    pub(crate) endpoint_data_rx: Option<&'a mut EndpointDataBatchRx>,
    pub(crate) endpoint_limit: usize,
    pub(crate) tun_outbound_rx: Option<&'a mut TunOutboundRx>,
    pub(crate) tun_limit: usize,
    pub(crate) endpoint_tx: &'a EndpointEventSender,
    pub(crate) transports: &'a HashMap<TransportId, TransportHandle>,
    pub(crate) crypto_limit: usize,
    pub(crate) transport_send_batch_packets: usize,
}

impl DataplaneLiveNode {
    pub(crate) fn set_originated_session_observer(&mut self, observer: Option<Arc<dyn OriginatedSessionObserver>>) {
        self.driver.mover.cancel_source_admissions(None);
        self.driver.originated_session_observer = observer;
    }

    pub(crate) fn new(config: AdmissionConfig) -> Self {
        let worker_capacity = config.total_capacity().max(1);
        Self {
            driver: DataplaneTurnDriver::new(config),
            crypto_worker: DataplaneAeadWorkerPool::new(worker_capacity),
            routes: DataplaneLiveRouteTable::default(),
            fmp_handshake_candidates: Arc::default(),
            fast_ingress_capacity: worker_capacity,
            deferred_endpoint_data_batches: Vec::new(),
            deferred_tun_packets: Vec::new(),
            deferred_raw_ingress: VecDeque::new(),
            empty_raw_ingress: VecDeque::new(),
            direct_fsp_reassembler: DataplaneDirectFspReassembler::default(),
            fmp_report_deadline: None,
            #[cfg(test)]
            fsp_route_replacements: 0,
            adaptive_hops: HashMap::new(),
            fsp_owner_next_hops: HashMap::new(),
            fsp_owners_by_next_hop: HashMap::new(),
            fsp_owners_without_next_hop: std::collections::HashSet::new(),
            fsp_next_hops_missing_fmp: std::collections::HashSet::new(),
        }
    }

    fn track_fsp_owner_next_hop(&mut self, dest: NodeAddr, next_hop: Option<NodeAddr>) {
        if self.fsp_owner_next_hops.get(&dest).copied().flatten() != next_hop || next_hop.is_none()
        {
            self.adaptive_hops.remove(&dest);
        }
        if let Some(previous) = self.fsp_owner_next_hops.insert(dest, next_hop) {
            if previous == next_hop {
                return;
            }
            match previous {
                Some(old_hop) => {
                    if let Some(dests) = self.fsp_owners_by_next_hop.get_mut(&old_hop) {
                        dests.retain(|entry| *entry != dest);
                        if dests.is_empty() {
                            self.fsp_owners_by_next_hop.remove(&old_hop);
                            self.fsp_next_hops_missing_fmp.remove(&old_hop);
                        }
                    }
                }
                None => {
                    self.fsp_owners_without_next_hop.remove(&dest);
                }
            }
        }
        match next_hop {
            Some(hop) => {
                let dests = self.fsp_owners_by_next_hop.entry(hop).or_default();
                if !dests.contains(&dest) {
                    dests.push(dest);
                }
                if !self.driver.has_owner(OwnerId::fmp_node(hop)) {
                    self.fsp_next_hops_missing_fmp.insert(hop);
                }
            }
            None => {
                self.fsp_owners_without_next_hop.insert(dest);
            }
        }
    }

    fn untrack_fsp_owner(&mut self, dest: NodeAddr) {
        self.adaptive_hops.remove(&dest);
        let Some(previous) = self.fsp_owner_next_hops.remove(&dest) else {
            return;
        };
        match previous {
            Some(old_hop) => {
                if let Some(dests) = self.fsp_owners_by_next_hop.get_mut(&old_hop) {
                    dests.retain(|entry| *entry != dest);
                    if dests.is_empty() {
                        self.fsp_owners_by_next_hop.remove(&old_hop);
                        self.fsp_next_hops_missing_fmp.remove(&old_hop);
                    }
                }
            }
            None => {
                self.fsp_owners_without_next_hop.remove(&dest);
            }
        }
    }

    pub(crate) fn fsp_owner_destinations_affected_by_fmp_update(
        &self,
        next_hop_addr: &NodeAddr,
        include_unresolved_transit: bool,
        extra_degraded: impl IntoIterator<Item = NodeAddr>,
    ) -> Vec<NodeAddr> {
        let mut seen = std::collections::HashSet::new();
        let mut affected = Vec::new();
        let mut push_unique = |dest: NodeAddr| {
            if seen.insert(dest) {
                affected.push(dest);
            }
        };
        if let Some(dests) = self.fsp_owners_by_next_hop.get(next_hop_addr) {
            for &dest in dests {
                push_unique(dest);
            }
        }
        if self.fsp_owner_next_hops.contains_key(next_hop_addr) {
            push_unique(*next_hop_addr);
        }
        if include_unresolved_transit {
            for &dest in &self.fsp_owners_without_next_hop {
                push_unique(dest);
            }
            for hop in &self.fsp_next_hops_missing_fmp {
                if let Some(dests) = self.fsp_owners_by_next_hop.get(hop) {
                    for &dest in dests {
                        push_unique(dest);
                    }
                }
            }
            for dest in extra_degraded {
                if self.fsp_owner_next_hops.contains_key(&dest) {
                    push_unique(dest);
                }
            }
        }
        affected
    }

    pub(crate) fn readiness_notify(&self) -> Arc<tokio::sync::Notify> {
        self.crypto_worker.readiness_notify()
    }

    #[cfg(test)]
    pub(crate) fn has_in_flight_crypto(&self) -> bool {
        self.crypto_worker.has_in_flight_work()
    }

    #[cfg(test)]
    pub(crate) fn force_worker_for_test(&mut self, force: bool) {
        self.crypto_worker.force_worker = force;
    }

    #[cfg(test)]
    pub(crate) fn hold_crypto_submissions(&mut self) {
        self.crypto_worker.hold_submissions();
    }

    #[cfg(test)]
    pub(crate) fn release_crypto_submissions(&mut self) {
        self.crypto_worker.release_submissions();
    }

    pub(crate) fn has_deferred_raw_ingress(&self) -> bool {
        !self.deferred_raw_ingress.is_empty()
    }

    pub(crate) fn has_runnable_output_work(&self) -> bool {
        self.driver.has_runnable_work()
    }

    pub(crate) fn has_runnable_work(&self) -> bool {
        if self.has_runnable_output_work() {
            return true;
        }
        if self.deferred_raw_ingress.is_empty() {
            return false;
        }
        let fsp_routes_version = self.routes.fsp_routes_version();
        let len = self.deferred_raw_ingress.len();
        if let Some(runnable) = self
            .driver
            .deferred_raw_cache
            .cached_runnable(fsp_routes_version, len)
        {
            return runnable;
        }
        let mut runnable = false;
        let mut min_expiry_ms = u64::MAX;
        for (packet, deferred_at_ms) in &self.deferred_raw_ingress {
            let entry_runnable = match packet {
                DataplaneDeferredIngress::Raw(packet) => {
                    packet.protocol != PacketProtocol::Fsp
                        || packet
                            .fsp_source
                            .is_some_and(|source| self.routes.fsp.contains_key(&source))
                }
                DataplaneDeferredIngress::Routed(_) => true,
            };
            if entry_runnable {
                runnable = true;
                break;
            }
            min_expiry_ms = min_expiry_ms.min(
                deferred_at_ms.saturating_add(DATAPLANE_DEFERRED_RAW_INGRESS_MAX_AGE_MS),
            );
        }
        self.driver
            .deferred_raw_cache
            .store(fsp_routes_version, len, runnable, min_expiry_ms);
        runnable
    }

    pub(crate) fn attach_established_fast_ingress(
        &self,
        packet_tx: &mut PacketTx,
    ) -> DataplaneFastIngressRx {
        let (sink, rx) = DataplaneEstablishedFastIngressSink::channel(
            self.routes.established_fast_ingress_snapshot(),
            self.fast_ingress_capacity,
        );
        packet_tx.set_fast_ingress_sink(Arc::new(sink));
        rx
    }

    pub(crate) fn set_established_fast_ingress_direct_fsp_sources(
        &self,
        sources: DataplaneDirectFspSources,
    ) {
        self.routes
            .set_established_fast_ingress_direct_fsp_sources(sources);
    }

    #[cfg(test)]
    pub(crate) fn register_owner(&mut self, owner: OwnerId, config: OwnerConfig) {
        self.driver.register_owner(owner, config);
        match owner.protocol() {
            PacketProtocol::Fsp => self.track_fsp_owner_next_hop(owner.node_addr(), None),
            PacketProtocol::Fmp => {
                self.fsp_next_hops_missing_fmp.remove(&owner.node_addr());
            }
        }
    }

    pub(crate) fn register_owner_if_missing(
        &mut self,
        owner: OwnerId,
        config: OwnerConfig,
    ) -> bool {
        if self.driver.has_owner(owner) {
            return false;
        }
        self.driver.register_owner(owner, config);
        match owner.protocol() {
            PacketProtocol::Fsp => self.track_fsp_owner_next_hop(owner.node_addr(), None),
            PacketProtocol::Fmp => {
                self.fsp_next_hops_missing_fmp.remove(&owner.node_addr());
            }
        }
        true
    }

    pub(crate) fn has_owner(&self, owner: OwnerId) -> bool {
        self.driver.has_owner(owner)
    }

    pub(crate) fn fsp_owner_destinations(&self) -> Vec<NodeAddr> {
        self.fsp_owner_next_hops.keys().copied().collect()
    }

    pub(crate) fn install_owner_fmp_session_routes(
        &mut self,
        owner: OwnerId,
        config: OwnerConfig,
        keys: OwnerCryptoKeys,
        path: TransportPath,
        routes: DataplaneLiveOwnerRoutes,
    ) -> Result<(), DataplaneLiveOwnerError> {
        if routes.has_owner_mismatch(owner) {
            return Err(DataplaneLiveOwnerError::OwnerMismatch);
        }
        let has_fmp_mmp = config.fmp_mmp.is_some();
        let Some(owner_state) = self.driver.owner_mut(owner) else {
            return Err(DataplaneLiveOwnerError::UnknownOwner);
        };
        if !owner_state.install_fmp_session(config, keys) {
            return Err(DataplaneLiveOwnerError::OwnerMismatch);
        }
        owner_state.set_active_path(path);
        if has_fmp_mmp {
            self.driver.mark_fmp_mmp_needs_scan(owner);
        }
        self.replace_registered_owner_routes(owner, routes);
        Ok(())
    }

    pub(crate) fn install_owner_fsp_session_routes(
        &mut self,
        owner: OwnerId,
        config: OwnerConfig,
        keys: OwnerCryptoKeys,
        mut routes: DataplaneLiveOwnerRoutes,
        wrap: Option<DataplaneFspWrapRoute>,
        path: Option<TransportPath>,
    ) -> Result<(), DataplaneLiveOwnerError> {
        if routes.has_owner_mismatch(owner) {
            return Err(DataplaneLiveOwnerError::OwnerMismatch);
        }
        let Some(owner_state) = self.driver.owner_mut(owner) else {
            return Err(DataplaneLiveOwnerError::UnknownOwner);
        };
        if !owner_state.install_fsp_session(config, keys) {
            return Err(DataplaneLiveOwnerError::OwnerMismatch);
        }
        owner_state.install_source_paths(std::mem::take(&mut routes.source_paths));
        if !owner_state.set_fsp_wrap_route(wrap) {
            return Err(DataplaneLiveOwnerError::OwnerMismatch);
        }
        match path {
            Some(path) => owner_state.set_active_path(path),
            None => owner_state.clear_active_path(),
        }
        let next_hop = owner_state.fsp_wrap_next_hop();

        self.track_fsp_owner_next_hop(owner.node_addr(), next_hop);
        self.replace_registered_owner_routes(owner, routes);
        Ok(())
    }

    pub(crate) fn set_owner_fsp_coords_warmup(
        &mut self,
        owner: OwnerId,
        remaining: u8,
        prefix: Vec<u8>,
    ) -> Result<(), DataplaneLiveOwnerError> {
        let Some(owner_state) = self.driver.owner_mut(owner) else {
            return Err(DataplaneLiveOwnerError::UnknownOwner);
        };
        if !owner_state.set_fsp_coords_warmup(remaining, prefix) {
            return Err(DataplaneLiveOwnerError::OwnerMismatch);
        }
        Ok(())
    }

    pub(crate) fn set_owner_fsp_epoch(
        &mut self,
        owner: OwnerId,
        current_k_bit: bool,
        previous_draining_k_bit: Option<bool>,
    ) -> Result<(), DataplaneLiveOwnerError> {
        let Some(owner_state) = self.driver.owner_mut(owner) else {
            return Err(DataplaneLiveOwnerError::UnknownOwner);
        };
        if !owner_state.set_fsp_epoch(current_k_bit, previous_draining_k_bit) {
            return Err(DataplaneLiveOwnerError::OwnerMismatch);
        }
        Ok(())
    }

    pub(crate) fn install_owner_fmp_pending_receive_epoch(
        &mut self,
        owner: OwnerId,
        pending_k_bit: bool,
        open: AeadKey,
        send_counter_authority: crate::noise::SendCounterAuthority,
    ) -> Result<(), DataplaneLiveOwnerError> {
        let Some(owner_state) = self.driver.owner_mut(owner) else {
            return Err(DataplaneLiveOwnerError::UnknownOwner);
        };
        if !owner_state.install_fmp_pending_receive_epoch(
            pending_k_bit,
            open,
            send_counter_authority,
        ) {
            return Err(DataplaneLiveOwnerError::OwnerMismatch);
        }
        Ok(())
    }

    pub(crate) fn install_owner_fsp_pending_epoch(
        &mut self,
        owner: OwnerId,
        pending_k_bit: bool,
        open: AeadKey,
        seal: AeadKey,
        send_counter_authority: crate::noise::SendCounterAuthority,
    ) -> Result<(), DataplaneLiveOwnerError> {
        let Some(owner_state) = self.driver.owner_mut(owner) else {
            return Err(DataplaneLiveOwnerError::UnknownOwner);
        };
        if !owner_state.install_fsp_pending_epoch(
            pending_k_bit,
            open,
            seal,
            send_counter_authority,
        ) {
            return Err(DataplaneLiveOwnerError::OwnerMismatch);
        }
        Ok(())
    }

    pub(crate) fn owner_active_path(
        &self,
        owner: OwnerId,
    ) -> Result<Option<TransportPath>, DataplaneLiveOwnerError> {
        if !self.driver.has_owner(owner) {
            return Err(DataplaneLiveOwnerError::UnknownOwner);
        }
        Ok(self.driver.owner_active_path(owner))
    }

    pub(crate) fn fsp_owner_activity(
        &self,
        node_addr: &NodeAddr,
    ) -> Option<DataplaneFspOwnerActivity> {
        self.driver
            .owner_fsp_activity(OwnerId::fsp_node(*node_addr))
    }

    pub(crate) fn fsp_owner_has_pending_receive_epoch(
        &self,
        node_addr: &NodeAddr,
        received_k_bit: bool,
    ) -> bool {
        self.driver.owner_has_fsp_pending_receive_epoch(
            OwnerId::fsp_node(*node_addr),
            received_k_bit,
        )
    }

    pub(crate) fn fmp_owner_has_pending_receive_epoch(
        &self,
        node_addr: &NodeAddr,
        received_k_bit: bool,
    ) -> bool {
        self.driver.owner_has_fmp_pending_receive_epoch(
            OwnerId::fmp_node(*node_addr),
            received_k_bit,
        )
    }

    pub(crate) fn confirm_fmp_owner_pending_receive_epoch(
        &mut self,
        node_addr: &NodeAddr,
        received_k_bit: bool,
    ) -> bool {
        self.driver
            .owner_mut(OwnerId::fmp_node(*node_addr))
            .is_some_and(|owner| owner.confirm_fmp_pending_receive_epoch(received_k_bit))
    }

    pub(crate) fn clear_fmp_owner_pending_receive_epoch(
        &mut self,
        node_addr: &NodeAddr,
    ) -> bool {
        self.driver
            .clear_owner_fmp_pending_receive_epoch(OwnerId::fmp_node(*node_addr))
    }

    pub(crate) fn fsp_mmp_snapshot(
        &self,
        node_addr: &NodeAddr,
    ) -> Option<DataplaneFspMmpSnapshot> {
        self.driver
            .owner_fsp_mmp_snapshot(OwnerId::fsp_node(*node_addr))
    }

    #[cfg(test)]
    pub(crate) fn fsp_ingress_routes_for_test(
        &self,
    ) -> std::sync::Arc<std::collections::HashMap<NodeAddr, DataplaneIngressRoute>> {
        self.routes.established_fast_ingress_snapshot().fsp_routes()
    }

    #[cfg(test)]
    pub(crate) fn fsp_coords_warmup_remaining_for_test(&mut self, dest: &NodeAddr) -> u8 {
        self.driver.owner_mut(OwnerId::fsp_node(*dest))
            .expect("FSP owner exists").fsp_coords_warmup_remaining()
    }

    pub(crate) fn fsp_owner_send_context(
        &self,
        node_addr: &NodeAddr,
    ) -> Option<DataplaneFspSendContext> {
        self.driver
            .owner_fsp_send_context(OwnerId::fsp_node(*node_addr))
    }

    pub(crate) fn clear_fsp_sent_wire_len(&mut self, dest_addr: &NodeAddr) -> bool {
        self.driver
            .owner_mut(OwnerId::fsp_node(*dest_addr))
            .is_some_and(OwnerState::clear_fsp_sent_wire_len)
    }

    #[cfg(test)]
    pub(crate) fn record_fsp_sent_wire_len_for_test(
        &mut self,
        dest_addr: NodeAddr,
        wire_len: usize,
    ) -> bool {
        self.driver
            .owner_mut(OwnerId::fsp_node(dest_addr))
            .is_some_and(|owner| owner.record_fsp_sent_wire_len_for_test(wire_len))
    }

    pub(crate) fn fsp_owner_next_hop(&self, node_addr: &NodeAddr) -> Option<NodeAddr> {
        self.fsp_owner_next_hops.get(node_addr).copied().flatten()
    }

    pub(crate) fn fmp_owner_send_context(
        &self,
        node_addr: &NodeAddr,
    ) -> Option<DataplaneFmpSendContext> {
        self.driver
            .owner_fmp_send_context(OwnerId::fmp_node(*node_addr))
    }

    pub(crate) fn fmp_link_metrics(
        &self,
        node_addr: &NodeAddr,
        now: std::time::Instant,
    ) -> Option<DataplaneFmpLinkMetrics> {
        self.driver
            .owner_fmp_link_metrics(OwnerId::fmp_node(*node_addr), now)
    }

    pub(crate) fn fmp_link_cost(&self, node_addr: &NodeAddr) -> Option<f64> {
        self.driver
            .owner_fmp_link_cost(OwnerId::fmp_node(*node_addr))
    }

    pub(crate) fn fmp_has_srtt(&self, node_addr: &NodeAddr) -> bool {
        self.driver
            .owner_fmp_has_srtt(OwnerId::fmp_node(*node_addr))
    }

    pub(crate) fn collect_fsp_mmp_reports(
        &mut self,
        now: std::time::Instant,
    ) -> DataplaneFspMmpReportBatch {
        self.driver.collect_fsp_mmp_reports(now)
    }

    pub(crate) fn record_fsp_mmp_send_result(
        &mut self,
        dest_addr: NodeAddr,
        success: bool,
    ) -> Option<DataplaneFspMmpReportingResumed> {
        self.driver
            .record_fsp_mmp_send_result(OwnerId::fsp_node(dest_addr), success)
    }

    pub(crate) fn seed_fsp_path_mtu(
        &mut self,
        dest_addr: NodeAddr,
        path_mtu: u16,
    ) -> Result<(), DataplaneFspMmpSkip> {
        self.driver
            .seed_fsp_path_mtu(OwnerId::fsp_node(dest_addr), path_mtu)
    }

    pub(crate) fn process_fsp_mmp_receiver_report(
        &mut self,
        source_addr: NodeAddr,
        rr: &crate::mmp::report::ReceiverReport,
        last_outbound_next_hop: Option<NodeAddr>,
        now_ms: u64,
        now: std::time::Instant,
        min_loss_sample: u64,
    ) -> Result<DataplaneFspReceiverReportResult, DataplaneFspMmpSkip> {
        self.driver.process_fsp_mmp_receiver_report(
            OwnerId::fsp_node(source_addr),
            rr,
            last_outbound_next_hop,
            now_ms,
            now,
            min_loss_sample,
        )
    }

    pub(crate) fn apply_fsp_path_mtu_signal(
        &mut self,
        dest_addr: NodeAddr,
        signal: crate::proto::mmp::PathMtuSignal,
    ) -> Result<DataplaneFspPathMtuApplyResult, DataplaneFspMmpSkip> {
        self.driver
            .apply_fsp_path_mtu_signal(OwnerId::fsp_node(dest_addr), signal)
    }

    pub(crate) fn min_fsp_rx_ages_by_next_hop(&self, now_ms: u64) -> HashMap<NodeAddr, u64> {
        self.driver.min_fsp_rx_ages_by_next_hop(now_ms)
    }

    pub(crate) fn min_fsp_rx_age_for_next_hop(
        &self,
        next_hop: &NodeAddr,
        now_ms: u64,
    ) -> Option<u64> {
        self.driver.min_fsp_rx_age_for_next_hop(next_hop, now_ms)
    }

    pub(crate) fn min_fsp_data_rx_age_for_next_hop(
        &self,
        next_hop: &NodeAddr,
        now_ms: u64,
    ) -> Option<u64> {
        self.driver
            .min_fsp_data_rx_age_for_next_hop(next_hop, now_ms)
    }

    #[cfg(test)]
    pub(crate) fn record_authenticated_fsp_session(
        &mut self,
        session: DataplaneAuthenticatedFspSession,
    ) -> Option<bool> {
        self.driver.record_authenticated_fsp_session(session)
    }

    pub(crate) fn record_fsp_decrypt_failure(&mut self, source_addr: NodeAddr) -> Option<u32> {
        self.driver
            .record_fsp_decrypt_failure(OwnerId::fsp_node(source_addr))
    }

    pub(crate) fn forget_fsp_data_route(
        &mut self,
        dest_addr: NodeAddr,
        next_hop: NodeAddr,
    ) -> bool {
        self.driver
            .owner_mut(OwnerId::fsp_node(dest_addr))
            .is_some_and(|owner| owner.forget_fsp_data_route(next_hop))
    }

    pub(crate) fn confirm_fsp_direct_path_validation(
        &mut self,
        dest_addr: NodeAddr,
        now_ms: u64,
    ) -> bool {
        self.driver
            .owner_mut(OwnerId::fsp_node(dest_addr))
            .is_some_and(|owner| {
                owner.confirm_fsp_direct_path_validation(ActivityTick::new(now_ms))
            })
    }

    pub(crate) fn invalidate_fsp_carrier_activity(
        &mut self,
        dest_addr: NodeAddr,
        next_hops: &[NodeAddr],
    ) -> bool {
        self.driver
            .owner_mut(OwnerId::fsp_node(dest_addr))
            .is_some_and(|owner| owner.invalidate_fsp_carrier_activity(next_hops))
    }

    pub(crate) fn clear_fsp_output_route(&mut self, dest_addr: NodeAddr) -> bool {
        let Some(owner) = self.driver.owner_mut(OwnerId::fsp_node(dest_addr)) else {
            return false;
        };
        if !owner.set_fsp_wrap_route(None) {
            return false;
        }
        owner.clear_active_path();
        self.track_fsp_owner_next_hop(dest_addr, None);
        true
    }

    #[cfg(test)]
    pub(crate) fn record_fsp_data_sent(
        &mut self,
        dest_addr: NodeAddr,
        next_hop: NodeAddr,
        bytes: usize,
        tick: ActivityTick,
    ) -> bool {
        self.driver
            .owner_mut(OwnerId::fsp_node(dest_addr))
            .is_some_and(|owner| owner.record_fsp_data_sent(next_hop, bytes, tick))
    }

    pub(crate) fn unregister_owner(&mut self, owner: OwnerId) {
        self.driver.unregister_owner(owner);
        self.routes.unregister_owner(owner);
        match owner.protocol() {
            PacketProtocol::Fsp => self.untrack_fsp_owner(owner.node_addr()),
            PacketProtocol::Fmp => {
                let hop = owner.node_addr();
                self.invalidate_adaptive_hop(hop);
                if self.fsp_owners_by_next_hop.contains_key(&hop) {
                    self.fsp_next_hops_missing_fmp.insert(hop);
                }
            }
        }
    }

    fn replace_registered_owner_routes(
        &mut self,
        owner: OwnerId,
        routes: DataplaneLiveOwnerRoutes,
    ) {
        self.routes.replace_owner_routes(owner, routes);
    }

    pub(crate) fn replace_owner_fsp_routes(
        &mut self,
        owner: OwnerId,
        mut routes: DataplaneLiveOwnerRoutes,
        wrap: Option<DataplaneFspWrapRoute>,
        path: Option<TransportPath>,
    ) -> Result<(), DataplaneLiveOwnerError> {
        if routes.has_owner_mismatch(owner) {
            return Err(DataplaneLiveOwnerError::OwnerMismatch);
        }
        let Some(owner_state) = self.driver.owner_mut(owner) else {
            return Err(DataplaneLiveOwnerError::UnknownOwner);
        };
        owner_state.install_source_paths(std::mem::take(&mut routes.source_paths));
        if !owner_state.set_fsp_wrap_route(wrap) {
            return Err(DataplaneLiveOwnerError::OwnerMismatch);
        }
        match path {
            Some(path) => owner_state.set_active_path(path),
            None => owner_state.clear_active_path(),
        }
        let next_hop = owner_state.fsp_wrap_next_hop();

        #[cfg(test)]
        {
            self.fsp_route_replacements += 1;
        }
        self.track_fsp_owner_next_hop(owner.node_addr(), next_hop);
        self.replace_registered_owner_routes(owner, routes);
        Ok(())
    }

    pub(crate) fn has_deferred_application_ingress(&self) -> bool {
        !self.deferred_endpoint_data_batches.is_empty() || !self.deferred_tun_packets.is_empty()
    }

    pub(crate) fn take_deferred_endpoint_data_batches(
        &mut self,
    ) -> Vec<NodeEndpointDataBatch> {
        std::mem::take(&mut self.deferred_endpoint_data_batches)
    }

    pub(crate) fn take_deferred_tun_packets(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.deferred_tun_packets)
    }

    pub(crate) async fn pump_turn_with_firsts_and_transport_batch<RI>(
        &mut self,
        fast_ingress: Option<DataplaneFastIngressBatch>,
        raw_ingress: &mut RI,
        raw_ingress_limit: usize,
        outbound_firsts: DataplaneLiveOutboundFirsts,
        io: DataplaneLiveTurnIo<'_>,
    ) -> DataplaneLiveNodeTurn
    where
        RI: DataplaneRawIngressSource,
    {
        let DataplaneLiveTurnIo {
            endpoint_data_rx,
            endpoint_limit,
            tun_outbound_rx,
            tun_limit,
            endpoint_tx,
            transports,
            crypto_limit,
            transport_send_batch_packets,
        } = io;
        let _turn_timer =
            crate::perf_profile::Timer::start(crate::perf_profile::Stage::DataplaneLiveTurn);
        self.crypto_worker.begin_live_turn();
        self.crypto_worker.record_perf_depths();
        let compact_endpoint_data = endpoint_tx.direct_sink().is_some();
        let summary = self
            .driver
            .start_aead_completion_turn(
                crypto_limit,
                compact_endpoint_data,
            );
        let turn = self.driver
            .pump_aead_live_node_route_table_turn_after_completion_with_firsts(
                DataplaneLivePumpRequest {
                    summary,
                    crypto_worker: &mut self.crypto_worker,
                    fast_ingress,
                    raw_ingress,
                    routes: &mut self.routes,
                    raw_ingress_limit,
                    endpoint_data_rx,
                    endpoint_limit,
                    tun_outbound_rx,
                    tun_limit,
                    outbound_firsts,
                    deferred_endpoint_data_batches: &mut self.deferred_endpoint_data_batches,
                    deferred_tun_packets: &mut self.deferred_tun_packets,
                    deferred_raw_ingress: &mut self.deferred_raw_ingress,
                    endpoint_tx,
                    transports,
                    crypto_limit,
                    transport_send_batch_packets,
                },
            )
            .await;
        if !self.deferred_raw_ingress.is_empty() && !turn.fsp_local_session_ingress().is_empty() {
            self.crypto_worker.readiness_notify().notify_one();
        }
        if self.has_runnable_work() {
            self.crypto_worker.readiness_notify().notify_one();
        }
        record_dataplane_live_turn_perf(&turn);
        turn
    }

    pub(crate) async fn pump_completion_output_turn_with_transport_batch(
        &mut self,
        collect_transport_sent_receipts: bool,
        io: DataplaneLiveTurnIo<'_>,
    ) -> DataplaneLiveNodeTurn {
        let crypto_limit = io.crypto_limit;
        let mut empty_raw_ingress = std::mem::take(&mut self.empty_raw_ingress);
        empty_raw_ingress.clear();
        let raw_ingress_limit = if self.deferred_raw_ingress.is_empty() {
            0
        } else {
            crypto_limit.max(1)
        };
        let turn = self
            .pump_turn_with_firsts_and_transport_batch(
                None,
                &mut empty_raw_ingress,
                raw_ingress_limit,
                DataplaneLiveOutboundFirsts {
                    collect_transport_sent_receipts,
                    ..Default::default()
                },
                DataplaneLiveTurnIo {
                    endpoint_limit: 0,
                    tun_limit: 0,
                    ..io
                },
            )
            .await;
        self.empty_raw_ingress = empty_raw_ingress;
        turn
    }

    pub(crate) async fn pump_packet_rx_turn_with_firsts_direct_fsp_sources_and_transport_batch(
        &mut self,
        packet_rx: &mut PacketRx,
        firsts: DataplaneLiveTurnFirsts,
        packet_limit: usize,
        direct_fsp_sources: DataplaneDirectFspSources,
        collect_transport_sent_receipts: bool,
        io: DataplaneLiveTurnIo<'_>,
    ) -> DataplaneLiveNodeTurn {
        let DataplaneLiveTurnFirsts {
            raw_packet,
            fast_ingress,
            endpoint_data_batch,
            tun_packet,
            raw_ingress_prefetch,
        } = firsts;
        let outbound_firsts = DataplaneLiveOutboundFirsts {
            endpoint_data_batch,
            tun_packet,
            collect_transport_sent_receipts,
            ..Default::default()
        };
        let mut direct_fsp_reassembler = std::mem::take(&mut self.direct_fsp_reassembler);
        let mut raw_ingress =
            DataplaneFmpPacketRxSource::with_first_direct_fsp_sources_and_reassembler(
                packet_rx,
                raw_packet,
                direct_fsp_sources,
                Some(&mut direct_fsp_reassembler),
                self.fmp_handshake_candidates.clone(),
            );
        let mut prefetched = std::mem::take(&mut self.empty_raw_ingress);
        prefetched.clear();
        let mut turn = if raw_ingress_prefetch && packet_limit > 0 {
            raw_ingress.drain_raw_ingress(packet_limit, |packet| {
                prefetched.push_back(packet);
            });
            self.pump_turn_with_firsts_and_transport_batch(
                fast_ingress,
                &mut prefetched,
                packet_limit,
                outbound_firsts,
                io,
            )
            .await
        } else {
            self.pump_turn_with_firsts_and_transport_batch(
                fast_ingress,
                &mut raw_ingress,
                packet_limit,
                outbound_firsts,
                io,
            )
            .await
        };
        // Older deferred records may consume the entire admission allowance.
        // Preserve every packet already removed from PacketRx, including the
        // caller's first packet, without reading or admitting any more packets.
        let remaining_first = usize::from(raw_ingress.first.is_some());
        raw_ingress.drain_raw_ingress(remaining_first, |packet| {
            prefetched.push_back(packet);
        });
        let control_ingress = raw_ingress.take_control_ingress();
        drop(raw_ingress);
        if !prefetched.is_empty() {
            let deferred_at_ms = crate::time::now_ms();
            self.driver.deferred_raw_cache.invalidate();
            self.deferred_raw_ingress.extend(
                prefetched.drain(..).map(|packet| (packet.into(), deferred_at_ms)),
            );
            if self.has_runnable_work() {
                self.crypto_worker.readiness_notify().notify_one();
            }
        }
        self.empty_raw_ingress = prefetched;
        turn.fmp_control_ingress = control_ingress;
        self.direct_fsp_reassembler = direct_fsp_reassembler;
        turn
    }
}

fn record_dataplane_live_turn_perf(turn: &DataplaneLiveNodeTurn) {
    if !crate::perf_profile::enabled() {
        return;
    }
    let summary = turn.summary();
    crate::perf_profile::record_event_count(
        crate::perf_profile::Event::DataplaneLivePreparedDispatched,
        summary.dispatched() as u64,
    );
    crate::perf_profile::record_event_count(
        crate::perf_profile::Event::DataplaneLiveCompletionsDrained,
        summary.completions() as u64,
    );
    crate::perf_profile::record_event_count(
        crate::perf_profile::Event::DataplaneLiveRetiredOutputs,
        summary.outputs() as u64,
    );
    crate::perf_profile::record_event_count(
        crate::perf_profile::Event::DataplaneLiveRetiredDrops,
        summary.drops() as u64,
    );
    for drop in turn.drops() {
        let event = match drop.reason() {
            PacketDropReason::SourcePolicy => crate::perf_profile::Event::DataplaneLiveDropSourcePolicy,
            PacketDropReason::Admission(reason) => {
                let reason_event = match reason {
                    AdmissionDropReason::Priority => {
                        crate::perf_profile::Event::DataplaneLiveDropAdmissionPriorityFull
                    }
                    AdmissionDropReason::Bulk | AdmissionDropReason::Background => {
                        crate::perf_profile::Event::DataplaneLiveDropAdmissionBulkFull
                    }
                };
                crate::perf_profile::record_event(reason_event);
                crate::perf_profile::record_event(dataplane_live_admission_source_event(
                    drop, reason,
                ));
                crate::perf_profile::Event::DataplaneLiveDropAdmission
            }
            PacketDropReason::UnknownOwner => {
                crate::perf_profile::Event::DataplaneLiveDropUnknownOwner
            }
            PacketDropReason::Replay => crate::perf_profile::Event::DataplaneLiveDropReplay,
            PacketDropReason::OwnerInFlightFull => {
                crate::perf_profile::Event::DataplaneLiveDropOwnerInFlightFull
            }
            PacketDropReason::StaleGeneration => {
                crate::perf_profile::Event::DataplaneLiveDropStaleGeneration
            }
            PacketDropReason::CounterExhausted => {
                crate::perf_profile::Event::DataplaneLiveDropCounterExhausted
            }
            PacketDropReason::StaleCompletionGeneration => {
                crate::perf_profile::Event::DataplaneLiveDropStaleCompletionGeneration
            }
            PacketDropReason::CryptoFailed => {
                crate::perf_profile::Event::DataplaneLiveDropCryptoFailed
            }
        };
        crate::perf_profile::record_event(event);
    }
    crate::perf_profile::record_event_count(
        crate::perf_profile::Event::DataplaneLiveOutputDrops,
        summary.outputs_dropped() as u64,
    );
}

fn dataplane_live_admission_source_event(
    drop: &PacketDrop,
    reason: AdmissionDropReason,
) -> crate::perf_profile::Event {
    match (drop.counter().is_some(), reason) {
        (true, AdmissionDropReason::Priority) => {
            crate::perf_profile::Event::DataplaneLiveDropAdmissionInboundPriorityFull
        }
        (true, AdmissionDropReason::Bulk | AdmissionDropReason::Background) => {
            crate::perf_profile::Event::DataplaneLiveDropAdmissionInboundBulkFull
        }
        (false, AdmissionDropReason::Priority) => {
            crate::perf_profile::Event::DataplaneLiveDropAdmissionOutboundPriorityFull
        }
        (false, AdmissionDropReason::Bulk | AdmissionDropReason::Background) => {
            crate::perf_profile::Event::DataplaneLiveDropAdmissionOutboundBulkFull
        }
    }
}
