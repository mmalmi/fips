#[derive(Debug)]
pub(crate) struct DataplaneLiveRouteTable {
    fmp: HashMap<FmpIngressRouteKey, DataplaneIngressRoute>,
    fsp: HashMap<NodeAddr, DataplaneIngressRoute>,
    tun_outbound: HashMap<FipsTunDestinationPrefix, DataplaneTunOutboundRoute>,
    endpoint: HashMap<NodeAddr, DataplaneEndpointDataRoute>,
    fmp_owner_keys: HashMap<OwnerId, Vec<FmpIngressRouteKey>>,
    fsp_owner_keys: HashMap<OwnerId, Vec<NodeAddr>>,
    tun_owner_keys: HashMap<OwnerId, Vec<FipsTunDestinationPrefix>>,
    endpoint_owner_keys: HashMap<OwnerId, Vec<NodeAddr>>,
    fsp_routes_version: u64,
    established_fast_ingress: DataplaneEstablishedFastIngressSnapshot,
}

impl Default for DataplaneLiveRouteTable {
    fn default() -> Self {
        Self {
            fmp: HashMap::new(),
            fsp: HashMap::new(),
            tun_outbound: HashMap::new(),
            endpoint: HashMap::new(),
            fmp_owner_keys: HashMap::new(),
            fsp_owner_keys: HashMap::new(),
            tun_owner_keys: HashMap::new(),
            endpoint_owner_keys: HashMap::new(),
            fsp_routes_version: 1,
            established_fast_ingress: DataplaneEstablishedFastIngressSnapshot::default(),
        }
    }
}

impl DataplaneLiveRouteTable {
    pub(crate) fn fsp_routes_version(&self) -> u64 {
        self.fsp_routes_version
    }

    fn bump_fsp_routes_version(&mut self) {
        self.fsp_routes_version = self.fsp_routes_version.wrapping_add(1).max(1);
    }

    pub(crate) fn established_fast_ingress_snapshot(
        &self,
    ) -> DataplaneEstablishedFastIngressSnapshot {
        self.established_fast_ingress.clone()
    }

    #[cfg(test)]
    pub(crate) fn register_fmp(
        &mut self,
        transport_id: TransportId,
        receiver_idx: u32,
        route: DataplaneIngressRoute,
    ) {
        let key = FmpIngressRouteKey::new(transport_id, receiver_idx);
        self.fmp.insert(key, route);
        let keys = self.fmp_owner_keys.entry(route.owner).or_default();
        if !keys.contains(&key) {
            keys.push(key);
        }
        self.established_fast_ingress
            .register_fmp(transport_id, receiver_idx, route);
    }

    #[cfg(test)]
    pub(crate) fn register_fsp(
        &mut self,
        source_addr: NodeAddr,
        route: DataplaneIngressRoute,
    ) {
        self.fsp.insert(source_addr, route);
        let keys = self.fsp_owner_keys.entry(route.owner).or_default();
        if !keys.contains(&source_addr) {
            keys.push(source_addr);
        }
        self.bump_fsp_routes_version();
        self.established_fast_ingress
            .register_fsp(source_addr, route);
    }

    pub(crate) fn set_established_fast_ingress_direct_fsp_sources(
        &self,
        sources: DataplaneDirectFspSources,
    ) {
        self.established_fast_ingress
            .set_direct_fsp_sources(sources);
    }

    pub(crate) fn register_tun_destination(
        &mut self,
        dest_addr: NodeAddr,
        route: DataplaneTunOutboundRoute,
    ) {
        let key = FipsTunDestinationPrefix::from_node_addr(dest_addr);
        let owner = route.owner();
        self.tun_outbound.insert(key, route);
        let keys = self.tun_owner_keys.entry(owner).or_default();
        if !keys.contains(&key) {
            keys.push(key);
        }
    }

    pub(crate) fn register_endpoint_destination(
        &mut self,
        dest_addr: NodeAddr,
        route: DataplaneEndpointDataRoute,
    ) {
        let owner = route.owner();
        self.endpoint.insert(dest_addr, route);
        let keys = self.endpoint_owner_keys.entry(owner).or_default();
        if !keys.contains(&dest_addr) {
            keys.push(dest_addr);
        }
    }

    pub(crate) fn unregister_owner(&mut self, owner: OwnerId) -> usize {
        let mut removed = 0usize;
        let mut removed_fmp = Vec::new();
        if let Some(keys) = self.fmp_owner_keys.remove(&owner) {
            for key in keys {
                if self.fmp.get(&key).is_some_and(|route| route.owner == owner) {
                    self.fmp.remove(&key);
                    removed_fmp.push(key);
                    removed += 1;
                }
            }
        }
        let mut removed_fsp = Vec::new();
        if let Some(keys) = self.fsp_owner_keys.remove(&owner) {
            for key in keys {
                if self.fsp.get(&key).is_some_and(|route| route.owner == owner) {
                    self.fsp.remove(&key);
                    removed_fsp.push(key);
                    removed += 1;
                }
            }
        }
        if let Some(keys) = self.tun_owner_keys.remove(&owner) {
            for key in keys {
                if self
                    .tun_outbound
                    .get(&key)
                    .is_some_and(|route| route.owner() == owner)
                {
                    self.tun_outbound.remove(&key);
                    removed += 1;
                }
            }
        }
        if let Some(keys) = self.endpoint_owner_keys.remove(&owner) {
            for key in keys {
                if self
                    .endpoint
                    .get(&key)
                    .is_some_and(|route| route.owner() == owner)
                {
                    self.endpoint.remove(&key);
                    removed += 1;
                }
            }
        }
        if !removed_fmp.is_empty() {
            self.established_fast_ingress.update_fmp(|routes| {
                for key in &removed_fmp {
                    if routes.get(key).is_some_and(|route| route.owner == owner) {
                        routes.remove(key);
                    }
                }
            });
        }
        if !removed_fsp.is_empty() {
            self.bump_fsp_routes_version();
            self.established_fast_ingress.update_fsp(|routes| {
                for key in &removed_fsp {
                    if routes.get(key).is_some_and(|route| route.owner == owner) {
                        routes.remove(key);
                    }
                }
            });
        }
        removed
    }

    pub(crate) fn replace_owner_routes(
        &mut self,
        owner: OwnerId,
        routes: DataplaneLiveOwnerRoutes,
    ) {
        let fmp_unchanged = match self.fmp_owner_keys.get(&owner) {
            None => routes.fmp_ingress.is_empty(),
            Some(old_keys) => {
                old_keys.len() == routes.fmp_ingress.len()
                    && old_keys.iter().all(|key| {
                        self.fmp.get(key).is_some_and(|existing| {
                            existing.owner == owner
                                && routes.fmp_ingress.iter().any(|incoming| {
                                    FmpIngressRouteKey::new(
                                        incoming.transport_id,
                                        incoming.receiver_idx,
                                    ) == *key
                                        && incoming.route == *existing
                                })
                        })
                    })
                    && routes.fmp_ingress.iter().all(|incoming| {
                        let key =
                            FmpIngressRouteKey::new(incoming.transport_id, incoming.receiver_idx);
                        self.fmp.get(&key) == Some(&incoming.route)
                    })
            }
        };
        if !fmp_unchanged {
            let mut removed_fmp = Vec::new();
            if let Some(old_keys) = self.fmp_owner_keys.remove(&owner) {
                for key in old_keys {
                    if self.fmp.get(&key).is_some_and(|route| route.owner == owner) {
                        self.fmp.remove(&key);
                        removed_fmp.push(key);
                    }
                }
            }
            let mut new_keys = Vec::with_capacity(routes.fmp_ingress.len());
            for incoming in &routes.fmp_ingress {
                let key = FmpIngressRouteKey::new(incoming.transport_id, incoming.receiver_idx);
                self.fmp.insert(key, incoming.route);
                if !new_keys.contains(&key) {
                    new_keys.push(key);
                }
            }
            if !new_keys.is_empty() {
                self.fmp_owner_keys.insert(owner, new_keys);
            }
            if !removed_fmp.is_empty() || !routes.fmp_ingress.is_empty() {
                let incoming_fmp = &routes.fmp_ingress;
                self.established_fast_ingress.update_fmp(|map| {
                    for key in &removed_fmp {
                        if map.get(key).is_some_and(|route| route.owner == owner) {
                            map.remove(key);
                        }
                    }
                    for incoming in incoming_fmp {
                        let key =
                            FmpIngressRouteKey::new(incoming.transport_id, incoming.receiver_idx);
                        map.insert(key, incoming.route);
                    }
                });
            }
        }

        let fsp_unchanged = match self.fsp_owner_keys.get(&owner) {
            None => routes.fsp_ingress.is_empty(),
            Some(old_keys) => {
                old_keys.len() == routes.fsp_ingress.len()
                    && old_keys.iter().all(|key| {
                        self.fsp.get(key).is_some_and(|existing| {
                            existing.owner == owner
                                && routes.fsp_ingress.iter().any(|incoming| {
                                    incoming.source_addr == *key && incoming.route == *existing
                                })
                        })
                    })
                    && routes
                        .fsp_ingress
                        .iter()
                        .all(|incoming| self.fsp.get(&incoming.source_addr) == Some(&incoming.route))
            }
        };
        if !fsp_unchanged {
            let mut removed_fsp = Vec::new();
            if let Some(old_keys) = self.fsp_owner_keys.remove(&owner) {
                for key in old_keys {
                    if self.fsp.get(&key).is_some_and(|route| route.owner == owner) {
                        self.fsp.remove(&key);
                        removed_fsp.push(key);
                    }
                }
            }
            let mut new_keys = Vec::with_capacity(routes.fsp_ingress.len());
            for incoming in &routes.fsp_ingress {
                self.fsp.insert(incoming.source_addr, incoming.route);
                if !new_keys.contains(&incoming.source_addr) {
                    new_keys.push(incoming.source_addr);
                }
            }
            if !new_keys.is_empty() {
                self.fsp_owner_keys.insert(owner, new_keys);
            }
            if !removed_fsp.is_empty() || !routes.fsp_ingress.is_empty() {
                self.bump_fsp_routes_version();
                let incoming_fsp = &routes.fsp_ingress;
                self.established_fast_ingress.update_fsp(|map| {
                    for key in &removed_fsp {
                        if map.get(key).is_some_and(|route| route.owner == owner) {
                            map.remove(key);
                        }
                    }
                    for incoming in incoming_fsp {
                        map.insert(incoming.source_addr, incoming.route);
                    }
                });
            }
        }

        if let Some(old_keys) = self.tun_owner_keys.remove(&owner) {
            for key in old_keys {
                if self
                    .tun_outbound
                    .get(&key)
                    .is_some_and(|route| route.owner() == owner)
                {
                    self.tun_outbound.remove(&key);
                }
            }
        }
        for route in routes.tun_destinations {
            self.register_tun_destination(route.dest_addr, route.route);
        }

        if let Some(old_keys) = self.endpoint_owner_keys.remove(&owner) {
            for key in old_keys {
                if self
                    .endpoint
                    .get(&key)
                    .is_some_and(|route| route.owner() == owner)
                {
                    self.endpoint.remove(&key);
                }
            }
        }
        for route in routes.endpoint_destinations {
            self.register_endpoint_destination(route.dest_addr, route.route);
        }
    }
}

impl DataplaneIngressRouter for DataplaneLiveRouteTable {
    fn route(
        &mut self,
        packet: &DataplaneRawIngress,
        header: DataplaneIngressHeader,
    ) -> Option<DataplaneIngressRoute> {
        match (packet.protocol, header) {
            (PacketProtocol::Fmp, DataplaneIngressHeader::Fmp(header)) => self
                .fmp
                .get(&FmpIngressRouteKey::new(
                    packet.transport_id,
                    header.receiver_idx(),
                ))
                .copied(),
            (PacketProtocol::Fsp, DataplaneIngressHeader::Fsp(_)) => packet
                .fsp_source
                .and_then(|source_addr| self.fsp.get(&source_addr).copied()),
            _ => None,
        }
    }
}

impl DataplaneLiveRouteTable {
    fn route_tun_outbound(
        &self,
        packet: &[u8],
        dest: FipsTunDestinationPrefix,
    ) -> Result<&DataplaneTunOutboundRoute, DataplaneTunOutboundDropReason> {
        self.tun_outbound
            .get(&dest)
            .ok_or(DataplaneTunOutboundDropReason::NoRoute)?
            .route_packet(packet)
    }

    fn route_endpoint_data_batch_into(
        &self,
        remote: PeerIdentity,
        payloads: Vec<EndpointDataPayload>,
        activity_tick: ActivityTick,
        send_token: Option<u64>,
        routed: &mut Vec<OutboundPacket>,
    ) -> Option<Vec<EndpointDataPayload>> {
        let Some(route) = self.endpoint.get(remote.node_addr()) else {
            return (!payloads.is_empty()).then_some(payloads);
        };
        route.route_payloads_into(payloads, activity_tick, send_token, routed);
        None
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DataplaneFmpControlIngress {
    packet: ReceivedPacket,
}

impl DataplaneFmpControlIngress {
    fn new(packet: ReceivedPacket) -> Self {
        Self { packet }
    }

    pub(crate) fn into_packet(self) -> ReceivedPacket {
        self.packet
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DataplaneDirectFspSource {
    pub(crate) source_addr: NodeAddr,
    pub(crate) path_mtu: u16,
}

// `None` keeps a key ambiguous after conflicting sources are merged.
type DataplaneDirectFspSourceMatch = Option<DataplaneDirectFspSource>;

#[derive(Clone, Debug, Default)]
pub(crate) struct DataplaneDirectFspTransportSources {
    pub(crate) exact: HashMap<TransportAddr, DataplaneDirectFspSource>,
    by_ip: HashMap<std::net::IpAddr, DataplaneDirectFspSourceMatch>,
    by_wildcard_port: HashMap<u16, DataplaneDirectFspSourceMatch>,
}

pub(crate) type DataplaneDirectFspSources =
    Arc<HashMap<TransportId, DataplaneDirectFspTransportSources>>;

pub(crate) fn dataplane_direct_fsp_sources_from_exact(
    sources: impl IntoIterator<Item = (TransportId, TransportAddr, DataplaneDirectFspSource)>,
) -> DataplaneDirectFspSources {
    let sources = sources.into_iter();
    let (lower_bound, _) = sources.size_hint();
    let mut exact_candidates = HashMap::<
        TransportId,
        HashMap<TransportAddr, DataplaneDirectFspSourceMatch>,
    >::new();
    for (transport_id, remote_addr, source) in sources {
        merge_dataplane_direct_fsp_source(
            exact_candidates
                .entry(transport_id)
                .or_insert_with(|| HashMap::with_capacity(lower_bound)),
            remote_addr,
            source,
        );
    }

    let mut by_transport = HashMap::with_capacity(exact_candidates.len());
    for (transport_id, candidates) in exact_candidates {
        let mut indexed = DataplaneDirectFspTransportSources {
            exact: HashMap::with_capacity(candidates.len()),
            by_ip: HashMap::with_capacity(candidates.len()),
            by_wildcard_port: HashMap::new(),
        };
        for (remote_addr, source) in candidates {
            let Some(source) = source else {
                continue;
            };
            if let Some(socket_addr) = direct_fsp_socket_addr(&remote_addr) {
                if socket_addr.ip().is_unspecified() {
                    merge_dataplane_direct_fsp_source(
                        &mut indexed.by_wildcard_port,
                        socket_addr.port(),
                        source,
                    );
                } else {
                    merge_dataplane_direct_fsp_source(
                        &mut indexed.by_ip,
                        socket_addr.ip(),
                        source,
                    );
                }
            }
            indexed.exact.insert(remote_addr, source);
        }
        by_transport.insert(transport_id, indexed);
    }

    Arc::new(by_transport)
}

pub(crate) fn lookup_direct_fsp_source(
    direct_fsp_sources: &DataplaneDirectFspSources,
    transport_id: TransportId,
    remote_addr: &TransportAddr,
) -> Option<DataplaneDirectFspSource> {
    let transport_sources = direct_fsp_sources.get(&transport_id)?;
    if let Some(source) = transport_sources.exact.get(remote_addr).copied() {
        return Some(source);
    }

    let remote_socket_addr = direct_fsp_socket_addr(remote_addr)?;
    if !remote_socket_addr.ip().is_unspecified()
        && let Some(source) = transport_sources.by_ip.get(&remote_socket_addr.ip())
    {
        return *source;
    }
    transport_sources
        .by_wildcard_port
        .get(&remote_socket_addr.port())
        .copied()
        .flatten()
}

fn merge_dataplane_direct_fsp_source<K: Eq + std::hash::Hash>(
    sources: &mut HashMap<K, DataplaneDirectFspSourceMatch>,
    key: K,
    source: DataplaneDirectFspSource,
) {
    let matched = sources.entry(key).or_insert(Some(source));
    match matched {
        Some(existing) if existing.source_addr == source.source_addr => {
            existing.path_mtu = existing.path_mtu.min(source.path_mtu);
        }
        _ => *matched = None,
    }
}

/// Drains live transport packets from `PacketRx` as dataplane ingress.
///
/// FSP direct transport ingress needs authenticated source context, so callers
/// pass a current transport-address classifier. Unflagged established packets
/// stay on the FMP path.
pub(crate) struct DataplaneFmpPacketRxSource<'a> {
    rx: &'a mut PacketRx,
    first: Option<ReceivedPacket>,
    direct_fsp_sources: DataplaneDirectFspSources,
    direct_fsp_reassembler: Option<&'a mut DataplaneDirectFspReassembler>,
    handshake_candidates: DataplaneFmpHandshakeCandidates,
    control_ingress: Vec<DataplaneFmpControlIngress>,
}

impl<'a> DataplaneFmpPacketRxSource<'a> {
    pub(crate) fn with_first_direct_fsp_sources_and_reassembler(
        rx: &'a mut PacketRx,
        first: Option<ReceivedPacket>,
        direct_fsp_sources: DataplaneDirectFspSources,
        direct_fsp_reassembler: Option<&'a mut DataplaneDirectFspReassembler>,
        handshake_candidates: DataplaneFmpHandshakeCandidates,
    ) -> Self {
        Self {
            rx,
            first,
            direct_fsp_sources,
            direct_fsp_reassembler,
            handshake_candidates,
            control_ingress: Vec::new(),
        }
    }

    pub(crate) fn take_control_ingress(&mut self) -> Vec<DataplaneFmpControlIngress> {
        std::mem::take(&mut self.control_ingress)
    }

    fn push_packet<F>(
        direct_fsp_sources: &DataplaneDirectFspSources,
        direct_fsp_reassembler: Option<&mut DataplaneDirectFspReassembler>,
        handshake_candidates: &DataplaneFmpHandshakeCandidates,
        control_ingress: &mut Vec<DataplaneFmpControlIngress>,
        packet: ReceivedPacket,
        push: &mut F,
    ) -> bool
    where
        F: FnMut(DataplaneRawIngress),
    {
        crate::perf_profile::record_since(
            crate::perf_profile::Stage::TransportRxLoopOwnedWait,
            packet.trace_rx_loop_owned_at,
        );
        let mut from_direct_fragment = false;
        let packet = match direct_fsp_reassembler {
            Some(reassembler)
                if dataplane_direct_fsp_transport_fragment_is_fragment(packet.data.as_slice()) =>
            {
                let Some(source) = lookup_direct_fsp_source(
                    direct_fsp_sources,
                    packet.transport_id,
                    &packet.remote_addr,
                )
                else {
                    return true;
                };
                if packet.data.len() > source.path_mtu as usize {
                    return true;
                }
                match reassembler.ingest_fragment(packet) {
                    DataplaneDirectFspReassemblyResult::Pending => return true,
                    DataplaneDirectFspReassemblyResult::Complete(packet) => {
                        from_direct_fragment = true;
                        packet
                    }
                    DataplaneDirectFspReassemblyResult::Dropped => return true,
                }
            }
            _ if dataplane_direct_fsp_transport_fragment_is_fragment(packet.data.as_slice()) => {
                return true;
            }
            _ => packet,
        };
        let packet = match classify_direct_fsp_packet(direct_fsp_sources, packet) {
            Ok(raw) => {
                push(raw);
                return true;
            }
            Err(packet) => packet,
        };
        if from_direct_fragment {
            return true;
        }
        match classify_live_fmp_packet(&packet) {
            LiveFmpPacketClass::Established
                if is_fmp_handshake_candidate(handshake_candidates, &packet) =>
            {
                control_ingress.push(DataplaneFmpControlIngress::new(packet));
                false
            }
            LiveFmpPacketClass::Established => {
                push(DataplaneRawIngress::from_live_received(
                    PacketProtocol::Fmp,
                    packet,
                ));
                true
            }
            LiveFmpPacketClass::Control => {
                control_ingress.push(DataplaneFmpControlIngress::new(packet));
                false
            }
            LiveFmpPacketClass::RawDrop => {
                push(DataplaneRawIngress::from_live_received(
                    PacketProtocol::Fmp,
                    packet,
                ));
                true
            }
        }
    }
}

impl DataplaneRawIngressSource for DataplaneFmpPacketRxSource<'_> {
    fn drain_raw_ingress<F>(&mut self, limit: usize, mut push: F) -> usize
    where
        F: FnMut(DataplaneRawIngress),
    {
        let mut drained = 0;
        let Self {
            rx,
            first,
            direct_fsp_sources,
            direct_fsp_reassembler,
            handshake_candidates,
            control_ingress,
        } = self;

        if drained < limit
            && let Some(packet) = first.take()
        {
            let keep_draining = Self::push_packet(
                direct_fsp_sources,
                direct_fsp_reassembler
                    .as_mut()
                    .map(|reassembler| &mut **reassembler),
                handshake_candidates,
                control_ingress,
                packet,
                &mut push,
            );
            drained += 1;
            if !keep_draining {
                return drained;
            }
        }
        drained += rx.drain_ready(limit.saturating_sub(drained), |packet| {
            Self::push_packet(
                direct_fsp_sources,
                direct_fsp_reassembler
                    .as_mut()
                    .map(|reassembler| &mut **reassembler),
                handshake_candidates,
                control_ingress,
                packet,
                &mut push,
            )
        });
        drained
    }
}

fn classify_direct_fsp_packet(
    direct_fsp_sources: &DataplaneDirectFspSources,
    packet: ReceivedPacket,
) -> Result<DataplaneRawIngress, ReceivedPacket> {
    let Ok(prefix) = FspWireHeader::parse_encrypted(packet.data.as_slice()) else {
        return Err(packet);
    };
    if prefix.flags() & crate::node::session_wire::FSP_FLAG_DIRECT_TRANSPORT == 0 {
        return Err(packet);
    }
    let Some(source) =
        lookup_direct_fsp_source(direct_fsp_sources, packet.transport_id, &packet.remote_addr)
    else {
        return Err(packet);
    };
    Ok(
        DataplaneRawIngress::from_live_received(PacketProtocol::Fsp, packet)
            .with_fsp_source(source.source_addr)
            .with_previous_hop(source.source_addr)
            .with_path_mtu(source.path_mtu),
    )
}

fn direct_fsp_socket_addr(addr: &TransportAddr) -> Option<std::net::SocketAddr> {
    addr.socket_addr()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LiveFmpPacketClass {
    Established,
    Control,
    RawDrop,
}

fn classify_live_fmp_packet(packet: &ReceivedPacket) -> LiveFmpPacketClass {
    if packet.data.len() < FMP_COMMON_PREFIX_SIZE {
        return LiveFmpPacketClass::RawDrop;
    }
    let Some(first) = packet.data.as_slice().first().copied() else {
        return LiveFmpPacketClass::RawDrop;
    };
    let version = first >> 4;
    let phase = first & 0x0f;
    if version == FMP_VERSION && phase == FMP_PHASE_ESTABLISHED {
        LiveFmpPacketClass::Established
    } else if version != FMP_VERSION || matches!(phase, FMP_PHASE_MSG1 | FMP_PHASE_MSG2) {
        LiveFmpPacketClass::Control
    } else {
        LiveFmpPacketClass::RawDrop
    }
}

pub(crate) trait DataplaneRawIngressSource {
    fn drain_raw_ingress<F>(&mut self, limit: usize, push: F) -> usize
    where
        F: FnMut(DataplaneRawIngress);
}
