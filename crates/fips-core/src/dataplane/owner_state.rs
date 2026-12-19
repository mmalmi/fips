impl OwnerState {
    pub(crate) fn new(owner: OwnerId, config: OwnerConfig) -> Self {
        Self {
            owner,
            generation: config.generation,
            in_flight_limit: config.in_flight_limit,
            in_flight: 0,
            bulk_in_flight: 0,
            background_in_flight: 0,
            next_order: 0,
            next_retire: 0,
            next_send_counter: config.next_send_counter,
            send_counter_authority: config.send_counter_authority,
            crypto_keys: None,
            previous_fmp_open: None,
            draining_generation: None,
            pending_fmp_open: None,
            pending_fmp_send_counter_authority: None,
            pending_fmp_k_bit: None,
            pending_fmp_authenticated_k_bit: None,
            pending_fmp_replay_window: None,
            previous_fsp_open: None,
            pending_fsp_open: None,
            pending_fsp_seal: None,
            pending_fsp_send_counter_authority: None,
            pending_fsp_k_bit: None,
            pending_fsp_replay_window: None,
            active_path: None,
            fmp_session_start_ms: config.fmp_session_start_ms,
            fmp_send_headers: config.fmp_send_headers,
            fmp_current_k_bit: config.fmp_current_k_bit.unwrap_or(false),
            fmp_previous_draining_k_bit: config.fmp_previous_draining_k_bit,
            fmp_mmp: config
                .fmp_mmp
                .map(|mmp| crate::mmp::MmpPeerState::new(&mmp.config, mmp.is_initiator)),
            fsp_session_start_ms: config.fsp_session_start_ms,
            fsp_send_headers: config.fsp_send_headers,
            fsp_current_k_bit: config.fsp_current_k_bit.unwrap_or(false),
            fsp_previous_draining_k_bit: config.fsp_previous_draining_k_bit,
            fsp_coords_warmup_remaining: config
                .fsp_coords_warmup
                .as_ref()
                .map_or(0, |(remaining, _)| *remaining),
            fsp_coords_prefix: config
                .fsp_coords_warmup
                .map_or_else(Vec::new, |(_, prefix)| prefix),
            fsp_wrap_route: None,
            source_paths: None,
            adaptive: None,
            fsp_mmp: config
                .fsp_mmp
                .map(|mmp| crate::mmp::MmpSessionState::new(&mmp.config, mmp.is_initiator)),
            fsp_mmp_pending_receive_epoch: None,
            fsp_lifecycle_confirmed: false,
            source_peer: config.source_peer,
            last_rx_activity: None,
            last_authenticated_rx_activity: None,
            last_rx_previous_hop: None,
            last_rx_data_activity: None,
            last_rx_data_previous_hop: None,
            last_data_return_activity: None,
            last_data_return_next_hop: None,
            last_delivery_report_activity: None,
            last_delivery_report_next_hop: None,
            last_delivery_report_cumulative_packets_recv: None,
            last_tx_activity: None,
            has_tx_data_in_epoch: false,
            last_tx_data_activity: None,
            first_unreported_tx_data_activity: None,
            last_outbound_next_hop: None,
            last_direct_path_validation_activity: None,
            fsp_mmp_path_changed_since_report: false,
            fsp_outbound_path_started: None,
            max_sent_wire_len: 0,
            data_packets_sent: 0,
            data_packets_recv: 0,
            data_bytes_sent: 0,
            data_bytes_recv: 0,
            consecutive_decrypt_failures: 0,
            authenticated_counter_highest: 0,
            replay_window: ReplayWindow::default(),
            pending_replay_counters: std::collections::HashSet::new(),
            pending_receive_epoch_instance: 0,
            previous_fmp_replay_window: None,
            previous_fsp_replay_window: None,
            pending: VecDeque::new(),
        }
    }

    pub(crate) fn rekey(&mut self, generation: u64) {
        self.generation = generation;
        self.replay_window.clear();
        self.pending_replay_counters.clear();
        self.next_send_counter = 0;
        self.send_counter_authority = None;
        self.crypto_keys = None;
        self.previous_fmp_open = None;
        self.draining_generation = None;
        self.pending_fmp_open = None;
        self.pending_fmp_send_counter_authority = None;
        self.pending_fmp_k_bit = None;
        self.pending_fmp_authenticated_k_bit = None;
        self.pending_fmp_replay_window = None;
        self.previous_fsp_open = None;
        self.pending_fsp_open = None;
        self.pending_fsp_seal = None;
        self.pending_fsp_send_counter_authority = None;
        self.pending_fsp_k_bit = None;
        self.pending_fsp_replay_window = None;
        self.fmp_session_start_ms = None;
        self.fmp_send_headers = None;
        self.fmp_current_k_bit = false;
        self.fmp_previous_draining_k_bit = None;
        if let Some(mmp) = &mut self.fmp_mmp {
            mmp.reset_for_rekey(std::time::Instant::now());
        }
        self.fsp_session_start_ms = None;
        self.fsp_send_headers = None;
        self.fsp_current_k_bit = false;
        self.fsp_previous_draining_k_bit = None;
        self.fsp_coords_warmup_remaining = 0;
        self.fsp_coords_prefix.clear();
        self.adaptive = None;
        self.fsp_wrap_route = None;
        self.source_paths = None;
        if let Some(mmp) = &mut self.fsp_mmp {
            mmp.reset_for_rekey(std::time::Instant::now());
        }
        self.fsp_mmp_pending_receive_epoch = None;
        self.fsp_lifecycle_confirmed = false;
        self.source_peer = None;
        self.last_rx_activity = None;
        self.last_authenticated_rx_activity = None;
        self.last_rx_previous_hop = None;
        self.last_rx_data_activity = None;
        self.last_rx_data_previous_hop = None;
        self.last_data_return_activity = None;
        self.last_data_return_next_hop = None;
        self.last_delivery_report_activity = None;
        self.last_delivery_report_next_hop = None;
        self.last_delivery_report_cumulative_packets_recv = None;
        self.last_tx_data_activity = None;
        self.has_tx_data_in_epoch = false;
        self.first_unreported_tx_data_activity = None;
        self.last_outbound_next_hop = None;
        self.last_direct_path_validation_activity = None;
        self.fsp_mmp_path_changed_since_report = false;
        self.fsp_outbound_path_started = None;
        self.max_sent_wire_len = 0;
        self.data_packets_sent = 0;
        self.data_packets_recv = 0;
        self.data_bytes_sent = 0;
        self.data_bytes_recv = 0;
        self.consecutive_decrypt_failures = 0;
        self.authenticated_counter_highest = 0;
        self.previous_fmp_replay_window = None;
        self.previous_fsp_replay_window = None;
    }

    fn rekey_preserving_fsp_path_activity(&mut self, generation: u64) {
        let last_rx_activity = self.last_rx_activity;
        let last_authenticated_rx_activity = self.last_authenticated_rx_activity;
        let last_rx_previous_hop = self.last_rx_previous_hop;
        let last_rx_data_activity = self.last_rx_data_activity;
        let last_rx_data_previous_hop = self.last_rx_data_previous_hop;
        let last_data_return_activity = self.last_data_return_activity;
        let last_data_return_next_hop = self.last_data_return_next_hop;
        let last_delivery_report_activity = self.last_delivery_report_activity;
        let last_delivery_report_next_hop = self.last_delivery_report_next_hop;
        let last_delivery_report_cumulative_packets_recv =
            self.last_delivery_report_cumulative_packets_recv;
        let last_tx_data_activity = self.last_tx_data_activity;
        let first_unreported_tx_data_activity = self.first_unreported_tx_data_activity;
        let last_outbound_next_hop = self.last_outbound_next_hop;
        let last_direct_path_validation_activity = self.last_direct_path_validation_activity;
        let fsp_mmp_path_changed_since_report = self.fsp_mmp_path_changed_since_report;
        let fsp_outbound_path_started = self.fsp_outbound_path_started;
        let max_sent_wire_len = self.max_sent_wire_len;
        let data_packets_sent = self.data_packets_sent;
        let data_packets_recv = self.data_packets_recv;
        let data_bytes_sent = self.data_bytes_sent;
        let data_bytes_recv = self.data_bytes_recv;

        self.rekey(generation);

        self.last_rx_activity = last_rx_activity;
        self.last_authenticated_rx_activity = last_authenticated_rx_activity;
        self.last_rx_previous_hop = last_rx_previous_hop;
        self.last_rx_data_activity = last_rx_data_activity;
        self.last_rx_data_previous_hop = last_rx_data_previous_hop;
        self.last_data_return_activity = last_data_return_activity;
        self.last_data_return_next_hop = last_data_return_next_hop;
        self.last_delivery_report_activity = last_delivery_report_activity;
        self.last_delivery_report_next_hop = last_delivery_report_next_hop;
        self.last_delivery_report_cumulative_packets_recv =
            last_delivery_report_cumulative_packets_recv;
        self.last_tx_data_activity = last_tx_data_activity;
        self.first_unreported_tx_data_activity = first_unreported_tx_data_activity;
        self.last_outbound_next_hop = last_outbound_next_hop;
        self.last_direct_path_validation_activity = last_direct_path_validation_activity;
        self.fsp_mmp_path_changed_since_report = fsp_mmp_path_changed_since_report;
        self.fsp_outbound_path_started = fsp_outbound_path_started;
        self.max_sent_wire_len = max_sent_wire_len;
        self.data_packets_sent = data_packets_sent;
        self.data_packets_recv = data_packets_recv;
        self.data_bytes_sent = data_bytes_sent;
        self.data_bytes_recv = data_bytes_recv;
    }

    #[cfg(test)]
    pub(crate) fn set_crypto_keys(&mut self, keys: OwnerCryptoKeys) {
        self.crypto_keys = Some(keys);
    }

    pub(crate) fn install_fmp_session(
        &mut self,
        config: OwnerConfig,
        keys: OwnerCryptoKeys,
    ) -> bool {
        if self.owner.protocol() != PacketProtocol::Fmp {
            return false;
        }

        let generation_changed = config.generation != self.generation;
        let previous_epoch = generation_changed && config.fmp_previous_draining_k_bit.is_some();
        let promoted_pending_replay =
            (generation_changed && self.is_pending_session(config.send_counter_authority.as_ref()))
                .then(|| self.pending_fmp_replay_window.take())
                .flatten();
        let previous_open = previous_epoch
            .then(|| self.crypto_keys.as_ref().map(|old_keys| old_keys.open.clone()))
            .flatten();
        let previous_replay = previous_open
            .is_some()
            .then(|| std::mem::take(&mut self.replay_window));
        let previous_generation = previous_open.as_ref().map(|_| (
            self.generation,
            promoted_pending_replay.as_ref().map(|_| self.pending_receive_epoch_instance),
        ));
        let previous_reservations = previous_generation
            .map(|_| std::mem::take(&mut self.pending_replay_counters));

        self.apply_live_config(config);
        self.crypto_keys = Some(keys);
        if let Some(replay) = promoted_pending_replay {
            self.replay_window = replay;
            self.pending_fmp_open = None;
            self.pending_fmp_send_counter_authority = None;
            self.pending_fmp_k_bit = None;
            self.pending_fmp_authenticated_k_bit = None;
            self.pending_fmp_replay_window = None;
        }
        if let (Some(open), Some(replay)) = (previous_open, previous_replay) {
            self.previous_fmp_open = Some(open);
            self.previous_fmp_replay_window = Some(replay);
            self.draining_generation = previous_generation;
            for (epoch, counter) in previous_reservations.into_iter().flatten() {
                if let Some(epoch) = self.remap_draining_receive_epoch(epoch) {
                    self.pending_replay_counters.insert((epoch, counter));
                }
            }
        } else if self.fmp_previous_draining_k_bit.is_none() {
            self.previous_fmp_open = None;
            self.previous_fmp_replay_window = None;
            self.draining_generation = None;
        }
        true
    }

    pub(crate) fn install_fsp_session(
        &mut self,
        config: OwnerConfig,
        keys: OwnerCryptoKeys,
    ) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return false;
        }

        let generation_changed = config.generation != self.generation;
        let previous_epoch = generation_changed && config.fsp_previous_draining_k_bit.is_some();
        let promoted_pending_replay =
            (generation_changed && self.is_pending_session(config.send_counter_authority.as_ref()))
                .then(|| self.pending_fsp_replay_window.take())
                .flatten();
        let previous_open = previous_epoch
            .then(|| self.crypto_keys.as_ref().map(|old_keys| old_keys.open.clone()))
            .flatten();
        let previous_replay = previous_open
            .is_some()
            .then(|| std::mem::take(&mut self.replay_window));
        let previous_generation = previous_open.as_ref().map(|_| (
            self.generation,
            promoted_pending_replay.as_ref().map(|_| self.pending_receive_epoch_instance),
        ));
        let previous_reservations = previous_generation
            .map(|_| std::mem::take(&mut self.pending_replay_counters));

        self.apply_live_config(config);
        self.crypto_keys = Some(keys);
        if let Some(replay) = promoted_pending_replay {
            self.replay_window = replay;
            self.pending_fsp_open = None;
            self.pending_fsp_seal = None;
            self.pending_fsp_send_counter_authority = None;
            self.pending_fsp_k_bit = None;
            self.pending_fsp_replay_window = None;
        }
        if let (Some(open), Some(replay)) = (previous_open, previous_replay) {
            self.previous_fsp_open = Some(open);
            self.previous_fsp_replay_window = Some(replay);
            self.draining_generation = previous_generation;
            for (epoch, counter) in previous_reservations.into_iter().flatten() {
                if let Some(epoch) = self.remap_draining_receive_epoch(epoch) {
                    self.pending_replay_counters.insert((epoch, counter));
                }
            }
        } else if self.fsp_previous_draining_k_bit.is_none() {
            self.previous_fsp_open = None;
            self.previous_fsp_replay_window = None;
            self.draining_generation = None;
        }
        true
    }

    pub(crate) fn install_fmp_pending_receive_epoch(
        &mut self,
        pending_k_bit: bool,
        open: AeadKey,
        send_counter_authority: crate::noise::SendCounterAuthority,
    ) -> bool {
        if self.owner.protocol() != PacketProtocol::Fmp || pending_k_bit == self.fmp_current_k_bit
        {
            return false;
        }
        self.advance_pending_receive_epoch();
        self.pending_fmp_open = Some(open);
        self.pending_fmp_send_counter_authority = Some(send_counter_authority);
        self.pending_fmp_k_bit = Some(pending_k_bit);
        self.pending_fmp_authenticated_k_bit = None;
        self.pending_fmp_replay_window = Some(ReplayWindow::default());
        true
    }

    pub(crate) fn has_fmp_pending_receive_epoch(&self, received_k_bit: bool) -> bool {
        self.owner.protocol() == PacketProtocol::Fmp
            && self.pending_fmp_k_bit == Some(received_k_bit)
            && self.pending_fmp_open.is_some()
            && self.pending_fmp_replay_window.is_some()
    }

    pub(crate) fn confirm_fmp_pending_receive_epoch(&mut self, received_k_bit: bool) -> bool {
        if self.pending_fmp_authenticated_k_bit != Some(received_k_bit) {
            return false;
        }
        // A delayed initial handshake can finish as a full connection at the
        // sender and as a pending rekey here. Its authenticated flag decides
        // the cutover; the receiver index already selected its Noise keys.
        self.pending_fmp_k_bit = Some(received_k_bit);
        self.has_fmp_pending_receive_epoch(received_k_bit)
    }

    pub(crate) fn clear_fmp_pending_receive_epoch(&mut self) -> bool {
        if self.owner.protocol() != PacketProtocol::Fmp {
            return false;
        }
        self.advance_pending_receive_epoch();
        self.pending_fmp_open = None;
        self.pending_fmp_send_counter_authority = None;
        self.pending_fmp_k_bit = None;
        self.pending_fmp_authenticated_k_bit = None;
        self.pending_fmp_replay_window = None;
        true
    }

    pub(crate) fn install_fsp_pending_receive_epoch(
        &mut self,
        pending_k_bit: bool,
        open: AeadKey,
    ) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp || pending_k_bit == self.fsp_current_k_bit
        {
            return false;
        }
        self.advance_pending_receive_epoch();
        self.pending_fsp_open = Some(open);
        self.pending_fsp_seal = None;
        self.pending_fsp_send_counter_authority = None;
        self.pending_fsp_k_bit = Some(pending_k_bit);
        self.pending_fsp_replay_window = Some(ReplayWindow::default());
        true
    }

    pub(crate) fn install_fsp_pending_epoch(
        &mut self,
        pending_k_bit: bool,
        open: AeadKey,
        seal: AeadKey,
        send_counter_authority: crate::noise::SendCounterAuthority,
    ) -> bool {
        if !self.install_fsp_pending_receive_epoch(pending_k_bit, open) {
            return false;
        }
        self.pending_fsp_seal = Some(seal);
        self.pending_fsp_send_counter_authority = Some(send_counter_authority);
        true
    }

    pub(crate) fn has_fsp_pending_receive_epoch(&self, received_k_bit: bool) -> bool {
        self.owner.protocol() == PacketProtocol::Fsp
            && self.pending_fsp_k_bit == Some(received_k_bit)
            && self.pending_fsp_open.is_some()
            && self.pending_fsp_replay_window.is_some()
    }

    #[cfg(test)]
    pub(crate) fn clear_fsp_pending_receive_epoch(&mut self) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return false;
        }
        self.advance_pending_receive_epoch();
        self.pending_fsp_open = None;
        self.pending_fsp_seal = None;
        self.pending_fsp_send_counter_authority = None;
        self.pending_fsp_k_bit = None;
        self.pending_fsp_replay_window = None;
        true
    }

    pub(crate) fn set_fmp_epoch(
        &mut self,
        current_k_bit: bool,
        previous_draining_k_bit: Option<bool>,
    ) -> bool {
        if self.owner.protocol() != PacketProtocol::Fmp {
            return false;
        }
        self.fmp_current_k_bit = current_k_bit;
        self.fmp_previous_draining_k_bit = previous_draining_k_bit;
        if previous_draining_k_bit.is_none() {
            self.previous_fmp_open = None;
            self.previous_fmp_replay_window = None;
            self.draining_generation = None;
        }
        if self.pending_fmp_k_bit == Some(current_k_bit) {
            self.clear_fmp_pending_receive_epoch();
        }
        true
    }

    pub(crate) fn set_fsp_epoch(
        &mut self,
        current_k_bit: bool,
        previous_draining_k_bit: Option<bool>,
    ) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return false;
        }
        if self.fsp_current_k_bit != current_k_bit {
            self.adaptive = None;
        }
        self.fsp_current_k_bit = current_k_bit;
        self.fsp_previous_draining_k_bit = previous_draining_k_bit;
        if previous_draining_k_bit.is_none() {
            self.previous_fsp_open = None;
            self.previous_fsp_replay_window = None;
            self.draining_generation = None;
        }
        if self.pending_fsp_k_bit == Some(current_k_bit) {
            self.advance_pending_receive_epoch();
            self.pending_fsp_open = None;
            self.pending_fsp_seal = None;
            self.pending_fsp_send_counter_authority = None;
            self.pending_fsp_k_bit = None;
            self.pending_fsp_replay_window = None;
        }
        true
    }

    pub(crate) fn set_fsp_wrap_route(&mut self, route: Option<DataplaneFspWrapRoute>) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return false;
        }
        if route.is_none() {
            self.source_paths = None;
        }
        if self.fsp_wrap_route != route || route.is_none() || self.source_paths.is_some() {
            self.adaptive = None;
        }
        self.fsp_wrap_route = route;
        true
    }

    pub(crate) fn set_fsp_coords_warmup(&mut self, remaining: u8, prefix: Vec<u8>) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return false;
        }
        if remaining == 0 || prefix.is_empty() {
            self.fsp_coords_warmup_remaining = 0;
            self.fsp_coords_prefix.clear();
        } else {
            self.fsp_coords_warmup_remaining = remaining;
            self.fsp_coords_prefix = prefix;
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn fsp_coords_warmup_remaining(&self) -> u8 {
        self.fsp_coords_warmup_remaining
    }

    pub(crate) fn apply_live_config(&mut self, config: OwnerConfig) {
        if config.generation != self.generation {
            let staged_fsp_cutover = self.owner.protocol() == PacketProtocol::Fsp
                && self.is_pending_session(config.send_counter_authority.as_ref());
            // Authenticated pending packets can retire before Node commits the
            // cutover. Their receiver interval already belongs to the new key.
            let pending_mmp = (staged_fsp_cutover
                && self.fsp_mmp_pending_receive_epoch == Some(self.pending_receive_epoch_instance))
                .then(|| self.fsp_mmp.take())
                .flatten();
            if staged_fsp_cutover {
                self.rekey_preserving_fsp_path_activity(config.generation);
            } else {
                self.rekey(config.generation);
            }
            if let Some(mut mmp) = pending_mmp {
                mmp.reset_sender_for_rekey();
                self.fsp_mmp = Some(mmp);
            }
        }
        if let Some(authority) = config.send_counter_authority {
            self.set_send_counter_authority(authority);
        }
        if let Some(session_start_ms) = config.fmp_session_start_ms {
            self.fmp_session_start_ms = Some(session_start_ms);
        }
        if let Some(headers) = config.fmp_send_headers {
            self.fmp_send_headers = Some(headers);
        }
        if let Some(current_k_bit) = config.fmp_current_k_bit {
            self.set_fmp_epoch(current_k_bit, config.fmp_previous_draining_k_bit);
        }
        if self.fmp_mmp.is_none()
            && let Some(mmp) = config.fmp_mmp
        {
            self.fmp_mmp = Some(crate::mmp::MmpPeerState::new(
                &mmp.config,
                mmp.is_initiator,
            ));
        }
        if let Some(session_start_ms) = config.fsp_session_start_ms {
            self.fsp_session_start_ms = Some(session_start_ms);
        }
        if let Some(headers) = config.fsp_send_headers {
            self.fsp_send_headers = Some(headers);
        }
        if let Some(current_k_bit) = config.fsp_current_k_bit {
            self.set_fsp_epoch(current_k_bit, config.fsp_previous_draining_k_bit);
        }
        if let Some(peer) = config.source_peer {
            self.source_peer = Some(peer);
        }
        if self.fsp_mmp.is_none()
            && let Some(mmp) = config.fsp_mmp
        {
            self.fsp_mmp = Some(crate::mmp::MmpSessionState::new(
                &mmp.config,
                mmp.is_initiator,
            ));
        }
        // Coords warmup is transferred into the owner once; ordinary live
        // refreshes must not reload or erase the owner-local budget.
        if let Some((remaining, prefix)) = config.fsp_coords_warmup {
            self.fsp_coords_warmup_remaining = remaining;
            self.fsp_coords_prefix = prefix;
        }
    }

    pub(crate) fn set_send_counter_authority(
        &mut self,
        authority: crate::noise::SendCounterAuthority,
    ) {
        self.next_send_counter = authority.current();
        self.send_counter_authority = Some(authority);
    }

    fn seal_key(&self, send_epoch: OutboundSendEpoch) -> Option<AeadKey> {
        match send_epoch {
            OutboundSendEpoch::Current => self.crypto_keys.as_ref().map(|keys| keys.seal.clone()),
            OutboundSendEpoch::Pending if self.owner.protocol() == PacketProtocol::Fsp => {
                self.pending_fsp_seal.clone()
            }
            OutboundSendEpoch::Pending => None,
        }
    }

    fn open_key(&self, epoch: DataplaneReceiveEpoch) -> Option<AeadKey> {
        match (self.owner.protocol(), epoch) {
            (PacketProtocol::Fmp, DataplaneReceiveEpoch::Previous) => {
                self.previous_fmp_open.clone()
            }
            (PacketProtocol::Fmp, DataplaneReceiveEpoch::Pending) => {
                self.pending_fmp_open.clone()
            }
            (PacketProtocol::Fsp, DataplaneReceiveEpoch::Previous) => {
                self.previous_fsp_open.clone()
            }
            (PacketProtocol::Fsp, DataplaneReceiveEpoch::Pending) => {
                self.pending_fsp_open.clone()
            }
            (_, DataplaneReceiveEpoch::Current) => {
                self.crypto_keys.as_ref().map(|keys| keys.open.clone())
            }
        }
    }

    fn retains_draining_generation(&self, generation: u64) -> bool {
        self.draining_generation.is_some_and(|(previous, _)| previous == generation)
            && match self.owner.protocol() {
                PacketProtocol::Fmp => self.previous_fmp_open.is_some(),
                PacketProtocol::Fsp => self.previous_fsp_open.is_some(),
            }
    }

    // Work keeps its original key ownership while Current becomes Previous
    // and the exact promoted Pending instance becomes Current.
    fn remap_draining_receive_epoch(
        &self,
        (epoch, instance): (DataplaneReceiveEpoch, u64),
    ) -> Option<(DataplaneReceiveEpoch, u64)> {
        match epoch {
            DataplaneReceiveEpoch::Current => Some((DataplaneReceiveEpoch::Previous, 0)),
            DataplaneReceiveEpoch::Pending if self.draining_generation
                .is_some_and(|(_, promoted)| promoted == Some(instance)) =>
                    Some((DataplaneReceiveEpoch::Current, 0)),
            _ => None,
        }
    }

    fn complete_replay_reservation(
        &mut self,
        reservation: &OwnerReservation,
        authenticated: bool,
    ) -> bool {
        let Some(mut epoch) = reservation.receive_epoch else {
            return true;
        };
        if reservation.generation != self.generation {
            let Some(previous_epoch) = self.retains_draining_generation(reservation.generation)
                .then(|| self.remap_draining_receive_epoch(epoch)).flatten() else {
                return false;
            };
            epoch = previous_epoch;
        }
        let (receive_epoch, instance) = epoch;
        let was_pending = self
            .pending_replay_counters
            .remove(&((receive_epoch, instance), reservation.counter));
        if !authenticated {
            return true;
        }
        if receive_epoch == DataplaneReceiveEpoch::Pending
            && instance != self.pending_receive_epoch_instance
        {
            return false;
        }
        let accepted = was_pending
            && self
                .replay_window_for_epoch_mut(receive_epoch)
                .is_some_and(|window| window.accept(reservation.counter));
        if accepted
            && self.owner.protocol() == PacketProtocol::Fmp
            && receive_epoch == DataplaneReceiveEpoch::Pending
        {
            self.pending_fmp_authenticated_k_bit.get_or_insert(
                reservation.wire_flags & crate::node::wire::FLAG_KEY_EPOCH != 0,
            );
        }
        accepted
    }

    fn advance_pending_receive_epoch(&mut self) {
        if self.fsp_mmp_pending_receive_epoch.take().is_some()
            && let Some(mmp) = &mut self.fsp_mmp
        {
            // Replacement/cancellation must not reuse a prior pending key's
            // counter space, even when the replacement has the same K bit.
            mmp.reset_receiver_for_rekey(std::time::Instant::now());
        }
        self.pending_receive_epoch_instance = self.pending_receive_epoch_instance.wrapping_add(1);
        self.pending_replay_counters
            .retain(|((epoch, _), _)| *epoch != DataplaneReceiveEpoch::Pending);
    }

    fn is_pending_session(&self, current: Option<&crate::noise::SendCounterAuthority>) -> bool {
        let pending = match self.owner.protocol() {
            PacketProtocol::Fmp => self.pending_fmp_send_counter_authority.as_ref(),
            PacketProtocol::Fsp => self.pending_fsp_send_counter_authority.as_ref(),
        };
        current
            .zip(pending)
            .is_some_and(|(current, pending)| current.same_session(pending))
    }

    fn replay_window_for_epoch_mut(
        &mut self,
        epoch: DataplaneReceiveEpoch,
    ) -> Option<&mut ReplayWindow> {
        match (self.owner.protocol(), epoch) {
            (_, DataplaneReceiveEpoch::Current) => Some(&mut self.replay_window),
            (PacketProtocol::Fmp, DataplaneReceiveEpoch::Pending) => {
                self.pending_fmp_replay_window.as_mut()
            }
            (PacketProtocol::Fmp, DataplaneReceiveEpoch::Previous) => {
                self.previous_fmp_replay_window.as_mut()
            }
            (PacketProtocol::Fsp, DataplaneReceiveEpoch::Pending) => {
                self.pending_fsp_replay_window.as_mut()
            }
            (PacketProtocol::Fsp, DataplaneReceiveEpoch::Previous) => {
                self.previous_fsp_replay_window.as_mut()
            }
        }
    }

    fn uses_previous_fmp_receive_epoch(&self, epoch: DataplaneReceiveEpoch) -> bool {
        self.owner.protocol() == PacketProtocol::Fmp
            && epoch == DataplaneReceiveEpoch::Previous
            && self.previous_fmp_open.is_some()
            && self.previous_fmp_replay_window.is_some()
    }

    fn uses_pending_fmp_receive_epoch(&self, epoch: DataplaneReceiveEpoch) -> bool {
        self.owner.protocol() == PacketProtocol::Fmp
            && epoch == DataplaneReceiveEpoch::Pending
            && self.pending_fmp_open.is_some()
            && self.pending_fmp_replay_window.is_some()
    }

    fn uses_previous_fsp_receive_epoch(&self, packet: &SocketPacket) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return false;
        }
        let received_k_bit = packet.wire_flags & crate::node::session_wire::FSP_FLAG_K != 0;
        self.fsp_previous_draining_k_bit == Some(received_k_bit)
            && received_k_bit != self.fsp_current_k_bit
            && self.previous_fsp_open.is_some()
            && self.previous_fsp_replay_window.is_some()
    }

    fn uses_pending_fsp_receive_epoch(&self, packet: &SocketPacket) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return false;
        }
        let received_k_bit = packet.wire_flags & crate::node::session_wire::FSP_FLAG_K != 0;
        self.pending_fsp_k_bit == Some(received_k_bit)
            && received_k_bit != self.fsp_current_k_bit
            && self.pending_fsp_open.is_some()
            && self.pending_fsp_replay_window.is_some()
    }

    pub(crate) fn set_active_path(&mut self, path: TransportPath) {
        self.active_path = Some(path);
    }

    pub(crate) fn clear_active_path(&mut self) {
        self.active_path = None;
    }

    pub(crate) fn active_path(&self) -> Option<TransportPath> {
        self.active_path.clone()
    }

    pub(crate) fn fsp_wrap_next_hop(&self) -> Option<NodeAddr> {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return None;
        }
        self.fsp_wrap_route
            .map(DataplaneFspWrapRoute::next_hop_addr)
            .or_else(|| self.active_path.as_ref().map(|_| self.owner.node_addr()))
    }

    pub(crate) fn fmp_send_context(&self) -> Option<DataplaneFmpSendContext> {
        if self.owner.protocol() != PacketProtocol::Fmp {
            return None;
        }
        let mut headers = self.fmp_send_headers?;
        if let Some(mmp) = &self.fmp_mmp
            && mmp.spin_bit.tx_bit()
        {
            headers.flags |= crate::node::wire::FLAG_SP;
        }
        Some(DataplaneFmpSendContext::new(self.generation, headers))
    }

    pub(crate) fn fsp_send_context(&self) -> Option<DataplaneFspSendContext> {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return None;
        }
        let mut headers = self.fsp_send_headers?;
        if let Some(mmp) = &self.fsp_mmp {
            headers.inner_flags = crate::protocol::FspInnerFlags {
                spin_bit: mmp.spin_bit.tx_bit(),
            }
            .to_byte();
        }
        Some(DataplaneFspSendContext::new(self.generation, headers))
    }

    pub(crate) fn can_reserve_class(&self, class: PacketClass) -> bool {
        self.reserve_block_reason(class).is_none()
    }

    pub(crate) fn reserve_block_reason(
        &self,
        class: PacketClass,
    ) -> Option<OwnerReserveBlockReason> {
        if self.in_flight >= self.in_flight_limit {
            return Some(OwnerReserveBlockReason::TotalInFlight);
        }
        // One already-dispatched free packet may precede a newly arrived paid
        // packet for this owner. Preserve nonce/retirement order while bounding it.
        if class.lane() == Lane::Background && self.background_in_flight >= 1 {
            return Some(OwnerReserveBlockReason::BulkLane);
        }
        if class.lane() != Lane::Priority && self.bulk_in_flight >= self.bulk_lane_in_flight_limit() {
            return Some(OwnerReserveBlockReason::BulkLane);
        }
        None
    }

    fn bulk_lane_in_flight_limit(&self) -> usize {
        let priority_reserve = usize::from(self.in_flight_limit > 1);
        self.in_flight_limit
            .saturating_sub(priority_reserve)
            .max(1)
    }

    #[cfg(test)]
    pub(crate) fn last_rx_activity(&self) -> Option<ActivityTick> {
        self.last_rx_activity
    }

    #[cfg(test)]
    pub(crate) fn last_tx_activity(&self) -> Option<ActivityTick> {
        self.last_tx_activity
    }

    pub(crate) fn fsp_activity(&self) -> Option<DataplaneFspOwnerActivity> {
        (self.owner.protocol() == PacketProtocol::Fsp).then_some(DataplaneFspOwnerActivity {
            mixed_paths: self.adaptive.as_ref().is_some_and(|state| {
                state.controller.share != 0 || state.controller.sampled_alternate
            }),
            fsp_session_start_ms: self.fsp_session_start_ms,
            last_rx_activity: self.last_rx_activity,
            last_authenticated_rx_activity: self.last_authenticated_rx_activity,
            last_rx_previous_hop: self.last_rx_previous_hop,
            last_rx_data_activity: self.last_rx_data_activity,
            last_rx_data_previous_hop: self.last_rx_data_previous_hop,
            last_data_return_activity: self.last_data_return_activity,
            last_data_return_next_hop: self.last_data_return_next_hop,
            last_delivery_report_activity: self.last_delivery_report_activity,
            last_delivery_report_next_hop: self.last_delivery_report_next_hop,
            last_delivery_report_cumulative_packets_recv: self
                .last_delivery_report_cumulative_packets_recv,
            receiver_reports_enabled: self
                .fsp_mmp
                .as_ref()
                .is_some_and(|mmp| mmp.mode() != crate::mmp::MmpMode::Minimal),
            has_tx_data_in_epoch: self.has_tx_data_in_epoch,
            last_tx_data_activity: self.last_tx_data_activity,
            first_unreported_tx_data_activity: self.first_unreported_tx_data_activity,
            last_outbound_next_hop: self.last_outbound_next_hop,
            last_direct_path_validation_activity: self.last_direct_path_validation_activity,
            current_k_bit: self.fsp_current_k_bit,
            previous_draining_k_bit: self.fsp_previous_draining_k_bit,
            current_epoch_confirmed: self.fsp_lifecycle_confirmed,
            send_counter: self.next_send_counter,
            current_path_mtu: self
                .fsp_mmp
                .as_ref()
                .map(|mmp| mmp.path_mtu.current_mtu()),
            max_sent_wire_len: self.max_sent_wire_len,
            data_packets_sent: self.data_packets_sent,
            data_packets_recv: self.data_packets_recv,
            data_bytes_sent: self.data_bytes_sent,
            data_bytes_recv: self.data_bytes_recv,
        })
    }

    pub(crate) fn fsp_mmp_snapshot(&self) -> Option<DataplaneFspMmpSnapshot> {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return None;
        }
        let mmp = self.fsp_mmp.as_ref()?;
        let dest_addr = self.owner.node_addr();
        let fallback_session_name = self
            .source_peer
            .map(|peer| peer.short_npub())
            .unwrap_or_else(|| dest_addr.to_string());
        Some(DataplaneFspMmpSnapshot::from_mmp(
            dest_addr,
            fallback_session_name,
            mmp,
            std::time::Instant::now(),
        ))
    }

    pub(crate) fn fmp_link_metrics(
        &self,
        now: std::time::Instant,
    ) -> Option<DataplaneFmpLinkMetrics> {
        if self.owner.protocol() != PacketProtocol::Fmp {
            return None;
        }
        let mmp = self.fmp_mmp.as_ref()?;
        let metrics = &mmp.metrics;
        Some(DataplaneFmpLinkMetrics {
            node_addr: self.owner.node_addr(),
            current_epoch_authenticated: self.replay_window.highest.is_some(),
            mode: mmp.mode(),
            spin_bit_initiator: mmp.spin_bit.is_initiator(),
            srtt_ms: metrics.srtt_ms(),
            srtt_age_ms: metrics.srtt_age_ms(now),
            loss_rate: metrics.loss_rate(),
            loss_rate_for_log: metrics
                .loss_trend
                .initialized()
                .then(|| metrics.loss_trend.long()),
            smoothed_loss: metrics.smoothed_loss(),
            etx: metrics.etx,
            smoothed_etx: metrics.smoothed_etx(),
            jitter_ms: mmp.receiver.jitter_us() as f64 / 1000.0,
            goodput_bps: metrics.goodput_bps(),
            rtt_trend: metrics
                .rtt_trend
                .initialized()
                .then(|| (metrics.rtt_trend.short(), metrics.rtt_trend.long())),
            loss_trend: metrics
                .loss_trend
                .initialized()
                .then(|| (metrics.loss_trend.short(), metrics.loss_trend.long())),
            goodput_trend: metrics
                .goodput_trend
                .initialized()
                .then(|| (metrics.goodput_trend.short(), metrics.goodput_trend.long())),
            jitter_trend: metrics
                .jitter_trend
                .initialized()
                .then(|| (metrics.jitter_trend.short(), metrics.jitter_trend.long())),
            delivery_ratio_forward: metrics.delivery_ratio_forward,
            delivery_ratio_reverse: metrics.delivery_ratio_reverse,
            last_forward_loss_sample: metrics.last_forward_loss_sample(),
            tx_packets: mmp.sender.cumulative_packets_sent(),
            tx_bytes: mmp.sender.cumulative_bytes_sent(),
            rx_packets: mmp.receiver.cumulative_packets_recv(),
            rx_bytes: mmp.receiver.cumulative_bytes_recv(),
            ecn_ce_count: mmp.receiver.ecn_ce_count(),
            last_recv_age_ms: mmp
                .receiver
                .last_recv_time()
                .map(|last_recv| now.duration_since(last_recv).as_millis() as u64),
        })
    }

    pub(crate) fn fmp_link_cost(&self) -> Option<f64> {
        if self.owner.protocol() != PacketProtocol::Fmp {
            return None;
        }
        let mmp = self.fmp_mmp.as_ref()?;
        let etx = mmp.metrics.etx;
        Some(match mmp.metrics.srtt_ms() {
            Some(srtt_ms) => etx * (1.0 + srtt_ms / 100.0),
            None => 1.0,
        })
    }

    pub(crate) fn fmp_has_srtt(&self) -> bool {
        self.owner.protocol() == PacketProtocol::Fmp
            && self
                .fmp_mmp
                .as_ref()
                .is_some_and(|mmp| mmp.metrics.srtt_ms().is_some())
    }

    pub(crate) fn record_fsp_decrypt_failure(&mut self) -> Option<u32> {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return None;
        }
        self.consecutive_decrypt_failures = self.consecutive_decrypt_failures.saturating_add(1);
        Some(self.consecutive_decrypt_failures)
    }
}
