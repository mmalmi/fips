impl OwnerState {
    pub(crate) fn reserve(
        &mut self,
        packet: &SocketPacket,
        ingress_seq: u64,
    ) -> Result<(OwnerReservation, DataplaneReceiveEpoch), OwnerReserveError> {
        let mut receive_epoch = packet.receive_epoch;
        if packet.generation != self.generation {
            if !self.retains_draining_generation(packet.generation) {
                return Err(OwnerReserveError::StaleGeneration);
            }
            if self.owner.protocol() == PacketProtocol::Fmp {
                let instance = self.draining_generation.and_then(|(_, promoted)| promoted).unwrap_or_default();
                (receive_epoch, _) = self.remap_draining_receive_epoch((receive_epoch, instance))
                    .ok_or(OwnerReserveError::StaleGeneration)?;
            }
        }
        let use_previous_fmp_epoch = self.uses_previous_fmp_receive_epoch(receive_epoch);
        let use_pending_fmp_epoch = self.uses_pending_fmp_receive_epoch(receive_epoch);
        let use_previous_fsp_epoch = self.uses_previous_fsp_receive_epoch(packet);
        let use_pending_fsp_epoch = self.uses_pending_fsp_receive_epoch(packet);
        let lane = packet.lane();
        if !self.can_reserve_class(packet.class) {
            return Err(OwnerReserveError::InFlightFull);
        }
        let replay_window = if use_previous_fmp_epoch {
            self.previous_fmp_replay_window
                .as_mut()
                .expect("previous FMP epoch checked before reservation")
        } else if use_pending_fmp_epoch {
            self.pending_fmp_replay_window
                .as_mut()
                .expect("pending FMP epoch checked before reservation")
        } else if use_previous_fsp_epoch {
            self.previous_fsp_replay_window
                .as_mut()
                .expect("previous FSP epoch checked before reservation")
        } else if use_pending_fsp_epoch {
            self.pending_fsp_replay_window
                .as_mut()
                .expect("pending FSP epoch checked before reservation")
        } else {
            &mut self.replay_window
        };

        if !replay_window.can_accept(packet.counter) {
            return Err(OwnerReserveError::Replay);
        }
        let receive_epoch = if use_previous_fmp_epoch || use_previous_fsp_epoch {
            DataplaneReceiveEpoch::Previous
        } else if use_pending_fmp_epoch || use_pending_fsp_epoch {
            DataplaneReceiveEpoch::Pending
        } else {
            DataplaneReceiveEpoch::Current
        };
        let receive_epoch_identity = (
            receive_epoch,
            if receive_epoch == DataplaneReceiveEpoch::Pending {
                self.pending_receive_epoch_instance
            } else {
                0
            },
        );
        if !self
            .pending_replay_counters
            .insert((receive_epoch_identity, packet.counter))
        {
            return Err(OwnerReserveError::Replay);
        }
        if let Some(tick) = packet.activity_tick {
            note_activity(&mut self.last_rx_activity, tick);
        }
        self.reserve_class(packet.class);
        let order = OrderToken(self.next_order);
        self.next_order = self.next_order.wrapping_add(1);
        Ok((
            OwnerReservation {
                owner: self.owner,
                owner_shard: 0,
                generation: self.generation,
                order,
                ingress_seq,
                counter: packet.counter,
                class: packet.class,
                lane,
                source_path: packet.source_path.clone(),
                previous_hop: packet.previous_hop,
                ce_flag: packet.ce_flag,
                path_mtu: packet.path_mtu,
                wire_flags: packet.wire_flags,
                receive_epoch: Some(receive_epoch_identity),
                source_peer: self.source_peer,
                output_path: None,
                activity_tick: packet.activity_tick,
                fmp_timestamp_ms: None,
                fsp_timestamp_ms: None,
                send_epoch: OutboundSendEpoch::Current,
                send_token: None,
            },
            receive_epoch,
        ))
    }

    pub(crate) fn reserve_outbound(
        &mut self,
        packet: &mut OutboundPacket,
        ingress_seq: u64,
    ) -> Result<OwnerReservation, OwnerReserveError> {
        if packet.generation != self.generation {
            if !self.retains_draining_generation(packet.generation)
                || (packet.send_epoch == OutboundSendEpoch::Pending
                    && self.draining_generation.is_none_or(|(_, promoted)| promoted.is_none())) {
                return Err(OwnerReserveError::StaleGeneration);
            }
            packet.generation = self.generation;
            packet.send_epoch = OutboundSendEpoch::Current;
            match &mut packet.wire {
                OutboundWire::Fmp { receiver_idx, flags } => {
                    let headers = self.fmp_send_headers.ok_or(OwnerReserveError::StaleGeneration)?;
                    *receiver_idx = headers.receiver_idx;
                    *flags = (*flags & !crate::node::wire::FLAG_KEY_EPOCH)
                        | (headers.flags & crate::node::wire::FLAG_KEY_EPOCH);
                }
                OutboundWire::Fsp { flags } => {
                    *flags &= !crate::node::session_wire::FSP_FLAG_K;
                    if self.fsp_current_k_bit { *flags |= crate::node::session_wire::FSP_FLAG_K; }
                }
            }
        }
        let lane = packet.lane();
        if !self.can_reserve_class(packet.class) {
            return Err(OwnerReserveError::InFlightFull);
        }

        let output_path = self.active_path.clone();
        let path_mtu = if self.owner.protocol() == PacketProtocol::Fsp
            && self.fsp_wrap_route.is_none()
            && output_path.is_some()
        {
            self.fsp_mmp
                .as_ref()
                .map(|mmp| mmp.path_mtu.current_mtu())
                .unwrap_or(u16::MAX)
        } else {
            u16::MAX
        };
        self.refresh_fsp_outbound_headers(packet);
        let owner_routed = matches!(packet.post_seal, OutboundPostSeal::Transport);
        self.apply_fsp_wrap_route(packet);
        self.apply_fsp_direct_transport_flag(packet);
        let used_coords = self.prepare_fsp_coords_warmup(packet);
        let mut adaptive = None;
        if let Some(state) = self.adaptive.as_mut()
            && owner_routed
            && let Some(tick) = packet.activity_tick
            && tick.get() < state.expires_ms
            && packet.fsp_application_data_len().is_some()
            && let Some(bytes) = packet.fsp_wrapped_wire_len()
            && bytes >= 512
            && bytes <= usize::from(state.alternate.path_mtu)
        {
            let (alternate, debt) = state.controller.reserve(tick.get(), bytes);
            if alternate {
                packet.post_seal = OutboundPostSeal::FmpWrap(state.alternate);
            }
            adaptive = Some((tick.get(), bytes, alternate, debt));
        }
        let mut reservation = None;
        if let Some(paths) = &self.source_paths
            && owner_routed
            && packet.fsp_application_data_len().is_some()
            && let Some(bytes) = packet.fsp_wrapped_wire_len()
        {
            // Reserve provisionally. A local policy may reject or retry this
            // exact packet, and must see the actual selected hop before sealing.
            let (index, finish) = paths
                .choose(packet.activity_tick, bytes)
                .ok_or(OwnerReserveError::SourcePolicy)?;
            packet.post_seal = OutboundPostSeal::FmpWrap(paths.paths[index].route);
            reservation = Some((index, finish));
        }
        if let Some(preparation) = packet.originated_preparation.as_ref()
            && let OutboundPostSeal::FmpWrap(route) = packet.post_seal
        {
            let intent = OriginatedSessionIntent {
                source: route.source_addr,
                destination: route.dest_addr,
                next_hop: route.next_hop_addr(),
                session_bytes: packet
                    .fsp_session_wire_len()
                    .ok_or(OwnerReserveError::SourcePolicy)?,
            };
            let (handled, observation) = match preparation.prepare(&intent) {
                Ok(accepted) => accepted,
                Err(refusal) => {
                    if used_coords {
                        packet.fsp_cleartext_prefix.clear();
                        if let OutboundWire::Fsp { flags } = &mut packet.wire {
                            *flags &= !crate::node::session_wire::FSP_FLAG_CP;
                        }
                    }
                    return Err(refusal);
                }
            };
            packet.originated_prepared = handled;
            packet.originated_observation = observation;
        }
        packet.originated_preparation = None;
        // Admission runs before sequence and metric reservation. A local quota
        // rejection is not a wire loss, and cannot consume coordinate warmup.
        let counter = self.reserve_send_counter(packet.send_epoch)?;
        if let (Some(state), Some((now, bytes, alternate, debt))) = (&mut self.adaptive, adaptive) {
            state.controller.commit(now, bytes, alternate, debt);
        }
        if let (Some(paths), Some((index, finish))) = (&mut self.source_paths, reservation) {
            paths.paths[index].free_us = finish;
        }
        if used_coords {
            self.fsp_coords_warmup_remaining = self.fsp_coords_warmup_remaining.saturating_sub(1);
        }
        let fmp_timestamp_ms = self.reserve_fmp_timestamp(packet.activity_tick);
        let fsp_timestamp_ms = self.reserve_fsp_timestamp(packet.activity_tick);
        if let Some(wire_len) = packet.fsp_wrapped_wire_len() {
            let wire_len = u16::try_from(wire_len).unwrap_or(u16::MAX);
            self.max_sent_wire_len = self.max_sent_wire_len.max(wire_len);
        }
        let fsp_next_hop = packet.fsp_next_hop();
        let fsp_application_data_len = packet.fsp_application_data_len();
        if let Some(tick) = packet.activity_tick {
            note_activity(&mut self.last_tx_activity, tick);
            if fsp_application_data_len.is_some() {
                note_activity(&mut self.last_tx_data_activity, tick);
            }
        }
        if self.owner.protocol() == PacketProtocol::Fsp {
            if let Some(bytes) = fsp_application_data_len {
                self.has_tx_data_in_epoch |= packet.send_epoch == OutboundSendEpoch::Current;
                if let Some(next_hop) = fsp_next_hop {
                    if self.last_outbound_next_hop != Some(next_hop) {
                        self.fsp_mmp_path_changed_since_report = true;
                        self.fsp_outbound_path_started = packet.activity_tick;
                        self.last_delivery_report_activity = None;
                        self.last_delivery_report_next_hop = None;
                        self.last_delivery_report_cumulative_packets_recv = None;
                        self.last_direct_path_validation_activity = None;
                        self.first_unreported_tx_data_activity = None;
                    }
                    self.last_outbound_next_hop = Some(next_hop);
                }
                if self.first_unreported_tx_data_activity.is_none() {
                    self.first_unreported_tx_data_activity = packet.activity_tick;
                }
                self.data_packets_sent = self.data_packets_sent.saturating_add(1);
                self.data_bytes_sent = self.data_bytes_sent.saturating_add(bytes as u64);
            }
            if let (Some(mmp), Some(timestamp_ms)) = (&mut self.fsp_mmp, fsp_timestamp_ms) {
                let frame_bytes = FSP_INNER_HEADER_SIZE
                    .saturating_add(packet.payload.len())
                    .saturating_add(AEAD_TAG_SIZE);
                mmp.sender.record_sent(counter, timestamp_ms, frame_bytes);
                if let OutboundPayloadTransform::FspInnerHeader { msg_type, .. } = packet.payload_transform {
                    mmp.sender_report_pending |= dataplane_fsp_message_elicits_report(msg_type);
                }
            }
        }
        self.reserve_class(packet.class);
        let order = OrderToken(self.next_order);
        self.next_order = self.next_order.wrapping_add(1);
        let reservation = OwnerReservation {
            owner: self.owner,
            owner_shard: 0,
            generation: self.generation,
            order,
            ingress_seq,
            counter,
            class: packet.class,
            lane,
            source_path: None,
            previous_hop: None,
            ce_flag: false,
            path_mtu,
            wire_flags: 0,
            receive_epoch: None,
            source_peer: self.source_peer,
            output_path,
            activity_tick: packet.activity_tick,
            fmp_timestamp_ms,
            fsp_timestamp_ms,
            send_epoch: packet.send_epoch,
            send_token: packet.send_token,
        };
        Ok(reservation)
    }

    pub(crate) fn record_authenticated_fsp_session(
        &mut self,
        session: DataplaneAuthenticatedFspSession,
    ) -> Option<bool> {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return None;
        }
        self.consecutive_decrypt_failures = 0;
        let DataplaneAuthenticatedFspSession {
            previous_hop,
            msg_type,
            body_len,
            application_data,
            sync,
            activity_tick,
            now,
            ..
        } = session;
        if self.select_fsp_mmp_receive_epoch(sync.received_k_bit, now)
            && let Some(mmp) = &mut self.fsp_mmp
        {
            mmp.receiver_report_pending |= dataplane_fsp_message_elicits_report(msg_type);
            mmp.receiver.record_recv(
                sync.counter,
                sync.timestamp,
                sync.plaintext_len,
                sync.ce_flag,
                now,
            );
            let _spin_rtt = mmp.spin_bit.rx_observe(sync.spin_bit, sync.counter, now);
            mmp.path_mtu.observe_incoming_mtu(sync.path_mtu);
        }
        if let Some(tick) = activity_tick
            && note_activity(&mut self.last_rx_activity, tick)
        {
            self.last_rx_previous_hop = Some(previous_hop);
        }
        if let Some(tick) = activity_tick {
            note_activity(&mut self.last_authenticated_rx_activity, tick);
        }
        if application_data {
            if let Some(tick) = activity_tick
                && note_activity(&mut self.last_rx_data_activity, tick)
            {
                self.last_rx_data_previous_hop = Some(previous_hop);
            }
            if self.last_outbound_next_hop == Some(previous_hop)
                && let Some(tick) = activity_tick
                && note_activity(&mut self.last_data_return_activity, tick)
            {
                self.last_data_return_next_hop = Some(previous_hop);
            }
            self.data_packets_recv = self.data_packets_recv.saturating_add(1);
            self.data_bytes_recv = self.data_bytes_recv.saturating_add(body_len as u64);
        }
        let current_epoch_confirmed = sync.received_k_bit == self.fsp_current_k_bit;
        let newly_confirmed_current_epoch =
            current_epoch_confirmed && !self.fsp_lifecycle_confirmed;
        if current_epoch_confirmed {
            self.fsp_lifecycle_confirmed = true;
        }
        Some(newly_confirmed_current_epoch)
    }

    fn select_fsp_mmp_receive_epoch(&mut self, received_k_bit: bool, now: std::time::Instant) -> bool {
        if received_k_bit == self.fsp_current_k_bit {
            return self.fsp_mmp_pending_receive_epoch.is_none();
        }
        if !self.has_fsp_pending_receive_epoch(received_k_bit) {
            return false;
        }
        if self.fsp_mmp_pending_receive_epoch != Some(self.pending_receive_epoch_instance) {
            if let Some(mmp) = &mut self.fsp_mmp {
                mmp.reset_receiver_for_rekey(now);
            }
            self.fsp_mmp_pending_receive_epoch = Some(self.pending_receive_epoch_instance);
        }
        true
    }

    pub(crate) fn record_authenticated_fmp_receive(
        &mut self,
        receive: DataplaneAuthenticatedFmpMmpReceive,
    ) -> Result<Option<std::time::Duration>, DataplaneFmpMmpSkip> {
        if self.owner.protocol() != PacketProtocol::Fmp {
            return Err(DataplaneFmpMmpSkip::UnknownOwner);
        }
        let Some(mmp) = &mut self.fmp_mmp else {
            return Err(DataplaneFmpMmpSkip::MmpDisabled);
        };
        mmp.receiver.record_recv(
            receive.counter,
            receive.timestamp_ms,
            receive.packet_len,
            receive.ce_flag,
            receive.now,
        );
        mmp.receiver_report_pending |= receive.elicits_report;
        Ok(mmp
            .spin_bit
            .rx_observe(receive.spin_bit, receive.counter, receive.now))
    }

    pub(crate) fn record_fmp_send_result(
        &mut self,
        counter: u64,
        timestamp_ms: u32,
        bytes_sent: usize,
        elicits_report: bool,
    ) {
        if self.owner.protocol() != PacketProtocol::Fmp {
            return;
        }
        let Some(mmp) = &mut self.fmp_mmp else {
            return;
        };
        mmp.sender.record_sent(counter, timestamp_ms, bytes_sent);
        mmp.sender_report_pending |= elicits_report;
    }

    pub(crate) fn process_fmp_mmp_receiver_report(
        &mut self,
        rr: &crate::mmp::report::ReceiverReport,
        now_ms: u64,
        now: std::time::Instant,
    ) -> Result<DataplaneFmpReceiverReportResult, DataplaneFmpMmpSkip> {
        if self.owner.protocol() != PacketProtocol::Fmp {
            return Err(DataplaneFmpMmpSkip::UnknownOwner);
        }
        let session_start_ms = self
            .fmp_session_start_ms
            .ok_or(DataplaneFmpMmpSkip::MmpDisabled)?;
        let Some(mmp) = &mut self.fmp_mmp else {
            return Err(DataplaneFmpMmpSkip::MmpDisabled);
        };
        let our_timestamp_ms = now_ms.wrapping_sub(session_start_ms) as u32;
        let first_rtt = mmp.metrics.process_receiver_report(rr, our_timestamp_ms, now);
        if let Some(srtt_ms) = mmp.metrics.srtt_ms() {
            let srtt_us = (srtt_ms * 1000.0) as i64;
            mmp.sender.update_report_interval_from_srtt(srtt_us);
            mmp.receiver.update_report_interval_from_srtt(srtt_us);
        }
        let our_recv_packets = mmp.receiver.cumulative_packets_recv();
        let peer_highest = mmp.receiver.highest_counter();
        mmp.metrics
            .update_reverse_delivery(our_recv_packets, peer_highest);
        Ok(DataplaneFmpReceiverReportResult {
            first_rtt,
            srtt_ms: mmp.metrics.srtt_ms(),
            loss_rate: mmp.metrics.loss_rate(),
            etx: mmp.metrics.etx,
        })
    }

    #[cfg(test)]
    pub(crate) fn record_fsp_data_sent(
        &mut self,
        next_hop: NodeAddr,
        bytes: usize,
        tick: ActivityTick,
    ) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return false;
        }
        if self.last_outbound_next_hop != Some(next_hop) {
            self.fsp_mmp_path_changed_since_report = true;
            self.fsp_outbound_path_started = Some(tick);
            self.last_delivery_report_activity = None;
            self.last_delivery_report_next_hop = None;
            self.last_delivery_report_cumulative_packets_recv = None;
            self.last_direct_path_validation_activity = None;
            self.first_unreported_tx_data_activity = None;
        }
        self.last_outbound_next_hop = Some(next_hop);
        note_activity(&mut self.last_tx_activity, tick);
        self.has_tx_data_in_epoch = true;
        note_activity(&mut self.last_tx_data_activity, tick);
        self.first_unreported_tx_data_activity.get_or_insert(tick);
        self.data_packets_sent = self.data_packets_sent.saturating_add(1);
        self.data_bytes_sent = self.data_bytes_sent.saturating_add(bytes as u64);
        true
    }

    pub(crate) fn forget_fsp_data_route(&mut self, next_hop: NodeAddr) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp
            || self.last_outbound_next_hop != Some(next_hop)
        {
            return false;
        }
        self.first_unreported_tx_data_activity = None;
        self.last_outbound_next_hop = None;
        self.last_delivery_report_activity = None;
        self.last_delivery_report_next_hop = None;
        self.last_delivery_report_cumulative_packets_recv = None;
        self.last_direct_path_validation_activity = None;
        true
    }

    pub(crate) fn confirm_fsp_direct_path_validation(&mut self, tick: ActivityTick) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp
            || self.last_outbound_next_hop != Some(self.owner.node_addr())
        {
            return false;
        }
        note_activity(&mut self.last_direct_path_validation_activity, tick)
    }

    pub(crate) fn clear_fsp_sent_wire_len(&mut self) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return false;
        }
        self.max_sent_wire_len = 0;
        true
    }

    #[cfg(test)]
    pub(crate) fn record_fsp_sent_wire_len_for_test(&mut self, wire_len: usize) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return false;
        }
        let wire_len = u16::try_from(wire_len).unwrap_or(u16::MAX);
        self.max_sent_wire_len = self.max_sent_wire_len.max(wire_len);
        true
    }

    pub(crate) fn invalidate_fsp_carrier_activity(&mut self, next_hops: &[NodeAddr]) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return false;
        }

        let mut invalidated = false;
        if self
            .last_outbound_next_hop
            .is_some_and(|next_hop| next_hops.contains(&next_hop))
        {
            self.last_tx_activity = None;
            self.last_tx_data_activity = None;
            self.first_unreported_tx_data_activity = None;
            self.last_outbound_next_hop = None;
            invalidated = true;
        }
        if self
            .last_rx_previous_hop
            .is_some_and(|next_hop| next_hops.contains(&next_hop))
        {
            self.last_rx_activity = None;
            self.last_authenticated_rx_activity = None;
            self.last_rx_previous_hop = None;
            invalidated = true;
        }
        if self
            .last_rx_data_previous_hop
            .is_some_and(|next_hop| next_hops.contains(&next_hop))
        {
            self.last_rx_data_activity = None;
            self.last_rx_data_previous_hop = None;
            invalidated = true;
        }
        if self
            .last_data_return_next_hop
            .is_some_and(|next_hop| next_hops.contains(&next_hop))
        {
            self.last_data_return_activity = None;
            self.last_data_return_next_hop = None;
            invalidated = true;
        }
        if invalidated {
            self.fsp_mmp_path_changed_since_report = true;
            self.last_direct_path_validation_activity = None;
            self.last_delivery_report_activity = None;
            self.last_delivery_report_next_hop = None;
            self.last_delivery_report_cumulative_packets_recv = None;
        }
        invalidated
    }

    fn collect_fsp_mmp_reports(
        &mut self,
        now: std::time::Instant,
        batch: &mut DataplaneFspMmpReportBatch,
    ) {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return;
        }
        let Some(mmp) = &mut self.fsp_mmp else {
            return;
        };

        let dest_addr = self.owner.node_addr();
        let mode = mmp.mode();
        let prior_failures = mmp.sender.consecutive_send_failures();

        if mode == crate::mmp::MmpMode::Full
            && mmp.sender_report_pending
            && mmp.sender.should_send_report(now)
            && let Some(sr) = mmp.sender.build_report(now)
        {
            mmp.sender_report_pending = false;
            let session_sr: crate::protocol::SessionSenderReport =
                crate::protocol::SessionSenderReport::from(&sr);
            batch.reports.push(DataplaneFspMmpReport {
                dest_addr,
                msg_type: crate::protocol::SessionMessageType::SenderReport.to_byte(),
                encoded: session_sr.encode(),
                prior_failures,
            });
        }

        if mode != crate::mmp::MmpMode::Minimal
            && self.fsp_mmp_pending_receive_epoch.is_none()
            && mmp.receiver_report_pending
            && mmp.receiver.should_send_report(now)
            && let Some(rr) = mmp.receiver.build_report(now)
        {
            mmp.receiver_report_pending = false;
            let session_rr: crate::protocol::SessionReceiverReport =
                crate::protocol::SessionReceiverReport::from(&rr);
            batch.reports.push(DataplaneFspMmpReport {
                dest_addr,
                msg_type: crate::protocol::SessionMessageType::ReceiverReport.to_byte(),
                encoded: session_rr.encode(),
                prior_failures,
            });
        }

        if mmp.path_mtu.should_send_notification(now)
            && let Some(mtu_value) = mmp.path_mtu.build_notification(now)
        {
            let notif = crate::protocol::PathMtuNotification::new(mtu_value);
            batch.reports.push(DataplaneFspMmpReport {
                dest_addr,
                msg_type: crate::protocol::SessionMessageType::PathMtuNotification.to_byte(),
                encoded: notif.encode(),
                prior_failures,
            });
        }

        if mmp.should_log(now) {
            let fallback_session_name = self
                .source_peer
                .map(|peer| peer.short_npub())
                .unwrap_or_else(|| dest_addr.to_string());
            let snapshot = DataplaneFspMmpSnapshot::from_mmp(dest_addr, fallback_session_name, mmp, now);
            batch.metric_logs.push(snapshot);
            mmp.mark_logged(now);
        }
    }

    fn collect_fmp_mmp_reports(
        &mut self,
        now: std::time::Instant,
        batch: &mut DataplaneFmpMmpReportBatch,
    ) {
        if self.owner.protocol() != PacketProtocol::Fmp {
            return;
        }
        let Some(mmp) = &mut self.fmp_mmp else {
            return;
        };

        let mode = mmp.mode();
        let node_addr = self.owner.node_addr();

        if mode == crate::mmp::MmpMode::Full
            && mmp.needs_sender_report()
            && mmp.sender.should_send_report(now)
            && let Some(sr) = mmp.sender.build_report(now)
        {
            mmp.sender_report_pending = false;
            batch.reports.push(DataplaneFmpMmpReport {
                node_addr,
                encoded: sr.encode(),
                kind: DataplaneFmpMmpReportKind::Sender,
            });
        }

        if mode != crate::mmp::MmpMode::Minimal
            && mmp.receiver_report_pending
            && mmp.receiver.should_send_report(now)
            && let Some(rr) = mmp.receiver.build_report(now)
        {
            mmp.receiver_report_pending = false;
            batch.reports.push(DataplaneFmpMmpReport {
                node_addr,
                encoded: rr.encode(),
                kind: DataplaneFmpMmpReportKind::Receiver,
            });
        }

        if mmp.should_log(now) {
            let metrics = &mmp.metrics;
            batch.metric_logs.push(DataplaneFmpLinkMetrics {
                node_addr,
                current_epoch_authenticated: self.replay_window.highest.is_some(),
                mode: mmp.mode(),
                spin_bit_initiator: mmp.spin_bit.is_initiator(),
                srtt_ms: metrics
                    .rtt_trend
                    .initialized()
                    .then(|| metrics.rtt_trend.long() / 1000.0),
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
            });
            mmp.mark_logged(now);
        }
    }

    fn record_fsp_mmp_send_result(
        &mut self,
        success: bool,
    ) -> Option<DataplaneFspMmpReportingResumed> {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return None;
        }
        let mmp = self.fsp_mmp.as_mut()?;
        if success {
            let prev = mmp.sender.record_send_success();
            (prev > 3).then_some(DataplaneFspMmpReportingResumed {
                dest_addr: self.owner.node_addr(),
                consecutive_failures: prev,
            })
        } else {
            mmp.sender.record_send_failure();
            None
        }
    }

    fn seed_fsp_path_mtu(&mut self, path_mtu: u16) -> Result<(), DataplaneFspMmpSkip> {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return Err(DataplaneFspMmpSkip::UnknownOwner);
        }
        let Some(mmp) = &mut self.fsp_mmp else {
            return Err(DataplaneFspMmpSkip::MmpDisabled);
        };
        mmp.path_mtu.seed_source_mtu(path_mtu);
        Ok(())
    }

    fn process_fsp_mmp_receiver_report(
        &mut self,
        rr: &crate::mmp::report::ReceiverReport,
        last_outbound_next_hop: Option<NodeAddr>,
        now_ms: u64,
        now: std::time::Instant,
        min_loss_sample: u64,
    ) -> Result<DataplaneFspReceiverReportResult, DataplaneFspMmpSkip> {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return Err(DataplaneFspMmpSkip::UnknownOwner);
        }
        let Some(session_start_ms) = self.fsp_session_start_ms else {
            return Err(DataplaneFspMmpSkip::MmpDisabled);
        };
        let Some(mmp) = &mut self.fsp_mmp else {
            return Err(DataplaneFspMmpSkip::MmpDisabled);
        };

        let our_timestamp_ms = now_ms.wrapping_sub(session_start_ms) as u32;
        if let Some(state) = &mut self.adaptive {
            let mixed = state.controller.sampled_alternate;
            state.controller.report(rr, now_ms, our_timestamp_ms);
            if mixed || state.controller.share != 0 {
                return Err(DataplaneFspMmpSkip::UnattributableReport);
            }
        }
        if let Some(paths) = self.source_paths.as_mut() {
            paths.report(
                rr.cumulative_packets_recv,
                rr.cumulative_reorder_count,
                rr.interval_packets_recv,
                now_ms,
            );
            // The aggregate sample does not authenticate any one carrier.
            return Err(DataplaneFspMmpSkip::UnattributableReport);
        }
        let echo_age = our_timestamp_ms.wrapping_sub(rr.timestamp_echo);
        let echo_covers = |tick: ActivityTick| {
            rr.timestamp_echo != 0
                && echo_age < (1 << 31)
                && u64::from(echo_age) <= now_ms.saturating_sub(tick.get())
        };
        if let Some(started) = self.fsp_outbound_path_started
            && !echo_covers(started)
        {
            // A late report about the former carrier cannot qualify or penalize
            // the replacement. Use the existing echoed send time, not a receipt.
            return Err(DataplaneFspMmpSkip::UnattributableReport);
        }

        if std::mem::take(&mut self.fsp_mmp_path_changed_since_report) {
            mmp.metrics.reset_for_path_change();
        }

        // Only advancing receive counters prove directional delivery. A peer
        // can keep sending authenticated reports over the surviving reverse
        // direction while the forward NAT tuple is blackholed; those reports
        // have frozen counters and must not refresh direct-path trust.
        if let Some(next_hop) = last_outbound_next_hop {
            let report_advanced = self.last_delivery_report_next_hop != Some(next_hop)
                || self
                    .last_delivery_report_cumulative_packets_recv
                    .is_none_or(|previous| rr.cumulative_packets_recv > previous);
            if report_advanced {
                // Delayed progress for an earlier send cannot clear a newer
                // unanswered request. Reuse the existing echoed send time;
                // this remains path feedback, not per-packet acknowledgment.
                if self.last_tx_data_activity.is_some_and(echo_covers) {
                    self.first_unreported_tx_data_activity = None;
                }
                self.last_delivery_report_activity = Some(ActivityTick::new(now_ms));
                self.last_delivery_report_next_hop = Some(next_hop);
                self.last_delivery_report_cumulative_packets_recv =
                    Some(rr.cumulative_packets_recv);
            }
        }
        mmp.metrics
            .process_receiver_report(rr, our_timestamp_ms, now);
        let sample = mmp.metrics.take_forward_loss_evidence(min_loss_sample);

        let srtt_ms = mmp.metrics.srtt_ms();
        if let Some(srtt_ms) = srtt_ms {
            let srtt_us = (srtt_ms * 1000.0) as i64;
            mmp.sender.update_report_interval_with_bounds(
                srtt_us,
                crate::mmp::MIN_SESSION_REPORT_INTERVAL_MS,
                crate::mmp::MAX_SESSION_REPORT_INTERVAL_MS,
            );
            mmp.receiver.update_report_interval_with_bounds(
                srtt_us,
                crate::mmp::MIN_SESSION_REPORT_INTERVAL_MS,
                crate::mmp::MAX_SESSION_REPORT_INTERVAL_MS,
            );
            mmp.path_mtu.update_interval_from_srtt(srtt_ms);
        }

        let our_recv_packets = mmp.receiver.cumulative_packets_recv();
        let peer_highest = mmp.receiver.highest_counter();
        mmp.metrics
            .update_reverse_delivery(our_recv_packets, peer_highest);

        Ok(DataplaneFspReceiverReportResult {
            sample,
            used_direct_next_hop: last_outbound_next_hop
                .is_none_or(|next_hop| next_hop == self.owner.node_addr()),
            srtt_ms,
            mode: mmp.mode(),
        })
    }

    fn apply_fsp_path_mtu_signal(
        &mut self,
        signal: crate::proto::mmp::PathMtuSignal,
    ) -> Result<DataplaneFspPathMtuApplyResult, DataplaneFspMmpSkip> {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return Err(DataplaneFspMmpSkip::UnknownOwner);
        }
        let Some(mmp) = &mut self.fsp_mmp else {
            return Err(DataplaneFspMmpSkip::MmpDisabled);
        };
        let old_mtu = mmp.path_mtu.current_mtu();
        if mmp.path_mtu.apply_signal(signal) {
            Ok(DataplaneFspPathMtuApplyResult::Changed(
                DataplaneFspPathMtuChange {
                    old_mtu,
                    new_mtu: mmp.path_mtu.current_mtu(),
                },
            ))
        } else {
            Ok(DataplaneFspPathMtuApplyResult::Unchanged)
        }
    }

    fn prepare_fsp_coords_warmup(&self, packet: &mut OutboundPacket) -> bool {
        if self.owner.protocol() != PacketProtocol::Fsp
            || self.fsp_coords_warmup_remaining == 0
            || self.fsp_coords_prefix.is_empty()
            || !packet.fsp_auto_coords_warmup
            || !packet.fsp_cleartext_prefix.is_empty()
        {
            return false;
        }

        let OutboundWire::Fsp { flags } = &mut packet.wire else {
            return false;
        };
        if *flags & crate::node::session_wire::FSP_FLAG_DIRECT_TRANSPORT != 0 {
            return false;
        }
        *flags |= crate::node::session_wire::FSP_FLAG_CP;
        packet.fsp_cleartext_prefix = self.fsp_coords_prefix.clone();
        true
    }

    fn refresh_fsp_outbound_headers(&self, packet: &mut OutboundPacket) {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return;
        }
        let Some(mmp) = &self.fsp_mmp else {
            return;
        };
        packet.refresh_fsp_inner_flags(
            crate::protocol::FspInnerFlags {
                spin_bit: mmp.spin_bit.tx_bit(),
            }
            .to_byte(),
        );
    }

    fn apply_fsp_wrap_route(&self, packet: &mut OutboundPacket) {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return;
        }
        let Some(route) = self.fsp_wrap_route else {
            return;
        };
        packet.apply_fsp_owner_wrap_route(route);
    }

    fn apply_fsp_direct_transport_flag(&self, packet: &mut OutboundPacket) {
        if self.owner.protocol() != PacketProtocol::Fsp
            || self.fsp_wrap_route.is_some()
            || self.active_path.is_none()
        {
            return;
        }
        let OutboundWire::Fsp { flags } = &mut packet.wire else {
            return;
        };
        if *flags & crate::node::session_wire::FSP_FLAG_U != 0 {
            return;
        }
        // Coordinates are only useful to FMP transit routing. A direct
        // carrier has a fixed 12-byte FSP record header, so discard any
        // pre-attached coordinate prefix without consuming the automatic
        // warmup budget; it remains available if this owner later routes.
        *flags &= !crate::node::session_wire::FSP_FLAG_CP;
        packet.fsp_cleartext_prefix.clear();
        *flags |= crate::node::session_wire::FSP_FLAG_DIRECT_TRANSPORT;
    }

    fn reserve_send_counter(
        &mut self,
        send_epoch: OutboundSendEpoch,
    ) -> Result<u64, OwnerReserveError> {
        if send_epoch == OutboundSendEpoch::Pending {
            let authority = self
                .pending_fsp_send_counter_authority
                .as_ref()
                .ok_or(OwnerReserveError::MissingKeys)?;
            return authority
                .reserve()
                .map_err(|_| OwnerReserveError::CounterExhausted);
        }
        if let Some(authority) = &self.send_counter_authority {
            let counter = authority
                .reserve()
                .map_err(|_| OwnerReserveError::CounterExhausted)?;
            self.next_send_counter = authority.current();
            return Ok(counter);
        }

        let counter = self.next_send_counter;
        self.next_send_counter = self.next_send_counter.wrapping_add(1);
        Ok(counter)
    }

    fn reserve_fmp_timestamp(&self, activity_tick: Option<ActivityTick>) -> Option<u32> {
        if self.owner.protocol() != PacketProtocol::Fmp {
            return None;
        }
        let session_start_ms = self.fmp_session_start_ms?;
        let activity_ms = activity_tick?.get();
        Some(activity_ms.wrapping_sub(session_start_ms) as u32)
    }

    fn reserve_fsp_timestamp(&self, activity_tick: Option<ActivityTick>) -> Option<u32> {
        if self.owner.protocol() != PacketProtocol::Fsp {
            return None;
        }
        let session_start_ms = self.fsp_session_start_ms?;
        let activity_ms = activity_tick?.get();
        Some(activity_ms.wrapping_sub(session_start_ms) as u32)
    }
}
