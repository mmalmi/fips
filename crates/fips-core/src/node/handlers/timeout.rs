//! Timeout management for stale handshake connections, idle sessions,
//! and handshake message resend scheduling.

use crate::NodeAddr;
use crate::node::Node;
use crate::peer::HandshakeState;
use crate::transport::LinkId;
use tracing::{debug, info};

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionHandshakeResend {
    dest_addr: crate::NodeAddr,
    payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExhaustedEstablishedSessionHandshake {
    dest_addr: crate::NodeAddr,
    abandoned_rekey_handshake: bool,
}

impl crate::node::SessionRegistry {
    fn timed_out_pending_handshakes(&self, now_ms: u64, timeout_ms: u64) -> Vec<crate::NodeAddr> {
        self.iter()
            .filter(|(_, entry)| {
                !entry.is_established() && now_ms.saturating_sub(entry.created_at()) > timeout_ms
            })
            .map(|(addr, _)| *addr)
            .collect()
    }

    fn exhaust_established_handshake_resend_budgets(
        &mut self,
        now_ms: u64,
        max_resends: u32,
    ) -> Vec<ExhaustedEstablishedSessionHandshake> {
        let exhausted: Vec<crate::NodeAddr> = self
            .iter()
            .filter(|(_, entry)| {
                entry.is_established()
                    && entry.handshake_payload().is_some()
                    && entry.next_resend_at_ms() > 0
                    && now_ms >= entry.next_resend_at_ms()
                    && entry.resend_count() >= max_resends
            })
            .map(|(addr, _)| *addr)
            .collect();

        exhausted
            .into_iter()
            .filter_map(|dest_addr| {
                let entry = self.get_mut(&dest_addr)?;
                let abandoned_rekey_handshake = entry.has_rekey_in_progress();
                if abandoned_rekey_handshake {
                    entry.abandon_handshake();
                } else {
                    entry.stop_handshake_retransmit();
                }
                Some(ExhaustedEstablishedSessionHandshake {
                    dest_addr,
                    abandoned_rekey_handshake,
                })
            })
            .collect()
    }

    fn due_session_handshake_resends(
        &self,
        now_ms: u64,
        max_resends: u32,
    ) -> Vec<SessionHandshakeResend> {
        self.iter()
            .filter(|(_, entry)| {
                entry.handshake_payload().is_some()
                    && entry.resend_count() < max_resends
                    && entry.next_resend_at_ms() > 0
                    && now_ms >= entry.next_resend_at_ms()
            })
            .filter_map(|(dest_addr, entry)| {
                entry
                    .handshake_payload()
                    .map(|payload| SessionHandshakeResend {
                        dest_addr: *dest_addr,
                        payload: payload.to_vec(),
                    })
            })
            .collect()
    }

    fn record_scheduled_session_handshake_resend(
        &mut self,
        dest_addr: &crate::NodeAddr,
        now_ms: u64,
        interval_ms: u64,
        backoff: f64,
    ) -> Option<u32> {
        let entry = self.get_mut(dest_addr)?;
        let count = entry.resend_count() + 1;
        let next = now_ms + (interval_ms as f64 * backoff.powi(count as i32)) as u64;
        entry.record_resend(next);
        Some(count)
    }
}

impl Node {
    fn clear_dataplane_confirmed_session_retransmits(&mut self) {
        let confirmed: Vec<_> = self
            .sessions
            .iter()
            .filter(|(_, entry)| {
                entry.handshake_payload().is_some() || entry.rekey_msg3_payload().is_some()
            })
            .filter_map(|(addr, _)| {
                self.dataplane
                    .fsp_owner_activity(addr)
                    .is_some_and(|activity| activity.current_epoch_confirmed())
                    .then_some(*addr)
            })
            .collect();

        for addr in confirmed {
            let cleared = self
                .sessions
                .get_mut(&addr)
                .is_some_and(|entry| entry.clear_dataplane_confirmed_fsp_retransmits());
            if cleared {
                let name = self.peer_display_name(&addr);
                debug!(
                    dest = %name,
                    "Cleared session retransmit payload after dataplane authenticated current epoch"
                );
            }
        }
    }

    /// Check for timed-out handshake connections and clean them up.
    ///
    /// Called periodically by the RX event loop. Removes connections that have
    /// been idle longer than the configured handshake timeout, failed, or lost
    /// their connection-oriented carrier. An open or connecting carrier stays owned.
    pub(in crate::node) async fn check_timeouts(&mut self) {
        if self.peers.connection_is_empty() {
            return;
        }

        let now_ms = Self::now_ms();
        let timeout_ms = self.config.node.rate_limit.handshake_timeout_secs * 1000;

        let stale: Vec<_> = self
            .peers
            .connection_iter()
            .filter_map(|(link_id, conn)| {
                let terminal_carrier = conn.transport_id().zip(conn.source_addr()).and_then(
                    |(transport_id, remote)| {
                        let transport = self.transports.get(&transport_id)?;
                        (transport.transport_type().connection_oriented
                            && matches!(
                                transport.connection_state(remote),
                                crate::transport::ConnectionState::None
                                    | crate::transport::ConnectionState::Failed(_)
                            ))
                        .then(|| (transport_id, remote.clone()))
                    },
                );
                (terminal_carrier.is_some()
                    || conn.is_timed_out(now_ms, timeout_ms)
                    || conn.is_failed()
                    || conn.expected_identity().is_some_and(|identity| {
                        self.neighbor_rotation_deadline(identity.node_addr())
                            .is_some_and(|deadline| now_ms >= deadline)
                    }))
                .then_some((*link_id, terminal_carrier))
            })
            .collect();

        for (link_id, terminal_carrier) in stale {
            // Log and schedule retry before cleanup (need connection state)
            if let Some(conn) = self.peers.get_connection(&link_id) {
                let direction = conn.direction();
                let idle_ms = conn.idle_time(now_ms);
                if terminal_carrier.is_some() {
                    debug!(%link_id, %direction, "Closed carrier handshake candidate cleaned up");
                } else if conn.is_failed() {
                    debug!(
                        link_id = %link_id,
                        direction = %direction,
                        "Failed handshake connection cleaned up"
                    );
                } else {
                    debug!(
                        link_id = %link_id,
                        direction = %direction,
                        idle_secs = idle_ms / 1000,
                        "Stale handshake connection timed out"
                    );
                }

                // Schedule retry for failed outbound auto-connect peers
                if conn.is_outbound()
                    && let Some(identity) = conn.expected_identity()
                {
                    let node_addr = *identity.node_addr();
                    if terminal_carrier.is_none()
                        && self
                            .peers
                            .get(&node_addr)
                            .is_some_and(|peer| peer.is_healthy())
                    {
                        debug!(
                            peer = %self.peer_display_name(&node_addr),
                            link_id = %link_id,
                            "Stale outbound handshake timed out while active peer is healthy; skipping retry"
                        );
                    } else if self.dial_round_open(&node_addr, Some(link_id)) {
                        debug!(
                            peer = %self.peer_display_name(&node_addr),
                            link_id = %link_id,
                            "Outbound handshake leg timed out while another leg of the dial round is still in flight; deferring retry count"
                        );
                    } else {
                        self.schedule_retry_after_handshake_timeout(*identity, now_ms);
                    }
                }
            }
            // The old carrier is already terminal. Retire only logical Noise
            // ownership; a successor may be installed by transport callbacks
            // before this turn finishes and must not receive an address-wide close.
            self.retire_connection_candidate(link_id, terminal_carrier)
                .await;
        }
    }

    /// Whether another outbound handshake leg or pending transport connect
    /// toward `peer` (other than `ending`) is still in flight.
    ///
    /// A dial round dials all of a peer's addresses together, so a failed leg
    /// counts toward retry limits and backoff only when it closes the round.
    pub(in crate::node) fn dial_round_open(
        &self,
        peer: &crate::NodeAddr,
        ending: Option<LinkId>,
    ) -> bool {
        let leg_open = self.connections().any(|conn| {
            Some(conn.link_id()) != ending
                && conn.is_outbound()
                && conn
                    .expected_identity()
                    .is_some_and(|id| id.node_addr() == peer)
        });
        leg_open
            || self.pending_connects.iter().any(|pending| {
                Some(pending.link_id) != ending && pending.peer_identity.node_addr() == peer
            })
    }

    /// Remove a handshake connection and all associated state.
    ///
    /// Frees the session index, removes pending_outbound entry, closes the
    /// underlying transport path, and cleans up the link and address mapping.
    /// Does not log — callers provide context-appropriate log messages.
    pub(in crate::node) async fn cleanup_stale_connection(
        &mut self,
        link_id: LinkId,
        _now_ms: u64,
    ) {
        self.retire_connection_candidate(link_id, None).await;
    }

    pub(in crate::node) async fn retire_connection_candidate(
        &mut self,
        link_id: LinkId,
        retained_carrier: Option<(
            crate::transport::TransportId,
            crate::transport::TransportAddr,
        )>,
    ) {
        let conn = match self.peers.get_connection(&link_id) {
            Some(c) => c,
            None => return,
        };
        let transport_id = conn.transport_id();

        // A candidate can share the current carrier. Expiring its keys must
        // neither close that carrier nor remove its active address dispatch.
        let winner = conn
            .transport_id()
            .zip(conn.source_addr())
            .and_then(|(tid, addr)| self.active_link_for_carrier(tid, addr));
        let retains_carrier =
            conn.transport_id()
                .zip(conn.source_addr())
                .is_some_and(|(tid, addr)| {
                    retained_carrier
                        .as_ref()
                        .is_some_and(|(kept_tid, kept_addr)| tid == *kept_tid && addr == kept_addr)
                });
        if !retains_carrier {
            self.close_cross_connection_loser_physical_path(link_id, winner)
                .await;
        }
        // Physical close can yield. Keep native ownership until it completes
        // so cancellation cannot leave a link whose handshake/index is gone.
        self.unregister_handshake_candidate(link_id);
        let conn = self.peers.remove_connection(&link_id).unwrap();
        if let Some(idx) = conn.our_index() {
            if let Some(tid) = conn.transport_id() {
                self.pending_outbound.remove(&(tid, idx.as_u32()));
            }
            let _ = self.index_allocator.free(idx);
        }
        self.remove_link(&link_id);
        if let Some(winner) = winner {
            self.restore_link_address(winner);
        }
        if let Some(transport_id) = transport_id
            && retained_carrier
                .as_ref()
                .is_none_or(|(kept_tid, _)| *kept_tid != transport_id)
        {
            self.cleanup_bootstrap_transport_if_unused(transport_id);
        }
    }

    /// Resend handshake messages for pending connections.
    ///
    /// For outbound connections in SentMsg1 state, resends the stored msg1
    /// with exponential backoff. Called periodically from the RX event loop.
    pub(in crate::node) async fn resend_pending_handshakes(&mut self, now_ms: u64) {
        if self.peers.connection_is_empty() {
            return;
        }

        self.resend_prepared_neighbor_response(now_ms).await;
        self.retry_prepared_inbound_neighbors().await;
        self.retry_prepared_outbound_neighbors().await;

        let max_resends = self.config.node.rate_limit.handshake_max_resends;
        let interval_ms = self.config.node.rate_limit.handshake_resend_interval_ms;
        let backoff = self.config.node.rate_limit.handshake_resend_backoff;

        // Collect resend candidates: outbound, in SentMsg1, with stored msg1,
        // under max resends, and past the scheduled time.
        let candidates: Vec<(LinkId, Vec<u8>)> = self
            .peers
            .connection_iter()
            .filter(|(_, conn)| {
                conn.is_outbound()
                    && conn.expected_identity().is_none_or(|identity| {
                        self.neighbor_rotation_deadline(identity.node_addr())
                            .is_none_or(|deadline| now_ms < deadline)
                    })
                    && conn.handshake_state() == HandshakeState::SentMsg1
                    && conn.resend_count() < max_resends
                    && conn.next_resend_at_ms() > 0
                    && now_ms >= conn.next_resend_at_ms()
            })
            .filter_map(|(link_id, conn)| {
                conn.handshake_msg1().map(|msg1| (*link_id, msg1.to_vec()))
            })
            .collect();

        for (link_id, msg1_bytes) in candidates {
            // Get transport and address info from the connection
            let (transport_id, remote_addr) = match self.peers.get_connection(&link_id) {
                Some(conn) => match (conn.transport_id(), conn.source_addr()) {
                    (Some(tid), Some(addr)) => (tid, addr.clone()),
                    _ => continue,
                },
                None => continue,
            };

            // Send the stored msg1
            let sent = if let Some(transport) = self.transports.get(&transport_id) {
                match transport.send_existing(&remote_addr, &msg1_bytes).await {
                    Ok(_) => true,
                    Err(e) => {
                        debug!(
                            link_id = %link_id,
                            error = %e,
                            "Handshake msg1 resend failed"
                        );
                        false
                    }
                }
            } else {
                false
            };

            // Local send failures consume the same finite attempt budget as
            // packet loss. Otherwise an unreachable carrier remains due on
            // every maintenance tick until the handshake timeout.
            if let Some(conn) = self.peers.get_connection_mut(&link_id) {
                let count = conn.resend_count() + 1;
                let next = now_ms + (interval_ms as f64 * backoff.powi(count as i32)) as u64;
                conn.record_resend(next);
                debug!(
                    link_id = %link_id,
                    resend = count,
                    sent,
                    "Attempted handshake msg1 resend"
                );
            }
        }
    }

    /// Resend session-layer handshake messages and timeout stale handshakes.
    ///
    /// For sessions in Initiating or AwaitingMsg3 state:
    /// - If the handshake has exceeded the timeout window, remove the session.
    /// - If a resend is due and under max resends, resend the stored payload
    ///   wrapped in a fresh SessionDatagram (so routing can adapt).
    pub(in crate::node) async fn resend_pending_session_handshakes(&mut self, now_ms: u64) {
        if self.sessions.is_empty() {
            return;
        }

        let timeout_ms = self.config.node.rate_limit.handshake_timeout_secs * 1000;
        let max_resends = self.config.node.rate_limit.handshake_max_resends;
        let interval_ms = self.config.node.rate_limit.handshake_resend_interval_ms;
        let backoff = self.config.node.rate_limit.handshake_resend_backoff;
        let ttl = self.config.node.session.default_ttl;

        let timed_out = self
            .sessions
            .timed_out_pending_handshakes(now_ms, timeout_ms);

        let direct_fallbacks: Vec<_> = timed_out
            .iter()
            .filter_map(|addr| {
                let peer = self.configured_peer(addr)?;
                if !peer.is_auto_connect()
                    || (peer.addresses.is_empty() && !self.config.node.discovery.nostr.enabled)
                {
                    return None;
                }
                Some((*addr, peer.clone()))
            })
            .collect();
        let mut mesh_recoveries = Vec::new();
        for addr in &timed_out {
            if self.pending_session_traffic.has_traffic_for(addr) {
                let selected_direct = self
                    .find_next_hop(addr)
                    .is_some_and(|peer| peer.node_addr() == addr);
                mesh_recoveries.push((*addr, selected_direct));
            }
        }

        for addr in &timed_out {
            let name = self.peer_display_name(addr);
            info!(dest = %name, "Session handshake timed out, removing");
            self.remove_dataplane_fsp_owner(addr);
            self.sessions.remove(addr);
        }

        // A carrier/session timeout is not a delivery decision. Keep the
        // bounded pending payload queue and ask established mesh neighbors for
        // another route while direct auto-connect recovery proceeds below.
        for (addr, selected_direct) in mesh_recoveries {
            if selected_direct {
                // The FSP handshake just timed out over this carrier. Do not
                // immediately feed the preserved payload back to the same
                // apparently-healthy direct route; let a learned mesh route
                // win while direct recovery continues independently.
                self.mark_session_direct_path_degraded(addr, now_ms);
            }
            self.maybe_initiate_path_recovery_lookup(&addr).await;
        }

        for (peer_node_addr, peer_config) in direct_fallbacks {
            info!(
                npub = %peer_config.npub,
                "FIPS graph session timed out; trying direct auto-connect path"
            );
            if let Err(err) = self.initiate_peer_connection(&peer_config).await {
                debug!(
                    npub = %peer_config.npub,
                    error = %err,
                    "Direct auto-connect fallback after graph timeout did not start"
                );
                self.schedule_retry(peer_node_addr, now_ms);
            }
        }

        self.clear_dataplane_confirmed_session_retransmits();

        // Established sessions can temporarily retain a session-layer
        // handshake payload: the initial final msg3, an FSP rekey msg1, or a
        // responder ack. After the final attempt's reply window expires,
        // abandon only that handshake so the peer's next msg1 can converge; a completed
        // pending epoch may already be in use and must survive. Retain an
        // initial final msg3 after its proactive budget ends: a late duplicate
        // SessionAck explicitly proves that the responder still needs it.
        for exhausted in self
            .sessions
            .exhaust_established_handshake_resend_budgets(now_ms, max_resends)
        {
            let name = self.peer_display_name(&exhausted.dest_addr);
            debug!(
                dest = %name,
                rekey = exhausted.abandoned_rekey_handshake,
                "Session handshake resend budget exhausted"
            );
        }

        let my_addr = *self.node_addr();
        let candidates = self
            .sessions
            .due_session_handshake_resends(now_ms, max_resends);

        for candidate in candidates {
            use crate::node::session_wire::FSP_COMMON_PREFIX_SIZE;
            use crate::protocol::{SessionDatagram, SessionSetup};

            let mut datagram =
                SessionDatagram::new(my_addr, candidate.dest_addr, candidate.payload).with_ttl(ttl);
            if self
                .sessions
                .get(&candidate.dest_addr)
                .is_some_and(|entry| entry.is_initiating())
                && let Some(inner) = datagram.payload.get(FSP_COMMON_PREFIX_SIZE..)
                && let Ok(mut setup) = SessionSetup::decode(inner)
            {
                // Coordinates describe the current route, not the Noise
                // generation. A root withdrawal must not keep advertising
                // an obsolete return path in every retry of the same msg1.
                setup.src_coords = self.wire_coordinates(self.tree_state.my_coords().clone());
                setup.dest_coords =
                    self.wire_coordinates(self.get_dest_coords(&candidate.dest_addr));
                datagram.payload = setup.encode();
            }
            let sent = match self.send_session_datagram(&mut datagram).await {
                Ok(_) => true,
                Err(e) => {
                    debug!(
                        dest = %self.peer_display_name(&candidate.dest_addr),
                        error = %e,
                        "Session handshake resend failed"
                    );
                    // A tree change can remove the route after msg1 was
                    // emitted. Keep that Noise generation and queued demand,
                    // but rediscover coordinates instead of waiting for the
                    // entire handshake to expire. Only locally initiated
                    // first contact can request this bounded discovery.
                    if self
                        .sessions
                        .get(&candidate.dest_addr)
                        .is_some_and(|entry| entry.is_initiating())
                        && self
                            .pending_session_traffic
                            .has_traffic_for(&candidate.dest_addr)
                        && self.find_next_hop(&candidate.dest_addr).is_none()
                    {
                        self.maybe_initiate_lookup(&candidate.dest_addr).await;
                    }
                    false
                }
            };

            if let Some(count) = self.sessions.record_scheduled_session_handshake_resend(
                &candidate.dest_addr,
                now_ms,
                interval_ms,
                backoff,
            ) {
                debug!(
                    dest = %self.peer_display_name(&candidate.dest_addr),
                    resend = count,
                    sent,
                    "Recorded session handshake resend attempt"
                );
            }
        }
    }

    /// Remove established sessions that have been idle too long.
    ///
    /// Only targets sessions in the Established state. Initiating/AwaitingMsg3
    /// sessions are handled by the handshake timeout.
    pub(in crate::node) fn purge_idle_sessions(&mut self, now_ms: u64) {
        let timeout_ms = self.config.node.session.idle_timeout_secs * 1000;
        if timeout_ms == 0 {
            return; // disabled
        }

        let expired: Vec<_> = self
            .sessions
            .iter()
            .filter_map(|(addr, entry)| {
                if !entry.is_established() {
                    return None;
                }
                if let Some(activity) = self.dataplane.fsp_owner_activity(addr) {
                    if activity.has_stale_outbound_only_activity(now_ms, timeout_ms) {
                        return Some((*addr, "outbound-only"));
                    }
                    if !activity.has_recent_session_activity(now_ms, timeout_ms) {
                        return Some((*addr, "idle"));
                    }
                } else {
                    return Some((*addr, "missing-dataplane-owner"));
                }
                None
            })
            .collect();

        for (addr, reason) in expired {
            self.remove_idle_session(&addr, reason);
        }
    }

    pub(in crate::node) fn remove_idle_session(&mut self, addr: &NodeAddr, reason: &'static str) {
        // Compute display name before removing the session
        let name = self.peer_display_name(addr);

        let session_mmp = self.session_mmp_snapshot(addr);
        self.remove_dataplane_fsp_owner(addr);
        self.sessions.remove(addr);
        if let Some(mmp) = session_mmp {
            Self::log_session_mmp_teardown(&name, &mmp);
        }
        self.pending_session_traffic.remove_destination(addr);
        debug!(dest = %name, reason, "Idle session removed");
    }

    /// Expire discovery-carried path-MTU clamps with the coordinate route that
    /// supplied them. Session-held and locally seeded entries have event-based
    /// lifetimes and carry no timestamp.
    pub(in crate::node) fn purge_expired_path_mtu(&mut self, now_ms: u64) {
        let ttl_ms = self.config.node.cache.coord_ttl_secs.saturating_mul(1000);
        if ttl_ms == 0 {
            return;
        }
        let removed = self.remove_expired_discovery_path_mtus(now_ms, ttl_ms);
        if removed.is_empty() {
            return;
        }

        // A remote discovery estimate can sit on top of a locally measured
        // direct-link seed. Restore the currently active link after expiry so
        // roaming peers return to that path's ceiling instead of the generic
        // conservative fallback.
        let removed: std::collections::HashSet<_> = removed.into_iter().collect();
        let direct_seeds: Vec<_> = self
            .peers
            .iter()
            .filter(|(addr, _)| removed.contains(&crate::FipsAddress::from_node_addr(addr)))
            .filter_map(|(addr, peer)| {
                Some((*addr, peer.transport_id()?, peer.current_addr()?.clone()))
            })
            .collect();
        for (addr, transport_id, transport_addr) in direct_seeds {
            self.seed_path_mtu_for_link_peer(&addr, transport_id, &transport_addr);
        }

        debug!(
            expired = removed.len(),
            "Expired discovery-carried path-MTU entries"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::session::{EndToEndState, SessionEntry};
    use crate::noise::{HandshakeState as NoiseHandshakeState, NoiseSession};
    use crate::{Identity, NodeAddr};

    fn node_addr(byte: u8) -> NodeAddr {
        let mut bytes = [0u8; 16];
        bytes[0] = byte;
        NodeAddr::from_bytes(bytes)
    }

    fn make_xk_session_pair(
        initiator: &Identity,
        responder: &Identity,
    ) -> (NoiseSession, NoiseSession) {
        let mut initiator_hs =
            NoiseHandshakeState::new_xk_initiator(initiator.keypair(), responder.pubkey_full());
        let mut responder_hs = NoiseHandshakeState::new_xk_responder(responder.keypair());
        initiator_hs.set_local_epoch([1u8; 8]);
        responder_hs.set_local_epoch([2u8; 8]);

        let msg1 = initiator_hs.write_xk_message_1().unwrap();
        responder_hs.read_xk_message_1(&msg1).unwrap();
        let msg2 = responder_hs.write_xk_message_2().unwrap();
        initiator_hs.read_xk_message_2(&msg2).unwrap();
        let msg3 = initiator_hs.write_xk_message_3().unwrap();
        responder_hs.read_xk_message_3(&msg3).unwrap();

        (
            initiator_hs.into_session().unwrap(),
            responder_hs.into_session().unwrap(),
        )
    }

    fn initiating_entry(local: &Identity, peer: &Identity, now_ms: u64) -> SessionEntry {
        let handshake = NoiseHandshakeState::new_initiator(local.keypair(), peer.pubkey_full());
        SessionEntry::new(
            *peer.node_addr(),
            peer.pubkey_full(),
            EndToEndState::Initiating(handshake),
            now_ms,
            true,
        )
    }

    fn established_entry(local: &Identity, peer: &Identity, now_ms: u64) -> SessionEntry {
        let (session, _) = make_xk_session_pair(local, peer);
        let mut entry = SessionEntry::new(
            *peer.node_addr(),
            peer.pubkey_full(),
            EndToEndState::Established(session),
            now_ms,
            true,
        );
        entry.mark_established(now_ms);
        entry
    }

    #[test]
    fn session_registry_owns_timeout_handshake_selection_and_resend_accounting() {
        let local = Identity::generate();
        let due_peer = Identity::generate();
        let future_peer = Identity::generate();
        let old_peer = Identity::generate();
        let established_peer = Identity::generate();

        let mut due = initiating_entry(&local, &due_peer, 1_000);
        due.set_handshake_payload(vec![0x10, 0x11], 1_500);
        let mut future = initiating_entry(&local, &future_peer, 1_000);
        future.set_handshake_payload(vec![0x20], 2_500);
        let old = initiating_entry(&local, &old_peer, 1_000);
        let established = established_entry(&local, &established_peer, 1_000);

        let mut sessions = crate::node::SessionRegistry::default();
        sessions.insert(*due_peer.node_addr(), due);
        sessions.insert(*future_peer.node_addr(), future);
        sessions.insert(*old_peer.node_addr(), old);
        sessions.insert(*established_peer.node_addr(), established);

        assert_eq!(
            sessions.timed_out_pending_handshakes(1_499, 500),
            Vec::<NodeAddr>::new()
        );
        let timed_out = sessions.timed_out_pending_handshakes(1_501, 500);
        assert!(timed_out.contains(due_peer.node_addr()));
        assert!(timed_out.contains(future_peer.node_addr()));
        assert!(timed_out.contains(old_peer.node_addr()));
        assert!(!timed_out.contains(established_peer.node_addr()));

        assert_eq!(
            sessions.due_session_handshake_resends(1_499, 3),
            Vec::<SessionHandshakeResend>::new()
        );
        assert_eq!(
            sessions.due_session_handshake_resends(1_500, 3),
            vec![SessionHandshakeResend {
                dest_addr: *due_peer.node_addr(),
                payload: vec![0x10, 0x11],
            }]
        );

        let count = sessions
            .record_scheduled_session_handshake_resend(due_peer.node_addr(), 1_500, 1_000, 2.0)
            .expect("due session should exist");
        assert_eq!(count, 1);
        let due_entry = sessions
            .get(due_peer.node_addr())
            .expect("due session should remain");
        assert_eq!(due_entry.resend_count(), 1);
        assert_eq!(due_entry.next_resend_at_ms(), 3_500);
        assert_eq!(due_entry.handshake_payload(), Some(&[0x10, 0x11][..]));

        assert!(
            sessions
                .record_scheduled_session_handshake_resend(&node_addr(0x77), 1_500, 1_000, 2.0)
                .is_none()
        );
    }

    #[test]
    fn session_registry_owns_exhausted_established_handshake_cleanup() {
        let local = Identity::generate();
        let plain_peer = Identity::generate();
        let rekey_peer = Identity::generate();
        let under_budget_peer = Identity::generate();

        let mut plain = established_entry(&local, &plain_peer, 1_000);
        plain.set_handshake_payload(vec![0x01], 1_500);
        plain.record_resend(2_000);

        let mut rekey = established_entry(&local, &rekey_peer, 1_000);
        rekey.set_handshake_payload(vec![0x02], 1_500);
        rekey.record_resend(2_000);
        rekey.set_rekey_state(
            NoiseHandshakeState::new_xk_initiator(local.keypair(), rekey_peer.pubkey_full()),
            true,
        );
        let (pending_session, _) = make_xk_session_pair(&local, &rekey_peer);
        rekey.set_pending_session(pending_session);
        rekey.set_rekey_completed_ms(1_250);
        rekey.set_rekey_state(
            NoiseHandshakeState::new_xk_responder(local.keypair()),
            false,
        );

        let mut under_budget = established_entry(&local, &under_budget_peer, 1_000);
        under_budget.set_handshake_payload(vec![0x03], 1_500);

        let mut sessions = crate::node::SessionRegistry::default();
        sessions.insert(*plain_peer.node_addr(), plain);
        sessions.insert(*rekey_peer.node_addr(), rekey);
        sessions.insert(*under_budget_peer.node_addr(), under_budget);

        assert!(
            sessions
                .exhaust_established_handshake_resend_budgets(1_999, 1)
                .is_empty(),
            "the final transmitted handshake still has time for its reply"
        );
        let mut exhausted = sessions.exhaust_established_handshake_resend_budgets(2_000, 1);
        exhausted.sort_by_key(|item| item.dest_addr);
        let mut expected = vec![
            ExhaustedEstablishedSessionHandshake {
                dest_addr: *plain_peer.node_addr(),
                abandoned_rekey_handshake: false,
            },
            ExhaustedEstablishedSessionHandshake {
                dest_addr: *rekey_peer.node_addr(),
                abandoned_rekey_handshake: true,
            },
        ];
        expected.sort_by_key(|item| item.dest_addr);
        assert_eq!(exhausted, expected);

        let plain = sessions
            .get(plain_peer.node_addr())
            .expect("plain session should remain");
        assert_eq!(plain.handshake_payload(), Some(&[0x01][..]));
        assert_eq!(plain.next_resend_at_ms(), 0);
        assert_eq!(plain.resend_count(), 1);

        let rekey = sessions
            .get(rekey_peer.node_addr())
            .expect("rekey session should remain");
        assert!(rekey.handshake_payload().is_none());
        assert!(!rekey.has_rekey_in_progress());
        assert!(
            rekey.pending_new_session().is_some(),
            "resend exhaustion may abandon only the handshake"
        );
        assert!(
            rekey.pending_rekey_initiator(),
            "the completed pending epoch must retain its initiator role"
        );
        assert_eq!(rekey.rekey_completed_ms(), 1_250);
        assert_eq!(rekey.resend_count(), 1);

        let under_budget = sessions
            .get(under_budget_peer.node_addr())
            .expect("under-budget session should remain");
        assert_eq!(under_budget.handshake_payload(), Some(&[0x03][..]));
        assert_eq!(under_budget.resend_count(), 0);
    }
}
