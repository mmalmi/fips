// One authenticated FSP session and one learned alternate. Keep the controller
// in sync with fips-ts AdaptivePaths. Never send a synthetic probe.
#[derive(Debug)]
struct AdaptiveRoute {
    alternate: DataplaneFspWrapRoute,
    expires_ms: u64,
    controller: AdaptiveController,
}

#[derive(Debug)]
struct DeliverySample {
    time: u64,
    packets: u64,
    bytes: u64,
    highest: u64,
    reordered: u32,
    ce: u32,
}

#[derive(Debug, Default)]
struct AdaptiveController {
    last: Option<DeliverySample>,
    baseline: f64,
    baseline_rtt: f64,
    best_rate: f64,
    best_share: usize,
    share: usize,
    debt: usize,
    until: u64,
    last_bulk: u64,
    bulk: u32,
    sampled_alternate: bool,
}

impl AdaptiveController {
    // 1/8, 1/4, 1/3 and 1/2 of bulk wire bytes.
    const SHARES: [usize; 5] = [0, 3, 6, 8, 12];

    fn backoff(&mut self, now: u64) {
        *self = Self {
            until: now.saturating_add(30_000),
            last: self.last.take(),
            ..Self::default()
        };
    }

    // Only commit the byte split once local admission has succeeded.
    fn reserve(&mut self, now: u64, bytes: usize) -> (bool, usize) {
        if self.share > 0
            && (now.saturating_sub(self.last_bulk) > 500
                || self
                    .last
                    .as_ref()
                    .is_none_or(|s| now.saturating_sub(s.time) > 3000))
        {
            self.backoff(now);
        }
        let debt = self.debt + bytes * Self::SHARES[self.share];
        let alternate = debt >= 24 * bytes;
        (alternate, if alternate { debt - 24 * bytes } else { debt })
    }

    fn commit(&mut self, now: u64, bytes: usize, alternate: bool, debt: usize) {
        self.debt = debt;
        self.last_bulk = now;
        self.bulk = self.bulk.saturating_add(bytes as u32);
        self.sampled_alternate |= alternate;
    }

    fn report(&mut self, rr: &crate::mmp::report::ReceiverReport, now: u64, session_ms: u32) {
        let packets = rr.cumulative_packets_recv;
        let bytes = rr.cumulative_bytes_recv;
        if packets == 0
            || self.last.as_ref().is_some_and(|p| {
                packets <= p.packets || bytes <= p.bytes || rr.highest_counter < p.highest
            })
        {
            return;
        }
        let bulk = std::mem::take(&mut self.bulk);
        let sampled = std::mem::take(&mut self.sampled_alternate);
        let Some(prev) = self.last.replace(DeliverySample {
            time: now,
            packets,
            bytes,
            highest: rr.highest_counter,
            reordered: rr.cumulative_reorder_count,
            ce: rr.ecn_ce_count,
        }) else {
            return;
        };
        if now < self.until {
            return;
        }
        let dt = now.saturating_sub(prev.time);
        let count = packets - prev.packets;
        let delivered = bytes - prev.bytes;
        let span = rr.highest_counter - prev.highest;
        let age = session_ms.wrapping_sub(rr.timestamp_echo);
        let rtt = if rr.timestamp_echo > 0 && age < 1 << 31 {
            f64::from(age.saturating_sub(u32::from(rr.dwell_time)))
        } else {
            0.0
        };
        // Ahead-of-queue arrivals temporarily raise the high-water mark.
        // Tolerate disorder only if latency falls and measured delivery rises.
        let disorder =
            u64::from(rr.cumulative_reorder_count.wrapping_sub(prev.reordered)) * 20 > count;
        let congested = span.saturating_sub(count) > span / if disorder { 10 } else { 50 }
            || (disorder && !(self.share > 0 && rtt > 0.0 && rtt < self.baseline_rtt * 0.9))
            || rr.ecn_ce_count > prev.ce
            || (self.baseline_rtt > 0.0 && rtt > self.baseline_rtt * 1.5 + 10.0);
        if !(250..=3000).contains(&dt)
            || count < 32
            || delivered < 32768
            || bulk < 32768
            || now.saturating_sub(self.last_bulk) > 500
            || delivered > count.saturating_mul(65535)
            || congested
        {
            if self.share > 0 {
                self.backoff(now);
            } else {
                self.baseline = 0.0;
                self.baseline_rtt = 0.0;
            }
            return;
        }
        let rate = delivered as f64 * 1000.0 / dt as f64;
        if self.share == 0 {
            if self.baseline == 0.0
                || rate < self.baseline * 0.9
                || rate > self.baseline * 1.1
                || f64::from(bulk) < delivered as f64 * 0.9
            {
                self.baseline = rate;
                self.baseline_rtt = rtt;
                return;
            }
            self.baseline = self.baseline.max(rate);
            self.best_rate = self.baseline;
            self.share = 1;
        } else if !sampled || rate < self.baseline * 1.05 {
            self.backoff(now);
        } else if self.share > self.best_share {
            if rate >= self.best_rate * 1.05 {
                self.best_rate = rate;
                self.best_share = self.share;
                self.share = (self.share + 1).min(if disorder { 3 } else { 4 });
            } else {
                self.share = self.best_share;
            }
        } else if rate < self.best_rate * 0.85 {
            self.backoff(now);
        }
    }
}

impl DataplaneLiveNode {
    pub(crate) fn adaptive_hop(&self, dest: &NodeAddr) -> Option<NodeAddr> {
        self.adaptive_hops.get(dest).copied()
    }

    pub(crate) fn set_adaptive_route(
        &mut self,
        dest: NodeAddr,
        candidate: Option<(DataplaneFspWrapRoute, u64)>,
    ) {
        if candidate.is_none() && !self.adaptive_hops.contains_key(&dest) {
            return;
        }
        if self.adaptive_hops.len() >= 64 && !self.adaptive_hops.contains_key(&dest) {
            return;
        }
        let Some(owner) = self.driver.owner_mut(OwnerId::fsp_node(dest)) else {
            self.adaptive_hops.remove(&dest);
            return;
        };
        let Some((alternate, expires_ms)) = candidate.filter(|_| {
            owner.source_paths.is_none()
                && owner.fsp_wrap_route.is_some()
                && owner
                    .fsp_mmp
                    .as_ref()
                    .is_some_and(|m| m.mode() != crate::mmp::MmpMode::Minimal)
        }) else {
            owner.adaptive = None;
            self.adaptive_hops.remove(&dest);
            return;
        };
        if let Some(state) = &mut owner.adaptive
            && state.alternate == alternate
        {
            state.expires_ms = expires_ms;
            return;
        }
        self.adaptive_hops.insert(dest, alternate.next_hop_addr());
        owner.adaptive = Some(Box::new(AdaptiveRoute {
            alternate,
            expires_ms,
            controller: AdaptiveController::default(),
        }));
    }

    pub(crate) fn invalidate_adaptive_hop(&mut self, hop: NodeAddr) {
        let driver = &mut self.driver;
        self.adaptive_hops.retain(|dest, alternate| {
            if *alternate != hop {
                return true;
            }
            if let Some(owner) = driver.owner_mut(OwnerId::fsp_node(*dest)) {
                owner.adaptive = None;
            }
            false
        });
    }
}
