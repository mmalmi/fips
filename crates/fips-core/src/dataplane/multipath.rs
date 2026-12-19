// Virtual serialization time, not an actual queue. Never hold packets to
// restore order. Each receiver uses its existing FSP replay window.
#[derive(Clone, Debug, Eq, PartialEq)]
struct FspPath {
    route: DataplaneFspWrapRoute,
    bytes_per_second: u32,
    delay_us: u64,
    free_us: u64,
}

#[derive(Debug, Default)]
struct FspPaths {
    paths: Vec<FspPath>,
    received: u64,
    reordered: u32,
    fallback_until_ms: u64,
}

impl FspPaths {
    // MMP is session-wide. Reduce striping on severe reordering without
    // marking any particular relay as failed or crediting it with delivery.
    fn report(&mut self, received: u64, reordered: u32, interval: u32, now_ms: u64) {
        if received <= self.received {
            return;
        }
        let count = received - self.received;
        let delta = u64::from(reordered.wrapping_sub(self.reordered));
        if count >= 32
            && delta <= count
            && 3 * delta > count
            && (self.received != 0 || count == u64::from(interval))
        {
            self.fallback_until_ms = now_ms.saturating_add(5_000);
        }
        self.received = received;
        self.reordered = reordered;
    }

    fn choose(&self, tick: Option<ActivityTick>, bytes: usize) -> Option<(usize, u64)> {
        let now_ms = tick.map_or(0, ActivityTick::get);
        let now = now_ms.saturating_mul(1000);
        let mut best = None;
        for (index, path) in self.paths.iter().enumerate() {
            if bytes > usize::from(path.route.path_mtu) {
                continue;
            }
            let cost = (bytes as u64 * 1_000_000).div_ceil(u64::from(path.bytes_per_second));
            let finish = path.free_us.max(now).saturating_add(cost);
            let arrival = finish.saturating_add(path.delay_us);
            if best.is_none_or(|(_, _, min)| arrival < min) {
                best = Some((index, finish, arrival));
                if now_ms < self.fallback_until_ms {
                    break;
                }
            }
        }
        best.map(|(index, finish, _)| (index, finish))
    }
}

impl DataplaneLiveOwnerRoutes {
    pub(crate) fn push_source_path(
        &mut self,
        route: DataplaneFspWrapRoute,
        hint: &crate::SourcePath,
    ) {
        self.source_paths.push(FspPath {
            route,
            bytes_per_second: hint.bytes_per_second,
            delay_us: u64::from(hint.delay_ms) * 1000,
            free_us: 0,
        });
    }

    pub(crate) fn first_source_route(&self) -> Option<DataplaneFspWrapRoute> {
        self.source_paths.first().map(|p| p.route)
    }
}

impl OwnerState {
    fn install_source_paths(&mut self, mut paths: Vec<FspPath>) {
        if paths.is_empty() {
            self.source_paths = None;
            return;
        }
        // Routine key/path refresh must not reset a busy path's virtual queue.
        let current = self.source_paths.get_or_insert_with(Default::default);
        if !current.paths.is_empty() {
            for path in &mut paths {
                if let Some(prev) = current
                    .paths
                    .iter()
                    .find(|p| p.route.fmp_owner == path.route.fmp_owner)
                {
                    path.free_us = prev.free_us;
                }
            }
        }
        current.paths = paths;
    }
}
