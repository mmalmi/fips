//! Par conversion with earned claims at every hop. All policies see identical
//! order flow; only the advertised private policy changes the live balances.
use super::{
    market::{Hop, Market},
    search::{HOP_LIMIT, PROBE_LIMIT},
};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use serde::Serialize;
use std::collections::HashSet;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Direct,
    Unranked,
    Private,
    Global,
}
struct Search<'a> {
    m: &'a Market,
    mode: Mode,
    amount: i32,
    salt: usize,
    tick: usize,
    advertised: &'a [[usize; 2]],
    successful: &'a mut [[usize; 2]],
    declined: &'a mut [[usize; 2]],
    visited: HashSet<usize>,
    path: Vec<Hop>,
    probes: usize,
}
impl Search<'_> {
    fn visit(&mut self, node: usize, parent: usize, budget: usize) -> bool {
        let depth = self.path.len();
        if depth > 0 && self.m.cash[node] >= self.amount {
            return true;
        }
        if depth == HOP_LIMIT || budget == 0 || (self.mode == Mode::Direct && depth == 1) {
            return false;
        }
        let mut options: Vec<_> = self.m.peers[node]
            .iter()
            .copied()
            .filter(|h| h.peer != parent && self.m.capacity(*h, true) >= self.amount)
            .collect();
        if options.is_empty() {
            return false;
        }
        let len = options.len();
        options.rotate_left(self.salt.wrapping_add(node) % len);
        if self.mode == Mode::Private {
            options.sort_by_key(|h| {
                (
                    self.declined[h.line][usize::from(h.sign < 0)] > self.tick,
                    self.successful[h.line][usize::from(h.sign < 0)] <= self.tick,
                    self.advertised[h.line][usize::from(h.sign < 0)] <= self.tick,
                )
            });
        }
        let count = if self.mode == Mode::Global {
            options.len()
        } else {
            options.len().min(3).min(budget)
        };
        let mut remaining = budget;
        for (i, h) in options.into_iter().take(count).enumerate() {
            let allot = if self.mode == Mode::Global {
                PROBE_LIMIT
            } else {
                remaining.div_ceil(count - i)
            };
            if self.mode != Mode::Global {
                remaining -= allot;
            }
            self.probes += 1;
            // Private peers retain one nonce per incoming query, including failed branches.
            if !self.visited.insert(h.peer) {
                continue;
            }
            self.path.push(h);
            if self.visit(h.peer, node, allot - 1) {
                if self.mode == Mode::Private {
                    self.successful[h.line][usize::from(h.sign < 0)] = self.tick + 2400;
                }
                return true;
            }
            self.path.pop();
            if self.mode == Mode::Private {
                self.declined[h.line][usize::from(h.sign < 0)] = self.tick + 100;
            }
            if self.mode == Mode::Global {
                self.visited.remove(&h.peer);
            }
        }
        false
    }
}
#[derive(Serialize, Default)]
struct Counters {
    fills: usize,
    probes: usize,
    paid_sat: u64,
}
#[derive(Serialize)]
struct ResultRow {
    nodes: usize,
    seed: u64,
    rounds: usize,
    outlet_interval: usize,
    dishonest_notices: bool,
    added_outlet: Option<usize>,
    added_outlet_neighbors: usize,
    eligible: usize,
    direct: Counters,
    unranked: Counters,
    private: Counters,
    global: Counters,
    notice_deliveries: usize,
}

fn run(
    nodes: usize,
    rounds: usize,
    seed: u64,
    interval: usize,
    dishonest: bool,
    add_outlet: bool,
) -> ResultRow {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut m = Market::new(nodes, seed, interval, &mut rng);
    let added_outlet = if add_outlet {
        let node = m
            .peers
            .iter()
            .enumerate()
            .filter(|(n, _)| m.cash[*n] == 0)
            .max_by_key(|(_, p)| p.len())
            .map(|(n, _)| n)
            .unwrap();
        m.cash[node] = 256;
        Some(node)
    } else {
        None
    };
    m.fee.fill(0);
    let cash_start = m.cash.iter().copied().map(i64::from).sum::<i64>();
    let mut successful = vec![[0; 2]; m.peers.iter().map(Vec::len).sum::<usize>() / 2];
    let mut declined = vec![[0; 2]; successful.len()];
    let mut notices = vec![[0; 2]; successful.len()];
    let mut row = ResultRow {
        nodes,
        seed,
        rounds,
        outlet_interval: interval,
        dishonest_notices: dishonest,
        added_outlet,
        added_outlet_neighbors: added_outlet.map_or(0, |n| m.peers[n].len()),
        eligible: 0,
        direct: Default::default(),
        unranked: Default::default(),
        private: Default::default(),
        global: Default::default(),
        notice_deliveries: 0,
    };
    for tick in 0..rounds {
        for _ in 0..3 {
            m.service(&mut rng);
        }
        // 20 requests/sec across the network; 2-minute notices refresh after 1 minute.
        if tick % 1200 == 0 {
            for (node, connections) in m.peers.iter().enumerate() {
                if m.cash[node] < 4 && !(dishonest && node % 16 == 0) {
                    continue;
                }
                for h in connections {
                    let creditor = Hop {
                        sign: -h.sign,
                        ..*h
                    };
                    if m.capacity(creditor, true) > 0 {
                        notices[h.line][usize::from(creditor.sign < 0)] = tick + 2400;
                        row.notice_deliveries += 1;
                    }
                }
            }
        }
        let holder = rng.random_range(0..nodes);
        let amount = rng.random_range(4..=16);
        let salt = rng.random_range(0..usize::MAX);
        if !m.peers[holder]
            .iter()
            .any(|h| m.capacity(*h, true) >= amount)
        {
            continue;
        }
        row.eligible += 1;
        let mut selected = None;
        let mut possible = false;
        for (mode, stats) in [
            (Mode::Global, &mut row.global),
            (Mode::Direct, &mut row.direct),
            (Mode::Unranked, &mut row.unranked),
            (Mode::Private, &mut row.private),
        ] {
            let mut s = Search {
                m: &m,
                mode,
                amount,
                salt,
                tick,
                advertised: &notices,
                successful: &mut successful,
                declined: &mut declined,
                visited: HashSet::from([holder]),
                path: vec![],
                probes: 0,
            };
            if s.visit(holder, holder, PROBE_LIMIT) {
                if mode == Mode::Global {
                    possible = true
                }
                assert!(possible);
                stats.fills += 1;
                stats.paid_sat += amount as u64;
                if mode == Mode::Private {
                    selected = Some(s.path);
                }
            }
            if mode != Mode::Global {
                assert!(s.probes <= PROBE_LIMIT);
                stats.probes += s.probes;
            }
        }
        if let Some(path) = selected {
            assert!(path.iter().all(|h| m.capacity(*h, true) >= amount));
            assert_eq!(m.execute(&path, amount), amount);
        }
    }
    assert_eq!(
        cash_start - m.cash.iter().copied().map(i64::from).sum::<i64>(),
        row.private.paid_sat as i64
    );
    row
}
pub(super) fn large() {
    let result = run(65536, 200000, 42, 16, false, false);
    println!("{}", serde_json::to_string(&result).unwrap());
}
pub(super) fn single_outlet() {
    for seed in [17, 42, 73] {
        for add in [false, true] {
            println!(
                "{}",
                serde_json::to_string(&run(4096, 20000, seed, 64, false, add)).unwrap()
            );
        }
    }
}
pub(super) fn main() {
    for interval in [16, 64] {
        for dishonest in [false, true] {
            for seed in [17, 42, 73] {
                println!(
                    "{}",
                    serde_json::to_string(&run(4096, 20000, seed, interval, dishonest, false))
                        .unwrap()
                );
            }
        }
    }
}
#[test]
fn settlement_never_uses_new_credit() {
    let r = run(512, 2500, 42, 16, true, false);
    assert!(r.private.fills > 0 && r.private.fills <= r.global.fills);
    assert!(r.private.probes <= r.eligible * PROBE_LIMIT);
}
