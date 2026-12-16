use fips_sim::{SimConfig, Simulation};
use rand::{RngExt, rngs::StdRng};

/// Two locally held copies of a bilateral balance are represented by one
/// signed integer. A positive balance is a claim held by the lower-index peer.
struct Line {
    balance: i32,
    lower_limit: i32,
    upper_limit: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hop {
    pub peer: usize,
    pub line: usize,
    pub sign: i32,
}

pub struct Market {
    pub peers: Vec<Vec<Hop>>,
    lines: Vec<Line>,
    pub cash: Vec<i32>,
    pub fee: Vec<i32>,
    // Only immediate neighbors consult a peer's last willingness notice.
    pub willing: Vec<bool>,
}

impl Market {
    pub fn new(nodes: usize, seed: u64, outlet_interval: usize, rng: &mut StdRng) -> Self {
        let sim = Simulation::new(SimConfig {
            node_count: nodes,
            target_edges: nodes * 3,
            seed,
            ..Default::default()
        });
        let mut market = Self {
            peers: vec![vec![]; nodes],
            lines: vec![],
            cash: (0..nodes)
                .map(|_| {
                    if rng.random_range(0..outlet_interval) == 0 {
                        256
                    } else {
                        0
                    }
                })
                .collect(),
            fee: (0..nodes).map(|_| rng.random_range(0..=3)).collect(),
            willing: vec![false; nodes],
        };
        for (a, b) in sim.peer_links() {
            // Each creditor independently sets its acceptable exposure on this
            // line. Initial signed balances represent prior completed service.
            let lower_limit = -12 * rng.random_range(0..=4);
            let upper_limit = 12 * rng.random_range(0..=4);
            let line = market.lines.len();
            market.lines.push(Line {
                balance: rng.random_range(lower_limit..=upper_limit),
                lower_limit,
                upper_limit,
            });
            market.peers[a].push(Hop {
                peer: b,
                line,
                sign: 1,
            });
            market.peers[b].push(Hop {
                peer: a,
                line,
                sign: -1,
            });
        }
        market
    }

    pub fn refresh_notices(&mut self) -> usize {
        let mut messages = 0;
        for (node, notice) in self.willing.iter_mut().enumerate() {
            let willing = self.cash[node] >= 4;
            if *notice != willing {
                *notice = willing;
                messages += self.peers[node].len();
            }
        }
        messages
    }

    pub fn capacity(&self, hop: Hop, earned_only: bool) -> i32 {
        let line = &self.lines[hop.line];
        let claim = line.balance * hop.sign;
        if earned_only {
            return claim.max(0);
        }
        claim
            + if hop.sign > 0 {
                -line.lower_limit
            } else {
                line.upper_limit
            }
    }

    /// A buyer consumes metered service and owes its adjacent provider.
    /// Reviewed service at either adapter is represented in whole sats.
    pub fn service(&mut self, rng: &mut StdRng) {
        let buyer = rng.random_range(0..self.peers.len());
        let neighbors = &self.peers[buyer];
        let hop = neighbors[rng.random_range(0..neighbors.len())];
        let bill = rng.random_range(1..=12);
        if self.capacity(hop, false) >= bill {
            self.lines[hop.line].balance -= hop.sign * bill;
        }
    }

    /// Atomic only inside this serial model. A live conversion needs durable
    /// reservations and verified payment recovery at each participating peer.
    pub fn execute(&mut self, path: &[Hop], output: i32) -> i32 {
        let outlet = path.last().unwrap().peer;
        assert!(self.cash[outlet] >= output);
        let mut input = output;
        for (index, &hop) in path.iter().enumerate().rev() {
            input += self.fee[hop.peer];
            assert!(self.capacity(hop, index == 0) >= input);
            self.lines[hop.line].balance -= hop.sign * input;
        }
        self.cash[outlet] -= output;
        input
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::{Policy, Request, request};

    // Alice holds 15 sats of Bob's credit. Carol will take up to 12 sats of
    // exposure to Bob and has 10 sats in her Lightning wallet.
    fn fixture() -> (Market, Request) {
        let to = |peer, line, sign| Hop { peer, line, sign };
        let market = Market {
            peers: vec![
                vec![to(1, 0, 1)],
                vec![to(0, 0, -1), to(2, 1, 1)],
                vec![to(1, 1, -1)],
            ],
            lines: vec![
                Line {
                    balance: 15,
                    lower_limit: -20,
                    upper_limit: 20,
                },
                Line {
                    balance: 0,
                    lower_limit: -12,
                    upper_limit: 0,
                },
            ],
            fee: vec![0, 2, 1],
            cash: vec![0, 0, 10],
            willing: vec![false; 3],
        };
        (
            market,
            Request {
                holder: 0,
                issuer: 1,
                output: 10,
                max_debit: 13,
            },
        )
    }

    #[test]
    fn issuer_and_fee_bound_and_neighbor_exposure_bind_the_payout() {
        let (mut market, mut order) = fixture();
        let mut history = vec![[0, 0]; 2];
        assert_eq!(market.refresh_notices(), 1);
        let ask = |market: &Market, history: &mut _, order: &Request| {
            request(market, history, Policy::NeighborBids, order, 0).0
        };
        order.issuer = 2;
        assert!(ask(&market, &mut history, &order).is_none());
        order.issuer = 1;
        order.max_debit = 12;
        assert!(ask(&market, &mut history, &order).is_none());
        order.max_debit = 13;
        market.lines[1].lower_limit = -10;
        assert!(ask(&market, &mut history, &order).is_none());
        market.lines[1].lower_limit = -12;
        market.lines[0].balance = 12;
        assert!(ask(&market, &mut history, &order).is_none());
        market.lines[0].balance = 15;
        let quote = ask(&market, &mut history, &order).unwrap();
        assert_eq!(quote.debit, 13);
        assert_eq!(market.execute(&quote.path, 10), 13);
        assert_eq!((market.lines[0].balance, market.lines[1].balance), (2, -11));
        assert_eq!(market.cash, [0, 0, 0]);
        market.lines[0].balance = 15;
        market.lines[1].balance = 0;
        assert!(market.willing[2]); // stale hint has no authority
        assert!(ask(&market, &mut history, &order).is_none());
        assert_eq!(market.refresh_notices(), 1);
    }
}
