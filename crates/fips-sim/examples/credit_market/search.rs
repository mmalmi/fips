use super::market::{Hop, Market};
use std::cmp::Reverse;

pub const PROBE_LIMIT: usize = 12;
pub const HOP_LIMIT: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    Direct,
    Blind,
    Learned,
    NeighborBids,
    Global,
}

pub struct Quote {
    pub path: Vec<Hop>,
    pub debit: i32,
}

pub struct Request {
    pub holder: usize,
    pub issuer: usize,
    pub output: i32,
    pub max_debit: i32,
}

/// One score per direction, held by the peer sending the request. Successful
/// quotes get priority. An exhausted shared search budget gives no
/// negative evidence about an unanswered branch.
pub type History = Vec<[i16; 2]>;

struct Search<'a> {
    market: &'a Market,
    history: &'a mut History,
    policy: Policy,
    salt: usize,
    order: &'a Request,
    probes: usize,
    path: Vec<Hop>,
}

impl Search<'_> {
    fn visit(&mut self, node: usize, available: i32) -> Option<Quote> {
        if !self.path.is_empty() && self.market.cash[node] >= self.order.output {
            return Some(Quote {
                path: self.path.clone(),
                debit: self.order.output,
            });
        }
        let depth = self.path.len();
        if depth == HOP_LIMIT || (self.policy == Policy::Direct && depth == 1) {
            return None;
        }

        let neighbors = &self.market.peers[node];
        let offset = self.salt.wrapping_add(node) % neighbors.len();
        let (tail, head) = neighbors.split_at(offset);
        let rotated = head.iter().chain(tail);
        let learning = matches!(self.policy, Policy::Learned | Policy::NeighborBids);
        let ranked = (learning && depth > 0).then(|| {
            let mut candidates: Vec<_> = rotated.clone().copied().collect();
            candidates.sort_by_key(|hop| {
                Reverse((
                    self.policy == Policy::NeighborBids && self.market.willing[hop.peer],
                    self.history[hop.line][usize::from(hop.sign < 0)],
                ))
            });
            candidates
        });
        let mut best: Option<Quote> = None;
        let previous = match depth {
            0 => None,
            1 => Some(self.order.holder),
            _ => Some(self.path[depth - 2].peer),
        };
        for index in 0..neighbors.len() {
            let hop = if let Some(ref sorted) = ranked {
                sorted[index]
            } else if index < head.len() {
                head[index]
            } else {
                tail[index - head.len()]
            };
            if self.policy != Policy::Global && self.probes == PROBE_LIMIT {
                break;
            }
            if (depth == 0 && hop.peer != self.order.issuer) || Some(hop.peer) == previous {
                continue;
            }
            // This peer knows its own bilateral headroom. The neighbor supplies
            // its fee and decides privately whether to pay or forward the RFQ.
            // Later equal-price global paths cannot improve the first minimum.
            let bound = best.as_ref().map_or(available, |q| q.debit - 1);
            let capacity = bound.min(self.market.capacity(hop, depth == 0));
            if capacity < self.order.output {
                continue;
            }
            self.probes += 1;
            // Only the recipient can detect a returning request using its
            // active request ID. Charge this message even if it closes a loop.
            if hop.peer == self.order.holder || self.path.iter().any(|past| past.peer == hop.peer) {
                continue;
            }
            let fee = self.market.fee[hop.peer];
            self.path.push(hop);
            let reply = if capacity - fee >= self.order.output {
                self.visit(hop.peer, capacity - fee)
            } else {
                None
            };
            self.path.pop();
            if learning {
                let score = &mut self.history[hop.line][usize::from(hop.sign < 0)];
                if reply.is_some() {
                    *score = (*score + 8).min(32);
                } else if self.probes < PROBE_LIMIT {
                    *score = (*score - 4).max(-32);
                }
            }
            if let Some(mut quote) = reply {
                quote.debit += fee;
                if self.policy != Policy::Global || quote.debit == self.order.output {
                    return Some(quote);
                }
                if best.as_ref().is_none_or(|old| quote.debit < old.debit) {
                    best = Some(quote);
                }
            }
        }
        best
    }
}

pub fn request(
    market: &Market,
    history: &mut History,
    policy: Policy,
    order: &Request,
    salt: usize,
) -> (Option<Quote>, usize) {
    let mut search = Search {
        market,
        history,
        policy,
        salt,
        order,
        probes: 0,
        path: Vec::new(),
    };
    let quote = search.visit(order.holder, order.max_debit);
    (quote, search.probes)
}
