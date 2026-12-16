# fips-sim

Production-backed in-process simulation for FIPS routing behavior.

This crate starts real `FipsEndpoint` nodes and connects them with the
`fips-core` in-memory `sim` transport. The simulator controls topology,
latency, bandwidth, packet loss, blackhole/flaky peers, and churn, but routing
itself is the production FIPS handshake, tree, discovery, session, and
forwarding code.

The example binary runs under Tokio's paused clock. Simulated link latency,
convergence waits, delivery timeouts, and the production routing/discovery
timers that use FIPS' shared clock advance virtual time instead of wall-clock
time.

```rust
use fips_sim::{AdversaryConfig, RoutingMode, SimConfig, Simulation, TopologyProfile};

let report = Simulation::new(SimConfig {
    node_count: 72,
    target_edges: 190,
    route_probe_count: 40,
    stream_probe_count: 10,
    stream_size_bytes: 256 * 1024,
    topology: TopologyProfile::Standard,
    routing_mode: RoutingMode::Tree,
    adversary: AdversaryConfig {
        blackhole_fraction: 0.06,
        flaky_fraction: 0.06,
        flaky_drop_probability: 0.30,
        churned_node_fraction: 0.04,
        churned_link_fraction: 0.06,
    },
    ..SimConfig::default()
})
.run()
.await?;
```

Run the standard production mesh scenario:

```sh
cargo run -p fips-sim --example production_mesh
```

Run the deterministic open-discovery WoT admission scenario:

```sh
cargo run -p fips-sim --example wot_admission
```

The WoT admission report models the control-plane exchange around open
discovery: a 100+ node decentralized inv/want pubsub graph, local bootstrap from
1-3 known FIPS entry nodes, signed peer-advert discovery, an initially empty
rating history, local rating publication only after peers prove good or bad in
probe/degradation observations, untrusted rating-spam rejection, integer trust
scores, newcomer probe slots, and final admission ordering. Historic lookup is
represented as a normal Nostr filter over signed rating facts, including kind
`7368` and `#i=["fips.peer"]`, matching the hashtree stored-index query surface.
Production `fips-core` tests cover the matching signed kind 7368 rating import
and open-discovery enqueue path.

The example prints wall-clock progress to stderr every 10 seconds. Use
`--progress-interval-ms N` to change the interval, or `--no-progress` for
machine-only output.

Run a 1000-node comparison of original tree routing and reply-learned routing:

```sh
cargo run -p fips-sim --example production_mesh -- \
  --compare --nodes 1000 --route-probes 1000 --stream-probes 8 \
  --stream-bytes 8388608 --background-packets 50000 --summary-only
```

The default topology is a regional mesh with stronger backbone links and weaker
long-haul links. Reports include clean baseline and impaired phases, endpoint
probe delivery, stream setup counts, chunk-level stream packet delivery/loss, delivered goodput,
background traffic volume, link/node churn drops, blackhole/flaky egress drops,
topology mix, latency, loss, and throughput distribution.

`stream_setup` is the number of stream warmup packets that reached the chosen
destination before chunk sending began. It is a path/session readiness metric,
not a whole-stream completion metric; large-stream quality is represented by
chunk delivery, chunk loss, and delivered goodput.

The old analytical routing-strategy model was removed. This crate no longer
pretends to implement alternate routing protocols in parallel with FIPS; it
measures what the production stack actually does under controlled simulated
network conditions.

### Private peer-credit quotes

Run `cargo run --locked -p fips-sim --example credit_market` for six seeded
market simulations on the same regional topology generator. Each has 4,096
nodes, 12,288 links and 20,000 demand rounds. Each round first attempts three
modeled service bills. A holder then asks to spend an existing claim on one
specific neighbor to receive 4–16 sats, with at most 6 sats in total fees.
That issuer participates in every conversion of its debt. Rounds without a
sufficient earned claim are counted separately.

Each eligible request compares direct redemption, blind private search, private
search ranked by earlier replies, that search with one-hop willingness notices,
and an exhaustive four-hop comparison. Private searches have twelve outgoing
requests to spend across all branches and stop at the first affordable quote.
A willingness notice conveys one bit to connected peers and is refreshed on
change at 256-round intervals. The JSON records search-message histograms,
notice deliveries, fees, fill counts and external inventory consumed.

All policies see the same pre-payment state. Only the search with neighbor
notices executes and moves balances between rounds. The exhaustive comparison
sees current limits and liquidity and gives a per-request upper bound. Quotes
use fixed bilateral limits, synthetic service receipts and finite wallet
inventory. Concurrent payment, default, wallet I/O and network delay require
separate tests. The native packet-and-admission scale test is in
[`fips-credit`](../fips-credit/README.md).

Use `cargo run --locked -p fips-sim --example credit_market -- --earned-only`
to simulate the four-hop, twelve-probe policy with earned claims required at every
hop. Each run has 4,096 nodes and 20,000 service/payment rounds. It compares
direct redemption, private requests, requests ranked using neighboring offers
and prior successful payments, and full visibility of the same liquidity.
Separate scenarios include peers that advertise a payout they cannot supply.
Liquidity is debited only by the ranked policy so each comparison observes the
same available balances. This model uses par conversion and 20 requests per
simulated second. It reports request counts and additional private offer deliveries.

Use `--add-outlet` for a paired comparison under identical service and payment
orders. It adds 256 sats to one initially unfunded, well-connected node for each
of three fixed seeds. These synthetic topologies can measure the marginal effect
of one payout peer without publishing or inspecting an operator's real balances.

The `--large` profile runs 65,536 nodes and 200,000 rounds with one seed.
It uses the same private earned-claim routing and conservation checks.
