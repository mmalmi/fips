# Multipath over FIPS

A source can spread one FSP session over two to four adjacent peers. Each
peer forwards using its own normal routing table. The paths can span multiple
hops, converge downstream or have a different return path. They need no new
wire format. Two first hops alone do not guarantee spare capacity.

## Single-path delivery and failover

With `reply_learned` routing, the sender normally keeps one first hop for
an established session. A change in another relay's score alone won't move
traffic. If the current hop disconnects or routing marks it failed, the
sender can use a live backup without waiting for a capacity trial. A silent
failure still needs to be detected. Forwarders choose their own next hops,
so packets can still arrive out of order.

## Opt-in adaptive multipath

Set `node.routing.adaptive_multipath` to `true` to let unbound sessions
try a second learned relay. This uses authenticated receiver reports and existing
adjacencies. It opens no new connections, sends no probe traffic and leaves
direct delivery, explicit bindings, transit and sharing allowances alone.
Up to 64 destinations can track a trial. Small packets stay on the primary.

A trial needs two consecutive intervals of sustained traffic at similar
delivery rates, with at least 32 packets and 32 KiB delivered per interval.
The rate estimates delivered FSP bytes, including retransmissions. Start with
one eighth of bulk bytes on the alternate. Grow to one quarter, one third
and at most one half only while delivery improves by at least 5%.

Back off for 30 seconds if the gain disappears, feedback goes stale, losses
or latency grow too high, or congestion is signaled. Early arrivals can
produce temporary gaps in the sequence. More than 5% reordering requires
both an improving rate and a shorter round trip to continue. No receipt is
attributed to a specific relay. Multipath cannot guarantee an improvement,
particularly when the routes share a bottleneck.

Explicit bindings work independently of this setting.

## Binding application traffic

Use live, authorized first hops with independent estimates of sustainable wire
bytes per second and one-way propagation delay for the whole path. List the
preferred fallback first.

```rust
endpoint.set_source_paths(destination, &[
    SourcePath { next_hop: a, bytes_per_second: 1_000_000, delay_ms: 8 },
    SourcePath { next_hop: b, bytes_per_second: 500_000, delay_ms: 12 },
]).await?;
// Restore normal routing.
endpoint.set_source_route(destination, None).await?;
```

The node keeps at most 64 source bindings. Setup and transit retain their own
routing rules. Source application packets stay within the bound set. A path
must have a live carrier and sufficient MTU. If none qualifies, a send cannot
use an unrelated relay. Already admitted frames can still leave on the old
path after a rebind. A mixed set uses FMP wrapping even on a direct branch.

For each eligible path the sender adds serialization time for the wire bytes
to the later of now and its previous virtual finish time. It selects the
earliest estimated arrival (finish plus delay), updating only that path after
admission. The estimates guide selection without delaying, copying or pacing
packets. Forwarding budgets still apply at each hop.

## Reordering and feedback

The receiver authenticates out-of-order datagrams within the existing replay
window. Very late packets can be dropped. Use TCP/FIPS for ordered bytes and
retransmission. A cumulative TCP ACK covers bytes at the remote transport.
Applications that need proof of processing must acknowledge it themselves.

Session receiver reports cover all paths. For explicit bindings, after at least 32 new packets with
over one third reordered, the sender prefers the first eligible path for five
seconds. This requires reports to be enabled. It cannot repair all bad delay
estimates. Aggregate feedback cannot establish which relay delivered a byte,
so the source does not assign per-hop quality or forwarding credit from it.

Run `cargo test --locked -p nvpn-fips-core --lib multipath` for the two-relay
diamond, admission, rebinding and scheduler checks. Add
`-- --ignored --nocapture` with the filter `multipath_bench` to measure
reservation cost and allocations.
