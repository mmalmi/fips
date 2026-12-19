# Sharing volunteer capacity

A host can install one `Arc<PeerSharing>` as its FIPS forwarding policy and
use that same object when serving requested data. The TypeScript equivalent
is `new PeerSharing(options)` passed as `sharing` to a forwarding node.
The library is opt-in. The existing forwarding policy slot belongs to the
host. Keep any paid relay admission policy in place. Do not silently replace
it or give an exhausted paid agreement a free fallback.

## Who earns and spends

Charge an opaque transit attempt to the authenticated immediate sender.
The envelope's claimed source is not authenticated by a router. Never grant
service merely for presenting traffic, advertising willingness, or submitting
a bid. The host can report locally verified useful work (for example, data
requested and checked against a content hash) using `record_contribution`.
For a relay, require evidence that attributes useful delivery to that neighbor.
The core does not infer a delivery receipt from a successful adjacent send.

Each verified byte earns one priority byte by default. Allow an independent
controller to replace or revoke a local service grant with `set_credit`.
Use remaining bytes, never repeatedly refresh the original grant. No wallet
access, debt creation, monetary settlement, or proof of service is implied.
A transfer consumes earned bytes, then credit, then free capacity. A rejected
attempt consumes none. A trusted app can independently authorize a paid local
upload. It remains subject to resource limits. A forwarder never accepts this
flag from the wire. Admitted transit attempts are final even on downstream loss.

## Limits and scheduling

- One table per sharing instance, at most 256 authenticated identities. Earned
  and credited balances each saturate at 64 MiB. Keep balances across idle
  periods, expire after 24 hours of inactivity, expire empty accounts after
  60 seconds. Limits and balances are in memory. Restarting resets them.
- Free traffic consumes both a peer bucket (8 KiB/s, 16 KiB burst) and a
  shared bucket (32 KiB/s, 64 KiB burst). A 25-slot hourly ring conservatively
  limits any rolling 24 hours to 100 MiB free across all identities.
- Every 250 ms, allow at most a quarter of the aggregate byte and admission
  rates (16 MiB/s and 16,384 attempts/s by default). These count session
  payload bytes or application chunks, excluding headers and lower-layer
  retries. Configure a window large enough for a frame. Incoming packet
  processing, discovery and the local application's own transfers are separate.
- A peer can use idle capacity. During contention, split the next window
  by previous demand weights. Free requests have weight 4096. Earned or
  credited requests use their available balance clamped to 64 KiB through
  1 MiB. An authorized paid upload has maximum weight. Retain a packet
  floor of 1500 bytes within the absolute shared ceiling. Redistribute unused
  capacity from light users to constrained peers at the next boundary.
  These are admission limits. Scheduling is approximate under churn.
- Pausing sharing denies new reservations, including paid requests. No idle
  worker or queue is added. Excess transit is dropped. A host should use
  its metering, power and local load signals to pause or reduce sharing.

## Operation

The standard foreground daemon remains unrestricted unless an operator sets
`--share-bytes-per-second`. It has no application verifier, so by itself it
donates free service. For example, an operator willing to share up to 1 MiB/s
with anyone can run:

```sh
fips --share-bytes-per-second 1048576 --free-peer-rate 1048576 \
  --free-total-rate 1048576 --free-daily-bytes 90596966400
```

The same free allowance controls work for smaller donations. No distinct
mode, wallet or simultaneous reciprocal demand is required.

## Reproduction

Run `cargo test --locked -p fips --lib sharing`. The vectors in
`src/sharing/vectors.json` are identical to `fixtures/sharing.json` in
fips-ts. Each row is time in milliseconds, operation, peer, bytes, and
expected admission (send only). In fips-ts run `pnpm build:packages` then
`node scripts/simulate-sharing.mjs`. The workload sweeps service multipliers
for two contributors and a free rider and measures how much service exceeds
the contributed volume. It also exercises rotating IDs, unsolicited free
demand, quiet periods and saved credit. This is a workload model. It does
not prove equilibrium, resistance to collusion or live network throughput.
