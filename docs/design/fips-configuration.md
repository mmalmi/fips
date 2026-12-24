# FIPS Configuration

FIPS uses YAML-based configuration with a cascading multi-file priority system.
All parameters have sensible defaults; a node can run with no configuration file
at all (it will generate an ephemeral identity and listen on default addresses).

## Configuration Loading

### Search Paths

When started as an unprivileged user without the `-c` flag, FIPS searches for `fips.yaml` in these
locations, lowest to highest priority:

| Priority | Path | Purpose |
|----------|------|---------|
| 1 (lowest) | `/etc/fips/fips.yaml` | System-wide defaults |
| 2 | `~/.config/fips/fips.yaml` | User preferences |
| 3 | `~/.fips.yaml` | Legacy user config |
| 4 (highest) | `./fips.yaml` | Deployment-specific overrides |

All found files are loaded and merged in priority order. Values from higher
priority files override those from lower priority files. This allows a system
administrator to set site-wide defaults in `/etc/fips/fips.yaml` while
individual deployments override specific values in `./fips.yaml`.

On Unix, a root start without an explicit path reads only
`/etc/fips/fips.yaml`. The file must be a regular file owned by root and
writable only by its owner. On Windows the system location is
`C:\ProgramData\fips\fips.yaml`.

### CLI Option

```text
fips -c /path/to/config.yaml
```

When `-c` is specified, only that file is loaded (search paths are skipped).

### Partial Configuration

Every field has a built-in default. A configuration file only needs to specify
values that differ from defaults. For example, a minimal config might contain
only the identity and peer list, inheriting all other defaults.

## YAML Structure

The configuration is organized into five top-level sections:

```yaml
node:        # Node behavior, protocol parameters, and tuning
tun:         # TUN virtual interface
dns:         # DNS responder for .fips domain
transports:  # Network transports (UDP, Ethernet, Bluetooth, Tor, ...)
peers:       # Static peer list
```

### Control Socket (`node.control.*`)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.control.enabled` | bool | `true` | Enable the control socket |
| `node.control.socket_path` | string | *(auto)* | **Linux:** Socket file path. Root uses `/run/fips/control.sock`. Other users prefer the system socket directory when it exists, then `$XDG_RUNTIME_DIR/fips`, then `/tmp`. **Windows:** TCP port number (default: `21210`); the control socket listens on `localhost` at this port. |

The control socket provides access to node state and runtime management
via the `fipsctl` command-line tool. In addition to read-only status
queries, `fipsctl connect` and `fipsctl disconnect` enable runtime peer
management. See the project [README](../../README.md#inspect) for the
command list.

On Linux, the control socket is a Unix domain socket with filesystem
permissions (mode 0770, group `fips`). On Windows, it is a TCP listener
on localhost. TCP does not provide filesystem-level ACLs, so any local
user can connect to the control port.

> **Security note (Windows):** The TCP control socket on Windows is a
> known limitation. Any process running on the local machine can connect
> to the control port and issue commands, including `disconnect`,
> `connect`, and `inject-config`. This is acceptable for single-user
> workstations but may be inappropriate for shared machines. Future
> improvements may include named pipe support (with Windows ACLs) or an
> authentication token mechanism. On shared Windows systems, consider
> using firewall rules to restrict access to the control port.

All tunable protocol parameters live under `node.*`, organized as sysctl-style
dotted paths. The top-level sections (`tun`, `dns`, `transports`, `peers`)
handle infrastructure concerns only.

## Node Parameters (`node.*`)

### Identity (`node.identity.*`)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.identity.nsec` | string | *(none)* | Secret key in nsec (bech32) or hex format. If omitted, behavior depends on `persistent`. |
| `node.identity.persistent` | bool | `false` | Persist identity across restarts via key file. |

Identity resolution follows a three-tier priority:

1. **Explicit `nsec`** in config — always used when present, regardless of `persistent`
2. **Persistent key file** — when `persistent: true` and no `nsec`, loads from `fips.key`
   adjacent to the config file; if no key file exists, generates a new keypair and saves it
3. **Ephemeral** — when `persistent: false` (default) and no `nsec`, generates a fresh
   keypair on each start

Persistent mode writes `fips.key` (mode 0600) and `fips.pub` (mode 0644)
adjacent to the highest-priority config file. If the key path cannot be
inspected or an existing key cannot be read, startup fails instead of silently
changing identity.

Ephemeral mode keeps its private key in memory and writes only `fips.pub`.
An existing `fips.key` is preserved in place and ignored, with a warning;
set `node.identity.persistent: true` to use that saved key on the next start.
`fipsctl address` prefers `fips.pub` so it reports the most recently published
identity even when a saved private key is present. Use `--key fips.key` to
inspect the saved identity explicitly.

### General

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.leaf_only` | bool | `false` | Leaf-only mode: node does not forward traffic or participate in routing |
| `node.tick_interval_secs` | u64 | `1` | Periodic maintenance tick interval (retry checks, timeout cleanup, tree refresh) |
| `node.base_rtt_ms` | u64 | `100` | Initial RTT estimate for new links before measurements converge |
| `node.heartbeat_interval_secs` | u64 | `10` | Heartbeat send interval per peer for liveness detection |
| `node.link_dead_timeout_secs` | u64 | `30` | No-traffic timeout before a peer is declared dead and removed |

### Resource Limits (`node.limits.*`)

Controls capacity for connections, peers, and links.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.limits.max_connections` | usize | `256` | Max handshake-phase connections |
| `node.limits.max_peers` | usize | `128` | Max authenticated peers |
| `node.limits.max_links` | usize | `256` | Max active links |
| `node.limits.max_pending_inbound` | usize | `1000` | Max pending inbound handshakes |
| `node.limits.max_sessions` | usize | `1024` | Max end-to-end sessions; `0` restores unlimited behavior. Configured peers are always admitted. For others, a full table drops its longest-idle unconfigured session (idle 90 s or more), or refuses the new one |

### Optional Neighbor Rotation (`node.neighbor_rotation`)

Omit this section to retain healthy authenticated neighbors when the peer roster
is full. Enable it for mobile or changing neighborhoods that should explore new
adjacent peers even at capacity:

```yaml
node:
  neighbor_rotation:
    idle_secs: 30
    interval_secs: 10
```

Both values must be positive. `idle_secs` is the minimum age of a learned peer
and the minimum interval without application demand before it can be replaced.
`interval_secs` limits candidate attempts and successful replacements across
all identities on this node. Configured peers are protected. Recent admitted
free and paid traffic, including transit and queued work attributable to a peer,
protect that peer equally; native link maintenance alone does not.
Attempt spacing and replacement spacing are independent: completing a prepared
replacement does not restart the next-attempt cooldown.

Each admitted learned peer gets a fresh minimum-age window. At a full roster,
several competing candidates can therefore require several such windows before
a continuously available new neighbor is selected. These settings do not bound
end-to-end join or failover latency; early handshake preparation overlaps
authentication work but preserves the incumbent's protection window.

Replacement requires a fresh authenticated Noise exchange. An inbound Msg1 alone
cannot evict a neighbor: the candidate must prove receipt of the fresh Msg2 using
an encrypted response. Admission rechecks current demand, then binds carrier
cleanup and promotion to that exact decision. The existing peer, handshake and
link limits still apply; leave at least one spare handshake/link slot for the
candidate. Only one candidate identity is explored at a time, with a bounded
opposite-direction handshake for simultaneous dials. No new wire messages or
unbounded candidate history are introduced.

When simultaneous dials compete for the last candidate slot, the node keeping
its outbound handshake may resend that exact Msg1 once after an incoming request
passes identity, ACL and admission checks. This spends the ordinary remaining
retry budget and keeps the original deadline, index and outbound carrier. An
earlier scheduled future retry remains available within the shared budget.
Repeated requests cannot earn another early resend; an exhausted or expired
attempt cannot send one.

Either direction can prepare a handshake when only the incumbent's minimum age
prevents replacement. Preparation still requires an unconfigured incumbent with
no current application or transit demand. An incoming Msg2 acknowledges its
bounded pending reservation before replacement is eligible. An outgoing
candidate retains that response and sends an encrypted heartbeat only when its
own replacement is eligible. It remains pending until it also receives fresh
encrypted proof from the responder. Neither the reservation nor the outgoing
heartbeat creates an active route. Normal maintenance rechecks eligibility, and
new demand protects the incumbent through the candidate's original timeout.
Retaining or repeating a response does not renew that timeout.
The retained outgoing response belongs to its exact pending connection, including
through simultaneous incoming promotion; it cannot replace a subsequently
authenticated peer with a different startup epoch.
The first authenticated confirmation remains with its pending connection until replacement
is safe or the original timeout expires. At most one FMP frame is retained;
additional traffic cannot replace it or extend the deadline. Normal maintenance
rechecks its carrier, identity, epoch, ACL and current demand before promotion,
then delivers that first frame through the ordinary dataplane exactly once.
Readiness retries reuse one encrypted frame and nonce. Physical link counters
include every successful write; link-quality accounting counts the unique frame
once. Promotion preserves that frame's wire clock and sender history while
starting a fresh neighbor admission/liveness clock.

At capacity, a fresh request replacing an unconfirmed stranger on the same carrier
and with the same identity retains the original connection's handshake deadline.
The existing admission and retry cadence still apply. An exact Msg1 retry resends
the stored response while the bounded reservation remains valid; a replacement
exchange needs its own encrypted confirmation. An unanswered outgoing attempt is
protected from transfer to another incoming identity until the earlier of its
connection start plus `idle_secs` and half of the original attempt timeout. A
completed exchange cannot be taken over by another candidate.
Existing authenticated peers and simultaneous outbound dials retain their normal
recovery paths. Cleanup can admit a later attempt; this is not a fairness guarantee
among repeatedly joining identities.

Ordinary discovery orders edges by the XOR of the two node identifiers, then
continues cyclically after its last ordinary outgoing identity in that order.
Both endpoints compute the same edge score; their candidate sets, cursors and
admission windows remain independent. The learned admission that first fills the
roster initializes the cursor, so an uninterrupted ordinary sweep visits the
other candidates before returning to that initial neighbor. If the first rotation
attempt is incoming, it sets the starting position instead. Later incoming
attempts, including after expiry, cannot reset discovery progress.
This prevents returning peers from repeatedly skipping another advertised
neighbor when local discovery gets a turn. It does not guarantee a discovery
turn while other candidates occupy all transient slots.

When an unanswered local attempt yields to incoming traffic, transport and LAN
discovery retain a one-use preference for its selected identity. The transferred
handshake keeps the original deadline. Only successful promotion of the exact
incoming replacement before that deadline earns a successor window, using the
original timeout duration and starting at promotion. A later retry inherits that
frozen window, including time spent preparing its carrier; configuration changes,
replayed proof and unrelated promotions cannot renew it. Once that retry starts,
another incoming identity cannot take its slot; same-identity crossed handshakes
still use normal admission. Expiry releases the slot without another earned
window. A silent retry can therefore delay unrelated incoming requests for its
remaining frozen window. The successor deadline stays within two original
timeout periods of the first attempt's start, while concurrent peer, connection
and index caps stay unchanged. This gives the remote roster time to mature after
the local exchange; it does not guarantee reciprocal admission at the remote end.

The retry uses a fresh handshake and current discovery address, ACL and capacity
checks. A missing or ineligible identity cannot block other candidates, including
when the current full roster cannot satisfy minimum age or replacement spacing
before the frozen deadline. This check does not predict future disconnects or
remote progress. The original discovery cursor remains intact. Nostr traversal
events retain their existing arrival order; they do not use this candidate-list
preference.

Transport and LAN discovery alternate demand preference with ordinary exploration.
When no ordinary turn is owed, an advertised identity with locally queued endpoint
or TUN demand takes priority over the cursor order. Each queued destination names
its explicit source carrier first, otherwise its currently installed session
carrier, otherwise the destination itself. The same attribution protects an active
carrier from optional replacement. This uses the existing bounded destination
queue and current routes; an advert alone cannot create demand. Starting that attempt
consumes the preference, even if the peer never answers. The next new outgoing
attempt uses ordinary cursor order and replenishes demand preference. A preferred
attempt does not move the cursor. Empty or ineligible demand falls through, and
incoming attempts or failed scans do not replenish preference. When eligible, the
one-use interrupted retry above stays ahead of both choices and continues its
original turn without changing the cursor or the owed exploration turn.

An unconfigured neighbor removed after physical link-dead detection or committed
idle replacement can earn one rediscovery preference from recent admitted transit
or locally sent/received application data carried by that neighbor. The activity
window includes the effective failure-detection timeout plus `idle_secs` for link
death, or the configured normal link-dead timeout plus `idle_secs` for replacement.
Link maintenance, FSP reports and unadmitted local queues do not qualify.
Local data must be newer than the
current neighbor admission, including at millisecond boundaries. This uses existing
activity timestamps. This history contains only identities and remembrance times,
capped by `max_peers`, with the oldest remembrance evicted first. Waiting behind
other admissions does not consume or expire the preference. A current advertisement
can use it on the same alternating demand turn above, and starting an outgoing
full-roster rotation attempt consumes it, even if the peer never answers. That
attempt keeps its normal frozen handshake deadline. Replacement history is granted
only to the exact validated victim; administrative removal and failed-promotion
cleanup do not create history. A new connection needs new qualifying activity
before another removal can renew the preference. Opaque transit and local
application payloads can include higher-level control. Outbound local activity
records an admitted send attempt, not successful delivery. An old identity can
therefore earn one bounded attempt if it returns before eviction; advertisements
alone cannot renew the history or retain a carrier, route or spending authority.
Reducing the peer limit immediately trims this history; a zero limit clears it.

Historical routes are not consulted. The preference does not bypass ACLs,
capacity, incumbent protection or handshake
deadlines, grant paid forwarding authority, or guarantee admission time. Ordinary
exploration still gets opportunities when a demanded peer remains unresponsive;
changing candidate populations and incoming contention can still delay admission.

When the queued destination authenticates and ordinary route selection chooses
it directly, first contact starts its existing end-to-end handshake immediately.
It does not wait for a periodic reachability lookup. This preserves explicit
carrier bindings, session admission limits and the original queued traffic;
existing sessions keep their recovery state. A successfully installed handshake
owns the queue through its normal retransmission and timeout lifecycle.

Queued traffic on an established session also retains the bounded discovery retry
ladder while neighbor reachability converges. In Tree routing, a missing Bloom
advertisement alone does not mark an FSP-owned destination offline. A control-only
recovery probe with no queued traffic emits no lookup and creates no failure
backoff in that case. Explicit route queries still reserve their bounded ladder;
unknown destinations retain normal failure suppression. An accepted filter update
from a healthy, sendable tree peer can release an admitted lookup whose first
request has not been attempted through an eligible peer, provided its current
attempt is unexpired and local traffic is still queued. Each update considers at most 16
eligible destinations. Requests
already attempted keep their normal retry cadence, including after a send error;
neither the attempt number nor its deadline is reset. Session-owned queues retain
their existing lifetime rules.

After a successful incoming replacement, a node with automatic discovery reserves
one local outgoing opportunity before another fresh incoming attempt. That
preference ends when a new outgoing attempt starts, an eligible complete
transport-only discovery scan finds no candidate, or a finite fallback expires.
The fallback is `max(idle_secs, interval_secs) + handshake_timeout_secs` after the
replacement. Empty or failed transport scans cannot cancel a turn still needed
by separately polled LAN or Nostr discovery. Nodes without automatic discovery
use only the normal cooldown. Existing candidate ownership and active-peer
recovery are unaffected by this direction preference.

Transport discovery defers refresh of an eligible idle replacement victim when
it finds a new candidate or that candidate's fresh handshake is still pending,
including while the incumbent ages. Transport and LAN adverts also defer that
refresh while a local outgoing turn is reserved. Without a new or pending
candidate or reserved turn, normal refresh resumes. Current application demand
is rechecked, and physical BLE reconnections retain normal priority.
This prevents discovery's own refresh from invalidating its exploration attempt;
other maintenance and incoming handshakes still share the existing limits.

Elective rotation releases the direct neighbor's link and keys while retaining
established end-to-end sessions and their bounded queues. Those sessions remain
subject to the normal session-table and idle-expiry limits. Their former direct
egress is removed; sending requires a valid surviving route or a newly
authenticated connection. A confirmed change of the remote startup epoch clears
obsolete end-to-end keys even if the direct neighbor was already removed;
rejoining the same process preserves them. Generic disconnect cleanup is unchanged.
An inbound handshake must provide fresh encrypted confirmation before it changes
a retained session's keys or direct route; a replayed request alone cannot do so.

Disabling the section stops future optional replacements; it does not reconnect
previously displaced peers. This is a local exploration policy, not a guarantee
of topology preservation, newcomer fairness against hostile identities, or
continuous service while radios move. An idle edge can still be important to a
route that has not recently carried application traffic. Neighbor admission
does not grant permission to buy forwarding or spend a wallet.

### Rate Limiting (`node.rate_limit.*`)

Handshake rate limiting protects against DoS on the Noise IK handshake path.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.rate_limit.handshake_burst` | u32 | `100` | Token bucket burst capacity |
| `node.rate_limit.handshake_rate` | f64 | `10.0` | Tokens per second refill rate |
| `node.rate_limit.handshake_timeout_secs` | u64 | `30` | Stale handshake cleanup timeout |
| `node.rate_limit.handshake_resend_interval_ms` | u64 | `1000` | Initial handshake message resend interval |
| `node.rate_limit.handshake_resend_backoff` | f64 | `2.0` | Resend backoff multiplier (1s, 2s, 4s, 8s, 16s with defaults) |
| `node.rate_limit.handshake_max_resends` | u32 | `5` | Max resends per handshake attempt |

### Retry / Backoff (`node.retry.*`)

Connection retry with exponential backoff.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.retry.max_retries` | u32 | `5` | Max connection retry attempts |
| `node.retry.base_interval_secs` | u64 | `5` | Base backoff interval |
| `node.retry.max_backoff_secs` | u64 | `300` | Cap on exponential backoff (5 minutes) |

Auto-reconnect (triggered by MMP link-dead removal) uses the same backoff
parameters but bypasses `max_retries`, retrying indefinitely. See
`peers[].auto_reconnect` below.

### Cache Parameters (`node.cache.*`)

Controls caching of tree coordinates and identity mappings.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.cache.coord_size` | usize | `50000` | Max entries in coordinate cache |
| `node.cache.coord_ttl_secs` | u64 | `300` | Coordinate cache entry TTL (5 minutes) |
| `node.cache.identity_size` | usize | `10000` | Max entries in identity cache (LRU, no TTL) |

### Discovery Protocol (`node.discovery.*`)

Controls bloom-guided node discovery (LookupRequest/LookupResponse).

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.discovery.ttl` | u8 | `64` | Hop limit for LookupRequest forwarding |
| `node.discovery.attempt_timeouts_secs` | array&lt;u64&gt; | `[1, 2, 4, 8]` | Per-attempt timeouts. Each entry is the deadline for one `LookupRequest` before sending the next attempt with a fresh `request_id`. Length determines total attempt count; default gives 4 attempts and a 15s total budget |
| `node.discovery.recent_expiry_secs` | u64 | `10` | Dedup cache expiry for recent request IDs |
| `node.discovery.backoff_base_secs` | u64 | `30` | Post-failure suppression base in seconds; doubles per consecutive failure. Set both backoff values to `0` to disable |
| `node.discovery.backoff_max_secs` | u64 | `300` | Cap on post-failure backoff |
| `node.discovery.forward_min_interval_secs` | u64 | `2` | Transit-side rate limiting: minimum interval per authenticated ingress, claimed origin and target |

If a failed lookup never selected an eligible peer, new local demand can spend
one early retry when ordinary peer selection finds a route. This handles
downstream reconnection without requiring a local parent or peer change. The
retry keeps the failure count, pending-lookup capacity, per-attempt deadlines and
forwarding limits. A lookup that selected a peer but received no answer retains
normal backoff, even if that route subsequently disappeared. Reachability adverts
alone neither start a lookup nor clear suppression for other destinations.

#### Nostr Overlay Discovery (`node.discovery.nostr.*`)

Optional Nostr-mediated overlay discovery. This layer publishes replaceable
endpoint adverts (`fips-overlay-v1`), consumes advert-derived endpoint
fallbacks for configured peers, and can optionally discover non-configured
peers (`policy: open`). `udp:nat` remains the trigger for NAT traversal.
Offer/answer messages travel inside an authenticated FIPS session, after
which the established UDP socket is handed into the normal FIPS
transport/session stack.
Peer adverts can either use FIPS's built-in relay client
(`peerfinding_source: relays`) or an external provider such as
`nostr-pubsub` (`peerfinding_source: external`). In external mode FIPS signs,
validates, and caches adverts but opens no advert-relay connections; the
provider owns configured relay and decentralized pubsub sources. An embedding
application may continue to use relay-backed `nostr-pubsub` for bounded signed
peer and service announcements. Nostr relays do not carry FIPS wire datagrams;
configure a WebSocket seed or another physical transport for first adjacency.
This support is compiled behind the crate feature `nostr-discovery`; builds
without that feature ignore `udp:nat` bootstrap configuration.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.discovery.nostr.enabled` | bool | `false` | Enable Nostr-mediated overlay discovery |
| `node.discovery.nostr.peerfinding_source` | string | `"relays"` | `relays` uses FIPS's built-in advert relay publisher/subscriber/query path; `external` delegates kind 37195 transport to an application provider such as `nostr-pubsub` |
| `node.discovery.nostr.policy` | string | `"configured_only"` | Advert discovery policy: `disabled`, `configured_only`, `open` |
| `node.discovery.nostr.open_discovery_max_pending` | usize | `64` | Max open-discovery peers queued in outbound retry/connection state at once |
| `node.discovery.nostr.max_concurrent_incoming_offers` | usize | `16` | Max concurrent inbound traversal offers processed at once (rate limit against offer spam) |
| `node.discovery.nostr.max_concurrent_offers_per_npub` | usize | `4` | Max concurrent inbound traversal offers processed for one sender npub |
| `node.discovery.nostr.advert_cache_max_entries` | usize | `2048` | Max cached overlay adverts retained from the selected peerfinding source |
| `node.discovery.nostr.seen_sessions_max_entries` | usize | `2048` | Max seen-session IDs retained for replay detection |
| `node.discovery.nostr.advertise` | bool | `true` | Publish local endpoint adverts |
| `node.discovery.nostr.advert_relays` | list[string] | `["wss://relay.damus.io", "wss://nos.lol", "wss://offchain.pub", "wss://temp.iris.to"]` | Built-in service-advert relays; ignored when `peerfinding_source: external` |
| `node.discovery.nostr.stun_servers` | list[string] | `["stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478", "stun:global.stun.twilio.com:3478"]` | STUN servers used for local reflexive address discovery |
| `node.discovery.nostr.app` | string | `"fips-overlay-v1"` | Traversal application namespace and advert identifier suffix |
| `node.discovery.nostr.signal_ttl_secs` | u64 | `120` | Traversal offer/answer TTL inside the authenticated FIPS session |
| `node.discovery.nostr.attempt_timeout_secs` | u64 | `10` | Overall traversal attempt timeout in seconds |
| `node.discovery.nostr.replay_window_secs` | u64 | `300` | Replay tracking retention window in seconds |
| `node.discovery.nostr.punch_start_delay_ms` | u64 | `2000` | Delay before punch traffic starts |
| `node.discovery.nostr.punch_interval_ms` | u64 | `200` | Interval between punch packets |
| `node.discovery.nostr.punch_duration_ms` | u64 | `10000` | How long to keep punching before failure |
| `node.discovery.nostr.advert_ttl_secs` | u64 | `3600` | Advert TTL in seconds |
| `node.discovery.nostr.advert_refresh_secs` | u64 | `1800` | How often adverts are refreshed in seconds |
| `node.discovery.nostr.startup_sweep_delay_secs` | u64 | `5` | Settle delay after Nostr discovery starts before the one-shot startup advert sweep runs (only used under `policy: open`). Allows the relay subscription backlog to populate the in-memory advert cache before the sweep fires |
| `node.discovery.nostr.startup_sweep_max_age_secs` | u64 | `3600` | Maximum advert age (`now - created_at`) considered by the one-shot startup sweep (only used under `policy: open`). Adverts older than this are skipped on startup; the per-tick sweep still considers them up to `valid_until_ms` |

If `stun_servers` is omitted, the built-in default list above is used. If it is
specified in YAML, the configured list fully overrides the defaults.
Initiators use only this local list for outbound STUN queries; peer-advertised
STUN values are published for diagnostics/interoperability but are not used as
arbitrary egress targets.
The built-in advert relay defaults point at widely-operated public relays
(Damus, nos.lol, Primal, Iris) as best-effort endpoints; operators are
encouraged to override them with their own relay preferences for production
deployments.
Advert freshness is enforced semantically: events with expired NIP-40
`expiration` tags are dropped, and adverts are also bounded by a created-at
staleness window derived from `advert_ttl_secs` (with a grace multiplier).
The current in-tree STUN parser handles IPv4 and IPv6 mapped-address
attributes. Local traversal candidates include active non-loopback private
interface addresses (RFC1918 IPv4 and IPv6 ULA) plus probed local egress
addresses for the punch socket port.
During punching, compatible private-subnet candidates and reflexive candidates
are attempted in parallel; the first successful path wins.

### Spanning Tree (`node.tree.*`)

Controls tree construction and parent selection.

| Parameter                              | Type  | Default | Description                                      |
|----------------------------------------|-------|---------|--------------------------------------------------|
| `node.tree.announce_min_interval_ms`   | u64   | `500`   | Per-peer TreeAnnounce rate limit                 |
| `node.tree.announce_refresh_interval_secs` | u64 | `5` | Refresh current announcements to repair loss, including with one peer (0 = disabled) |
| `node.tree.parent_hysteresis`          | f64   | `0.2`   | Cost improvement fraction required for same-root parent switch (0.0–1.0) |
| `node.tree.hold_down_secs`             | u64   | `30`    | Suppress non-mandatory re-evaluation after parent switch |
| `node.tree.reeval_interval_secs`       | u64   | `60`    | Periodic cost-based parent re-evaluation interval (0 = disabled) |
| `node.tree.flap_threshold`             | u32   | `4`     | Parent switches in window before dampening engages  |
| `node.tree.flap_window_secs`           | u64   | `60`    | Sliding window for counting parent switches          |
| `node.tree.flap_dampening_secs`        | u64   | `120`   | Extended hold-down duration when flap threshold exceeded |

Announcement refresh is independent of cost-based parent selection. Smaller
intervals repair lost routing state sooner but use more control bandwidth and
receiver signature verification. The per-peer rate limit and maintenance tick
also bound send cadence. Disabling refresh keeps change-driven announcements,
but lost datagrams can then leave neighbors unsynchronized until another change.
Each sender controls its own interval; this setting does not change its neighbor's
refresh behavior.

A refresh from depth `d` occupies `168 + 32d` FMP bytes per outgoing neighbor.
At the nominal five-second interval, depths 0–5 use 33.6–65.6 bytes/second.
This excludes transport/radio overhead, MMP traffic and topology-driven updates.
The sender reuses its signature; receivers still verify it. These are encoded-size
calculations, not CPU measurements or a recovery-time guarantee.

### Bloom Filter (`node.bloom.*`)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.bloom.update_debounce_ms` | u64 | `500` | Debounce interval for filter update propagation |
| `node.bloom.announce_refresh_interval_secs` | u64 | `5` | Refresh unchanged filters to repair datagram loss; `0` disables periodic refresh. Content changes still use the update debounce. |
| `node.bloom.max_inbound_fpr` | f64 | `0.20` | Antipoison cap: reject inbound `FilterAnnounce` frames whose derived false-positive rate exceeds this value. Valid range `(0.0, 1.0)`. The default accepts legitimate aggregates of roughly 2,114 entries on the fixed 1 KB, k=5 filter while saturated or poisoned filters remain rejected. |

Bloom filter size (1 KB), hash count (5), and size classes are protocol
constants and not configurable.

Refresh uses ordinary maintenance and the existing per-peer successful-send
history. It sends the current filter with a fresh sequence, respecting the same
debounce as content changes. Receiving unchanged content does not cascade more
updates. A lost update gets another send opportunity after the refresh interval
plus maintenance/debounce delay; repeated loss, cancellation or slow maintenance
can delay recovery further. This is not a delivery-time guarantee.

Each v1 FilterAnnounce contains 1,024 filter bytes and 11 message bytes: 1,035
bytes of link plaintext. The 16-byte FMP header, 4-byte timestamp and 16-byte
authentication tag bring this to 1,071 FMP bytes. At five seconds this is 214.2
bytes/second per outgoing peer, or 27,417.6 bytes/second for 128 peers. These
encoded-size calculations exclude transport/radio overhead, MMP and content
changes; they are not measured CPU or throughput results. Increase the interval
or disable refresh when idle bandwidth matters more than loss-repair latency.

### ECN Signaling (`node.ecn.*`)

Controls hop-by-hop ECN (Explicit Congestion Notification) signaling. When
enabled, transit nodes detect congestion on outgoing links (via MMP loss/ETX
metrics or kernel buffer drops) and set the CE flag on forwarded FMP frames.
Destination nodes mark ECN-capable IPv6 packets with CE before TUN delivery
per RFC 3168, enabling end-host TCP congestion control to react.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.ecn.enabled` | bool | `true` | Enable ECN congestion signaling (CE flag relay and local congestion detection) |
| `node.ecn.loss_threshold` | f64 | `0.05` | MMP loss rate threshold for CE marking (0.0–1.0). When the outgoing link's loss rate meets or exceeds this value, forwarded packets are CE-marked. |
| `node.ecn.etx_threshold` | f64 | `3.0` | MMP ETX threshold for CE marking (≥1.0). When the outgoing link's ETX meets or exceeds this value, forwarded packets are CE-marked. |

Congestion detection triggers on any of: outgoing link loss ≥ `loss_threshold`,
outgoing link ETX ≥ `etx_threshold`, or kernel receive buffer drops detected on
any local transport. CE is relayed hop-by-hop: once set on any hop, the flag
stays set for all subsequent hops to the destination.

### Rekey (`node.rekey.*`)

Controls periodic Noise rekey for forward secrecy. When enabled, both FMP
(link-layer IK) and FSP (session-layer XK) sessions perform fresh Diffie-Hellman
key exchanges after a time or message count threshold, whichever comes first.
A 10-second drain window keeps the old session active for decryption during
cutover.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.rekey.enabled` | bool | `true` | Enable periodic Noise rekey on all links and sessions |
| `node.rekey.after_secs` | u64 | `120` | Initiate rekey after this many seconds on a session |
| `node.rekey.after_messages` | u64 | `65536` (`2^16`) | Initiate rekey after this many messages sent on a session |

The packet-count threshold matches upstream. It is a local initiation policy,
not a negotiated wire value, so peers can use different thresholds during a
rolling update. High-throughput packet tunnels that prefer the fork's former
`2^48` threshold can retain it explicitly; `after_secs` independently keeps the
time-based forward-secrecy cadence.

### Session / Data Plane (`node.session.*`)

Controls end-to-end session behavior and packet queuing.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.session.default_ttl` | u8 | `64` | Default SessionDatagram TTL |
| `node.session.pending_packets_per_dest` | usize | `16` | Queue depth per destination during session establishment |
| `node.session.pending_max_destinations` | usize | `256` | Max destinations with pending packets |
| `node.session.idle_timeout_secs` | u64 | `90` | Idle session timeout; established sessions with no application data for this duration are removed. MMP reports (SenderReport, ReceiverReport, PathMtuNotification) do not count as activity |
| `node.session.coords_warmup_packets` | u8 | `5` | Number of initial data packets per session that include the CP flag for transit cache warmup; also the reset count on CoordsRequired/PathBroken receipt |
| `node.session.coords_response_interval_ms` | u64 | `2000` | Minimum interval (ms) between standalone CoordsWarmup responses to CoordsRequired/PathBroken signals per destination |

The anti-replay window size (2048 packets) is a compile-time constant and not
configurable.

### Link-Layer MMP (`node.mmp.*`)

Metrics Measurement Protocol for per-peer link measurement. See
[fips-mesh-layer.md](fips-mesh-layer.md) for behavioral details.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.mmp.mode` | string | `"full"` | Operating mode: `full` (sender + receiver reports), `lightweight` (receiver reports only), or `minimal` (spin bit + CE echo only, no reports) |
| `node.mmp.log_interval_secs` | u64 | `30` | Periodic operator log interval for link metrics |
| `node.mmp.owd_window_size` | usize | `32` | One-way delay trend ring buffer size |

### Session-Layer MMP (`node.session_mmp.*`)

Metrics Measurement Protocol for end-to-end session measurement. Configured
independently from link-layer MMP because session reports are routed through
every transit link, consuming bandwidth proportional to path length.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.session_mmp.mode` | string | `"full"` | Operating mode: `full`, `lightweight`, or `minimal` |
| `node.session_mmp.log_interval_secs` | u64 | `30` | Periodic operator log interval for session metrics |
| `node.session_mmp.owd_window_size` | usize | `32` | One-way delay trend ring buffer size |

### Internal Buffers (`node.buffers.*`)

Channel sizes affecting throughput and memory. Primarily useful for performance
tuning under high load or on memory-constrained devices.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `node.buffers.packet_channel` | usize | `1024` | Transport to Node packet channel capacity |
| `node.buffers.tun_channel` | usize | `1024` | TUN to Node outbound channel capacity |
| `node.buffers.dns_channel` | usize | `64` | DNS to Node identity channel capacity |

## TUN Interface (`tun.*`)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `tun.enabled` | bool | `false` | Enable TUN virtual interface |
| `tun.name` | string | `"fips0"` | Interface name |
| `tun.mtu` | u16 | `1280` | Interface MTU (IPv6 minimum) |

## DNS Responder (`dns.*`)

Resolves `<npub>.fips` queries to FIPS IPv6 addresses. Resolution is pure
computation (npub to public key to address); resolved identities are registered
with the node for routing.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `dns.enabled` | bool | `true` | Enable DNS responder |
| `dns.bind_addr` | string | `"127.0.0.1"` | Bind address |
| `dns.port` | u16 | `5354` | Listen port |
| `dns.ttl` | u32 | `300` | AAAA record TTL in seconds |

The `dns.ttl` value should not exceed `node.cache.coord_ttl_secs` to avoid
stale address mappings.

### Host Mapping

The DNS resolver checks a host map before falling back to direct npub
resolution, enabling names like `gateway.fips` instead of `npub1...fips`.
The host map is populated from two sources:

1. **Peer aliases** — the `alias` field on configured peers in `peers:`.
2. **Hosts file** — `/etc/fips/hosts`, one `hostname npub1...` per line.
   Blank lines and `#` comments are allowed.

The hosts file is auto-reloaded on modification (mtime change) without
restarting the daemon. Hostnames are case-insensitive.

Replacing the peer list through the embedded API also refreshes alias-based
display names, DNS answers, and peer ACL entries before new peers are dialed.
Removed aliases stop resolving, and aliases moved to another identity follow
that identity. Hosts-file entries take precedence over configured aliases;
the last successfully read file is retained if a reload fails.

## Transports (`transports.*`)

### UDP (`transports.udp.*`)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `transports.udp.bind_addr` | string | `"0.0.0.0:2121"` | UDP bind address and port |
| `transports.udp.mtu` | u16 | `1280` | Transport MTU |
| `transports.udp.recv_buf_size` | usize | `2097152` | UDP socket receive buffer size in bytes (2 MB). Linux kernel doubles the requested value internally. Host `net.core.rmem_max` must be >= this value. |
| `transports.udp.send_buf_size` | usize | `2097152` | UDP socket send buffer size in bytes (2 MB). Host `net.core.wmem_max` must be >= this value. |
| `transports.udp.advertise_on_nostr` | bool | `false` | Include this UDP transport in Nostr endpoint adverts |
| `transports.udp.public` | bool | `false` | If advertised: `true` publishes direct `host:port`; `false` publishes `udp:nat` rendezvous |

### Ethernet (`transports.ethernet.*`)

Ethernet transport sends raw frames via AF_PACKET SOCK_DGRAM sockets on Linux
and BPF devices on macOS. Requires `CAP_NET_RAW`/root on Linux or root access
to `/dev/bpf*` on macOS.

A configured interface may be absent or administratively down at startup.
The transport reports `down` while waiting and checks interface presence once
per second. When the interface returns or is recreated, it replaces the data
socket, receive worker, and beacon worker together, refreshing MAC and MTU.
Binding failures retry with delays capped at 30 seconds. Stopping the node
also stops a transport that is still waiting for its interface.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `interface` | string | *(required)* | Network interface name (e.g., `"eth0"`, `"enp3s0"`) |
| `ethertype` | u16 | `0x2121` | EtherType |
| `mtu` | u16 | *(auto)* | Override MTU. Default: interface MTU minus 3 (for frame type + length prefix) |
| `recv_buf_size` | usize | `2097152` | Socket receive buffer size in bytes (2 MB) |
| `send_buf_size` | usize | `2097152` | Socket send buffer size in bytes (2 MB) |
| `discovery` | bool | `true` | Listen for discovery beacons from other nodes |
| `announce` | bool | `false` | Broadcast announcement beacons on the LAN |
| `auto_connect` | bool | `false` | Auto-connect to discovered peers |
| `accept_connections` | bool | `false` | Accept incoming connection attempts from discovered peers |
| `discovery_scope` | string | *(node LAN scope)* | Optional discovery scope carried in beacons; scoped transports ignore beacons from other scopes |
| `beacon_interval_secs` | u64 | `30` | Announcement beacon interval in seconds (minimum 10) |

**Named instances.** Multiple Ethernet interfaces can be configured by
using named sub-keys instead of flat parameters:

```yaml
transports:
  ethernet:
    lan:
      interface: "eth0"
      discovery: true
      announce: true
    backbone:
      interface: "eth1"
      announce: false
```

Each named instance operates independently with its own socket and
discovery state. The instance name is used in log messages and the
`name()` method on the Transport trait.

### TCP (`transports.tcp.*`)

TCP transport enables firewall traversal on networks that block UDP but
allow TCP (e.g., port 443). Uses FMP header-based framing with zero
overhead.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `transports.tcp.bind_addr` | string | *(none)* | Listen address (e.g., `"0.0.0.0:8443"`). If omitted, outbound-only mode. |
| `transports.tcp.mtu` | u16 | `1400` | Default MTU. Per-connection MTU derived from `TCP_MAXSEG` when available. |
| `transports.tcp.connect_timeout_ms` | u64 | `5000` | Outbound connect timeout in milliseconds |
| `transports.tcp.first_frame_timeout_ms` | u64 | `3000` | Inbound accepted sockets must deliver one complete FMP frame within this window. `0` disables. |
| `transports.tcp.nodelay` | bool | `true` | `TCP_NODELAY` (disable Nagle for low latency) |
| `transports.tcp.keepalive_secs` | u64 | `30` | TCP keepalive interval in seconds (0 = disabled) |
| `transports.tcp.recv_buf_size` | usize | `2097152` | Socket receive buffer size in bytes (2 MB) |
| `transports.tcp.send_buf_size` | usize | `2097152` | Socket send buffer size in bytes (2 MB) |
| `transports.tcp.max_inbound_connections` | usize | `256` | Maximum simultaneous inbound connections |

**Named instances.** Like other transports, multiple TCP instances can
be configured with named sub-keys:

```yaml
transports:
  tcp:
    public:
      bind_addr: "0.0.0.0:443"
    internal:
      bind_addr: "10.0.0.1:8443"
      max_inbound_connections: 64
```

### Tor (`transports.tor.*`)

Tor transport routes FIPS traffic through the Tor network for anonymity.
Requires an external Tor daemon providing a SOCKS5 proxy. Three modes:
`socks5` for outbound-only, `control_port` for outbound + monitoring,
`directory` for outbound + inbound via Tor-managed onion service.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `transports.tor.mode` | string | `"socks5"` | Tor access mode: `socks5` (outbound only), `control_port` (outbound + monitoring), or `directory` (outbound + inbound onion service) |
| `transports.tor.socks5_addr` | string | `"127.0.0.1:9050"` | SOCKS5 proxy address (host:port) |
| `transports.tor.connect_timeout_ms` | u64 | `120000` | Connect timeout in milliseconds. Tor circuits take 10–60s. |
| `transports.tor.mtu` | u16 | `1400` | Default MTU |
| `transports.tor.control_addr` | string | `"/run/tor/control"` | Tor control port address: Unix socket path or host:port. Used in `control_port` mode; optional in `directory` mode for monitoring. |
| `transports.tor.control_auth` | string | `"cookie"` | Control port authentication: `"cookie"`, `"cookie:/path/to/cookie"`, or `"password:<secret>"`. |
| `transports.tor.cookie_path` | string | `"/var/run/tor/control.authcookie"` | Path to Tor control cookie file. Used when `control_auth` is `"cookie"`. |
| `transports.tor.max_inbound_connections` | usize | `64` | Maximum inbound connections via onion service. |
| `transports.tor.directory_service.hostname_file` | string | `"/var/lib/tor/fips_onion_service/hostname"` | Path to Tor-managed hostname file containing the `.onion` address. |
| `transports.tor.directory_service.bind_addr` | string | `"127.0.0.1:8443"` | Local bind address for the listener that Tor forwards inbound connections to. Must match `HiddenServicePort` target in `torrc`. |
| `transports.tor.advertised_port` | u16 | `443` | Public-facing onion port published in Nostr overlay adverts. Must match the virtual port in torrc's `HiddenServicePort <port> 127.0.0.1:<bind_port>` directive — that is the port other peers will use to reach this onion. |

**Named instances.** Like other transports, multiple Tor instances can
be configured with named sub-keys for different SOCKS5 proxy endpoints.

**Directory mode** (recommended for production). Tor manages the onion
service via `HiddenServiceDir` in `torrc`. FIPS reads the `.onion`
address from the hostname file and binds a local TCP listener. This
enables Tor's `Sandbox 1` (seccomp-bpf). If `control_addr` is also
set, the transport connects to the control port for daemon monitoring
(non-fatal on failure).

**Control port mode.** Connects to the Tor daemon's control port for
monitoring only (bootstrap status, circuit health, traffic stats).
No inbound connections. Both `control_addr` and `control_auth` are
required.

### UDP + Tor Bridge Example

A node bridging clearnet (UDP) and anonymous (Tor) portions of the mesh:

```yaml
node:
  identity:
    persistent: true

tun:
  enabled: true

transports:
  udp:
    bind_addr: "0.0.0.0:2121"
    mtu: 1472
  tor:
    socks5_addr: "127.0.0.1:9050"

peers:
  - npub: "npub1abc..."
    alias: "clearnet-peer"
    addresses:
      - transport: udp
        addr: "203.0.113.5:2121"
  - npub: "npub1def..."
    alias: "anonymous-peer"
    addresses:
      - transport: tor
        addr: "abc123...xyz.onion:2121"
```

### Tor Directory Mode Example

A node accepting inbound connections via Tor-managed onion service
(recommended for production — enables Sandbox 1):

```yaml
node:
  identity:
    persistent: true

tun:
  enabled: true

transports:
  tor:
    mode: "directory"
    socks5_addr: "127.0.0.1:9050"
    control_addr: "/run/tor/control"    # optional, for monitoring
    control_auth: "cookie"
    directory_service:
      hostname_file: "/var/lib/tor/fips/hostname"
      bind_addr: "127.0.0.1:8444"

peers:
  - npub: "npub1abc..."
    alias: "tor-peer"
    addresses:
      - transport: tor
        addr: "abcdef...xyz.onion:8443"
```

Requires a corresponding `torrc`:

```text
HiddenServiceDir /var/lib/tor/fips
HiddenServicePort 8443 127.0.0.1:8444
```

### BLE (`transports.ble.*`)

Bluetooth Low Energy transport using L2CAP Connection-Oriented Channels.
Requires BlueZ and the `ble` Cargo feature flag (default-on). Linux only;
guarded by `#[cfg(target_os = "linux")]`. Communicates with BlueZ via D-Bus
using the `bluer` crate.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `transports.ble.adapter` | string | `"hci0"` | HCI adapter name |
| `transports.ble.psm` | u16 | `0x0085` (133) | L2CAP Protocol/Service Multiplexer |
| `transports.ble.mtu` | u16 | `2048` | Default MTU. Actual MTU is negotiated per-link during L2CAP connection setup. |
| `transports.ble.max_connections` | usize | `7` | Maximum concurrent BLE connections |
| `transports.ble.connect_timeout_ms` | u64 | `10000` | Outbound connect timeout in milliseconds |
| `transports.ble.advertise` | bool | `true` | Broadcast BLE beacon advertisements for peer discovery |
| `transports.ble.scan` | bool | `true` | Listen for BLE beacon advertisements from other nodes |
| `transports.ble.auto_connect` | bool | `false` | Automatically connect to discovered peers |
| `transports.ble.accept_connections` | bool | `true` | Accept incoming L2CAP connections |
| `transports.ble.probe_cooldown_secs` | u64 | `30` | Cooldown before re-probing the same BLE address |

**Address format.** BLE peer addresses use the form
`"adapter/device_address"` — for example, `"hci0/AA:BB:CC:DD:EE:FF"`.

**Advertising and scanning.** When `advertise` is enabled, the transport
advertises the FIPS service UUID continuously so that nearby nodes can
discover and connect via L2CAP. When `scan` is enabled, the transport
continuously scans for other FIPS nodes' advertisements. Discovered
peers are probed immediately (L2CAP connect + pubkey exchange) with a
cooldown (`probe_cooldown_secs`) to prevent rapid re-probing of the same
address. If two nodes probe each other at the same time (cross-probe),
a deterministic tie-breaker based on NodeAddr comparison ensures only
one connection is established.

**Connection pool.** The `max_connections` parameter limits the number of
concurrent BLE connections. When the pool is full, the least-recently-used
connection is evicted to make room for new connections.

### BLE Example

A node using BLE for local mesh discovery alongside UDP for internet peers:

```yaml
node:
  identity:
    persistent: true

tun:
  enabled: true

transports:
  udp:
    bind_addr: "0.0.0.0:2121"
  ble:
    adapter: "hci0"
    advertise: true
    scan: true
    auto_connect: true
    accept_connections: true

peers:
  - npub: "npub1abc..."
    alias: "internet-peer"
    addresses:
      - transport: udp
        addr: "203.0.113.5:2121"
    connect_policy: auto_connect
```

BLE peers on the local radio range are discovered automatically via
beacons — no static peer entries needed. Internet peers still require
explicit configuration.

## Peers (`peers[]`)

Static peer list. Each entry defines a peer to connect to.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `peers[].npub` | string | *(required)* | Peer's Nostr public key (npub-encoded) |
| `peers[].alias` | string | *(none)* | Human-readable name for logging |
| `peers[].addresses[].transport` | string | *(required)* | Transport type: `udp`, `tcp`, `ethernet`, `tor`, or `ble` |
| `peers[].addresses[].addr` | string | *(required)* | Transport address. UDP/TCP: `"host:port"` (IP or DNS hostname). Ethernet: `"interface/mac"` (e.g., `"eth0/aa:bb:cc:dd:ee:ff"`). BLE: `"adapter/device_address"` (e.g., `"hci0/AA:BB:CC:DD:EE:FF"`). Tor: `".onion:port"` or `"host:port"` |
| `peers[].addresses[].priority` | u8 | `100` | Address priority (lower = preferred) |
| `peers[].connect_policy` | string | `"auto_connect"` | Connection policy: `auto_connect`, `on_demand`, or `manual` |
| `peers[].auto_reconnect` | bool | `true` | Automatically reconnect after MMP link-dead removal (exponential backoff, unlimited retries) |

When `node.discovery.nostr.enabled` is true, configured peers may omit
static addresses. Nostr advert-derived endpoints are appended after any
static addresses.

## Minimal Example

A typical node configuration enabling TUN, DNS, and a single peer:

```yaml
node:
  identity:
    nsec: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

tun:
  enabled: true
  name: fips0
  mtu: 1280

dns:
  enabled: true
  bind_addr: "127.0.0.1"
  port: 53

transports:
  udp:
    bind_addr: "0.0.0.0:2121"
    mtu: 1472

peers:
  - npub: "npub1tdwa4vjrjl33pcjdpf2t4p027nl86xrx24g4d3avg4vwvayr3g8qhd84le"
    alias: "node-b"
    addresses:
      - transport: udp
        addr: "172.20.0.11:2121"
    connect_policy: auto_connect
```

### Mixed UDP + Ethernet Example

A node bridging internet peers (UDP) and a local Ethernet segment with
beacon discovery:

```yaml
node:
  identity:
    nsec: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

tun:
  enabled: true

transports:
  udp:
    bind_addr: "0.0.0.0:2121"
    mtu: 1472
  ethernet:
    interface: "eth0"
    discovery: true
    announce: true
    auto_connect: true
    accept_connections: true

peers:
  - npub: "npub1tdwa4vjrjl33pcjdpf2t4p027nl86xrx24g4d3avg4vwvayr3g8qhd84le"
    alias: "internet-peer"
    addresses:
      - transport: udp
        addr: "203.0.113.5:2121"
    connect_policy: auto_connect
```

Ethernet peers on the local segment are discovered automatically via
beacons — no static peer entries needed. Internet peers still require
explicit configuration.

All `node.*` parameters use their defaults. To override specific values, add
only the relevant sections:

```yaml
node:
  identity:
    nsec: "..."
  limits:
    max_peers: 64
  retry:
    max_retries: 10
    max_backoff_secs: 600
  cache:
    coord_size: 100000
```

## Complete Reference

The full YAML structure with all defaults:

```yaml
node:
  identity:
    nsec: null                       # secret key in nsec or hex (null = depends on persistent)
    persistent: false                # true = load/save fips.key; false = ephemeral each start
  leaf_only: false
  tick_interval_secs: 1
  base_rtt_ms: 100
  heartbeat_interval_secs: 10
  link_dead_timeout_secs: 30
  limits:
    max_connections: 256
    max_peers: 128
    max_links: 256
    max_pending_inbound: 1000
    max_sessions: 1024             # 0 = unlimited (legacy behavior)
  rate_limit:
    handshake_burst: 100
    handshake_rate: 10.0
    handshake_timeout_secs: 30
    handshake_resend_interval_ms: 1000
    handshake_resend_backoff: 2.0
    handshake_max_resends: 5
  retry:
    max_retries: 5
    base_interval_secs: 5
    max_backoff_secs: 300
  cache:
    coord_size: 50000
    coord_ttl_secs: 300
    identity_size: 10000
  discovery:
    ttl: 64
    attempt_timeouts_secs: [1, 2, 4, 8]
    recent_expiry_secs: 10
    backoff_base_secs: 30
    backoff_max_secs: 300
    forward_min_interval_secs: 2
  tree:
    announce_min_interval_ms: 500
    announce_refresh_interval_secs: 5  # repair lost announcements (0 = disabled)
    parent_hysteresis: 0.2              # cost improvement fraction for parent switch
    hold_down_secs: 30                  # suppress re-evaluation after switch
    reeval_interval_secs: 60            # periodic cost-based re-evaluation (0 = disabled)
    flap_threshold: 4                    # parent switches before dampening
    flap_window_secs: 60                 # sliding window for flap detection
    flap_dampening_secs: 120             # extended hold-down on flap
  routing:
    mode: tree                           # tree | reply_learned
    learned_ttl_secs: 300                # TTL for locally learned reverse-path routes
    max_learned_routes_per_dest: 4       # observed multipath candidates per destination
    learned_fallback_explore_interval: 16 # try coord/bloom/tree route every N learned sends (0 = disabled)
  bloom:
    update_debounce_ms: 500
    announce_refresh_interval_secs: 5 # unchanged-filter loss repair (0 = disabled)
    max_inbound_fpr: 0.20              # antipoison cap on inbound FilterAnnounce FPR
  session:
    default_ttl: 64
    pending_packets_per_dest: 16
    pending_max_destinations: 256
    idle_timeout_secs: 90
    coords_warmup_packets: 5
    coords_response_interval_ms: 2000
  mmp:
    mode: full                       # full | lightweight | minimal
    log_interval_secs: 30
    owd_window_size: 32
  session_mmp:
    mode: full                       # full | lightweight | minimal
    log_interval_secs: 30
    owd_window_size: 32
  ecn:
    enabled: true                    # ECN congestion signaling (CE flag relay)
    loss_threshold: 0.05             # MMP loss rate threshold for CE marking (5%)
    etx_threshold: 3.0               # MMP ETX threshold for CE marking
  rekey:
    enabled: true                    # periodic Noise rekey for forward secrecy
    after_secs: 120                  # rekey interval (seconds)
    after_messages: 65536             # rekey after N messages sent (2^16)
  control:
    enabled: true
    socket_path: null                # null selects the platform default
  buffers:
    packet_channel: 1024
    tun_channel: 1024
    dns_channel: 64

tun:
  enabled: false
  name: "fips0"
  mtu: 1280

dns:
  enabled: true
  bind_addr: "127.0.0.1"
  port: 5354
  ttl: 300

transports:
  udp:
    bind_addr: "0.0.0.0:2121"
    mtu: 1280
    recv_buf_size: 2097152           # 2 MB (kernel doubles to 4 MB actual)
    send_buf_size: 2097152           # 2 MB
  # ethernet:                        # uncomment to enable (requires CAP_NET_RAW)
  #   interface: "eth0"              # required: network interface name
  #   ethertype: 0x2121              # default EtherType
  #   mtu: null                      # null = interface MTU - 3 (typically 1497)
  #   recv_buf_size: 2097152         # 2 MB
  #   send_buf_size: 2097152         # 2 MB
  #   discovery: true                # listen for beacons
  #   announce: false                # broadcast beacons
  #   auto_connect: false            # connect to discovered peers
  #   accept_connections: false      # accept inbound handshakes
  #   beacon_interval_secs: 30       # beacon interval (min 10)
  # tcp:                             # uncomment to enable TCP transport
  #   bind_addr: "0.0.0.0:8443"     # listen address (omit for outbound-only)
  #   mtu: 1400                      # default MTU
  #   connect_timeout_ms: 5000       # outbound connect timeout
  #   first_frame_timeout_ms: 3000   # close inbound partial-frame holds
  #   nodelay: true                  # TCP_NODELAY
  #   keepalive_secs: 30             # keepalive interval (0 = disabled)
  #   recv_buf_size: 2097152         # 2 MB
  #   send_buf_size: 2097152         # 2 MB
  #   max_inbound_connections: 256   # resource protection limit
  # tor:                             # uncomment to enable Tor transport
  #   mode: "socks5"                 # "socks5", "control_port", or "directory"
  #   socks5_addr: "127.0.0.1:9050" # SOCKS5 proxy address
  #   connect_timeout_ms: 120000    # connect timeout (120s for Tor circuits)
  #   mtu: 1400                     # default MTU
  #   # monitoring (control_port mode, or optional in directory mode):
  #   # control_addr: "/run/tor/control"   # Unix socket or host:port
  #   # control_auth: "cookie"             # "cookie" or "password:<secret>"
  #   # cookie_path: "/var/run/tor/control.authcookie"
  #   # directory mode (inbound via Tor-managed onion service):
  #   # directory_service:
  #   #   hostname_file: "/var/lib/tor/fips/hostname"
  #   #   bind_addr: "127.0.0.1:8444"
  #   # max_inbound_connections: 64
  # ble:                              # uncomment to enable BLE transport (Linux only, requires BlueZ)
  #   adapter: "hci0"                 # HCI adapter name
  #   psm: 0x0085                     # L2CAP PSM (133)
  #   mtu: 2048                       # default MTU (negotiated per-link)
  #   max_connections: 7              # max concurrent BLE connections
  #   connect_timeout_ms: 10000       # outbound connect timeout
  #   advertise: true                 # broadcast BLE beacons
  #   scan: true                      # listen for BLE beacons
  #   auto_connect: false             # connect to discovered peers
  #   accept_connections: true         # accept incoming L2CAP connections
  #   probe_cooldown_secs: 30         # cooldown before re-probing same address

peers:                               # static peer list
  # - npub: "npub1..."
  #   alias: "node-b"
  #   addresses:
  #     - transport: udp
  #       addr: "10.0.0.2:2121"
  #       priority: 100
  #   connect_policy: auto_connect
  #   auto_reconnect: true           # reconnect after link-dead removal
```
