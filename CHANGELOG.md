# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Backport selected fixes from `jmcorgan/fips` reviewed through `63bdafe63`:
  - Reject IPv6 zone indices (including `%0`) and unroutable embedded-IPv4 forms (`::/96`, `::ffff:0:0:0/96`, `64:ff9b::/96`) in Nostr discovery adverts.
  - Keep a lock-free BLE `link_mtu` map alongside `ConnectionPool` so active L2CAP writes do not cause `link_mtu` to fall back to the 2048 B default.
  - Count multi-address outbound handshake attempts once per dial round rather than once per leg.
  - Filter gateway conntrack dumps to the configured virtual IP pool prefix and replace `rustables` (`bindgen`/`libclang`) with a direct nftables netlink encoder.
  - Recognize OpenWrt `fw4` `input_fips` zones in `firewall_state`, mount `/run` as tmpfs when absent in the OpenWrt init script, and guard `uci commit` against full overlays in `90-fips-setup`.
  - Update locked crates for security advisories (`serde_json`, `url`, `rustls-webpki`, `lru`, `rustix`, `pin-project-lite`, `negentropy`) and refresh the pinned upstream interoperability harness to `63bdafe63`.

## [0.4.136] - 2026-12-24

- Keep a full end-to-end session table from locking peers out. Configured peers are always admitted; for other peers, the longest-idle unconfigured session is dropped once it has been idle for 90 seconds. Previously a peer that restarted could lose its slot to a stranger and stay unreachable while its link looked healthy.

## [0.4.127] - 2026-12-04

- Optimize high-peer seed dataplane and control-plane hot paths: inline small-packet AEAD (`<= 512 B`, up to 8 inline per idle chunk), exact FMP/FSP headroom framing, O(1) `Dataplane::has_runnable_work` and lock-free `DeferredRawIngressCache`, per-shard MMP deadlines, single-pass `min_fsp_rx_ages_by_next_hop`, and reverse-indexed FSP owner route updates.
- Cache parsed `SocketAddr` inside `TransportAddr`, avoid rebuilding `dataplane_direct_fsp_sources` on non-BLE link revisions, reuse endpoint-routing `OutboundPacket` scratch buffers, and add empty fast paths in `OwnerAdmissionQueues::wake_owner`, `LocalSendFailures::note_send_outcome`, `clear_retry_unless_direct_refresh_needed`, and `record_authenticated_path`.
- Optimize high-peer routing and discovery: eliminate per-lookup `HashSet` allocations in `find_native_next_hop` and `plan_transit_next_hop`, bound `plan_forward_sendable_peers` fallback collection, cache `discovery_fallback_transit_blocked` and `npub` on `ActivePeer`, and add Linux short-batch `guard.clear_ready()` in UDP `recv_batch_with_scratch`.
- Lazily grow `StatsHistory` per-peer rings without eager NaN back-fill (cutting seed RSS by ~140–180 MiB and eliminating peer-connect page-fault spikes) and merge `record_stats_history` into a single pass.
- Guard WebRTC Nostr discovery advertising with `cfg.accept_connections()` so nodes with WebRTC accept disabled never advertise WebRTC reachability.

## [0.4.126] - 2026-12-03

- Optimize high-peer Bloom filter operations (`u64` word-wide merge/count/equality), zero-clone `OutgoingBloomAggregate` fanout, and unchanged periodic `FilterAnnounce` no-op skips.
- Bound slow-maintenance tree and Bloom fanouts cooperatively inside `rx_loop` so busy 550+ peer public seeds avoid 10 ms maintenance timeouts without stalling dataplane processing.
- Reuse heap-pinned Linux `recvmmsg` scratch descriptors with per-slot `iovec` safety verification and prefix-validated raw `sockaddr` parsing, eliminating 32 KiB per-call stack setup overhead.
- Include upstream control socket, Nostr discovery, Noise counter, Ethernet, and Tor control hardening (`151680324`).

- Backport selected fixes from `jmcorgan/fips` reviewed through `26641a9b6`
  (previous interoperability pin `79ee9c2c9`). Tor control connections use
  SAFECOOKIE and bound a complete reply by time and bytes. Unix control
  clients verify the server account. Root config and socket discovery use
  system paths, and Windows uses the packaged system config and peer lists.
- Bound Noise decryption before allocation, retain full-size FMP/FSP records,
  preserve live
  traversal replay records at capacity, and limit discovery adverts before
  signature verification. Reject invalid Ethernet peer addresses and account
  for independent millisecond rounding in receiver-report RTTs.
- Remove the SSH listener from the WireGuard example and restrict test SSH
  listeners to key authentication.

## [0.4.125] - 2026-11-30

- Eliminate redundant dataplane forwarding/allocation overhead on hot paths and keep `crates/fips-core/build.rs` from triggering full crate rebuilds in crates.io source archives without `.git/HEAD`.
- Security hardening without wire-protocol changes: enforce coordinate depth and filter size caps, bound control/DNS/mmp/advert/transport resource maps and timeouts, validate Unix socket and wallet permissions, enforce peer ACL checks on rekey, tighten Tor/UDP/TUN safety, and zeroize sensitive key material.
- Speed up unit/integration test execution (~6.6x faster on Linux) and streamline split Linux/publisher library release scripts around pinned `hashtree` `0.4.5` and Rust `1.93.1`.

## [0.4.124] - 2026-11-18

- Outbound TCP connections to dual-stack hosts try the other address family after 250 ms when the preferred family stalls. This lets WebSocket clients reach a seed through its working address family within the existing connection deadline.

## [0.4.123] - 2026-11-16

- Recover bidirectional traffic across authenticated peer restarts during session key rotation.
- Return active flows to a recovered, trusted direct link after using a same-host relay.
- Advertise LAN traversal addresses that the bound UDP socket can receive on.
- Expose aggregate WebSocket connection counts to embedded applications.
- Use authenticated link activity to drive rekey and recovery, preserve admission capacity for useful peers, and stop retrying idle sessions after a successful repair.

## [0.4.118] - 2026-11-05

### Added

- Add opt-in strict client routing that withholds ancestry and Bloom updates,
  uses reply-learned routing, and fails closed when a neighbor cannot support
  the role. Ordinary endpoint defaults remain unchanged.
- Add application-controlled peer admission with an asynchronous completion
  barrier that retires denied active and pending connections and sessions.
- Expose authenticated local UDP accepting-listener hints, including versioned
  local-anchor rosters and a bounded wait for first-read metadata. Outbound-only
  source ports are never advertised as accepting listeners.

### Verification

- Qualify strict first contact and bidirectional transport recovery through
  published 0.4.117 reply-learned routers, with unchanged foreign-root controls.
- Add opt-in UDP and WebSocket operator probes whose destinations and disposable
  identities are supplied at runtime. Ordinary test execution sends no public
  probe traffic.
- Split credentialless source/package preparation from publisher signing and
  registry upload, retaining full public-history and exact package-byte gates.

## [0.4.110] - 2026-10-26

### Security

- Update DTLS P-256/P-384 key agreement to the fixed RustCrypto arithmetic for
  RUSTSEC-2026-0387 through `nvpn-dtls` 0.17.3 and `nvpn-webrtc` 0.17.4.
  Require `crypto-bigint` 0.7.10 or newer within the 0.7 series for published
  consumers. The migration follows upstream WebRTC PR #943.
- This security release is based on 0.4.107. Curve negotiation, DTLS encodings,
  FIPS wire formats, and routing behavior are unchanged.

## [0.4.106] - 2026-10-18

### Fixed

- Retain the WebRTC 0.17.2 foundation when consumers adopt the Nostr VPN forks:
  Windows UDP listeners survive connection-reset errors, mDNS close joins its
  worker and releases its socket, and SCTP uses the safe 1191-byte default MTU.
- Retain mDNS-SD 0.19.2 behavior, including overflow-safe TTL expiration, legacy
  unicast response handling, and contiguous packet encoding, while preserving
  native socket protection before network traffic.
- Keep the ICE consent and allocation-free candidate comparison fixes from 0.4.105.
- Retain upstream ICE cleanup for candidates closed before startup or more than
  once, closing the connection before its relay client.

### Dependencies

- Use `nvpn-webrtc` and `nvpn-webrtc-ice` 0.17.3, `nvpn-webrtc-util` and
  `nvpn-turn` 0.17.2, and `nvpn-mdns-sd` 0.19.2.

## [0.4.105] - 2026-10-18

### Fixed

- Keep initial and rekey handshakes alive after unauthenticated replies, so the
  genuine reply can complete without changing the original retry budget or deadline.
  Adapted from upstream FIPS commits `17784aea9` and `b37f7cdc2`.
- Retry failed initial tree announcements on the existing maintenance cadence,
  including single-peer nodes, without creating an immediate retry loop.
  Adapted from upstream FIPS commit `7b81bd0e1`.
- Screen daemon and gateway DNS input before answering. Drop responses, multiple
  questions, injected answer/authority records, and potentially truncated packets;
  construct fresh replies and clamp TTLs. Adapted from upstream FIPS commits
  `76ecae939`, `6ccd30416`, and `3fd8df29a` while retaining the public DNS API.
- Preserve Iris Chat's ICE consent and candidate comparison fixes when consumers
  adopt the renamed WebRTC packages. Succeeded pairs still answer consent requests
  and run periodic checks without starting redundant connectivity checks.

### Dependencies

- Use `nvpn-webrtc` and `nvpn-webrtc-ice` 0.17.2 for the retained ICE fixes.

## [0.4.103] - 2026-10-18

### Added

- Expose the negotiated endpoint routing role, including compatibility with
  connected peers that do not support client-only routing.

### Fixed

- Recover lost initial WebRTC offers and answers within the original connection
  deadline, reusing the same negotiation and safely accepting duplicate answers.
- Reuse successful discovery event signature checks for exact replays, with a
  bounded proof cache and unchanged event-content, freshness, and admission checks.

## [0.4.102] - 2026-10-17

### Added

- Negotiate client-only routing for endpoints that should remain reachable
  without forwarding unrelated mesh discovery or session traffic. Supporting
  routers advertise the authenticated client's identity and exclude it from
  transit paths. Older direct neighbors retain normal routing compatibility.
- Authenticate and sequence client role changes across packet reordering,
  connection restarts, and draining key epochs.

### Fixed

- Reserve stream control queue capacity so native datagrams cannot starve a waiting stream reader.
- Update the locked negentropy dependency to 0.5.2 to reject malformed reconciliation ID lists before allocating memory (RUSTSEC-2026-0365).

## [0.4.101] - 2026-10-14

### Fixed

- Accept a confirmed fallback connection when the initial UDP reply was lost and
  the initial responder has received no authenticated traffic. Bind the proof to
  the exact current connection and retain established transport preference.
- Retain already-received packets when older queued ingress consumes a turn's
  admission allowance, preserving packet order and bounded work during reconnects.
- Require Rustls 0.23.46 for the latest TLS security fixes.

## [0.4.100] - 2026-10-14

### Fixed

- Process one isolated small encrypted packet inline per mobile dataplane turn,
  including packets whose encrypted contents retain the default bulk lane.
  Avoid crypto-worker wakeups while preserving lane priority, authentication,
  replay protection, ordered completion, and worker offload for batches or busy pools.
- Admit session records waiting for handshake keys before newer ingress and link
  completions, preventing startup packet reordering while retaining bounded retries.
  Share admission limits with fresh packets and retain handshake proofs across
  nested send cancellation.

## [0.4.99] - 2026-10-13

### Added

- Let embedding hosts supply socket protection and carrier DNS across native
  TCP, UDP, WebSocket, Tor, Nostr, STUN, WebRTC and local discovery. Apply the
  policy before network traffic and retain native behavior when no policy is set.
- Package transport adapters with explicit host socket hooks, including retained
  protection for NAT mapping renewal and cleanup and router discovery requests.

### Fixed

- Use the maintained Norway YAML parser and require patched Rustls 0.23.45.
  Omit unused transport demos and the discontinued async-std router backend.
- Preserve FIPS packet formats, routing semantics and peer compatibility.

## [0.4.98] - 2026-10-12

### Fixed

- Wait directly for discovery events after the existing rate limit expires,
  avoiding timer wakeups when no discovery work is available.
- Preserve discovery rate limits, wire formats, routing, and peer compatibility.

## [0.4.97] - 2026-10-11

### Fixed

- Reuse the shared cryptographic context while deriving handshake keys.
- Avoid allocating control-processing futures when an idle dataplane turn has
  no queued work, while retaining deferred forwarding and application traffic.
- Build endpoint failure snapshots only for relevant peers and pending retries,
  avoiding repeated public-key reconstruction for unrelated discovery records.
- Keep the wire protocol, routing semantics, and compatibility unchanged.

## [0.4.96] - 2026-10-10

### Fixed

- Prepare peer-excluding Bloom filters once per immutable fanout input view,
  avoiding repeated full-neighbor aggregation while preserving the exact wire
  bytes, successful-send accounting, retries, and cancellation behavior.
- Yield during buffered WebSocket receive bursts so priority consumers can run.
  Apply bounded, FIFO backpressure to reliable control frames without enlarging
  queues or changing nonblocking UDP and bulk-data admission.
- Reuse expired discovery cooldown slots under target churn without evicting
  active ingress/origin/target intervals or bypassing authenticated-peer budgets.
- Bound protected discovery reply reservations to each connected peer's share
  so unanswered traffic cannot reserve quiet peers' slots; retain admitted paths.
- Service endpoint snapshots between completed control handlers and return
  cached discovery answers without waiting on the same work queue.
- Retire rejected and closed handshake carriers within existing peer budgets,
  and release completed bootstrap bookkeeping after the first promotion.
- Count failed local handshake sends against the finite retry budget so an
  unreachable carrier cannot retry on every maintenance tick.
- Process one bounded idle iOS control packet inline, as on Android, and skip
  allocations for empty recovery queues without changing packet ordering.
- Keep the receive loop on the heap for its lifetime so nested local roster
  sends fit within the normal worker stack.
- Release the matching core and endpoint libraries as 0.4.96. Identity remains
  0.3.3; protocol messages, routing semantics, and wire layouts are unchanged.

## [0.4.95] - 2026-10-08

### Fixed

- Stop sending link measurement reports from scheduling more sender reports.
  Preserve bounded receiver feedback so older peers can calculate round-trip
  times and slow their reporting cadence. Keep all report packets in cumulative
  packet and loss accounting, and resume reports when ordinary traffic arrives.
- Process at most one small priority control packet inline per Android live
  turn when no cryptographic work is in flight, avoiding idle worker wakeups
  while retaining authentication, packet ordering, and replay protection.
- Retain useful tree declarations during brief contacts and retry initial link
  measurements until the first timing response arrives, including lost reports.
- Skip discovery expiry scans while every stored record is still unexpired,
  retaining existing expiry and admission behavior at the deadline.
- Avoid allocating unused input channels for control sends, clone retry settings
  only for eligible peers, and format session names only when a log is due. Keep
  encrypted output, receipt accounting, retry eligibility, and log timing unchanged.
- Reuse the warmed transport-group buffer during empty completion turns instead
  of allocating a replacement. Preserve immediate sends and packet ordering.
- Stop scalar UDP batches at the first send failure so packet, byte, and completion
  accounting describe the same successful prefix.
- Send already-collected Android UDP bursts with borrowed vectors and `sendmmsg`.
  Preserve the ordinary single-packet path and the existing bounded send timeout;
  do not add queues, delays, or change receive behavior.
- Keep an outbound WebRTC attempt visible while physical connection and data-channel
  setup are still running, so immediate node polling preserves its preparation.
  Continue reporting failed, closing, and stopped attempts correctly.
- Cancel unfinished WebRTC setup when its connection is explicitly closed. Reject
  late publication by the retired physical generation and retain capacity until
  cleanup completes, without blocking a fresh connection afterward.
- Release the reusable core and matching endpoint libraries as 0.4.95. Identity
  remains 0.3.3; protocol messages and wire layouts are unchanged.

## [0.4.93] - 2026-10-03

### Fixed

- Preserve an end-to-end session already recovered through a transit peer when
  a delayed direct connection authenticates the same restarted peer. Continue
  discarding stale or unestablished sessions and dampening repeated restarts.
- Release the reusable core and matching endpoint libraries as 0.4.93. Identity
  remains 0.3.3; protocol messages and wire layouts are unchanged.

## [0.4.92] - 2026-10-03

### Fixed

- Move established sessions from a degraded direct connection to an authenticated
  fallback discovered afterward. Preserve working transit paths and the bounded
  direct validation send after authenticated connection recovery.
- Release the reusable core and matching endpoint libraries as 0.4.92. Identity
  remains 0.3.3; protocol messages and wire layouts are unchanged.

## [0.4.91] - 2026-10-03

### Fixed

- Retry unanswered WebRTC offers after an authenticated remote session restart,
  keeping the original deadline and protecting healthy, answered, and inbound
  connections from replacement. Explicit close and shutdown cancel recovery.
- Release the reusable core and matching endpoint libraries as 0.4.91. Identity
  remains 0.3.3; protocol messages and wire layouts are unchanged.

## [0.4.90] - 2026-10-01

### Fixed

- Retain ownership of endpoint shutdown tasks across canceled or concurrent
  shutdown calls, preserving the existing timeout and graceful-drop behavior.
- Cooperatively yield during sustained ready receive traffic so shutdown and
  other runtime tasks can make progress without changing packet budgets.
- Ignore stale dataplane wake notifications until work is runnable, preserving
  the original completion wait deadline.
- Allow the final handshake transmission its full reply window before exhausting
  retry budgets, including link rekeys and established session handshakes.
- Protect admitted lookup return paths and deferred waiters from rejected request
  churn while retaining existing cache quotas, expiration and duplicate checks.
- Report persistent identity directory creation errors instead of generating an
  identity that cannot be saved.

### Changed

- Release the reusable core and endpoint libraries as 0.4.90. The identity
  library remains 0.3.3; protocol message bytes and wire layouts are unchanged.
- Correct test isolation and completion fences for multi-node rendezvous and
  Bloom cancellation checks. Keep zero-loss rekey fixtures on stable routes;
  routing-churn scenarios and existing test budgets remain unchanged.
- Wait for the selected late-Ack handshake outcome in session tests, and include
  per-flow state when responsive-roster payload checks time out. Preserve their
  existing deadlines and exact payload checks.

## [0.4.89] - 2026-10-01

### Fixed

- Bound WebSocket reads to 16 KiB, including after a large frame, by adopting
  the decoder's enforced read-buffer limit. Preserve message and frame limits,
  fragmentation handling and TLS behavior.
- Hash each lookup target once when checking peer Bloom filters, preserving
  each filter's parameters, candidate order and routing policy.

### Changed

- Release the reusable core and endpoint libraries as 0.4.89. The identity
  library remains 0.3.3; protocol message bytes and wire layouts are unchanged.

## [0.4.88] - 2026-09-30

### Fixed

- Update pending Bloom deadlines incrementally when reserving, completing or
  removing peer updates, avoiding repeated full scans on busy nodes. Preserve
  retry floors, per-peer debounce, cancellation state and update contents.
- Preserve a short contact's tree announcement opportunity when a smaller peer's
  first receiver report has no usable RTT sample or declaration yet. Keep the
  existing send limit and subsequent measured-peer repair.

### Changed

- Release the reusable core and endpoint libraries as 0.4.88. The identity
  library remains 0.3.3; protocol message bytes and wire layouts are unchanged.

## [0.4.87] - 2026-09-30

### Fixed

- Aggregate Bloom filter inputs once when checking which peers need updates,
  reducing repeated merging and identity hashing on busy nodes. Preserve each
  recipient's excluded contribution, shared bits, and pending update state.

### Changed

- Release the reusable core and endpoint libraries as 0.4.87. The identity
  library remains 0.3.3; protocol message bytes and wire layouts are unchanged.

## [0.4.86] - 2026-09-30

### Fixed

- Build peer-status route information in one session-table pass, reducing
  repeated work on busy nodes with many peers and sessions. Preserve existing
  route selection and connection freshness checks.

### Changed

- Release the reusable core and endpoint libraries as 0.4.86. The identity
  library remains 0.3.3; protocol message bytes and wire layouts are unchanged.

## [0.4.85] - 2026-09-30

### Fixed

- Honor the minimum frame capacity in route discovery on every incoming and
  outgoing link. WebSocket links advertise their bounded stream capacity, so
  larger signaling records can avoid narrow datagram routes.
- Allow route requests that could not be sent or deferred to retry when a peer
  connects. Preserve duplicate protection for attempted and queued requests.
- Expire forwarded-packet receipts by elapsed time instead of unrelated
  completions, retaining the bounded control-loop work budget.
- Ignore duplicate offers for the same WebRTC negotiation while its original
  admission is pending, including asynchronous local-name resolution.

### Changed

- Release the reusable core and endpoint libraries as 0.4.85. The identity
  library remains 0.3.3; protocol message bytes and wire layouts are unchanged.

## [0.4.84] - 2026-09-29

### Fixed

- Admit an existing authenticated peer's WebRTC upgrade through the maintenance
  handshake budget, while requiring the Noise identity to match the signaling
  identity. Preserve stranger-admission and pending-connection limits.
- Keep maintenance handshake refill capacity independent of long rekey
  intervals so healthy peers can recover under public handshake load.
- Preserve end-to-end session keys when a closed old carrier is removed during
  a fresh, authenticated same-process carrier handoff. Expired or unauthenticated
  attempts and explicit disconnects still clear stale session state.

### Changed

- Release the reusable core and endpoint libraries as 0.4.84. The identity
  library remains 0.3.3; protocol message bytes and wire layouts are unchanged.

## [0.4.83] - 2026-09-28

### Fixed

- Bound nested local-capability send futures so debug endpoint handshakes stay
  within the normal Tokio worker stack without changing packet behavior.

- Harden the LAN gateway with supervised DNS on default port 5365, bounded
  mapping admission, atomic firewall replacements, and conntrack netlink
  fallback. Preserve mappings when scans fail and honor DNS renewals during
  draining. Keep the OpenWrt gateway disabled until explicitly configured.
  Adapted from gateway fixes in jmcorgan/fips.
- Recover Ethernet data and discovery together when an interface appears,
  goes down, or is recreated; refresh MAC/MTU and release failed socket binds.
  Adapted from the dynamic-interface ideas in jmcorgan/fips.
- Keep ephemeral private keys in memory and preserve any saved identity key.
  Refuse persistent startup when the key path cannot be inspected, and prefer
  the published public identity in `fipsctl address`.
- Refresh runtime peer aliases in DNS, display names, and alias-based peer
  access rules, retaining hosts-file overrides and retrying failed ACL reads.
  Adapted from the identity and alias fixes in jmcorgan/fips.

- Cancel retired WebSocket, TCP and Tor connection attempts and stream writers;
  keep WebSocket reads progressing while writes are blocked.
- Preserve queued payloads and routing announcements across interrupted sends,
  parent changes and connection replacement.
- Retry discovery and refresh reachability after delayed requests, packet loss
  and changing neighbors, retaining bounded admission and forwarding work.
- Retain the published 0.4.82 recovery-handshake and sparse-session fixes.

### Changed

- Release the reusable core and endpoint libraries as 0.4.83. The identity
  library remains 0.3.3; existing protocol message bytes and wire layouts are
  unchanged.
- Add opt-in FIPS-authenticated WebSocket TLS.
- Keep the experimental paid-relay applications outside the stable release
  workspace; they depend on unreleased payment and TCP integration work.

## [0.4.82] - 2026-09-15

### Fixed

- Preserve an unanswered recovery handshake when the old UDP path still returns
  payload, allowing the new path to finish authenticating instead of discarding
  its response.
- Recover an unresponsive end-to-end session after a single unanswered request,
  even when the sender stops transmitting and link heartbeats remain healthy.
  Outstanding receiver-report feedback now survives the recent-send window;
  acknowledged idle sessions retain their keys. Packet-level regressions cover
  automatic recovery and the healthy idle case without restarting either node.
- Make the invalid-hostname test independent of DNS search domains by using an
  absolute reserved name, adapting the correction from jmcorgan/fips.

## [0.4.81] - 2026-09-10

### Fixed

- Rediscover missing coordinates when a live routed session needs rekey.
  Reuse bounded, deduplicated discovery while the established session continues
  carrying data; verify coordinate proofs before completing the new key epoch.
- Cover cached-route delivery after coordinate eviction, repeated due checks,
  both endpoint key cutovers, and payload delivery after recovery.

### Changed

- Retain batch-sized crypto buffer reservations: one item for singleton control
  traffic, 128 for full batches, with growth across admission batches.
- Isolate the staggered rekey fixture from periodic parent-cost optimization.
  Preserve its zero-loss and per-session epoch assertions; routing-change
  scenarios continue exercising best-effort mesh behavior separately.
- Release `nvpn-fips-core` and `nvpn-fips-endpoint` 0.4.81. Protocol wire formats
  and the FIPS application version are unchanged.

## [0.4.80] - 2026-09-10

### Changed

- Size prepared crypto buffers from the admitted packet batch. Singleton control
  traffic reserves one item, and full batches retain their 128-item reservation.
  Buffers can grow as dispatch continues across admission batches.
- Cover inbound and outbound allocation bounds with real crypto completion,
  plaintext and counter-order checks, including dispatch continuation.
- This source-only preparation was held from the registry after hosted rekey
  integration failed. Its public core source tag is preserved; the corrected
  library release is 0.4.81.

## [0.4.79] - 2026-09-10

### Changed

- Stop session measurement reports from continuously triggering more reports
  after application traffic settles. Preserve all wire counters, loss and RTT
  tracking, report modes, link heartbeats and path-MTU confirmations.
- In a controlled three-process relayless Chat–Drive–Hashtree comparison, reduce
  combined transit idle traffic by 33% before an outage and 24% after recovery.
  Both unoptimized runs retain signed-event delivery, verified blobs and
  transit-restart recovery; these short samples do not measure mobile energy.
- Release `nvpn-fips-core` and `nvpn-fips-endpoint` 0.4.79 together. The FIPS
  application version and protocol wire formats are unchanged.

## [0.4.78] - 2026-09-09

### Fixed

- Refresh retained service routes when a transit connection returns before routing
  converges, so pending application retries resume on the existing session.
- Skip advert publication when no relay targets are configured while preserving
  signed local adverts, external event ingestion, and later relay updates.

## [0.4.77] - 2026-09-09

### Fixed

- Reject signed peer ratings dated beyond the allowed clock skew before storing
  them, so a future-dated fact cannot prevent later corrections from taking effect.

### Changed

- Remove redundant registry waits after successful Cargo publication and simplify
  equivalent executor and terminal guards for current compiler lint checks.

## [0.4.76] - 2026-09-08

### Fixed

- Prevent sustained CPU usage when a UDP socket repeatedly reports a receive
  error. Yield between retries with a bounded delay, reset the delay after a
  received packet, and retain immediate task cancellation during shutdown.
  Wire formats, routing semantics, and configuration are unchanged.

## [0.4.75] - 2026-09-07

### Fixed

- Recover active routed sessions automatically when a recipient restarts with
  the same identity and can no longer decrypt the sender's retained keys.
  Reuse the existing authenticated recovery handshake and delivery-feedback
  window while retaining the current keys until the replacement is confirmed.
- Cover repeated recipient restarts with real service datagrams through a local
  WebSocket relay, without private rekey calls or recipient-initiated traffic.
  FIPS wire formats, routing semantics, and configuration are unchanged.

## [0.4.74] - 2026-09-06

### Fixed

- Preserve queued and in-flight FMP/FSP payloads through a key cutover while
  their authenticated session remains retained. Keep old and new receive
  counters separate, and stop accepting the old generation when its drain ends.
- Restart the bounded coordinate warmup when a reply moves to a new transit
  path, so its first packet can reach a router without a cached destination.
- Keep current, pending, and draining receive counters attached to their
  authenticated session, including delayed simultaneous startup handshakes
  whose session flag has not changed. Select FMP receive keys by the owned
  receiver index, retaining TypeScript compatibility after key rotation.
- Confirm replacement carriers with an encrypted frame before retiring a
  usable connection, and bound unconfirmed candidates with the existing
  handshake limits and timeout while preserving queued first-frame delivery
  and simultaneous recovery on a shared carrier.
- Keep endpoint control responsive after a maintenance timeout, and prepare
  UDP hostnames outside liveness work so slow DNS cannot repeatedly cancel
  handshake retries or stall otherwise usable carriers.
- Start queued first-contact discovery as soon as reachability arrives,
  retaining bounded lookup attempts, retry deadlines, and normal offline cleanup.
- Start the queued IPv6 stale-send budget when an initial session becomes
  usable, so route discovery cannot consume it before the first send.
- Honor early FMP key-rotation thresholds while preserving current and draining
  epochs, and retire unconfirmed responder exchanges at the handshake timeout.
- Refresh replaced WebSocket carriers even after a long-lived session, using
  the same carrier checks as other key-rotation decisions.
- Preserve matching session ownership when a queued inbound handshake is
  processed after a simultaneous outbound dial starts.
- Wait for the existing delivery-feedback window before recovering a newly
  active path, avoiding needless fallback and rekeying during healthy bursts.
- Keep proven fallback routes active while direct-path probes await delivery
  feedback, including during one-way application traffic.
- Allow healthy routed sessions to rotate keys while preserving the current
  epoch of a staged direct-path validation probe.
- Update direct reply paths only from authenticated direct traffic, preventing
  relayed or invalid packets from redirecting replies to the wrong carrier.
- Ignore expired replay counters after another authenticated packet advances
  the window, preventing a panic through the split check/decrypt/accept API.
- Keep replay-window bounds correct across the full counter range on 32-bit
  targets, including browser-hosted Linux guests.
- Allow authenticated WebSocket bootstrap connections to upgrade to direct
  paths even when Nostr discovery is disabled.

### Changed

- Replace per-packet replay bitmap shifts with bounded counter-indexed words,
  preserving the exact 8,192-counter window and all wire formats.
- Consolidate overlapping rate-limit tests and use injected timestamps instead
  of real sleeps while checking exact timing boundaries. Complete simultaneous
  dial tests when their sessions are ready instead of waiting for idle retries.
- Run Linux and macOS unit tests alongside platform builds and network tests
  as soon as build artifacts are ready, so failures do not hide other results.
- Repair NAT replay-window defaults and isolate discovery in topology and
  control-pressure test fixtures.
- Release `nvpn-fips-core` and `nvpn-fips-endpoint` 0.4.74 together.

## [0.4.73] - 2026-09-04

### Added

- Add `fipsctl address` to derive a node's mesh IPv6 address from an npub,
  hostname, or local nsec/npub file without requiring a running daemon.

### Fixed

- Drop looped-back lookup requests we originated before they can corrupt
  reverse-path state, and expose a counter for diagnosing these bloom-filter
  false-positive loops.
- Release every transport-address alias and link-seeded path-MTU record when
  a peer link is removed, so reconnections cannot inherit stale routing state.
- Keep configured peers retryable when an ACL reload rejects their outbound
  handshake response.
- Identify BLE connections by authenticated node identity across rotating link
  addresses, add fair bounded probe retries with exponential backoff, stop
  host radio scanning explicitly, and expose connection, identity-exchange,
  and duplicate-node failure counters.
- Release `nvpn-fips-core` and `nvpn-fips-endpoint` 0.4.73 together. FMP,
  FSP, discovery, routing, and physical transport wire formats are unchanged.

## [0.4.72] - 2026-08-31

### Fixed

- Keep recovery and routing regression fixtures synchronized with the
  validated configured-peer cache so the full release suite exercises the
  cached production path without masked failures.
- Release `nvpn-fips-core` and `nvpn-fips-endpoint` 0.4.72 together. Runtime
  behavior, retry timing, and all wire formats are unchanged from 0.4.71.

## [0.4.71] - 2026-08-31

### Fixed

- Reuse the validated configured-peer lookup during link recovery and direct
  path validation instead of repeatedly decoding npubs on fast liveness and
  control-packet paths, reducing mobile CPU without changing retry timing.
- Release `nvpn-fips-core` and `nvpn-fips-endpoint` 0.4.71 together. FMP,
  FSP, discovery, routing, and physical transport wire formats are unchanged.

## [0.4.70] - 2026-08-31

### Fixed

- Retry an active direct path every 1–2 seconds while authenticated fallback
  remains available, keeping repeated outage recovery inside its bounded
  deadline without increasing the per-tick peer budget.
- Release `nvpn-fips-core` and `nvpn-fips-endpoint` 0.4.70 together. FMP,
  FSP, discovery, routing, and physical transport wire formats are unchanged.

## [0.4.69] - 2026-08-31

### Fixed

- Keep repeated direct-path recovery active while an earlier FMP epoch is
  draining or rekey initiation is dampened, without starting another epoch
  rotation.
- Give sustained authenticated direct payload one receiver-report window to
  replace the stale outage baseline, preventing recovered routes from being
  marked degraded again while preserving one-way failure detection.
- Release `nvpn-fips-core` and `nvpn-fips-endpoint` 0.4.69 together. FMP,
  FSP, discovery, routing, and physical transport wire formats are unchanged.

## [0.4.68] - 2026-08-28

### Fixed

- Recover authenticated automatic and fallback routes promptly across repeated
  carrier loss, address changes, and live network rebinds, including while
  session rekey traffic is in flight.
- Preserve established FSP path activity, MMP accounting continuity, pending
  key epochs, and cross-connection recovery state during rebind and rekey.
- Release `nvpn-fips-core` and `nvpn-fips-endpoint` 0.4.68 together. FMP,
  FSP, discovery, routing, and physical transport wire formats are unchanged.

## [0.4.67] - 2026-08-28

### Fixed

- Preserve a staged direct-path payload validation when authenticated traffic
  already in flight on the previous fallback arrives during a live network
  rebind. Continuous traffic can now return promptly to the recovered direct
  route, while the fallback still resumes after the bounded validation window
  if direct payload does not authenticate.
- Release `nvpn-fips-core` and `nvpn-fips-endpoint` 0.4.67 together. FMP,
  FSP, discovery, routing, and physical transport wire formats are unchanged.

## [0.4.66] - 2026-08-28

### Fixed

- Re-arm an authenticated direct-path handshake after its ordinary resend
  budget is exhausted, so repeated outages and live source-address changes
  recover without waiting for the full handshake timeout.
- Release `nvpn-fips-core` and `nvpn-fips-endpoint` 0.4.66 together. FMP,
  FSP, discovery, routing, and physical transport wire formats are unchanged.

## [0.4.65] - 2026-08-25

### Changed

- Publish the Nostr VPN implementation as `nvpn-fips-identity` 0.3.3,
  `nvpn-fips-core` 0.4.65, and `nvpn-fips-endpoint` 0.4.65. Rust library and
  import names remain `fips_identity`, `fips_core`, and `fips_endpoint`, so
  consumers only need to select the renamed Cargo packages.
- Leave all prior `fips-*` releases intact and unyanked. The original FIPS
  project remains available at <https://github.com/jmcorgan/fips>.

### Fixed

- Allow an authenticated peer with a closed connection-oriented carrier to
  reconnect immediately after restart while retaining epoch-replay protection
  for live carriers and dampening repeated accepted epoch changes.
- Preserve healthy FMP and FSP sessions when replayable or malformed
  handshake traffic announces a conflicting epoch, and dampen repeated peer
  restart churn without changing same-epoch roaming recovery.
- Make rekey state transitions transactional, retain live and pending key
  epochs across failed side handshakes, and continue responding to
  peer-initiated FSP rekeys when local rekey initiation is disabled.
- Bound and correlate session setup, discovery, and induced routing work so
  forged source addresses, reflected request identifiers, stale signals, and
  attacker-minted destinations cannot consume unbounded state or redirect a
  locally requested response.
- Validate STUN, DNS, traversal, coordinate, path-MTU, and routing-signal
  provenance before those inputs affect routes or cached state; expire
  path-specific hints so roaming transports can recover their usable MTU.
- Harden identity-key and control-socket file handling, preserve last-known-good
  ACL and host data across reload failures, clear application-retained private
  and symmetric key copies, invalidate cached cipher handles, and prevent
  saturated macOS Ethernet receive queues from blocking shutdown.
- Reject the reserved ceiling packet counter across every replay-window API,
  cap Ethernet discovery buffering, and preserve IPv6 scope identifiers.
- Refresh compatible transitive dependencies past the `anyhow`,
  `event-listener`, and `rand` unsoundness advisories.
- FMP, FSP, discovery, routing, and physical transport wire formats are
  unchanged; newly added configuration fields retain compatible defaults.

## [0.4.64] - 2026-08-25

### Fixed

- Preserve addressless configured overlay peers when physical discovery is
  currently unavailable. A later authenticated inbound or fallback adjacency
  can still discover and route those destinations, including after a mobile
  tunnel restart.
- Release `fips-core` and `fips-endpoint` 0.4.64 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.63] - 2026-08-25

### Added

- Bound end-to-end session growth with `node.limits.max_sessions` (default
  `1024`, `0` restores the prior unlimited behavior) and reserve half the
  table from unauthenticated half-open handshakes.
- Limit concurrent Nostr traversal offers per sender with
  `node.discovery.nostr.max_concurrent_offers_per_npub` (default `4`).

### Changed

- Align the default `node.rekey.after_messages` policy with the original FIPS
  implementation at `65536`. This is a local initiation threshold, not a
  wire-format value; explicitly configured thresholds retain their previous
  behavior.

### Fixed

- Bound the UDP DNS cache and Nostr punch-target work, validate punch target
  addresses and sources, and make traversal freshness survive host suspend.
- Reject malformed frame-length declarations and unactionable or
  uncorroborated path-MTU routing signals before they affect session state.
- Detect asymmetric direct-path blackholes through peer-reported delivery
  progress, and keep a healthy bootstrap or fallback path available while a
  one-way direct path recovers.
- Require cumulative delivery progress before treating receiver reports as
  proof of a healthy direct path, so stale or repeated reports cannot mask a
  blackhole.
- FMP, FSP, discovery, routing, and physical transport wire formats remain
  unchanged.
- Release `fips-core` and `fips-endpoint` 0.4.63 together.

## [0.4.62] - 2026-08-20

### Fixed

- Close an inbound WebSocket carrier when its authenticated FMP peer becomes
  link-dead, allowing browser clients to observe the loss, reconnect, and
  authenticate a fresh route instead of remaining on an orphaned socket.
- Release `fips-core` and `fips-endpoint` 0.4.62 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.61] - 2026-08-20

### Fixed

- Evict an end-to-end session after persistent AEAD failures outlive its
  recovery-rekey budget, allowing a clean handshake to replace poisoned state
  instead of consuming public-router receive-loop capacity indefinitely.
- Release `fips-core` and `fips-endpoint` 0.4.61 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.60] - 2026-08-19

### Fixed

- Close connection-oriented carriers immediately when the authenticated peer
  ACL rejects a handshake, so rejected WebSocket clients cannot retain seed
  capacity while retrying.
- Release `fips-core` and `fips-endpoint` 0.4.60 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.59] - 2026-08-16

### Fixed

- Let an active authenticated bootstrap path initiate fresh direct UDP
  negotiation even after learned endpoint hints expire, keeping discovery
  addresses as optional probes rather than recovery prerequisites.
- Release `fips-core` and `fips-endpoint` 0.4.59 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.58] - 2026-08-16

### Fixed

- Negotiate a fresh direct UDP path over an active authenticated mesh fallback
  while probing learned concrete endpoint hints, so stale pre-roam NAT mappings
  cannot suppress hole punching until the fallback route also dies.
- Release `fips-core` and `fips-endpoint` 0.4.58 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.57] - 2026-08-16

### Fixed

- Rediscover a bounded mesh route when an application explicitly refreshes an
  established but silent peer, while racing direct recovery and preserving the
  current end-to-end session until a replacement route authenticates.
- Release `fips-core` and `fips-endpoint` 0.4.57 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.56] - 2026-08-07

### Fixed

- Make packaged Linux health checks use the current required WSS seed URL
  interface and include the probe, wrapper, configuration example, and systemd
  units in generic install tarballs.
- Release `fips-core` and `fips-endpoint` 0.4.56 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.55] - 2026-08-06

### Fixed

- Report the addresses of operational inbound UDP listeners independently of
  endpoint discovery and advertisement, so applications can verify socket
  ownership directly.
- Release `fips-core` and `fips-endpoint` 0.4.55 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.54] - 2026-08-05

### Fixed

- Retire stale FMP rekey-drain epochs when their network carrier is replaced
  or declared dead, so rapid network changes and configured WebSocket
  reconnects can authenticate immediately instead of waiting on an obsolete
  drain window.
- Release `fips-core` and `fips-endpoint` 0.4.54 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.53] - 2026-08-02

### Fixed

- Bound each ready Nostr discovery turn so authenticated payload, endpoint
  control queries, and graceful shutdown retain progress under sustained
  discovery pressure.
- Release `fips-core` and `fips-endpoint` 0.4.53 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.52] - 2026-08-01

### Fixed

- Keep established sessions quiet after successful fallback-route recovery by
  suppressing recurring discovery while their indirect FSP owner is healthy
  and sendable, without delaying direct-path retries or recovery after that
  fallback becomes unusable.
- Release `fips-core` and `fips-endpoint` 0.4.52 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.51] - 2026-08-01

### Fixed

- Allow explicit IPv4 and IPv6 UDP carriers to share one numeric listen port
  while preserving family-specific socket behavior across network rebinds.
- Preserve legacy dual-stack behavior for existing single IPv6 wildcard UDP
  carriers instead of forcing them to IPv6-only mode.
- Release `fips-core` and `fips-endpoint` 0.4.51 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.50] - 2026-07-31

### Fixed

- Reconnect configured WebSocket seeds promptly after an explicit network
  rebind instead of waiting for ordinary reconnect backoff.
- Reject an in-flight WebSocket handshake from the previous underlay before it
  can repopulate the cleared connection pool.
- Preserve established routed npub sessions and restore private payload
  delivery across the replacement WebSocket carrier.
- Release `fips-core` and `fips-endpoint` 0.4.50 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.49] - 2026-07-31

### Fixed

- Reauthenticate UDP peers after a physical-interface change at the existing
  safe handshake interval, restoring authenticated traffic within the roaming
  deadline without weakening replay or source-thrash protection.
- Replace stale WebSocket carriers immediately after a rebind while preserving
  the established end-to-end session.
- Correlate established-session lookup responses with locally originated
  requests before changing cached routes, preventing stale replayed responses
  from repinning traffic.
- Restore routed sessions through recovered transit carriers and retry affected
  peers immediately after a network change.
- Release `fips-core` and `fips-endpoint` 0.4.49 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.48] - 2026-07-31

### Fixed

- Invalidate stale FSP route and liveness evidence for every carrier rebuilt
  after a network change, preventing old fallback affinity from delaying
  payload recovery.
- Preserve end-to-end sessions and rekey drain state while direct and transit
  adjacencies authenticate on the replacement socket.
- Release `fips-core` and `fips-endpoint` 0.4.48 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.47] - 2026-07-30

### Fixed

- Preserve the last authenticated mesh fallback while a recovered direct
  carrier performs bounded payload validation, so a later direct failure can
  immediately repin the established FSP session.
- Keep that fallback ownership across repeated direct-to-mesh-to-direct
  transitions without restarting the endpoint or changing the session.
- Release `fips-core` and `fips-endpoint` 0.4.47 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.46] - 2026-07-30

### Fixed

- Stage a bounded direct FSP payload validation as soon as authenticated direct
  FMP control recovers, instead of retaining fallback payload affinity for the
  full direct-path degradation hold.
- Preserve the proven fallback route and its authenticated activity while that
  validation is staged, so traffic can immediately return to fallback if the
  recovered direct carrier does not authenticate payload.
- Release `fips-core` and `fips-endpoint` 0.4.46 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.45] - 2026-07-27

### Fixed

- Make the simultaneous FSP role-change route regression deterministic by
  staging the losing setup first and waiting for the actual responder state
  while driving production-equivalent retransmit work.
- Release `fips-core` and `fips-endpoint` 0.4.45 together. Runtime code and
  FMP, FSP, discovery, routing, and physical transport wire formats are
  unchanged.

## [0.4.44] - 2026-07-27

### Fixed

- Keep the first healthy same-carrier FMP connection as the canonical owner
  when duplicate same-direction dials complete concurrently, preventing the
  two peers from retaining mismatched Noise sessions.
- Renew direct-path degradation while authenticated replies continue through
  the selected fallback, preventing direct control refresh from periodically
  displacing a proven reply route under active traffic.
- Release `fips-core` and `fips-endpoint` 0.4.44 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.43] - 2026-07-27

### Fixed

- Defer local, scheduled, recovery, and peer-initiated FSP rekeys until the
  previous key epoch finishes draining, preventing a pending epoch from
  reusing the one-bit K value still owned by the previous epoch.
- Resume due rekeys immediately after drain retirement and accept retransmitted
  peer rekey messages then.
- Release `fips-core` and `fips-endpoint` 0.4.43 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.42] - 2026-07-27

### Fixed

- Assemble Linux, macOS, Windows, and OpenWrt packages in one draft before
  publishing, so immutable GitHub releases cannot lock out slower platform
  assets.
- Release `fips-core` and `fips-endpoint` 0.4.42 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.41] - 2026-07-27

### Fixed

- Preserve the selected Linux or Android interface name in UDP bind failures,
  so callers can diagnose a disappeared underlay while the live carrier and
  session state roll back intact.
- Release `fips-core` and `fips-endpoint` 0.4.41 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.40] - 2026-07-26

### Fixed

- Rebind configured UDP carriers onto the current interface after a network
  handoff without replacing the endpoint, authenticated peers, or FSP
  sessions.
- Retry in-flight direct handshakes immediately after a positive network
  change, reset an exhausted bounded retry budget, and let a newly
  authenticated tuple replace the preserved stale tuple.
- Preserve queued payload and carry it over an available mesh route while
  direct recovery continues, then release fallback affinity as soon as
  authenticated direct control and payload return.
- Release `fips-core` and `fips-endpoint` 0.4.40 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.39] - 2026-07-23

### Fixed

- Evict authenticated clients as soon as their connection-oriented physical
  transport reports closure, instead of retaining dead WebSocket leaves in
  routing fanout for the generic 30-second silence timeout.
- Cover prompt WebSocket roster cleanup, TCP-reset recovery, persistent
  inter-seed replacement, and repeated fresh bidirectional route-by-npub
  delivery under client churn.
- Release `fips-core` and `fips-endpoint` 0.4.39 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.38] - 2026-07-23

### Fixed

- Prioritize explicitly configured transit adjacencies inside the bounded
  reply-learned lookup fanout, so busy public listeners cannot
  nondeterministically exclude the only inter-seed route.
- Cover the production topology with two persistent WebSocket seeds, more
  than sixteen concurrent listener clients, and repeated fresh bidirectional
  route-by-npub delivery.
- Release `fips-core` and `fips-endpoint` 0.4.38 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.37] - 2026-07-23

### Fixed

- Make every UDP listener an exclusive operating-system bind so two FIPS
  identities cannot silently share one port and receive each other's
  handshakes nondeterministically.
- Apply the same exclusive-listener rule on Unix and Windows and cover it with
  a real socket-bind regression test.
- Release `fips-core` and `fips-endpoint` 0.4.37 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.36] - 2026-07-23

### Fixed

- Route application-selected destination npubs through operator-configured
  transit even when the destination has no advert or direct physical
  connection.
- Treat authenticated clients of public UDP seeds as operator routing
  adjacencies, allowing routed lookup requests to traverse public seed chains
  without enabling ambient Open-discovery peers as transit.
- Release `fips-core` and `fips-endpoint` 0.4.36 together. FMP, FSP,
  discovery, routing, and physical transport wire formats are unchanged.

## [0.4.35] - 2026-07-22

### Fixed

- Retire obsolete recovery rekeys and stale direct-probe retries as soon as
  authenticated direct payload returns, preventing a later roam from flipping
  epochs underneath otherwise valid recovery traffic.
- Release fallback affinity again when authenticated direct control traffic
  returns, so continuous routed payload cannot strand direct FSP validation.
- Retry active direct-path restoration every two to four seconds while
  retaining the existing overlap and draining guards. FMP, FSP, discovery,
  routing semantics, and physical transport wire formats are unchanged.
- Release `fips-core` and `fips-endpoint` 0.4.35 together.

## [0.4.34] - 2026-07-21

### Fixed

- Replace an orphaned responder-side FMP rekey when the initiator exhausts a
  lost Msg2 exchange and retries with a fresh sender index, preventing repeated
  network roaming from leaving direct-path recovery permanently pending.
- Release `fips-core` and `fips-endpoint` 0.4.34 together. FMP, FSP,
  discovery, routing semantics, and physical transport wire formats are
  unchanged.

## [0.4.33] - 2026-07-21

### Fixed

- Keep direct-path retries pending through authenticated FMP control recovery
  until direct FSP payload validates the restored carrier, while releasing
  stale fallback affinity so that validation traffic can probe it.
- Converge same-tuple rekeys after route restoration, stale-link cutovers,
  drain overlap, and simultaneous full-carrier refreshes without splitting
  sender indexes or K-bit epochs.
- Attribute session loss only after establishing a fresh baseline for each
  outbound carrier, preventing delayed outage reports from degrading a newly
  restored direct route.
- Preserve shared UDP sockets for destination-specific route failures and
  rebuild them only when their local source address is no longer available.
- Release `fips-core` and `fips-endpoint` 0.4.33 together. FMP, FSP,
  discovery, routing semantics, and physical transport wire formats are
  unchanged.

## [0.4.32] - 2026-07-21

### Fixed

- Preserve the current authenticated destination coordinate when a direct
  physical edge dies, so an existing tree neighbor can carry FSP payload
  while the direct path retries.
- Remove stale direct edges from tree and bloom routing state without tearing
  down their authenticated peer or end-to-end session.
- Resend the responder-owned FMP rekey message across K-bit cutover when a
  duplicate initiator message arrives, preventing asymmetric rekey stalls.
- Release `fips-core` and `fips-endpoint` 0.4.32 together. FMP, FSP,
  discovery, routing semantics, and physical transport wire formats are
  unchanged.

## [0.4.31] - 2026-07-21

### Fixed

- Keep direct-path retries pending until authenticated FSP payload validates
  the recovered path; FMP control heartbeats no longer cancel them early.
- Converge same-path roaming refreshes through the symmetric FMP rekey state
  machine, including stale carriers and simultaneous initiators.
- Prefer an authenticated direct carrier for a new local FSP session before
  inheriting stale routed affinity, while preserving normal cost-based routing
  after payload selects a branch.
- Release `fips-core` and `fips-endpoint` 0.4.31 together. FMP, FSP,
  discovery, routing semantics, and physical transport wire formats are
  unchanged.

## [0.4.30] - 2026-07-20

### Fixed

- Recover a direct route after a learned fallback is explicitly lost without
  letting stale fallback affinity override a newly promoted direct peer.
- Clear fallback affinity when direct promotion succeeds, while preserving the
  authenticated outbound path until that promotion is complete.
- Release `fips-core` and `fips-endpoint` 0.4.30 together. Wire formats are
  unchanged.

## [0.4.29] - 2026-07-20

### Fixed

- Preserve and repin the authenticated outbound route across lost final FSP
  messages, simultaneous initiator/responder role changes, and downstream path
  failures so multi-hop replies return on the established affinity.
- Match routed errors to the path that actually carried the session, fail over
  only explicitly broken paths, and complete queued endpoint sends after
  dataplane backlog clears.
- Accept verified multi-hop recovery feedback without reviving stale fallback
  guesses or churning a healthy route.
- Release `fips-core` and `fips-endpoint` 0.4.29 together. FMP, FSP,
  discovery, and physical transport wire formats are unchanged.

## [0.4.28] - 2026-07-20

### Added

- Add a scoped, versioned recent-peer cache shared by native FIPS embedders.
  It records authenticated identities and reusable UDP paths, expires and
  bounds observations, and can only augment peer configurations the app has
  already authorized.
- Add a caller-scoped native file adapter with strict identity/scope checks,
  same-directory replacement, and owner-only permissions on Unix.
- Release `fips-core` and `fips-endpoint` 0.4.28 together. Wire protocols and
  live discovery formats are unchanged.

## [0.4.27] - 2026-07-20

### Fixed

- Preserve an FSP session that has already recovered to a restarted peer's
  current epoch when delayed FMP promotion completes, avoiding a second
  teardown that can strand production first-ping name resolution.
- Keep queued control sends progressing through dataplane backlog and restrict
  learned-origin NAT fallback to explicit bootstrap transit peers.
- Release `fips-core` and `fips-endpoint` 0.4.27 together. FMP, FSP,
  discovery, and physical transport wire formats are unchanged.

## [0.4.26] - 2026-07-20

### Fixed

- Keep native WebSocket listeners passive for ambient peer adverts. Explicitly
  configured peers still auto-connect and retry normally; listener nodes admit
  authenticated inbound WebSocket sessions without dialing every advertised
  relay peer or sustaining idle handshake churn.
- Release `fips-core` and `fips-endpoint` 0.4.26 together. FMP, FSP,
  discovery, and physical transport wire formats are unchanged.

## [0.4.25] - 2026-07-20

### Fixed

- Count unanswered outbound handshakes to bounded ambient peers as traversal
  failures, so successfully sent probes cannot bypass the normal extended
  cooldown indefinitely. Configured peers retain unlimited auto-reconnect.
- Release `fips-core` and `fips-endpoint` 0.4.25 together. FMP, FSP,
  discovery, and physical transport wire formats are unchanged.

## [0.4.24] - 2026-07-20

### Fixed

- Count repeated unusable ambient advert endpoints as traversal failures and
  hold their bounded retry state behind the normal peer cooldown. The same
  cached advert can no longer restart a background retry burst immediately
  after exhausting its finite attempts.
- Release `fips-core` and `fips-endpoint` 0.4.24 together. FMP, FSP,
  discovery, and physical transport wire formats are unchanged.

## [0.4.23] - 2026-07-20

### Fixed

- Keep authenticated ambient WebSocket peers out of the open-discovery retry
  queue. Their existing physical adjacency remains usable, and ordinary link
  negotiation can still establish and preempt it with a better path, without
  turning every WSS client into permanent background upgrade work.
- Release `fips-core` and `fips-endpoint` 0.4.23 together. FMP, FSP,
  discovery, and physical transport wire formats are unchanged.

## [0.4.22] - 2026-07-20

### Fixed

- Keep peers learned from ambient open-discovery adverts on bounded retries and
  traversal cooldowns. Explicitly configured peers still reconnect
  indefinitely, while stale or unreachable ambient adverts no longer create
  permanent background retry and WebRTC-upgrade work.
- Release `fips-core` and `fips-endpoint` 0.4.22 together so embedded users
  receive the corrected discovery lifecycle without dependency skew. FMP,
  FSP, discovery, and physical transport wire formats are unchanged.

## [0.4.21] - 2026-07-20

### Fixed

- Stabilize routed FSP session establishment across multiple authenticated
  WebSocket seeds by retaining the proven reply-learned branch through peer
  refreshes, liveness jitter, duplicate acknowledgements, and the final Noise
  handshake message. Explicit send and liveness failures still release the
  branch for ordinary route recovery.
- Ignore stale routed-session errors from an off-path seed while an
  authenticated handshake branch is pinned, preventing an unrelated transit
  path from tearing down a valid end-to-end FSP session.
- Release `fips-core` and `fips-endpoint` 0.4.21 together so native, embedded,
  and browser-routed deployments use the same recovery behavior. FMP, FSP,
  discovery, and physical transport wire formats are unchanged.

## [0.4.20] - 2026-07-20

### Fixed

- Admit an operator-configured WebSocket seed or listener adjacency under
  configured-only discovery policy. The identity ACL and deny list still run
  after this transport-level admission, while native and browser consumers can
  now share the authenticated first adjacency required by FSP-based WebRTC
  signaling in the upstream-compatible protocol.
- Release `fips-core` and `fips-endpoint` 0.4.20 together so embedded consumers
  receive the configured WebSocket bootstrap fix without version skew.

## [0.4.19] - 2026-07-20

### Changed

- Align with upstream FIPS 0.4.1 by raising the default inbound Bloom-filter
  antipoison cap from `0.10` to `0.20`, reusing one shared secp256k1 identity
  context, and removing the redundant `parent_switched` control metric in
  favor of `parent_switches`.
- Release `fips-identity` 0.3.2, `fips-core` 0.4.19, and `fips-endpoint`
  0.4.19 together so consumers select the complete compatibility update.

### Fixed

- Keep the tighter cached path MTU when a later `LookupResponse` advertises a
  looser value, both for the TUN clamp and the coordinate cache.
- Negotiate the newer direct-on-transport FSP carrier in previously reserved
  `SessionSetup` and `SessionAck` flag bits. Peers that do not advertise the
  capability, including upstream FIPS 0.4.1, automatically use its compatible
  FSP-inside-FMP carrier; modern peers retain the direct fast path.

## [0.4.18] - 2026-07-19

### Fixed

- Complete authenticated `.fips` DNS route discovery under Open discovery by
  allowing an explicitly resolved target lookup over an established physical
  adjacency even when that adjacency is excluded from ambient fallback
  transit. Ambient learned identities remain subject to the normal policy.

## [0.4.17] - 2026-07-19

### Fixed

- Let identities explicitly resolved through authenticated `.fips` DNS use an
  already-admitted physical adjacency for reply-learned route discovery. The
  authorization is bounded by the identity cache; ambient learned identities
  remain excluded by configured-only discovery policy.

## [0.4.16] - 2026-07-19

### Changed

- Allow ICMPv6 echo request and reply through the integrated `.fips` host
  firewall inside the authenticated `fd00::/8` overlay. Other non-TCP host
  traffic remains blocked, and FIPS wire formats are unchanged.

## [0.4.15] - 2026-07-19

### Added

- Let embedded endpoints register a DNS-resolved peer identity in the bounded
  identity cache and enqueue host IPv6 packets directly from a blocking TUN
  reader. These APIs reuse the ordinary authenticated discovery, routing, and
  FSP session pipeline; they do not configure or admit the resolved peer.

### Fixed

- Enable applications to attach `.fips` host networking to their existing
  embedded endpoint instead of starting a second node with duplicate identity
  and disconnected physical transports. FMP, FSP, discovery, and physical
  transport wire formats are unchanged.

## [0.4.14] - 2026-07-19

### Fixed

- Fully stop the LAN mDNS daemon and close its multicast sockets between the
  aligned five-second discovery windows, then recreate the responder and
  browser for the next scan. This preserves once-per-minute local peer
  discovery while avoiding a persistent Android packet-tunnel wakeup loop.
- Add a lifecycle regression proving no mDNS daemon remains active between
  scan windows. FMP, FSP, discovery records, and physical transport wire
  formats are unchanged.

## [0.4.13] - 2026-07-19

### Fixed

- Retain the authenticated ingress hop for a successfully routed initial FSP
  SessionSetup so its SessionAck can return across WSS seed and physical-router
  transit after the one-shot discovery response has completed. The learned
  observation is bounded to a well-formed msg1 whose source coordinate matches
  the datagram source; established traffic still learns routes only after
  end-to-end authentication.
- Extend the native WebSocket topology regression through a complete
  end-to-end FSP session, covering WSS seed to router to physical edge in both
  directions. FMP, FSP, discovery, and physical transport wire formats are
  unchanged.

## [0.4.12] - 2026-07-19

### Fixed

- Preserve configured WebSocket seeds as eligible first-contact transit after
  authentication, forward routed discovery through listeners, and retain
  verified foreign-root reply paths so WSS-to-router-to-physical-peer session
  establishment converges without a relay packet carrier or static peer key.
- Gate WebRTC upgrades on an authenticated FIPS route and reject traversal
  work before allocating background tasks, keeping public Nostr announcements
  bounded to peer/service discovery instead of spawning route-less signaling.
- Throttle Linux UDP namespace error sampling while preserving the last valid
  counter snapshot, removing unnecessary procfs work from the idle dataplane.
- Bump `fips-endpoint` to 0.4.12 so embedded consumers select the complete
  routed WebSocket and idle-work fixes together. FMP, FSP, discovery, and
  physical transport wire formats are unchanged.

## [0.4.11] - 2026-07-18

### Fixed

- Accept bounded `DFP1` direct-FSP fragments on the WebSocket physical
  transport, matching the existing direct-transport record boundary used by
  large in-FIPS WebRTC negotiation messages.
- Remove a stale redundant handshake-test assertion that referenced a deleted
  test helper.
- Bump `fips-endpoint` to 0.4.11 so embedded consumers select the corrected
  WebSocket transport.

## [0.4.10] - 2026-07-18

### Changed

- Add a bounded native WebSocket physical transport. Clients dial one or more
  explicit `wss://` seeds; native listeners bind plain WS for deployment
  behind a TLS reverse proxy. Binary messages carry bounded FIPS records and
  the ordinary Noise handshake authenticates every peer.
- Remove the ephemeral kind-21060 Nostr relay packet transport and its
  application adapters. Nostr relay and `nostr-pubsub` providers remain
  available for signed peer and service announcements; they no longer carry
  FIPS wire datagrams.
- Allow addressless configured peers when a WebSocket seed or Ethernet
  discovery provides a first adjacency and routed resolution path.
- Bump `fips-endpoint` to 0.4.10 so embedded consumers select the WebSocket
  transport and relay-carrier removal together.

## [0.4.9] - 2026-07-18

### Fixed

- Preserve queued endpoint datagrams while an in-progress FSP handshake owns
  the destination, so discovery exhaustion cannot discard traffic before a
  simultaneous initiator/responder handshake establishes. The existing FSP
  handshake timeout remains the authoritative cleanup path.
- Bump `fips-endpoint` to 0.4.9 so embedded consumers select the corrected
  `fips-core` release. FMP, FSP, discovery, datagram DFP1, and
  link-negotiation wire formats and timeout values are unchanged.

## [0.4.8] - 2026-07-18

### Fixed

- Poll the application-owned Nostr relay carrier every 10 milliseconds while
  it is draining datagrams and every 250 milliseconds while it is empty,
  eliminating its idle busy loop without slowing an active relay queue.
- Bump `fips-endpoint` to 0.4.8 so embedded consumers select the corrected
  `fips-core` release. FMP, FSP, discovery, datagram DFP1, and
  link-negotiation wire formats are unchanged.

## [0.4.7] - 2026-07-18

### Fixed

- Pace repeated background direct-path upgrades at a deterministic jittered
  10–20 second cadence while a healthy routed fallback remains active. Actual
  link-dead recovery stays on its fast retry path, while unreachable static
  candidates no longer trigger a continuous handshake/discovery loop.
- Bump `fips-endpoint` to 0.4.7 so embedded consumers select the corrected
  `fips-core` release. FMP, FSP, discovery, datagram DFP1, and link-negotiation
  wire formats are unchanged.

## [0.4.6] - 2026-07-17

### Fixed

- Heap-isolate infrequent FMP and FSP handshake futures from the dataplane
  receive loop and move authenticated local-capability bootstrap onto the next
  event-driven readiness turn, restoring safe headroom on Tokio's default
  worker stack in debug builds. FMP, FSP, discovery, datagram DFP1, and
  link-negotiation wire formats are unchanged.
- Make the synthetic topology harness drain nested dataplane-control turns like
  the live receive loop, so an established multi-hop endpoint flow cannot be
  stranded behind unserviced deferred work during release tests.
- Replay registered local capabilities immediately when their authenticated
  FSP link becomes ready, and immediately forward an anchor's retained service
  directory to later consumers. Periodic maintenance remains lease repair,
  not a prerequisite for discovery readiness.
- When a learned transit route is non-progressing or points back to the
  incoming hop, try a cached, strictly coordinate-progressing tree route that
  excludes that hop. If no safe fallback exists, preserve loop suppression
  and drop the packet instead of continuing a cycle; locally originated
  learned routes remain unaffected.
- Route FSP handshake control (msg1/msg2/msg3, including retransmits) through
  a healthy direct destination or strict coordinate progress whenever carried
  or current cached coordinates are usable. Established application traffic
  keeps adaptive learned routing, and no FSP wire format changes.
- Accept plaintext coordinate warmups only when their claimed node and root
  match the active tree, at both transit and local session handlers, so stale
  msg1/msg2 or CP coordinates cannot replace a usable loop-free route.
- Install FMP receiver-index and dataplane-route ownership before advertising
  Msg2. Losing inbound candidates advertise nothing, transient initial Msg2
  failures retain one retryable owned session, and failed initiator or
  responder rekeys roll back staged indices and pending crypto epochs while
  preserving the current authenticated session.
- Keep ordinary kernel-assigned UDP endpoints uniquely owned for their live
  socket lifetime. Explicitly requested nonzero ordinary ports retain their
  restart-friendly reuse behavior.
- Give the synthetic 100-node carrier deterministic unique endpoint identities
  and reject duplicate Sim endpoint registration instead of silently replacing
  its previous owner.
- Bump `fips-endpoint` to 0.4.6 so embedded consumers select the corrected
  `fips-core` release.

## [0.4.5] - 2026-07-16

### Fixed

- Frame direct FSP records over TCP and Tor as one bounded byte-stream record,
  using the FSP header and authenticated payload length instead of the FMP
  header or datagram DFP fragmentation. Configured path MTU remains a routing
  budget and no longer truncates valid stream records.
- Bound partially received and partially written stream records without
  disconnecting healthy established links merely because they are idle, and
  synchronously discard a writer after cancellation or partial-write failure.
- Converge simultaneous opposite-direction TCP or Tor connections on the same
  deterministic authenticated session even though their listener and
  ephemeral socket tuples differ, while preserving tuple-sensitive UDP paths.
- Correlate queued endpoint batches with their own transport receipts and
  require every packet in the batch to complete, so unrelated background
  output cannot falsely acknowledge a first-contact send. The correlation is
  internal; EndpointData remains best-effort datagram traffic.
- Recompute split-horizon bloom outputs when an accepted tree declaration
  changes peer membership, so a filter received before the peer became a tree
  child is propagated without adding traffic to ordinary ancestry updates.
- Correct the target-specific macOS package workflow introduced after 0.4.4,
  skip AUR deployment explicitly when its optional credentials are absent,
  and make the Linux dataplane safety gate fail when a selected test was
  renamed or removed instead of accepting a zero-test run.
- Bump `fips-endpoint` to 0.4.5 so embedded consumers select the corrected
  `fips-core` release. FMP, FSP, discovery, datagram DFP1, and
  link-negotiation wire formats are unchanged.

## [0.4.4] - 2026-07-16

### Fixed

- Canonicalize WebRTC transport addresses to the even compressed form of their
  Nostr x-only identity before Node and transport state, so legacy `02`/`03`
  hints correlate with the same authenticated peer and use one glare order.
- Preserve a shared WebRTC data channel when simultaneous Noise handshakes
  converge on one logical winner, and keep the winning address dispatch live.
- Stop a healthy Nostr-relay bootstrap path from redialing itself or inventing
  an unadvertised UDP traversal attempt while it upgrades to an advertised
  direct path.
- Keep the functional health probe retrying its direct WebRTC upgrade after
  Nostr-relay bootstrap, so an early offer cannot consume the whole probe
  window before the relay carrier is authenticated.
- Restore the health probe's authenticated ICMPv6 echo over FSP instead of
  requiring the standalone daemon to reflect application-owned endpoint data.
  The echo starts as soon as the WebRTC path is authenticated and supplies its
  own post-handshake liveness evidence.
- Bump `fips-endpoint` to 0.4.4 so embedded consumers select the corrected
  `fips-core` release. FMP, FSP, discovery, and link-negotiation wire formats
  are unchanged.

## [0.4.3] - 2026-07-16

### Fixed

- Keep authenticated Nostr-relay links classified as fallback paths, so fresh
  application traffic cannot suppress automatic UDP, TCP, or WebRTC upgrades.
  Link negotiation continues over the ordinary authenticated FSP port 257;
  no FMP, FSP, discovery, or relay-carrier wire format changed.
- Stage the functional health probe through an authenticated Nostr-relay FSP
  echo before starting WebRTC, so relay and session startup time cannot consume
  the WebRTC negotiation window on a freshly started or busy daemon.
- Accept `FIPS_HEALTH_SECRET` for a stable functional-probe identity, allowing
  operators to configure the probe as a trusted peer so a full public-peer
  admission budget cannot reject the health check before WebRTC negotiation.
- Bump `fips-endpoint` to 0.4.3 so app-facing consumers select the corrected
  `fips-core` release.

## [0.4.2] - 2026-07-16

### Changed

- Moved the existing bounded kind-21060 Nostr relay carrier into `fips-core`
  as `NostrRelayAdapter`, so every embedded endpoint can reuse one adapter
  implementation with application-selected relays and explicit lifecycle
  ownership. The root `fips` facade and `fips-endpoint` re-export it.
- Bumped `fips-endpoint` to 0.4.2 so app-facing consumers select
  `fips-core` 0.4.2. FMP, FSP, discovery, and relay-carrier wire formats are
  unchanged.

## [0.4.1] - 2026-07-16

### Fixed

- Kept usable browser WebRTC ICE routes when another obfuscated mDNS
  candidate is unavailable instead of rejecting the whole SDP offer.
- Kept bounded mDNS resolution alive through the standard third query so
  freshly registered browser candidates can resolve during reconnects.
- Bumped `fips-endpoint` to 0.4.1 so app-facing consumers select
  `fips-core` 0.4.1.

## [0.4.0] - 2026-07-15

### Changed

- Added external peerfinding mode and a signed local-advert endpoint API so
  adapters such as `nostr-pubsub-fips` can own configured relay and
  decentralized kind 37195 distribution without a built-in FIPS advert relay
  client.
- Added an application-driven Nostr relay fallback transport using ephemeral
  kind 21060 events containing base64url-encoded, already-encrypted FIPS
  datagrams. Relay URLs remain owned by the embedding application, allowing
  it to prefer relays that delivered a peer's advert without creating a
  second relay configuration inside FIPS.
- Made the standalone `fips` daemon enable that relay fallback automatically
  whenever Nostr peerfinding is enabled; an explicit `transports.nostr_relay`
  section still overrides its transport defaults.
- Moved UDP traversal and link negotiation into authenticated FIPS sessions.
  WebRTC uses the existing `DataPacket` message on the generic link-negotiation
  service port; no FSP message type was added. Removed DM relay sets, NIP-59
  gift-wrap signaling, NIP-65 inbox lookup, and relay metadata from public
  endpoint adverts.
- Made unsolicited WebRTC acceptance opt-in: it follows public WebRTC
  advertisement unless `accept_connections` explicitly overrides it. Replies
  to locally initiated negotiations remain correlated by negotiation ID.
- Bounded WebRTC ICE socket fanout to six selected local addresses and three
  STUN servers per peer connection, validated aggregate capacity within one
  configuration, and changed the default WebRTC connection limit from 32 to 6.
  Remote browser SDP retains a separate bounded admission budget because its
  candidates do not allocate corresponding local sockets.
- Made the relay fallback deliberately low priority so an established FIPS
  session can negotiate and move to UDP, WebRTC, or TCP when a better path is
  available.
- Replaced filesystem and private-Ethernet same-host discovery with one fixed,
  exclusively bound loopback UDP rendezvous. Its plaintext exchange is only
  `version + nonce` / `version + nonce + public-key hint`; ordinary Noise IK
  proves identity, the normal ACL authorizes the link, and bounded capability
  adverts travel only over encrypted FSP. The sticky rendezvous anchor never
  suppresses or delegates application-owned outbound transports and is
  replaced after its socket closes. Authenticated capability announcements
  refresh short in-memory leases; unchanged revisions keep a live provider
  present, while stale revisions cannot extend a dead provider's lease. The
  public local-discovery configuration is non-exhaustive, so this release
  intentionally advances the minor version rather than presenting the change
  as `0.3.100`.
- Bounded optional-transport send work so unavailable companion transports do
  not stall the endpoint send stack.
- Corrected external peerfinding so application-owned EventBus discovery does
  not report built-in advert-relay status.
- Bumped `fips-endpoint` to 0.4.0 because its public facade reexports the
  source-incompatible `fips-core` 0.4.0 API.

## [0.3.99] - 2026-07-14 [YANKED]

### Changed

- Added external peerfinding mode and a signed local-advert endpoint API without
  a direct FIPS advert-relay fallback.
- Kept traversal signaling on `dm_relays`; advert relays were no longer
  inherited as an implicit signaling relay set.

### Fixed

- Replaced stale same-identity WebRTC sessions on fresh offers and resolved
  simultaneous offers deterministically so restarted peers converge promptly.
- Recreated the UDP transport socket after a local route failure instead of
  leaving the node permanently unable to send.
- Preserved in-progress XK responder state after stale or invalid final
  handshake packets so a valid retransmission can still complete recovery.
- Kept production-backed WOT simulation tests off the default libtest worker
  stack, preventing release-gate stack overflows on Linux.
- Made the restarted-initiator regression test wait for observable session
  convergence instead of a scheduler-sensitive individual packet pass.
- Removed crypto-worker timing assumptions and one-second UDP deadlines from
  load-sensitive release tests.
- Bumped `fips-endpoint` to 0.3.64 so app-facing consumers select
  `fips-core` 0.3.99.

### Yanked

- Yanked because external peerfinding could report built-in advert-relay
  status, violating the EventBus ownership boundary. Use 0.4.0, which restores
  that boundary and carries generic link negotiation through the existing
  DataPacket service on port 257 without adding an FSP message type.

## [0.3.98] - 2026-07-14

### Changed

- Removed the `nostr-pubsub` dependency from `fips-core`; pubsub integration
  belongs in adapters such as `nostr-pubsub-fips`.
- Added the transport-neutral `ingest_nostr_discovery_event` endpoint API and
  retained the pubsub-named API as a deprecated compatibility alias.
- Bumped `fips-endpoint` to 0.3.63 so app-facing consumers select
  `fips-core` 0.3.98.

## [0.3.97] - 2026-07-14

### Fixed

- Allowed graceful WebRTC SCTP/DTLS shutdown to notify remote peers before
  falling back to independent ICE teardown, preventing repeated short-lived
  health probes from retaining remote UDP sockets while preserving bounded
  cleanup for stalled close futures.
- Resolved browser-emitted `.local` WebRTC ICE candidates with query-only mDNS
  while continuing to suppress native mDNS candidate gathering and its
  per-connection multicast listeners.
- Bumped `fips-endpoint` to 0.3.62 so app-facing consumers select
  `fips-core` 0.3.97.

## [0.3.96] - 2026-07-13

### Fixed

- Re-established FSP sessions when a restarted initiator reconnects to a
  surviving responder that still retains its previous handshake reply.
- Stopped terminal WebRTC ICE transports independently before graceful
  SCTP/DTLS teardown, ensuring stalled upper-layer close futures cannot retain
  gathered UDP sockets after short-lived browser and health-probe sessions.

## [0.3.94] - 2026-07-13

### Fixed

- Allowed physical WebRTC SCTP, DTLS, and ICE cleanup to finish in a detached
  task after the bounded caller wait expires, preventing repeated short-lived
  browser and health-probe sessions from retaining memory after teardown.
- Preserved and retried queued TUN packets when an established session send
  fails instead of dropping the packet at the head of the queue.
- Made synthetic tree and Bloom-filter convergence component-aware and
  deterministic, including lossy large-network and rekey scenarios.
- Hardened UDP batching, discovery, session, and runtime behavior under
  concurrent Linux test and host-network pressure.
- Bumped `fips-endpoint` to 0.3.61 so app-facing consumers select
  `fips-core` 0.3.94.

## [0.3.93] - 2026-07-12

### Changed

- Paced LAN discovery scans and reduced idle LAN and Nostr discovery work.

### Fixed

- Bounded debug-build stack use in synthetic topology and WoT simulation
  tests by boxing deeply nested network futures at test-harness boundaries.
- Closed native WebRTC peer connections when their logical FIPS peers are
  removed or the data channel becomes terminal, releasing ICE UDP sockets
  instead of exhausting the daemon's file descriptors under repeated
  short-lived browser and health-probe sessions.
- Bumped `fips-endpoint` to 0.3.60 so app-facing consumers select
  `fips-core` 0.3.93.

## [0.3.92] - 2026-07-12

### Fixed

- Retained authenticated first-session FSP ingress for a bounded handshake
  window instead of consuming its retry budget on unrelated dataplane turns,
  preventing busy relays from dropping the first application packet before
  session ownership is installed.
- Bumped `fips-endpoint` to 0.3.59 so app-facing consumers select
  `fips-core` 0.3.92.

## [0.3.89] - 2026-07-11

### Added

- Added IPv6 UDP GSO support to Linux TUN reads for higher-throughput batched
  UDP forwarding.

### Changed

- Improved protocol-preserving transit forwarding throughput and fairness with
  batched, pipelined submissions, bounded per-source capacity, and fair service
  between local sessions and transit traffic.
- Split oversized runtime, dataplane, transport, discovery, CLI, and simulation
  modules into focused components and removed redundant forwarding work.

### Fixed

- Bounded shutdown, transport, traversal, and liveness waits, and preserved
  authenticated UDP paths across peer restarts for faster, reliable recovery.
- Bumped `fips-endpoint` to 0.3.58 so app-facing consumers pick up the
  `fips-core` 0.3.89 forwarding, liveness, and UDP GSO improvements.

## [0.3.87] - 2026-07-10

### Fixed

- Deferred first-session direct FSP ingress until authenticated handshake
  progress installs its route, avoiding a tight retry loop that could drop the
  first queued endpoint packet delivered alongside msg3.

## [0.3.86] - 2026-07-10

### Changed

- Upgraded the optional Rust WebRTC transport to the maintained 0.17 line,
  removing vulnerable legacy DTLS, TLS, and curve dependencies.

## [0.3.85] - 2026-07-10

### Fixed

- Returned routed FSP `SessionAck` messages through the authenticated hop that
  delivered `SessionSetup`, allowing browser and other non-tree transit nodes
  to carry the initial end-to-end session handshake without a learned reverse
  route.

## [0.3.84] - 2026-07-10

### Fixed

- Segmented oversized direct-FSP records on Ethernet and other non-UDP
  transports, preserving logical send receipts and ordered MTU-sized delivery.

## [0.3.83] - 2026-07-10

### Added

- Published `FipsEndpoint::peer_rating_events`, returning bounded signed
  machine-rating events from the endpoint's authenticated node identity for
  shared decentralized pubsub reputation.

### Changed

- Updated the `nostr-pubsub` dependency to 0.1.6 so FIPS consumers can compose
  the shared peer and event-author policy without duplicate protocol versions.

## [0.3.82] - 2026-07-10

### Added

- Exposed bounded, authenticated, port-addressed FSP service datagrams from
  embedded endpoints without changing the existing DataPacket wire format.
- Added batched service receive/send APIs used by local Nostr pubsub providers.

## [0.3.81] - 2026-07-08

### Fixed

- Preserved control-side effects from dataplane pending-send turns, preventing
  routed endpoint payload packets from being stranded when a control send drains
  unrelated ready ingress completions.
- Bumped `fips-endpoint` to 0.3.56 so app-facing consumers pick up the
  `fips-core` 0.3.81 routed endpoint payload fix.

## [0.3.79] - 2026-07-08

### Changed

- Simplified dataplane ownership, output, and turn plumbing while preserving the
  existing FIPS protocol and wire formats.
- Streamed AEAD completion delivery through owner-owned completion paths and
  removed redundant dataplane diagnostics and test-only bookkeeping.
- Bumped `fips-endpoint` to 0.3.54 so app-facing consumers pick up the
  `fips-core` 0.3.79 dataplane cleanup release.

## [0.3.78] - 2026-07-03

### Added

- Published the dataplane direct dataplane endpoint APIs used by nvpn's direct TUN
  fast path, including app-facing endpoint data, packet run, packet batch, and
  sink types.

### Fixed

- Delivered direct endpoint packet batches before dataplane transport sends, reducing
  app-facing receive queue residence during bulk nvpn traffic.
- Deferred dataplane FSP ingress until local routes catch up, avoiding transient
  route-missing drops during reconnect or route churn.
- Bumped `fips-endpoint` to 0.3.53 so app-facing consumers pick up the
  `fips-core` 0.3.78 direct endpoint API and dataplane route-catch-up fixes.

## [0.3.77] - 2026-06-22

### Fixed

- Based direct-path stale detection on authenticated receive-side evidence, so
  outbound FMP heartbeats or probes cannot keep a silent direct UDP path trusted
  while fallback routing is still available.
- Kept authenticated inbound FMP receive evidence in the direct-refresh window,
  preserving healthy direct paths without allowing send-only activity to refresh
  liveness.
- Recovered direct endpoint payload routing after local route-unavailable send
  failures by degrading the direct path and scheduling a short retry instead of
  continuing to blackhole payload on the stale direct route.
- Refreshed cached overlay adverts after local route failures, so direct-path
  retries can pick up post-rebind endpoints instead of looping on a dead cached
  address.
- Bumped `fips-endpoint` to 0.3.52 so app-facing consumers pick up the
  `fips-core` 0.3.77 receive-liveness fix.

## [0.3.76] - 2026-06-22

### Fixed

- Required fresh receive-side endpoint liveness before reporting app-facing
  peers as connected, preventing stale historical counters from keeping moved
  or dead NAT paths online in nvpn status.
- Classified stale FSP worker-open completions by receive-crypto generation, so
  rekey/session churn no longer appears as hard AEAD failure noise.
- Bumped `fips-endpoint` to 0.3.51 so embedded endpoint consumers pick up the
  `fips-core` 0.3.76 peer-status freshness fix.

## [0.3.75] - 2026-06-21

### Fixed

- Probed healthy direct endpoint paths even while fallback affinity is active,
  so recovered LAN paths can reclaim endpoint payload traffic instead of
  staying pinned to stale fallback routing.
- Preferred recent authenticated direct payload evidence over stale learned
  fallback cost, preventing reverse transfers from staying slow after the
  direct path has already recovered.
- Bumped `fips-endpoint` to 0.3.50 so app-facing consumers pick up the
  `fips-core` 0.3.75 path-freshness fixes.

## [0.3.74] - 2026-06-21

### Fixed

- Dropped established Nostr traversal handoffs from non-configured peers before
  socket adoption when configured-only discovery is active, avoiding ambient
  relay churn on roster-only nodes.
- Cleared pending direct-probe retries as soon as authenticated direct payload
  data returns, preventing repeated refresh churn on paths that have already
  recovered.
- Restored the 30s/three-heartbeat traversal/recent-endpoint liveness floor so
  short-heartbeat products do not demote mobile/NAT paths at the 5s
  local-route-failure floor.
- Kept macOS FMP sends in reserved counter order across priority and bulk
  traffic, preventing priority sends from leapfrogging encrypted peer streams.
- Kept degraded stale direct paths and cached endpoint bulk leases from carrying
  endpoint payload after direct-path trust changes.
- Treated missing session route metadata as direct-path quality evidence so
  receiver-report loss can still demote bad direct paths.
- Bumped `fips-endpoint` to 0.3.49 so app-facing consumers pick up the
  `fips-core` 0.3.74 direct-path reliability fixes.

## [0.3.73] - 2026-06-20

### Fixed

- Prioritized endpoint-data control-lane commands ahead of raw packet receive
  turns so embedded Windows endpoints do not drop latency-sensitive tunnel
  packets behind receive-side churn.
- Bumped `fips-endpoint` to 0.3.48 so app-facing consumers pick up the
  `fips-core` 0.3.73 rx-loop scheduling fix.

## [0.3.70] - 2026-06-20

### Fixed

- Required fresh authenticated endpoint data, not session control traffic alone,
  before treating a direct path as fresh for endpoint payload routing.
- Bumped `fips-endpoint` to 0.3.45 so app-facing consumers pick up the
  `fips-core` 0.3.70 direct-path freshness fix.

## [0.3.69] - 2026-06-20

### Fixed

- Kept non-static direct paths with pending direct probes from carrying endpoint
  payload when a learned fallback is available, reducing mobile/NAT direct-path
  churn and packet loss while probes continue in the background.
- Bumped `fips-endpoint` to 0.3.44 so app-facing consumers pick up the
  `fips-core` 0.3.69 direct-probe route selection fix.

## [0.3.68] - 2026-06-20

### Changed

- Made macOS raw UDP send pacing opt-in again: the default no longer applies a
  hardware-specific throughput cap, while `FIPS_MACOS_SEND_PACE_MBPS=<rate>`
  remains available for controlled pacing trials.

### Fixed

- Kept mobile/NAT direct-path refreshes from immediately restoring payload
  trust after a lossy direct refresh promotion, so fallback routing can keep
  carrying traffic while direct probes continue.
- Counted recent authenticated session traffic in direct-path liveness and
  shortened direct retry cadence after path loss, reducing 15-30 second stale
  direct-path stalls.
- Warmed fallback routes and queued traffic when direct trust expires without a
  usable fallback, preventing payload bursts from being silently forced onto a
  suspect direct path.
- Prioritized observed UDP endpoint refreshes over stale configured hints after
  roaming/NAT changes.
- Bumped `fips-endpoint` to 0.3.43 so app-facing consumers pick up the
  `fips-core` 0.3.68 direct-path reliability fixes.

## [0.3.67] - 2026-06-19

### Fixed

- Shortened receive-loop non-packet, fallback, and side-turn budgets so queued
  dataplane packets cannot sit behind long maintenance bursts under load.
- Bumped `fips-endpoint` to 0.3.42 so app-facing consumers pick up the
  `fips-core` 0.3.67 receive-loop scheduling fix.

## [0.3.66] - 2026-06-19

### Fixed

- Enabled the macOS raw UDP send pacer by default at 350 Mbps with a 64 KiB
  burst budget, preventing bulk tunnel traffic from creating multi-second LAN
  latency stalls under load. Set `FIPS_MACOS_SEND_PACE_MBPS=0` to opt out for
  controlled benchmarks.
- Bumped `fips-endpoint` to 0.3.41 so app-facing consumers pick up the
  `fips-core` 0.3.66 macOS pacing fix.

## [0.3.65] - 2026-06-19

### Fixed

- Let fresh Nostr overlay adverts replace stale restart-cache endpoint hints
  at the same priority tier, while preserving operator static paths above
  overlay-discovered paths.
- Allowed active direct-refresh retries to reach the path-candidate reclaim
  logic when the per-peer race budget is full, so a better configured path can
  evict lower-priority in-flight attempts.
- Bumped `fips-endpoint` to 0.3.40 so app-facing consumers pick up the
  `fips-core` 0.3.65 direct-path reliability fixes.

## [0.3.64] - 2026-06-19

### Fixed

- Skipped slow RX-loop discovery/stat maintenance on ticks that already drained
  queued dataplane work, preventing direct-path priority packets from sitting
  behind injected slow maintenance under load.
- Shortened decrypt-worker bulk batches so priority FSP packets can preempt
  high-throughput LAN receive bursts more frequently.
- Bumped `fips-endpoint` to 0.3.39 so app-facing consumers pick up the
  `fips-core` 0.3.64 reliability fixes.

## [0.3.63] - 2026-06-19

### Fixed

- Classified established no-coordinate FSP session datagrams as bulk after FMP
  decrypt, so small TCP ACK-shaped session packets cannot flood the decrypt
  worker priority lane during high-throughput LAN transfers.
- Bumped `fips-endpoint` to 0.3.38 so app-facing consumers pick up the
  `fips-core` 0.3.63 decrypt-worker reliability fix.

## [0.3.62] - 2026-06-19

### Fixed

- Treated permission-denied UDP send failures as local route-unavailable
  errors, so firewall or underlay blackholes use the fast direct-path stale
  timer instead of waiting for the normal link-dead window.
- Bumped `fips-endpoint` to 0.3.37 so app-facing consumers pick up the
  `fips-core` 0.3.62 direct-path liveness fix.

## [0.3.61] - 2026-06-19

### Fixed

- Raised the default inbound `FilterAnnounce` false-positive-rate cap so
  legitimate near-capacity roster filters are not rejected during open Nostr
  discovery, while saturated poison filters remain rejected.
- Skipped Nostr advert signature verification for events whose cheap tags do
  not target the configured app, reducing open-discovery CPU on low-power
  nodes.
- Stopped `configured_only` Nostr discovery from subscribing to ambient advert
  traffic; it now keeps configured-peer advert fetches and encrypted signaling
  without processing the public advert stream.
- Kept same-owner FSP bulk decrypt on the session owner by default to avoid
  receive-side ordered-completion queue buildup during LAN TCP transfers.
- Made the macOS sender use the ordered parallel-encrypt path by default and
  disabled the per-packet send pacer unless explicitly requested, restoring
  LAN tunnel throughput while keeping env opt-outs for hardware-specific A/Bs.
- Cached parsed configured peer metadata for route/config checks so hot
  endpoint traffic no longer reparses configured npubs while choosing direct
  versus fallback paths.
- Added a floor to traversal/recent-endpoint link-dead detection so short
  heartbeat integrations do not false-stale live paths during transient load.
- Paced repeated active direct refreshes when a peer has no concrete direct
  candidate, avoiding retry churn while traversal paths remain healthy.
- Let macOS priority endpoint sends bypass bulk sequence gaps so control
  packets are not delayed behind large ordered data transfers.
- Keyed macOS send ordering by endpoint flow, keeping per-flow packet order
  without head-of-line blocking independent flows to the same peer.
- Demoted routine Bloom and traversal backpressure logs from warning level so
  low-power nodes do not spend excessive CPU on repeated expected drops.
- Bumped `fips-endpoint` to 0.3.36 so app-facing consumers pick up the
  `fips-core` 0.3.61 private-mesh reliability fixes.

## [0.3.60] - 2026-06-15

### Fixed

- Tightened idle connected-UDP activation and slow-maintenance receive-loop
  slices together so packets arriving during idle maintenance stay inside the
  app release-gate priority wait budget.
- Bumped `fips-endpoint` to 0.3.35 so app-facing consumers pick up the
  `fips-core` 0.3.60 idle maintenance latency fix.

## [0.3.59] - 2026-06-15

### Fixed

- Reduced idle receive-loop slow-maintenance slices so a newly arriving
  priority transport packet is not held behind discovery/status work past the
  app release-gate latency budget.
- Bumped `fips-endpoint` to 0.3.34 so app-facing consumers pick up the
  `fips-core` 0.3.59 receive-loop latency fix.

## [0.3.58] - 2026-06-15

### Fixed

- Fixed Windows builds by keeping pipelined plaintext endpoint state available
  on non-Unix targets while preserving Unix-only raw-socket send paths.

## [0.3.57] - 2026-06-14

### Fixed

- The receive loop now shortens side-queue interleaves while endpoint send
  commands are waiting, gives selected endpoint commands a larger bounded drain
  turn, and keeps priority decrypt fallback work at non-packet cadence so bulk
  packet receive pressure does not delay endpoint command progress.
- Bumped `fips-endpoint` to 0.3.33 so app-facing consumers pick up the
  `fips-core` 0.3.57 rx-loop scheduling fix.

## [0.3.56] - 2026-06-12

### Fixed

- Fixed Windows builds after the dataplane worker split by making shared send
  target identity and FSP receive snapshot state available on non-Unix targets
  while keeping Unix raw-socket batching platform-gated.
- Bumped `fips-endpoint` to 0.3.32 so app-facing consumers pick up the
  Windows-buildable `fips-core` 0.3.56 patch.

## [0.3.55] - 2026-06-12

### Changed

- Split oversized dataplane, node, transport, and test modules into focused
  submodules and added a CI-enforced Rust source file line guard capped at
  1000 lines.
- Bumped `fips-endpoint` to 0.3.31 so the app-facing endpoint crate follows
  the `fips-core` 0.3.55 release.

### Added

- Added fast dataplane ownership checks and a Linux Docker dataplane safety
  harness covering queue pressure, priority traffic, and long-run routing
  reliability scenarios.

## [0.3.54] - 2026-06-07

### Fixed

- The FIPS receive loop now keeps control, heartbeat, and ACK-like endpoint
  work responsive while bulk tunnel egress is saturated by splitting endpoint
  commands into priority and bulk lanes and treating a full bulk worker queue
  as network backpressure instead of blocking the rx loop.

## [0.3.53] - 2026-06-07

### Fixed

- FMP rekey promotion now authenticates packets against the pending session
  before accepting a K-bit flip, preventing unauthenticated header flips from
  advancing the receive epoch.
- FMP msg1 rekey retransmits now respect the handshake resend budget with
  exponential backoff, while link-dead handling gives active rekeys time to
  finish before degrading the peer.
- Nostr traversal now suppresses duplicate responder-side sockets during dual
  auto-connect election, TCP/Tor inbound limits count accepted inbound sockets
  only, mesh-size estimates union overlapping Bloom filters, and selected
  poisoned mutex/logging unwraps no longer panic.

## [0.3.52] - 2026-06-07

### Fixed

- TCP bulk endpoint-data traffic now yields encrypt-worker capacity to
  control/session traffic, preventing queued session handshakes and mesh
  control packets from starving under sustained throughput.

## [0.3.51] - 2026-06-06

### Fixed

- Direct-path payload routing now keeps a healthy low-cost direct peer selected
  instead of falling through to fallback selection, improving stable LAN path
  throughput.
- macOS direct UDP sends are paced by default to avoid bursty utun/Wi-Fi queue
  stalls during high-throughput idle-daemon traffic.
- Bloom filter membership checks now reuse the SHA-256 hash pair across all
  filter probes, reducing per-packet routing overhead.

## [0.3.50] - 2026-06-06

### Fixed

- CI synthetic UDP topology tests now wait for multiple idle packet polls and
  serialize the burst-heavy medium tests with the large topology tests,
  preventing dropped one-shot handshakes under GitHub runner load.
- Endpoint-data fallback tests now keep draining node packets while waiting for
  endpoint events, and Windows ignores manually configured Unix encrypt workers
  so outbound FMP sends keep using the supported tokio UDP path.
- The macOS-only encrypt-worker bulk-lane marker is now allowed as dead code on
  non-macOS targets, fixing Linux Clippy with `-D warnings`.

## [0.3.49] - 2026-06-06

### Fixed

- TCP endpoint-data packets now backpressure instead of being dropped by the
  encrypt worker under bulk-send pressure, preventing stalled session
  initiation and direct endpoint-data delivery regressions in CI.
- Local route failures now shorten link-dead detection only for the affected
  peer, so one broken outbound path no longer demotes unrelated direct peers.
- Configured static UDP paths remain preferred while direct probing continues,
  and active refresh can reclaim lower-priority in-flight slots for those
  configured direct paths.

## [0.3.48] - 2026-06-06

### Fixed

- Authenticated packets from lower-priority alternate paths no longer rewrite a
  healthy preferred path's selected send tuple or liveness state, preventing
  public/reflexive traffic from demoting configured LAN gateway paths while
  still allowing degraded paths to roam to an authenticated alternate.

## [0.3.47] - 2026-06-06

### Fixed

- Peer-list refreshes now update existing retry state even when the peer entry
  itself is unchanged, preventing stale retry candidates from surviving after
  static/direct address hints have been refreshed.
- Nostr traversal initiators now bound the wait for an answer by the traversal
  attempt timeout instead of the full signal TTL, so stale offers fail and
  retry in seconds rather than waiting up to the event freshness window.

## [0.3.46] - 2026-06-06

### Fixed

- Active outbound path refreshes no longer demote a healthy preferred/static
  path to a lower-priority alternate that completed a later handshake, keeping
  configured LAN gateway paths sticky while still allowing upgrades from
  lower-priority or unusable paths.

## [0.3.45] - 2026-06-06

### Fixed

- Active direct-refresh retries are now processed by oldest due time before
  applying the per-tick cap, preventing one peer from being repeatedly deferred
  behind other active peers that keep requeueing probes.

## [0.3.44] - 2026-06-06

### Fixed

- Outbound refresh handshakes now match msg2 replies by their globally
  allocated sender index when the reply arrives through an equivalent UDP
  transport id, allowing NAT-rewritten gateway paths to promote instead of
  repeatedly timing out.

## [0.3.42] - 2026-06-06

### Fixed

- Authenticated outbound alternate-path refreshes now replace an existing
  healthy path even when the generic cross-connection tie-breaker would keep
  the old link, allowing configured LAN/static paths to promote after probing.

## [0.3.41] - 2026-06-06

### Fixed

- Direct candidate selection now honors explicit peer-address priority before
  freshness, so configured/static LAN hints can outrank fresh overlay adverts
  while still racing overlay candidates when capacity allows.

## [0.3.38] - 2026-06-05

### Fixed

- Stale direct UDP paths no longer get reinstalled into the connected-UDP
  fast path after link-dead, so fallback can carry traffic while direct
  probing keeps trying to recover the path.

## [0.3.37] - 2026-06-05

### Fixed

- Stale direct/FIPS links now remain probe targets but are no longer selected
  for payload or lookup routing, so fallback discovery can carry traffic after
  link-dead instead of blackholing packets on the dead UDP path.

## [0.3.36] - 2026-06-05

### Fixed

- Lookup responses now flush queued traffic over an already-established
  session after a direct path fails, so fallback routing starts carrying
  packets immediately when discovery finds a transit path.

## [0.3.35] - 2026-06-05

### Fixed

- Session-degraded direct paths no longer hide a usable tree/mesh fallback
  route; stale direct peers stay probeable while payload traffic uses the
  fallback.

## [0.3.34] - 2026-06-05

### Fixed

- Traversal/recent UDP paths now use a short liveness window even after they
  previously carried authenticated traffic, so NAT or hotspot path stalls fall
  back quickly while direct re-probing continues.
- Link-dead direct paths now mark payload routing degraded, keeping the stale
  direct path probeable without hiding an available mesh fallback route.

## [0.3.33] - 2026-06-05

### Fixed

- Link-dead direct UDP paths now become stale/probeable instead of
  reconnecting, so nvpn roster sessions can keep sending over mesh fallback
  while direct probes and late authenticated packets revive the path.

## [0.3.32] - 2026-06-05

### Fixed

- Healthy-but-slow direct UDP paths no longer hide clearly better learned or
  tree fallback routes; fallback can carry traffic while direct probing
  continues.
- Session traffic now demotes direct UDP after moderate recent loss instead
  of waiting for severe loss or link-dead timeout.
- Legacy macOS `FIPS_MACOS_CONNECTED_UDP=0` environment overrides no longer
  disable the default connected-UDP fast path from stale launchd plists.

## [0.3.31] - 2026-06-05

### Fixed

- Link-dead static UDP paths no longer count as fresh direct candidates while
  reconnecting, so fallback traffic cannot suppress the background direct
  re-probe loop after repeated mobile-hotspot-style drops.

## [0.3.30] - 2026-06-05

### Fixed

- Active direct-path retries now re-probe the last observed UDP endpoint while
  fallback mesh/relay traffic stays active, so link-dead liveness timeouts do
  not strand Nostr-discovered peers on fallback transport.
- Nostr-only configured peers without static addresses now keep probing their
  observed UDP path and still send reciprocal direct-refresh requests after a
  transient liveness failure.

## [0.3.29] - 2026-06-04

### Fixed

- Stale active UDP peers that rely on Nostr/NAT discovery now keep a direct
  refresh probe pending before link-dead removal, so NAT-rebound mobile
  hotspot paths can refresh instead of briefly falling back to mesh.
- Link-dead direct peers now immediately refresh fallback discovery through
  live transit peers while direct UDP probing continues in the background.
- Embedded endpoint peer snapshots now distinguish retry-only direct probes
  from authenticated link-layer connectivity.

## [0.3.28] - 2026-06-03

### Changed

- Embedded endpoint peer snapshots now report pending direct UDP probes so
  applications can show fallback transport and background direct probing as
  separate states.

### Fixed

- Link-dead direct paths now schedule quick direct reprobes while keeping
  fallback mesh/relay traffic active, instead of preserving long peer retry
  backoff.
- Link-dead direct liveness failures no longer create long Nostr traversal
  cooldowns for configured peers, and configured mesh-signal refreshes can
  still request immediate reciprocal probing during stale endpoint churn.
- Fresh overlay-discovered UDP candidates now outrank stale unstamped static
  hints when the retry budget is constrained.

## [0.3.27] - 2026-06-02

### Fixed

- Local route outages during network changes now retry quickly without
  increasing peer/NAT failure backoff, so transient `Network is unreachable`
  or `No route to host` sends do not strand peers on stale relay paths.
- Stale local route errors now stop shortening link-dead detection after a
  brief recovery window, and rx-loop maintenance stalls no longer count as
  repeated bad NAT traversal paths.
- Link heartbeats now run before slower retry/discovery maintenance so the
  watchdog cannot skip liveness traffic during bulk tunnel pressure.
- Proven direct endpoint paths now use the normal link-dead timeout instead
  of staying on the short "recent endpoint" timer forever, and FMP worker
  queueing now classifies established session datagrams as bulk correctly.

## [0.3.26] - 2026-06-02

### Fixed

- Saturated encrypt-worker queues now drop bulk endpoint data instead of
  blocking the node receive loop, preventing active tunnels from being
  removed by false link-dead timeouts while control traffic is still queued.
- macOS encrypt workers now reserve and prioritize capacity for FIPS control
  frames so heartbeats, traversal signals, and routing control can pass ahead
  of bulk tunnel traffic under Screen Sharing or other high-rate streams.

## [0.3.25] - 2026-06-02

### Fixed

- Direct-path traversal failures now cool down stale recent endpoint paths
  after link-dead timeouts instead of repeatedly promoting a silent path.
- Recently advertised endpoint paths now use a bounded liveness timeout so a
  stale direct path fails over sooner without shortening normal relayed links.

## [0.3.24] - 2026-06-01

### Fixed

- FMP rekey responders now wait for an authenticated peer K-bit flip instead
  of time-cutting over on their own maintenance tick, avoiding split-session
  direct links after rekey churn.
- Connected UDP peer drains now detach their worker thread on drop, avoiding a
  runtime-driver deadlock during direct-path teardown.

## [0.3.23] - 2026-06-01

### Fixed

- Connected UDP drains drop stray NAT punch probes after adoption so stale
  punch traffic cannot poison direct peer receive paths.
- Direct-path refresh now keeps existing mesh reachability while retrying stale
  endpoint hints, including active-peer traversal retries with backoff.
- Nostr mesh signaling can warm configured roster peer sessions over an
  existing mesh route before direct NAT traversal is established.
- Open-discovery enqueue limits now count already-active non-roster peers so
  cached transit peers cannot bypass the pending-peer cap.

## [0.3.22] - 2026-05-27

### Fixed

- Connected UDP peer drains now consume `SO_ERROR` after `POLLERR`, preventing
  unreachable peers from waking the drain loop continuously.
- Linux encrypted sends now use bounded fair admission per peer, so saturated
  bootstrap/server nodes share sender capacity across peers while preserving a
  small priority boost for explicitly configured peers.

## [0.3.21] - 2026-05-27

### Fixed

- Ported upstream admission gates so saturated nodes stop starting outbound
  retries, Nostr NAT traversal handshakes, or Msg2 replies for net-new peers
  once `node.limits.max_peers` is reached.
- TreeAnnounce now re-broadcasts periodically even when parent selection is
  unchanged, letting stable meshes heal missed announce delivery.
- Mesh-size estimation no longer double-counts the current parent while cached
  peer declarations are stale after a parent switch.

## [0.3.20] - 2026-05-27

### Added

- `fips-core` now exposes `node.connected_udp.*` settings for the connected UDP
  fast path, including configurable file-descriptor reserve headroom.

### Fixed

- Connected UDP activation now respects the process `RLIMIT_NOFILE` budget so
  high-peer nodes do not exhaust descriptors while installing per-peer sockets.
- Peer receive-drain shutdown now closes its wake pipe promptly and avoids
  blocking when an idle connected UDP drain is dropped.
- Multi-file YAML config loading now deep-merges partial sections so overlays
  can set `node.connected_udp` without replacing unrelated `node` defaults.

### Changed

- Debian service packaging now raises `LimitNOFILE` for higher-capacity FIPS
  nodes.

## [0.3.19] - 2026-05-27

### Fixed

- FSP rekey handling now preserves epoch state more defensively.
- Configured-only discovery now rejects unknown peers instead of accepting
  ambient overlay discoveries.
- Peer update priority is preserved when refreshing peer configuration.
- Static peer dialing avoids an overlay race after startup.
- Build metadata no longer forces Cargo rebuilds after unrelated git fetches.

## [0.3.18] - 2026-05-22

### Fixed

- `fips-core` host firewall support now compiles on unsupported targets such as
  iOS and Android, while still reporting host firewall support as unavailable.

## [0.3.17] - 2026-05-22

### Added

- `fips-core` now exposes a reusable host firewall helper for FIPS TUN
  interfaces, with Linux nftables and macOS PF backends.

## [0.3.16] - 2026-05-21

### Fixed

- Musl Linux builds no longer pull in the nftables gateway dependency, avoiding
  host-side `libclang` dynamic-loading failures when embedding FIPS in static
  release binaries.

## [0.3.15] - 2026-05-20

### Added

- Embedded endpoints can now opt into host-local raw Ethernet discovery with
  `FipsEndpointBuilder::local_ethernet(interface)`. Ethernet beacons may carry
  an optional discovery scope label, and endpoint configs inherit the builder's
  discovery scope for local Ethernet beacons.

### Fixed

- Outbound-only stale FSP sessions now expire and re-handshake when peers stop
  returning authenticated frames, preventing a direct path from staying wedged
  until process restart.

## [0.3.14] - 2026-05-18

### Added

- `wss://temp.iris.to` is now part of the built-in Nostr discovery relay
  defaults for adverts and encrypted signaling.

## [0.3.13] - 2026-05-18

### Added

- Embedded endpoints now expose live Nostr relay status snapshots and can
  update discovery relay sets at runtime without rebuilding the endpoint.

## [0.3.12] - 2026-05-18

### Fixed

- Reply-learned routing now prefers a live learned mesh route over a stale
  direct peer link, so failed NAT paths no longer hide an available routed path.

## [0.3.11] - 2026-05-17

### Fixed

- Reply-learned lookup fanout is limited to configured/bootstrap transit peers
  so open-discovery peers do not become ambient transit for unrelated
  destinations.
- Open-discovery lookup fallback now respects the configured transit gate while
  still allowing direct lookups to the discovered peer itself.

## [0.3.10] - 2026-05-16

### Fixed

- Active peers now race refreshed alternate paths without tearing down the
  current working session first. This lets peers move from relayed or stale
  paths to fresh direct candidates when discovery data changes.
- Discovery retry work is bounded per tick so stale or unreachable peers cannot
  overwhelm a node while reconnecting.
- Recovery rekeys and peer restarts now refresh or reset stale FSP sessions,
  preventing old session state from blackholing newly discovered paths.
- Nostr discovery startup no longer blocks node startup while initial relay
  work is in progress.
- Stale same-path discovery updates now refresh active peer state instead of
  being ignored as no-ops.

### Added

- Embedded startup tracing for FIPS users that need to diagnose slow startup.
- Runtime control for disabling FIPS worker pools in constrained embeddings.

## [0.3.9] - 2026-05-16

### Fixed

- `Node::run_open_discovery_sweep` now expedites the retry queue entry of
  a CONFIGURED peer when a fresh overlay advert lands. Previously the
  sweep skipped configured peers entirely (they're driven by the normal
  retry path), so on cold-start every initial `initiate_peer_connection`
  failed before any overlay data was available, each pushed the peer
  into `retry_pending` with exponential backoff (5/10/20/40/80s), and by
  the time the next backoff slot fired the Nostr advert had already
  been cached — we just sat on it for ~80s. The sweep now pulls
  `retry_after_ms` forward to "now" so the next `process_pending_retries`
  tick fires immediately with the freshly available addresses. Cuts
  cold-start time for NAT'd peers from ~1 min to a few seconds.

## [0.3.7] - 2026-05-15

### Fixed

- Session retries after discovery now restart stale non-established FSP
  sessions so a fresh LookupResponse rebuilds `SessionSetup` with the current
  route/coordinates instead of keeping an old pending handshake that can
  blackhole routed or relayed peers.
- FSP packets from the previous key epoch that arrive during the post-rekey
  drain window no longer count toward session AEAD recovery if they are too old
  or replayed to authenticate with the retained previous session. Current-epoch
  failures still trigger recovery, but stale old-epoch drain traffic no longer
  causes unnecessary rekey churn.
- FSP rekey initiators now retain and resend the final XK `SessionMsg3`
  while the responder has not proven the pending session. Old-session traffic
  during the drain window no longer clears that retained rekey payload, which
  prevents a single lost final rekey packet from splitting peers across old/new
  session keys and triggering AEAD recovery churn.
- Worker-reported FMP AEAD failures are now suppressed during the bounded
  fresh-session drain window until the new worker replay window authenticates
  traffic. This prevents stale ciphertext left over from peer restart, roaming,
  or rekey from immediately triggering another recovery rekey on a healthy new
  link session.
- Stale Nostr UDP traversal completions/failures are now ignored once the peer
  is already connected or already handshaking. This prevents speculative direct
  path retries from creating duplicate link attempts and recovery-rekey noise
  for peers that are already reachable through the mesh.
- Reply-learned discovery now fans lookup requests out to live peers even when
  a tree/bloom candidate exists. This prevents stale tree state or
  NAT-asymmetric VM/host topologies from leaving peers permanently pending when
  another neighbor has a working route.

### Added

#### Security

- Mesh-interface nftables baseline (Linux). Ships `/etc/fips/fips.nft`
  as a documented operator conffile and `fips-firewall.service`
  (disabled by default) for default-deny inbound on the `fips0` mesh
  interface. Operators enable explicitly with
  `systemctl enable --now fips-firewall.service`. Drop-ins in
  `/etc/fips/fips.d/*.nft`. See `docs/fips-security.md`.

#### Platform Support

- Windows platform support: wintun TUN device, TCP control socket on
  `localhost:21210` (in place of the Unix domain socket), Windows
  Service lifecycle (`--install-service`, `--uninstall-service`,
  `--service`), ZIP packaging with PowerShell install/uninstall scripts,
  and CI build/test matrix entry
  ([#45](https://github.com/jmcorgan/fips/pull/45))
- macOS platform support: native `utun` TUN interface management, raw
  Ethernet transport via BPF, `.pkg` packaging with launchd plist and
  uninstall script, x86_64 cross-compile from arm64, and CI build/unit
  test jobs
- `gateway` Cargo feature flag gates the optional Linux-only
  `rustables` dependency so macOS and Windows builds never pull in
  nftables bindings

#### Outbound LAN Gateway

- New `fips-gateway` binary that lets unmodified LAN hosts reach FIPS
  mesh destinations via DNS-allocated virtual IPs and kernel nftables
  NAT. Virtual-IP pool (`fd01::/112` by default) with state-machine
  lifecycle and TTL-based reclamation; conntrack-backed session
  tracking; proxy NDP on the LAN interface; control socket at
  `/run/fips/gateway.sock` with `show_gateway` and `show_mappings`;
  fipstop Gateway tab with pool gauge and mappings table; design doc
  at `docs/design/fips-gateway.md`; integration test harness
- Gateway packaging: systemd service unit with `After=fips.service`,
  Debian and AUR package entries, OpenWrt procd init with dnsmasq
  forwarding, proxy NDP, RA route advertisements, and IPv6 forwarding
  sysctls. Gateway enabled by default on OpenWrt

#### Nostr-Mediated Discovery and NAT Traversal

- Optional overlay-discovery and NAT-hole-punching path behind the
  `nostr-discovery` cargo feature. Nodes publish signed overlay adverts
  as Nostr kind `37195` parameterized replaceable events listing
  reachable transport endpoints to a configurable set of public relays,
  and consume peer adverts to populate fallback addresses for
  configured peers or, under `policy: open`, for non-configured peers
  within a budget cap. The kind value is FIPS-specific: `37195` sits in
  the application-defined replaceable range `30000–39999`, and the
  digits visually spell `FIPS` (7=F, 1=I, 9=P, 5=S)
- STUN-assisted UDP hole punching for `addr: "nat"` UDP endpoints. STUN
  reflexive observation, gift-wrap (NIP-59) offer/answer signaling, and
  candidate-pair punch planner (LAN-private + reflexive paths attempted in
  parallel). Successful punches hand the live socket into the standard
  FIPS UDP transport via a bootstrap-handoff API
- New `node.discovery.nostr.*` configuration tree with operator-tunable
  resource caps, replay tracking, and punch timing; new per-transport
  `advertise_on_nostr` / `public` flags. Cross-field validation at
  startup catches mis-configured combinations
- Docker NAT lab covering cone, symmetric (TCP-fallback), and LAN
  scenarios, wired into the integration CI matrix

#### Examples

- macOS WireGuard sidecar: run FIPS in a local Docker container and
  route `.fips` traffic from the macOS host through a WireGuard tunnel
  to the container's `fips0` interface. Only traffic destined for
  `fd00::/8` transits the sidecar; regular internet traffic continues
  to use the host network
  ([#51](https://github.com/jmcorgan/fips/pull/51))

#### Bluetooth Transport

- Bluetooth Low Energy (BLE) L2CAP Connection-Oriented Channel transport
  with per-link MTU negotiation, behind the `ble` Cargo feature flag
  (default-on, Linux only, requires BlueZ)
- BLE peer discovery via continuous scan/probe with cooldown-based
  deduplication (`probe_cooldown_secs`, default 30s)
- Continuous BLE advertising for reliable L2CAP connectivity
- Cross-probe tie-breaker using deterministic NodeAddr comparison
- Connection pool with configurable capacity and eviction

#### DNS

- Multi-backend `.fips` DNS configuration: a detection script
  configures whichever resolver is available, in priority order:
  systemd dns-delegate (systemd >= 258), systemd-resolved via
  `resolvectl`, standalone dnsmasq, NetworkManager with the dnsmasq
  plugin. Teardown reads the recorded backend from
  `/run/fips/dns-backend` and reverses only what was applied
  ([#58](https://github.com/jmcorgan/fips/pull/58),
  fixes [#52](https://github.com/jmcorgan/fips/issues/52))

#### Operator Configuration

- `node.log_level` config field (case-insensitive, default `info`)
  replaces the hardcoded `RUST_LOG=info` previously baked into
  systemd units and the OpenWrt procd init script. The daemon now
  loads config before initializing tracing so the configured level
  takes effect; `RUST_LOG` still overrides when set

#### Operator Tooling

- `fipsctl show identity-cache` lists every cached node identity
  (npub, IPv6 address, display name, LRU age) alongside the
  configured cache capacity
- `fipsctl show peers` extended with per-peer security signals
  (replay suppression count, consecutive decrypt failures), Noise
  session counters, session indices, and rekey lifecycle state
- `fipsctl show sessions` extended with handshake resend count
  during establishment and rekey/session health fields when
  established (session start, K-bit epoch, coords warmup remaining,
  drain state)
- `fipsctl show cache` now includes individual coordinate cache
  entries (tree coordinates, depth, path MTU, age). The top-level
  count field was renamed from `entries` to `count` for clarity
- `fipsctl show routing` expands `pending_lookups` from a count to
  per-target detail (attempt, age, last sent), adds pending TUN
  packet queue depth, and adds per-peer connection retry state
  ([#42](https://github.com/jmcorgan/fips/pull/42),
  [@osh](https://github.com/osh))

#### Documentation

- Pre-implementation proposal for NAT traversal using Nostr relays
  as the signaling channel and STUN for reflexive address discovery
  (`docs/proposals/`)

#### Packaging and Deployment

- Linux release artifact workflow: builds x86_64 and aarch64 tarballs
  and `.deb` packages on `v*` tag push, with SHA-256 checksums
- AUR publish workflow for tagged stable releases
- Arch Linux AUR packaging for `fips` (release) and `fips-git`
  (development) packages with sysusers.d/tmpfiles.d integration
  ([#21](https://github.com/jmcorgan/fips/pull/21),
  [@dskvr](https://github.com/dskvr))
- `transports.udp.outbound_only` (default `false`). When true, the UDP
  transport binds a kernel-assigned ephemeral port (`0.0.0.0:0`) instead
  of the configured `bind_addr`, refuses inbound handshakes, and is
  never advertised on Nostr regardless of `advertise_on_nostr`. Use
  this to participate in the mesh as a pure client — initiate outbound
  links without exposing an inbound listener on a known port.
  Implements the long-form fix for `udp.bind_addr: "127.0.0.1:..."`
  not actually working as a workaround (Linux pins the loopback source
  IP, dropping outbound flows to external peers at the routing layer)
- `transports.udp.accept_connections` (default `true`). Mirrors the
  Ethernet/BLE knob; setting to `false` produces a "client" posture
  (initiate outbound, refuse inbound msg1 from new addresses). The
  Node-level handshake gate carves out msg1 from peers already
  established on this transport so rekey continues to work
  (ISSUE-2026-0004). Affects every transport via the `Transport` trait
- Startup validation now rejects `transports.udp[*].bind_addr` set to a
  loopback address when at least one peer has a non-loopback UDP
  address. Replaces the silent "peer link won't establish" failure
  mode where Linux's source-address routing check dropped outbound
  flows from the loopback-bound socket. `outbound_only: true` is
  exempt from the check (it overrides `bind_addr` to `0.0.0.0:0`)
- `fips-gateway` DNS upstream probe now retries up to 5 times with a
  1-second per-attempt timeout and a 1-second delay between attempts
  (~10 second worst-case wait), instead of a single 3-second hard-fail.
  Covers the cold-boot race where the daemon's TUN is up (the systemd
  ExecStartPre wait gates on that) but the DNS responder is still
  binding `[::1]:5354`. Without retry the gateway exited and relied on
  `Restart=on-failure` for recovery (5-second blip + spurious error
  log line per cycle); with retry the gateway recovers gracefully
  without a unit restart
- `packaging/debian/fips-gateway.service` now waits up to 30 seconds
  for the daemon's `fips0` TUN to appear before exec'ing the gateway
  binary (`ExecStartPre` poll loop). Eliminates the cold-boot race
  where `fips-gateway` exits with `fips0 interface not found` and
  recovers via `Restart=on-failure`, producing a 5-second blip and a
  spurious error log line per restart cycle. If `fips0` never appears
  within 30 seconds, the existing error path runs as before
- `packaging/debian/build-deb.sh` now auto-derives a per-commit Debian
  Version field for dev builds (Cargo.toml version ending in `-dev`)
  using the form `<base>~dev+git<YYYYMMDD>.<sha>[.dirty]-1`, e.g.
  `0.3.0~dev+git20260429.6def31b-1`. Each commit produces a uniquely-
  comparable Version string so `apt install ./*.deb` and
  `ansible.builtin.apt: deb:` no longer silently no-op when one dev
  build is installed on top of another. The `~dev` marker sorts
  pre-`0.3.0` so a tagged release supersedes any prior dev .deb.
  Tagged release builds (no `-dev` in Cargo.toml) keep the clean
  `<version>-1` form. Operator override via `--version` still wins
- One-shot startup advert sweep for Nostr open-discovery. On daemon
  startup under `node.discovery.nostr.policy: open`, after a short
  settle delay (`startup_sweep_delay_secs`, default 5s) the cached
  overlay-advert table is iterated once and recent adverts (newer
  than `startup_sweep_max_age_secs`, default 3600s) are queued for
  outbound retry, modulo the same skip-filters as the per-tick sweep
  (configured peer, already connected, retry-pending, connecting).
  Closes the gap where peers learned only through relay backlog at
  startup were not dialed until they republished.
- Diagnostic logging on the open-discovery sweep. Each `queued retry`
  now logs at info-level with the peer short-npub and advert age,
  and a one-line summary (cached count, queued count, per-reason
  skip counts) is emitted on every startup sweep and on any per-tick
  sweep that queues at least one retry. Operator-facing visibility
  into what the auto-dial path is doing.

### Changed

- `node.rekey.after_messages` default raised from `65536` to
  `281474976710656` (`2^48`). The old packet-count default forced
  high-throughput packet tunnels to run full FMP/FSP rekeys every few
  seconds, so rekey cutover churn could dominate throughput even though
  the time-based `node.rekey.after_secs` cadence already provides
  periodic forward-secrecy rotation. Operators can still lower
  `node.rekey.after_messages` explicitly for CI stress tests or more
  aggressive packet-count rekey policy.
- Per-peer connected UDP sockets and recv drains are now enabled on
  macOS as well as Linux. Darwin routes matching peer 5-tuples to the
  connected socket under `SO_REUSEPORT`, so the encrypt worker can use
  `send(2)` on a connected fd instead of repeating `sendto(2)` sockaddr
  work for every tunneled packet while the paired drain preserves
  inbound delivery.
- macOS encrypt-worker drain batches now default to 8 packets instead
  of 32. Darwin has no userspace UDP GSO/sendmmsg path, and MacBook
  Wi-Fi sender tests showed large worker bursts could collapse TCP
  throughput even without kernel `ENOBUFS`; the smaller default trims
  burst size without forcing one worker wake per datagram, while
  `FIPS_MACOS_WORKER_BATCH` remains available for machine-specific
  benchmarks.
- The connected-UDP worker path now reuses the connected socket's
  kernel peer address for dispatch instead of re-resolving the
  configured transport address per packet. This removes an avoidable
  cached-DNS/string-parse await from the macOS sender hot path.
- Noise session ChaCha20-Poly1305 backend switched from RustCrypto's
  `chacha20poly1305` to `ring 0.17`. ring wraps BoringSSL's
  hand-tuned ChaCha20-Poly1305 implementation, dispatching to NEON
  on aarch64 and AVX2 / AVX-512 on x86_64 — typically 3-5 GB/s/core
  vs the ~600-800 MB/s/core RustCrypto soft path on the same
  hardware. Wire format unchanged: ChaCha20-Poly1305 is
  byte-deterministic for a given `(key, nonce, plaintext, aad)`,
  so any correct AEAD produces identical ciphertext and a mixed
  pre-swap / post-swap mesh interoperates without protocol
  awareness. The keyed AEAD is now cached on `CipherState` instead
  of being re-derived per packet (the cached Poly1305 key state is
  the actual perf win); `EndToEndState` grew from ~600 B to
  ~1.5 KB as a consequence and is annotated
  `#[allow(clippy::large_enum_variant)]` since boxing would re-add
  a per-packet indirection on every encrypt/decrypt. aarch64
  measurements (Apple Silicon docker, two nodes): TCP 1-stream
  437 → 1097 Mbps (~2.5×); UDP at 1000 Mbit goes from
  599 Mbps / 40 % loss to lossless line-rate; 3-node ping under
  load 7.68 ms avg / 215 ms max → 0.72 ms / 3.6 ms max as the
  relay path stops being crypto-bound
  ([#80](https://github.com/jmcorgan/fips/pull/80),
  [@mmalmi](https://github.com/mmalmi))
- Nostr-mediated overlay discovery is now always-on. The
  `nostr-discovery` cargo feature flag has been dropped along with the
  `optional = true` markers on `nostr` / `nostr-sdk` dependencies and
  every `#[cfg(feature = "nostr-discovery")]` source-level gate. Plain
  `cargo build` produces a binary with overlay discovery available
  whether or not the operator enables it via
  `node.discovery.nostr.enabled`. Mirrors PR #79's collapse of the
  `tui` / `ble` / `gateway` features in favor of platform cfg gates.
  No runtime behavior change — the feature was in `default` already
- MMP link-layer report intervals retuned for constrained transports:
  steady-state floor raised from 100ms to 1000ms, ceiling from 2000ms
  to 5000ms. Cold-start uses a 200ms floor for the first 5 SRTT samples
  before switching to steady-state. Reduces BLE overhead ~10× while
  keeping reports well above the EWMA convergence threshold.
  Session-layer intervals unchanged
- 35 info-level log messages demoted to debug (handshake
  cross-connection mechanics, periodic MMP telemetry, TUN/transport
  shutdown, retry scheduling). Info output now focuses on
  operator-relevant state changes: lifecycle events, peer promotions,
  session establishment, parent switches, transport start/stop
- **Breaking (control socket JSON):** `show_cache` response field
  `entries` has changed type from a `u64` count to an array of entry
  objects; a new `count` field carries the previous scalar value.
  `show_routing` response field `pending_lookups` has changed type
  from a `u64` count to an array of per-target lookup objects.
  External consumers parsing these fields as numbers must be
  updated. In-tree `fipstop` is adjusted to the new schema. The
  control socket interface is still pre-1.0 and not covered by
  stability guarantees
- Discovery rate limiting retuned to be less aggressive at cold start.
  The previous defaults (30s base post-failure suppression, doubling
  to a 300s cap, with reset only on parent change / new peer / first
  RTT / reconnection) reliably outlasted initial mesh convergence: a
  single timed-out lookup during bloom-filter propagation suppressed
  any retry for 30s while none of the reset triggers fired on a
  stable post-handshake topology. The suppression window dictated
  effective time-to-converge instead of bounding repeat traffic.
  Replaces the single-lookup-with-internal-retry model
  (`timeout_secs`/`retry_interval_secs`/`max_attempts`) with a
  per-attempt timeout sequence in
  `node.discovery.attempt_timeouts_secs` (default `[1, 2, 4, 8]`).
  Each attempt sends a fresh `LookupRequest` with a new `request_id`,
  which lets successive attempts take different forwarding paths as
  the bloom and tree state evolve. The destination is declared
  unreachable only after the full sequence is exhausted (15s total
  at the default). Disables post-failure suppression by default
  (`backoff_base_secs`/`backoff_max_secs` now both `0`); operators
  with chatty apps generating repeat lookups against unreachable
  destinations can opt back in
- Validate bloom filter fill ratio on FilterAnnounce ingress.
  Inbound FilterAnnounce messages whose derived false-positive
  rate exceeds `node.bloom.max_inbound_fpr` (new config field,
  default 0.05) are rejected silently on the wire, logged at WARN,
  and counted in a new `bloom.fill_exceeded` counter. A
  rate-limited WARN also fires if our own outgoing filter's FPR
  exceeds the cap. `BloomFilter::estimated_count` now takes
  `max_fpr` and returns `Option<f64>`, returning `None` for
  saturated filters; this propagates through `compute_mesh_size`
  into `estimated_mesh_size` (already `Option<u64>`)
- Generic systemd install tarball brought to feature parity with
  the `.deb` and AUR packages. The tarball now ships the
  `fips-gateway` binary with its (operator-opt-in)
  `fips-gateway.service`, a `fips-firewall.service` unit with the
  `/etc/fips/fips.nft` mesh-interface nftables baseline (also
  opt-in), an `/etc/fips/fips.d/` operator drop-in directory for
  per-service nft rules, and the multi-backend `fips-dns-setup` /
  `fips-dns-teardown` helpers. `install.sh` and `uninstall.sh`
  handle the new units and conffile (preserve-on-upgrade for
  `fips.nft`, like `fips.yaml`). `README.install.md` documents
  the gateway, firewall, and DNS-routing services. Closes the
  longest-standing parity gap for non-Debian / non-Arch systemd
  Linux distros (Fedora, RHEL/CentOS, openSUSE, etc.) installing
  from the release-distribution tarball.

### Fixed

- End-to-end XK session setup now keeps and resends the final
  `SessionMsg3` for a short retry window after the initiator enters
  `Established`. This prevents one-way half-established sessions when
  the final handshake packet is lost: the initiator no longer sends
  encrypted data forever to a responder still waiting in `AwaitingMsg3`,
  and the responder can also resend its `SessionAck` when early encrypted
  data arrives.
- Rekey cutover now repairs a missing or stale FMP receive-index cache
  entry before registering the promoted session with the decrypt-worker
  pool. Previously this path relied on a debug assert that the pending
  index had already been pre-registered; if that assumption failed
  under high-throughput rekey churn, debug builds could panic and
  release builds could miss the fast decrypt-worker path or produce
  post-cutover decrypt failures until the link recovered.
- Simultaneous rekeys now use the same deterministic NodeAddr
  tie-breaker after msg2 as initial session setup. If both peers have a
  pending rekey and one side starts over, the losing side abandons the
  stale pending state and responds instead of leaving the pair stuck
  with incompatible pending sessions until a later recovery path fires.
- Encrypt-worker dispatch now applies backpressure instead of dropping
  tunneled IP packets when a bounded worker queue fills. The old
  behavior was appropriate for application UDP but harmful for
  TCP-over-TUN, where internal queue loss caused avoidable
  retransmits and large directional throughput drops under load.
- UDP send workers now also treat `ENOBUFS`/`ENOMEM` from the kernel
  transmit path as backpressure instead of a fatal batch error. This is
  especially important on macOS Wi-Fi, where the NIC/socket queue can
  fill before `send(2)` reports `WouldBlock`; dropping that batch made
  MacBook outbound tunnels lose packets at rates Tailscale handled. The
  retry path yields instead of sleeping, avoiding the old whole-batch
  loss mode without imposing the artificial per-packet sleep cap that
  limited MacBook Wi-Fi throughput. The remaining MacBook-to-Ethernet
  ceiling is the single per-peer encrypt/send lane, which needs the
  wireguard-go-style split between parallel encryption and sequential
  transmission.
- Generic systemd install tarball: `install.sh` now correctly
  resolves the `fips-dns-setup` and `fips-dns-teardown` helpers
  from the tarball staging directory. Previously the script
  referenced them at `${SCRIPT_DIR}/../common/`, a path that
  exists only in the source-repo layout, not in the extracted
  tarball. Bug latent since the multi-backend DNS helpers
  landed in `7260ad2`; only manifested when operators ran
  `install.sh` from an extracted tarball rather than from a
  source checkout.
- UDP transport with `advertise_on_nostr: true` + `public: true` +
  a wildcard `bind_addr` (e.g. `0.0.0.0:2121`) is now advertised
  with its STUN-discovered public IPv4 instead of being silently
  dropped from the published Kind 37195 advert. Previously the
  advert builder filtered the wildcard out (since `0.0.0.0` is
  not a valid endpoint), but emitted no log explaining what
  happened — operators saw the daemon up, both flags set, and
  no UDP endpoint in the advert. The fix runs a one-shot STUN
  observation against an ephemeral socket on the daemon's
  configured `stun_servers` and combines the reflexive IPv4 with
  the configured listener port for the advert (`udp:<eip>:<port>`).
  Successful STUN observations are cached per-transport for one
  `advert_refresh_secs` cycle (default 30 min) so we don't re-STUN
  every refresh. Failed observations are cached for only 60s, so
  a transient STUN flake at startup retries within ~a minute and
  grows the advert with UDP as soon as STUN starts working —
  rather than waiting the full 30-min cycle. Per-server STUN
  response timeout is 5s for the advert-publish path (vs. 2s for
  the latency-sensitive per-traversal path), giving slow
  first-call STUN time to complete without giving up. On STUN
  failure, the wildcard-bind path still skips, but now logs a
  loud `warn!` pointing at the operator-side fixes (set
  `external_addr`, bind to a specific IP, or ensure `stun_servers`
  reachable). Restores zero-config public-IP autodiscovery on
  AWS EIP / GCP / Azure setups where binding to the public IP
  directly is impossible (1:1 NAT)
- New `external_addr` field on `transports.udp.*` and
  `transports.tcp.*` for explicit advertise-as override. Accepts
  either a bare IP (`"198.51.100.1"` — the configured `bind_addr`
  port is appended) or a full `host:port`
  (`"198.51.100.1:8443"`). Takes precedence over both the bound
  address and any STUN-derived autodiscovery. Required for TCP
  on cloud-NAT setups (AWS EIP, GCP/Azure external IPs) where
  binding to the public IP directly fails with `EADDRNOTAVAIL`
  (the EIP isn't on a host interface). Optional but useful for
  UDP as a deterministic alternative to STUN — operators who
  want to skip STUN egress (or whose STUN is blocked) can
  specify it explicitly. Without `external_addr`, TCP with a
  wildcard `bind_addr` + `advertise_on_nostr: true` now logs a
  loud `warn!` pointing at the two fixes instead of silently
  skipping
- Nostr-discovery now tolerates ±60s of clock skew on offer/answer
  freshness checks so a responder whose wall clock leads the
  initiator's by less than that no longer silently rejects every
  offer. Previously, a public-test daemon with un-NTP'd peers (or
  long uptime — `now_ms()` anchors to `SystemTime` once at startup,
  then advances monotonically; post-startup NTP step adjustments
  don't propagate) would see ~100% signal-timeout rate against
  skewed peers, indistinguishable from "peer is offline." New
  optional `offerReceivedAt` field on the answer payload lets the
  initiator log per-peer NTP-style skew estimates (DEBUG when ≥30s)
  for operator visibility. Backward-compatible — older responders
  that don't fill the field still produce valid answers
- Nostr-discovery NAT-traversal failure suppression: per-npub
  consecutive-failure counter triggers a 30-min extended cooldown
  after 5 failures, preventing the daemon from hammering Nostr
  relays with offers to peers that have gone away. WARN log lines
  rate-limited to one per peer per 5 min (subsequent failures
  emit DEBUG with `consecutive_failures` + remaining `cooldown_secs`).
  Threshold-crossing also fires a one-shot active re-check of the
  peer's Kind 37195 advert against `advert_relays`; absent →
  evict cache; newer → refresh + reset streak; same → cooldown
  stands. New `failure_streak_threshold`, `extended_cooldown_secs`,
  `warn_log_interval_secs`, `failure_state_max_entries` config
  fields under `node.discovery.nostr`. Per-peer state visible in
  `fipsctl show peers` JSON under `nostr_traversal`
- Tor onion adverts published over Nostr overlay discovery now
  include the public-facing port (`<onion>.onion:<port>`) instead of
  just the bare onion hostname. The publisher previously emitted a
  bare onion that the parser refused (`expected host:port`),
  producing a persistent retry-fail loop on any peer whose Tor
  advert was the only entry in the discovery cache. New
  `transports.tor.advertised_port` config field (default `443`,
  matching the Tor `HiddenServicePort` convention) controls the
  advertised port; operators with non-default virtual ports can
  override.
- Control socket path detection in fipsctl and fipstop now checks for
  the `/run/fips/` directory instead of the socket file inside it, so
  users not yet in the `fips` group get a clear "Permission denied"
  error instead of a misleading "No such file" fallback to
  `$XDG_RUNTIME_DIR` ([#30](https://github.com/jmcorgan/fips/issues/30),
  reported by [@Sebastix](https://github.com/Sebastix))
- OpenWrt ipk build excluded BLE feature that requires D-Bus, which is
  unavailable on OpenWrt targets
- IPv6 routing policy rule added at TUN setup to protect `fd00::/8`
  from interception by Tailscale's table 52 default route
- Bloom filter routing no longer swallows traffic when no bloom
  candidate is strictly closer than the current node. `find_next_hop`
  now falls through to greedy tree routing in that case instead of
  returning `NoRoute`, which previously caused dropped packets in
  topologies where the tree parent was closer but not a bloom
  candidate
- Nostr-discovered peers running an FMP-protocol version we cannot
  speak no longer trigger an indefinite retraversal storm. Open-
  discovery NAT-traversal succeeds at the UDP layer regardless of
  protocol version, so the daemon would adopt the punched socket,
  drop every incoming packet at `Unknown FMP version`, idle out
  after 31s, and re-fire the full STUN-offer-answer-punch sequence
  ~30s later — every minute, forever, against peers the handshake
  literally cannot complete with. The rx loop now detects mismatched-
  version packets arriving on adopted bootstrap transports, reverse-
  maps to the originating npub, and applies a long structural
  cooldown to the discovery layer's `failure_state` so the next
  open-discovery sweep skips the peer until either side upgrades.
  One-shot WARN per fresh observation; subsequent mismatches inside
  the cooldown window are silent. New `protocol_mismatch_cooldown_secs`
  config field under `node.discovery.nostr` (default 86400 = 24h),
  separate from the transient-failure `extended_cooldown_secs`.
- Proactive end-to-end `PathMtuNotification` now mirrors into the
  TUN-side `path_mtu_lookup` (TCP MSS clamp store), parallel to the
  reactive `MtuExceeded` mirror that already existed. Previously the
  proactive handler only updated the session-canonical
  `MmpSessionState.path_mtu`; on stable long-lived paths where the
  destination's echo had tightened the session MTU but no transit
  router had emitted a fresh `MtuExceeded` (because all current
  traffic was already sized by the tighter session value), new TCP
  flows opened in that window kept getting clamped by the staler
  discovery-time value. The proactive mirror closes that gap with
  the same tighter-only semantics — never loosens the clamp.
- Nostr-discovered peers running an FMP-protocol version we cannot
  speak no longer trigger an indefinite retraversal storm. Open-
  discovery NAT-traversal succeeds at the UDP layer regardless of
  protocol version, so the daemon would adopt the punched socket,
  drop every incoming packet at `Unknown FMP version`, idle out
  after 31s, and re-fire the full STUN-offer-answer-punch sequence
  ~30s later — every minute, forever, against peers the handshake
  literally cannot complete with. The rx loop now detects mismatched-
  version packets arriving on adopted bootstrap transports, reverse-
  maps to the originating npub, and applies a long structural
  cooldown to the discovery layer's `failure_state` so the next
  open-discovery sweep skips the peer until either side upgrades.
  One-shot WARN per fresh observation; subsequent mismatches inside
  the cooldown window are silent. New `protocol_mismatch_cooldown_secs`
  config field under `node.discovery.nostr` (default 86400 = 24h),
  separate from the transient-failure `extended_cooldown_secs`.
- Auto-connect peers now reconnect after a graceful `Disconnect`
  notification from the remote side. `handle_disconnect` previously
  removed the peer without scheduling a reconnect, orphaning the
  entry on a clean upstream shutdown; the other removal paths
  (link-dead, decrypt failure, peer restart) already scheduled
  reconnect ([#60](https://github.com/jmcorgan/fips/issues/60),
  reported by [@SwapMarket](https://github.com/SwapMarket))
- `fipsctl connect` now rejects FIPS mesh (`fd00::/8`) addresses for
  `udp`, `tcp`, and `ethernet` transports with a clear error message
  instead of echoing success while the daemon silently failed the
  bind with `EAFNOSUPPORT`
  ([#61](https://github.com/jmcorgan/fips/issues/61),
  reported by [@SwapMarket](https://github.com/SwapMarket))
- Rekey msg1 on non-accepting transports (e.g. UDP holepunch) was
  rejected at the top of `handle_msg1()`, which broke rekey handshakes
  on established links and produced repeated "dual rekey initiation"
  log floods. The gate now only blocks truly new inbound handshakes
  from unknown addresses; rekey and restart msg1s for established
  peers are processed normally
  ([#47](https://github.com/jmcorgan/fips/issues/47),
  [#49](https://github.com/jmcorgan/fips/pull/49))
- `fipstop` now uses `ratatui::try_init()` instead of `ratatui::init()`,
  so terminal initialization failures (e.g. Docker on macOS Sequoia,
  or environments without a usable tty) produce a clean error message
  instead of a hard crash
- Tighten TreeAnnounce ancestry validation to match the spanning
  tree specification. The receive path now verifies that the
  ancestry is structurally consistent with the signed parent
  declaration before mutating tree state.
- Fix DNS resolution on Ubuntu 22 with systemd-resolved. The DNS
  responder now binds `::` (dual-stack) instead of `127.0.0.1` so
  systemd-resolved's interface-scoped routing via fips0 reaches
  it. DNS queries are accepted only from the localhost.
- Make the tree ancestry acceptance unit test deterministic.
  `test_tree_announce_validate_semantics_accepts_valid_non_root`
  generated a random signing identity while pinning the fixed root
  to `node_addr[0] = 0x01`; about 2 in 256 random identities were
  numerically smaller than the claimed root, triggering
  `AncestryRootNotMinimum`. The test now regenerates the identity
  until its `node_addr` is strictly larger than both the fixed
  parent and root.

## [0.2.0] - 2026-03-22

### Added

#### Operator Tooling

- `fipsctl connect` and `disconnect` commands for runtime peer
  management via control socket, with hostname resolution from
  `/etc/fips/hosts`

#### IPv6 Adapter

- Pre-seed identity cache from configured peer npubs at startup, so TUN packets can be dispatched immediately without waiting for handshake completion ([@v0l](https://github.com/v0l))

#### Mesh Peer Transports

- New Tor transport with SOCKS5 and directory-mode onion service for anonymous inbound and outbound peering
- DNS hostname support in peer addresses for UDP and TCP transports
- Non-blocking transport connect for connection-oriented transports (TCP, Tor)

#### Packaging and Deployment

- Reproducible build infrastructure: Rust toolchain pinning via
  `rust-toolchain.toml`, `SOURCE_DATE_EPOCH` in CI and packaging
  scripts, deterministic archive timestamps
- Top-level packaging Makefile for unified build across formats
- Kubernetes sidecar deployment example with Nostr relay demo
- Nostr release publishing in OpenWrt package workflow
- SHA-256 hash output in CI build and OpenWrt workflows

#### Testing and CI

- Maelstrom chaos scenario with dynamic topology mutation and
  ephemeral node identities via connect/disconnect commands
- Consolidated Docker test harness infrastructure

### Changed

- Discovery protocol: replace flooding with bloom-filter-guided tree
  routing. Includes originator retry (T=0/T=5s/T=10s), exponential
  backoff after timeouts and bloom misses, and transit-side per-target
  rate limiting. Removed 257-byte visited bloom filter from LookupRequest wire format. *This is a breaking change; nodes running versions prior to this release will not be compatible.*

### Fixed

- DNS responder returned NXDOMAIN for A queries on valid `.fips` names,
  causing resolvers to give up without trying AAAA. Now returns NOERROR
  with empty answers for non-AAAA queries on resolvable names.
  (#9, reported by [@alopatindev](https://github.com/alopatindev))
- Stale end-to-end session left in session table after peer removal blocked session re-establishment on reconnect — `remove_active_peer` now cleans up `self.sessions` and `self.pending_tun_packets`. (#5, [@v0l](https://github.com/v0l))
- `schedule_reconnect` reset exponential backoff to zero on each link-dead
  cycle instead of preserving accumulated retry count.
  (#5, [@v0l](https://github.com/v0l))
- FMP/FSP rekey dual-initiation race on high-latency links (Tor): both
  sides' timers fired simultaneously, both msg1s crossed in flight, each
  side's responder path destroyed the initiator state. Fixed with
  deterministic tie-breaker (smaller NodeAddr wins as initiator).
- Parent selection SRTT gate bypass: `evaluate_parent` used default cost
  1.0 for peers filtered out by `has_srtt()`, defeating the MMP eligibility
  gate. Now skips unmeasured candidates when any peer has cost data.
- FSP rekey cutover race: initiator cut over before responder received msg3,
  causing AEAD failures. Fixed by deferring initiator cutover by 2 seconds.
- MMP metric discontinuity after rekey: receiver state carried stale
  counters across rekey, inflating reorder counts and jitter. Fixed via
  `reset_for_rekey()`.
- Auto-connect peers exhausted `max_retries` on initial connection failures
  and were permanently abandoned. Now retry indefinitely with exponential
  backoff capped at 300 seconds.
- Control socket permissions: non-root users couldn't connect. Daemon now
  chowns socket and directory to `root:fips` group at bind time.
- Post-rekey jitter spikes: old-session frames arriving via the drain window
  produced 2,000–7,000ms jitter spikes that corrupted the EWMA estimator.
  Added a 15-second grace period after rekey cutover that suppresses jitter
  updates until drain-window frames have flushed. (#10)
- ICMPv6 Packet Too Big source was set to the local FIPS address, which
  Linux ignores (loopback PTB check). Now uses the original packet's
  destination so the kernel honors the PMTU update.
  (#16, [@v0l](https://github.com/v0l))
- Reverse delivery ratio used lifetime cumulative counters instead of
  per-interval deltas, making ETX unresponsive to recent loss. (#14)
- MMP delta guards used `prev_rr > 0` to detect first report, conflating
  it with a legitimate zero counter. Replaced with `has_prev_rr`. (#14)

## [0.1.0] - 2026-03-12

### Added (Initial Release)

#### Session Layer (FSP)

- End-to-end encrypted datagram service between mesh nodes addressed by Nostr npub
- Noise XK sessions with mutual authentication, replay protection, and forward secrecy
- Automatic session rekeying with configurable time/message thresholds and drain window for in-flight packets
- Port multiplexing for multiple services over a single session
- Session-layer metrics: sender/receiver reports with RTT, jitter, delivery ratio, and burst loss tracking
- Passive RTT measurement via spin bit

#### IPv6 Adapter

- IPv6 adapter interface allowing tunneling TCP/IPv6 through FIPS mesh
  for traditional IP applications (TUN interface)
- DNS resolver allowing IP applications to reach nodes by npub.fips name
- Host-to-npub static mappings: resolve `hostname.fips` via host map
  populated from peer config aliases and `/etc/fips/hosts` file

#### Mesh Layer (FMP)

- Self-organized core mesh routing protocol with adaptive least cost forwarding
- Noise IK hop-by-hop link encryption with mutual authentication and replay protection between peer nodes
- Distributed spanning tree construction with cost-based parent selection and adaptive reconfiguration
- Destination route discovery via bloom filter-based directed search protocol
- Path MTU discovery with per-link MTU tracking and MtuExceeded error signaling
- Link-layer MMP: SRTT, jitter, one-way delay trends, packet loss, and ETX metrics
- Link-layer heartbeat with configurable liveness timeout for dead peer detection
- Epoch-based peer restart detection
- Automatic link rekeying with K-bit epoch coordination and drain window
- Static peer auto-reconnect with exponential backoff
- Multi-address peers with transport priority-based failover
- Msg1 rate limiting for handshake DoS protection

#### Mesh Peer Transports

- UDP overlay transport with inbound and static outbound peer configuration
- TCP overlay transport with listening port and static outbound peer support
- Ethernet/WiFi transport (MAC address based, no IP stack) with optional automatic peer discovery and auto-connect

#### Operator Tooling

- Ephemeral or persistent node identity with key file management
- Unix domain control socket for runtime observability
- `fipsctl` CLI tool for control socket interaction and node management
- Comprehensive node and transport statistics via control socket
- `fipstop` TUI monitoring tool with real-time session, peer, and transport configuration and metrics display

#### Packaging and Deployment

- Debian/Ubuntu `.deb` packaging via cargo-deb
- Systemd service packaging with tarball installer
- OpenWRT package with opkg feed and init script
- Docker sidecar deployment for containerized services
- Build version metadata: git commit hash, dirty flag, and target triple
  embedded in all binaries via `--version`

#### Testing and CI

- Comprehensive unit and integration tests covering all protocol layers and transports
- Docker test harness with static and stochastic topologies
- Chaos testing with simulated severe network conditions: latency, packet loss, reordering, and peer churn
- CI with GitHub Actions: x86_64 and aarch64, integration test matrix, nextest JUnit reporting
- Local CI runner script (`testing/ci-local.sh`)

#### Project

- Design documentation suite covering all protocol layers
- CHANGELOG.md following Keep a Changelog format
- Repository mirrored to [ngit](https://gitworkshop.dev/npub1y0gja7r4re0wyelmvdqa03qmjs62rwvcd8szzt4nf4t2hd43969qj000ly/relay.ngit.dev/fips)
