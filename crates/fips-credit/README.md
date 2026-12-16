# FIPS service credit

`CreditForwarder` implements the existing native forwarding admission hook.
Controllers install an `Allowance` returned by the shared `peer-payments`
durable store; packet admission performs no database, network or signature work.
No FIPS wire format or routing semantics change.

Each window binds the local provider, authenticated ingress neighbor, next hop
and final destination. Claimed packet source cannot select a different payer.
The service is explicitly `fips.forwarding.attempt_bytes`: admitted encrypted
session bytes, not evidence of delivery. Neither failed nor successful local
submission refunds a window or produces a financial receipt. Settlement requires
the separate, signed service protocol and the application's verified meter.

Install the policy with `FipsEndpoint::builder().forwarding_policy(...)` for
the service it controls. Call `remove` to disable a route. Closing the agreement
or dropping the owning payment store revokes its windows. Reserved units remain
charged to their original window.

Run `cargo test --locked -p fips-credit` from the repository root. The tests
cover authenticated ingress, quota exhaustion and uncertain sends. A three-node
test sends native FIPS traffic across a relay and verifies that revoking the
agreement stops forwarding.

Run the full relay acceptance with
`cargo test --locked -p fips-credit --test admission full_relay_delivers_all_128_credit_routes -- --ignored`.
It starts 129 native endpoints on the in-memory transport. A single relay
reserves 128 signed credit windows in one book and forwards an identifiable
datagram in each of the 128 paid directions.

The two vendored credit libraries are development snapshots from `cashu-service`.
Each `SOURCE.json` records the hashes of the upstream source files. The adapter
uses these snapshots through local Cargo dependencies.

## Run a credit relay and wallet

Build `cargo build --locked -p fips-credit`. The `fips-credit` binary runs a native
FIPS endpoint with the credit forwarding policy, a local wallet socket, and the same
private service used by nostr-vpn and Hashtree. Each identity has one account
journal and one active writer. Use separate identities for separate daemons.

The three applications share FIPS service port **44748** inside authenticated
mesh connections. FIPS establishes those connections using its configured
peers and enabled discovery transports. The credit service uses existing
connections, so it needs no additional inbound firewall port. A node asks
its debtors for quotes and can receive private payout offers from them.

Example settings (JSON). Supply the actual absolute paths on the host. The native
FIPS configuration must select a persistent identity and configure its peers.
The state directory must be owned by the operator and accessible only to them.

```json
{
  "fips_config": "/path/to/fips.yaml",
  "state_dir": "/path/to/private-wallet",
  "price_sat": 1,
  "per_bytes": 65536,
  "trial": { "initial_peer_sat": 2, "pool_sat": 10 },
  "routing": {
    "forward_existing_credit": true,
    "market": {
      "forward_fee_sat": 1,
      "payout_fee_sat": 0,
      "max_invoice_fee_sat": 3
    }
  }
}
```

- Initialize once with `fips-credit init CONFIG`, then start `fips-credit run CONFIG`.
  The optional trial pool shares one exposure cap across newcomers. Larger limits
  can be earned from payments independently confirmed by the local receiving wallet.
  Explicit `trust` entries take FIPS npubs. Omit the trial configuration to use
  the allowlist alone.
- `fips-credit buy CONFIG PROVIDER_NPUB DESTINATION_NPUB BYTES MAX_SAT` buys the
  provider's last hop to a directly attached destination. Save the agreement ID.
  `close CONFIG AGREEMENT` seals and compares both meters and signs the agreed usage.
  Retry an interrupted open with `reopen` and a journaled final receipt with `close`.
  A crash before either final meter is journaled can leave the old agreement reserved.
- `fips-credit pay CONFIG` reads a fixed, whole-sat Lightning invoice, shows its
  exact credit cost and asks for confirmation. `status CONFIG PAYMENT_HASH` retries
  the original signed request. Only participating peers on the selected path receive
  the invoice. Discovery sends an amount and fee ceiling over encrypted adjacent
  sessions. Colluding participants can correlate a request, amount or payment hash.
- `connect-lightning CONFIG [ABSOLUTE_SOCKET]` verifies and saves a local
  receiving wallet. Restart the credit daemon to apply the saved selection.
  With no argument, discovery uses `LIGHTNING_RPC` or standard Core Lightning
  network directories. Multiple sockets require an explicit choice. Use
  `cashout CONFIG` with an invoice issued by that wallet for independent receipt
  verification, and `cashout-status CONFIG PAYMENT_HASH` to resume.
- To automatically withdraw earnings, add an explicit `auto_cashout` object to
  settings, for example `{"min_sat":50,"max_sat":200,"max_fee_sat":2,"interval_secs":3600}`.
  The daemon creates a receiving invoice when it can quote sufficient earned credit.
  It reuses a wallet label within each interval and recovers pending withdrawals
  before starting another. Remove the setting and restart to stop automatic withdrawals.
- A terminal payout peer needs its own CLN wallet and sufficient outbound channel
  liquidity. Set `routing.lightning` to an object with `rpc_socket`, `max_amount_sat`,
  `max_fee_msat`, `max_lifetime_payout_sat` and `max_lifetime_fees_msat`. These
  caps authorize wallet spending. A zero principal cap permits reconciliation of
  an already-paid obligation. Send an optional two-minute fee indication to an
  existing creditor with `offer CONFIG CREDITOR_NPUB`. Setting
  `routing.market.advertise_payout` to true also refreshes offers automatically
  for up to 16 connected creditors per minute.
- `balance CONFIG` lists earned claims, obligations, completed conversion fees
  and actual Lightning network fees. A forwarding fee reduces the forwarder's
  net debt. The wallet receives Lightning when a cashout completes.

## Settlement and limits

An 8-sat credit debit can pay a 5-sat invoice. If the intermediary spends 7 sats
of another claim and the payout peer pays the invoice, the intermediary earns
1 sat of spread and the payout peer earns 2 sats before its Lightning fee. Each
participant signs its own terms. The receiving wallet can verify its payment and
the outgoing wallet reconciles its unique payment label. Repayment depends on
each issuer's willingness to settle. A silent participant can lock a signed
agreement. Timeouts never release those funds for another payment.

Discovery is capped at four hops and twelve quote probes per search. Peers can
answer requests or send short-lived direct fee indications to their creditors.
Each redemption uses one existing completed claim per hop. The current journal
retains at most 128 redemption hashes per node. The market supports invoice
payments and reciprocal clearing. Each claim is tied to its original issuer and holder.
A Cashu wallet can request a mint quote and submit its Lightning invoice through
this path, then complete issuance with its selected mint.
