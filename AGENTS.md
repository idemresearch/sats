# Working in sats

Instructions for coding agents and contributors changing this repository.
Read this file before editing code. Then read only the focused documents
linked for the area you are changing.

## Fast start

1. Read the task and identify the owning module before editing.
2. Inspect `git status` and preserve unrelated work.
3. Run the narrowest relevant test before and after the change.
4. Keep domain behavior in `sats-core` and environment effects in `sats`.
5. Update tests and shipped-behavior documentation in the same change.
6. Run the repository verification commands before declaring the work ready.

Primary references:

- [Direction](docs/direction.md): the invariant and stable design decisions.
- [Architecture](docs/architecture.md): module ownership and request flows.
- [Security](docs/security.md): key, grant, signing, and provider invariants.
- [CLI](docs/cli.md): current user-facing commands and configuration.
- [MCP](docs/mcp.md): agent tool contracts and denial semantics.
- [Providers](docs/providers.md): chain sources and Subfrost setup.
- [Development](docs/development.md): local workflow and verification.

## Product contract

sats is an on-chain Bitcoin wallet with two native surfaces:

- a human-operated CLI;
- an MCP server operating under a named, human-created spending grant.

The canonical rule: **agents create requests, humans authorize requests,
sats executes requests.** The MCP server reads the wallet and files
requests under the grant its bearer token names; it holds no key
material and never prepares, signs, or broadcasts. A request is the
first-class workflow object (`sats-core::request`): `pending_approval`,
`denied`, `dismissed`, `signing`, `sent`, `broadcast_pending`,
`unresolved`, or `failed`, bound to the grant instance that created it. The human-authorized execution path (`crates/sats-wallet/src/request/`)
prepares, re-verifies, re-checks the grant, signs, persists, and broadcasts;
today that path is `sats agent approve`, which unseals the seed with
the human's password for exactly one execution. The agent observes the
result and takes no action after filing.

Prepared spends are PSBTs, kept in memory and never written to disk. sats
signs only what it prepared and verified itself: there is no PSBT export
and no command that signs a PSBT built elsewhere. Once signed,
durable state contains private raw transaction hex rather than a signed
PSBT. The persisted BDK wallet is watch-only. Human sends and approved
agent requests share validation, sync, the dust exclusion, fee estimation, and
preparation. There is no autonomous agent spend mode and no resident
unlocked signer. See `docs/direction.md`.

Signet is the default; testnet4 and regtest are the other choices. Mainnet
is refused: the rule is `sats_core::network`, checked at parsing, config
load, wallet open and create, provider resolution, and local-signer
construction. Never add a mainnet path outside that rule.

## Pre-release compatibility policy

sats has not shipped a release. There are no users and no compatibility
contract to preserve. Until the first release:

- Do not keep obsolete behavior for compatibility.
- Prefer deletion over aliases, migrations, and deprecated code paths.
- Development state may be invalidated: unsupported pre-release state
  fails with a clear error naming the fix — recreate it — never with a
  silent migration.
- Migration code exists only for a released format or real user data.
- Security simplification always wins over compatibility with unreleased
  behavior.

One recorded exception: a pre-daemon grant file carrying `wrapped_seed`
is detected and refused with wallet-rotation guidance, because that file
is a possible seed disclosure and "recreate the grant" would be dangerous
advice for exactly that file.

## Repository ownership

| Path | Owns |
|---|---|
| `crates/sats-core/src/engine.rs` | Pure transaction planning and conservative UTXO exclusion |
| `crates/sats-core/src/authz.rs` | The grant shape and pure grant decisions (the verdict ladder) |
| `crates/sats-core/src/request.rs` | The request record and its state machine |
| `crates/sats-core/src/intent.rs` | Canonical BTC and protocol-qualified asset-transfer intents and digests |
| `crates/sats-core/src/network.rs` | The network policy: test networks only, mainnet refused |
| `crates/sats-core/src/event.rs` | The causal event kinds appended per request transition |
| `crates/sats-core/src/token.rs` | Agent capability tokens: mint, hash, constant-time verify |
| `crates/sats-core/src/relay.rs` | The relay protocol: device relay key, signed capability, sealed filings, signed device calls |
| `crates/sats-core/src/verify.rs` | Recomputing a PSBT's payments and fee from the wallet's own descriptors |
| `crates/sats-core/src/plan.rs` | Ephemeral prepared spends and finalized transaction records |
| `crates/sats-core/src/seed.rs` | BIP-39 seed handling and BIP-86 descriptors |
| `crates/sats-core/src/seal.rs` | Versioned authenticated secret sealing |
| `crates/sats-core/src/signer.rs` | Signer trait and local in-memory signer |
| `crates/sats-wallet/src/provider/` | Native chain providers and per-network resolution |
| `crates/sats-wallet/src/wallets.rs` | Named wallets: one seed each under `wallets/<name>/`, selection, the pre-wallets layout refusal |
| `crates/sats-wallet/src/store.rs` | Paths, atomic files, permissions, finalized transactions, grants, requests, and the event log |
| `crates/sats-wallet/src/walletd.rs` | SQLite-backed watch-only BDK wallet |
| `crates/sats-wallet/src/prepare.rs` | The shared preparation pipeline: validate, sync, exclude dust, estimate, build |
| `crates/sats-wallet/src/assets.rs` | Which wallet outputs carry alkanes, and the send exclusion |
| `crates/sats-wallet/src/alkanes/` | Views and human-authorized staging, review, signing, persistence, and broadcast workflows |
| `crates/sats-wallet/src/request/` | The native request workflow: create, dismiss, reconcile, and the human-authorized executor |
| `crates/sats-wallet/src/spend.rs` | The shared signing and broadcast tail: persist before broadcast, rebroadcast |
| `crates/sats-wallet/src/relay.rs` | The device's side of a relay: link, mint connection codes, sync filings through `request` |
| `crates/sats-relay/` | The keyless relay binary: MCP for agents (OAuth sign-in), the signed device API, the sealed mailbox |
| `crates/sats-cli/src/main.rs` | Composition and command dispatch only |
| `crates/sats-cli/src/cli.rs` | Clap command and flag definitions |
| `crates/sats-cli/src/commands/` | Human CLI workflows and rendering |
| `crates/sats-cli/src/mcp/` | MCP transport and schemas — reads the wallet and files requests |
| `crates/sats-cli/tests/` | Native CLI and MCP integration tests |
| `crates/sats-alkanes/src/` | Pure Alkanes protocol composition: ids, cellpacks, protostones and their decoding, transfers and their check, inspection, balance and simulation views, known asset names |
| `crates/sats-playground/src/lib.rs` | Browser playground: wasm bindings over sats-core and the simulated chain |
| `website/` | Project website, including the interactive playground terminal |
| `video/` | Launch videos, rendered from terminal sessions recorded from the real binary |

`main.rs` is a composition root. Do not put feature logic there.

## Non-negotiable invariants

These come first; everything else serves them:

- Agents never have signing authority. Nothing agent-facing may hold,
  receive, or reconstruct key material, and no long-lived process holds
  an unsealed seed.
- No agent-originated request may reach the signer without explicit
  human authorization bound to that exact request.
- Only a human-authorized execution path may invoke the signer for an
  agent-originated request. Today `sats agent approve` is that path;
  the invariant is about the path's authorization, not the command.
- A grant defines what an agent is allowed to propose. Human approval
  authorizes one valid proposal inside the grant — it cannot exceed the
  grant.
- MCP and agent-facing code must never expose a generic signing
  primitive.
- Pre-release, prefer removing obsolete security models over supporting
  them (see the pre-release compatibility policy above).

### Portable core

`sats-core` must remain environment-agnostic:

- no filesystem access;
- no networking;
- no system clock reads;
- no async runtime;
- no terminal output;
- no CLI, MCP, or WebAssembly binding types.

Pass facts and time into the core as typed inputs. Persistence, chain access,
and rendering belong to callers.

### Wallet library

`sats-wallet` is the native workflow every front end shares: the CLI and
MCP server today, other surfaces later. It owns files, chain access, and
the request workflow, but never the human:

- no terminal output: warnings go through the `log` facade, sync progress
  through `provider::Progress`, and results are typed values;
- no prompts and no password or mnemonic reading: a surface obtains the
  human's authorization and hands the executor a signer factory;
- no home-directory lookup: a surface chooses the store's directories;
- no CLI, MCP, or other surface types.

A workflow two surfaces could need belongs here, not in a command.

### Keys and signing

- Persist only public wallet descriptors in SQLite.
- Never persist plaintext mnemonic or private descriptors.
- Keep private key material inside the shortest practical scope and zeroize
  it where supported.
- Preserve the `Signer` boundary; do not make callers depend directly on the
  local mnemonic signer.
- Sign only transactions sats prepared through the shared pipeline. Never
  add a command or tool that signs a PSBT or transaction built elsewhere,
  or a generic contract call: each would bypass the dust and asset
  exclusions and intent verification. A new protocol operation gets its
  own composer and independent checker.
- Treat a signed transaction as spendable even when broadcast fails.
- Persist finalized transaction hex before attempting broadcast, in the
  process that produced the signature. Do not persist a signed PSBT for a
  fully finalized single-sig send.
- The irreversible boundary is the invocation of `Signer::sign`.
  `signing` is persisted before the signer runs. A stop before that
  invocation (audit append, signer construction), when the executing
  process knows no signature exists, is `failed`; from the invocation
  on, nothing the signer reports is trusted to mean "no signature" — an
  error, an unfinalized result, a finalization or persistence failure,
  or a crash is `unresolved`: never sign again automatically. `failed`
  is re-approvable only because it is provable that `Signer::sign` was
  never invoked. `sent` and `broadcast_pending`
  mean a persisted signature — only rebroadcast. A `signing` record is
  reconciled from the transaction attributed to it (agent, request id,
  intent digest), never guessed.
- A grant is a credential and a scope — token hash, network, expiry,
  mode, recipient allowlist, per-request amount cap, and the Alkanes
  scope (whether transfers and wraps may be proposed, which assets, and
  per-request quantity caps) — not an account. It
  holds no budget, spending ledger, or fee cap: the human reviews the
  real amount and fee of every execution, so cumulative accounting
  would only repeat that judgement. A budget belongs with an autonomous
  path, and there is none.
- Request ids are global (`r-` + 32 hex). A filing derives its id from
  the grant id, the agent, and the agent's idempotency key; the key is
  never the id, and `check_request` deals in ids only. A request
  records the `grant_id` (128 random bits) of the grant that created it
  and executes only under that instance; creation holds the grant lock
  so a revoke or re-issue cannot interleave.
- A grant carries no key material. Never reintroduce a field from which a
  seed can be recovered; only a token hash belongs beside a policy.
- A bearer token is emitted once, at creation, and never persisted.
- Write finalized transaction records and agent requests with restrictive
  permissions; both expose wallet and payment metadata.

### Agent authorization

- `authz::evaluate` is the single deterministic policy decision for every
  operation (`evaluate_send` is its bitcoin-send form), run at
  request creation and again at execution on the amount derived from
  the PSBT, under the grant lock before `signing` is persisted.
- Never execute against an amount or fee a caller reported. Derive both
  from the PSBT with `sats_core::verify` and refuse on disagreement with
  the recorded request.
- Nothing in the MCP process may hold key material or reconstruct a
  mnemonic. The MCP process files requests; it never prepares, signs, or
  broadcasts.
- Operational conditions carry a typed `error_code`; policy refusals are
  a `denied` request with a `reason`. Never conflate them.
- The grant alone never allows a spend: every grant boundary is hard —
  expiry, mode, recipient allowlist, Alkanes scope, amount cap — and a proposal inside
  all of them is `Decision::Ask`, the request state `pending_approval`.
  The Alkanes scope denies by default: a grant issued without an Alkanes
  flag proposes bitcoin sends only.
  A pending request is normal workflow, never presented as a denied
  send. Never reintroduce an autonomous path
  to the signer, and never make a boundary approvable.
- Preserve check order: the specific boundary answers before the
  terminal ask, so a refusal names what was crossed.
- Persist the request as `signing` before the signer is invoked;
  construct the signer only after `signing` is durable
  (`request::execute::commit` takes it as a factory for exactly this
  reason).
- Mark a request re-approvable (`failed`) only when it is provable that
  the signer was never invoked. A signer reporting failure cannot prove
  that no signature was produced.
- The human review (recipient, amount, real fee and its rate, total)
  precedes the password in every mode; `--json` moves it to stderr, never drops it.
- Never sign again after a broadcast failure: only rebroadcast.
- Re-read the grant at creation and again under the grant lock at
  execution, so revocation takes effect immediately.
- Denials are typed, successful MCP results. Do not turn expected denials
  into transport errors or retries.
- The agent never retries to make a payment happen: after filing it only
  observes. Do not add an agent-facing tool that approves, unlocks,
  signs, executes, or broadcasts.
- Agents must not receive `--allow-dust`, a fee rate, password, seed, or
  raw signing authority outside the grant contract. A fee-rate override
  is the approving human's, for one execution, and is never recorded on
  the request.

### Relay

- A relay is an intermediary, never an authority. It holds no wallet,
  seed, signer, or grant policy, and `sats-relay` must never depend on
  `sats-wallet`. It serves no tool that approves, signs, or broadcasts.
- The device decides every relayed filing through `request::create` (or
  `create_wrap`), exactly as a local filing, authenticated by the grant
  instance named in a connection code the device verified it signed
  (`Credential::RelayGrant`, constructible only inside `sats-wallet`).
  Never trust a relay-supplied field without the same checks; treat
  every filing as a proposal from an untrusted transport.
- Connection codes never carry a grant token, and never appear in a URL.
- Results the device posts are sealed under the grant's result key; the
  relay stores ciphertext and the bare status only.
- The device relay key is a communication credential only. Never derive
  it from the seed or let it unlock anything.
- What the device posts is the local `check_request` view; keep relay and
  local results identical in shape.

### Providers and UTXO safety

- Planning must not continue on stale chain state after sync failure.
- The local dust heuristic (546/330 sats) excludes candidates before coin
  selection; only a human's per-invocation `--allow-dust` bypasses it.
- Every spend path excludes unconfirmed payments
  (`engine::unconfirmed_received`), whatever the provider, and no flag lifts
  it: their sender can still replace them. Unconfirmed change stays
  spendable, matching what `balance` counts as spendable.
- When the selected provider serves Alkanes, every send excludes outputs
  the indexer says carry alkanes, or can't confirm knowing
  (`sats-wallet::assets`). Other providers retain the local dust heuristic.
  Never add a guard that can add candidates, authorize a spend, or fail open.
- Each network has exactly one chain source for sync, fees, and broadcast.
  A `--provider` override replaces only that source, and a saved credential
  never follows an override URL or a newly configured endpoint.
- Validate that a provider serves the selected Bitcoin network.
- Treat authentication material as secret in errors and debug output. Keep
  Subfrost path credentials behind its redacted display URL, never print
  bearer tokens, and do not assume arbitrary endpoint paths are safe.

### Output and transport

- MCP owns stdout while serving. Diagnostics belong on stderr.
- Keep JSON field names and denial codes stable; changing them is an API
  change and requires explicit compatibility consideration.
- Prefer typed request/result values for reusable workflows. Render text and
  JSON at the outer surface rather than printing inside domain logic.
- A new safety rule must affect every relevant surface, not only the CLI.

## Adding or changing a feature

Answer these before implementation:

1. Which module owns the behavior?
2. What typed request, result, or state transition defines it?
3. Which security invariants does it touch?
4. Does it require persistence or a compatibility migration?
5. Which surfaces need it: CLI, MCP, or both?
6. What unit, CLI, and MCP tests prove it?
7. Which shipped-behavior docs change with it?

If ownership or the contract is unclear, define those first.

### New domain rule

Put deterministic behavior in `sats-core` and unit-test edge cases there.
Call it from the shared workflow in `sats-wallet` so CLI and MCP cannot
diverge.

### New CLI command or flag

1. Define parsing and help text in `crates/sats-cli/src/cli.rs`.
2. Implement the workflow in `crates/sats-cli/src/commands/`.
3. Wire dispatch in `crates/sats-cli/src/main.rs` without adding leaf logic.
4. Provide machine-readable output when the command is useful to scripts.
5. Add integration coverage in `crates/sats-cli/tests/cli.rs`.
6. Update `docs/cli.md` and the README only when it changes the primary
   quickstart or product promise.

### New MCP tool

1. Define typed parameters and results in `crates/sats-cli/src/mcp/server.rs`.
2. Keep the tool description explicit: the agent files and observes; it
   never approves, unlocks, signs, executes, or broadcasts.
3. Run blocking wallet work through the existing blocking boundary.
4. Reuse `crate::request` for anything that touches a request.
5. Add or extend `crates/sats-cli/tests/mcp.rs`.
6. Update `docs/mcp.md`.

### New provider

1. Implement the driver under `crates/sats-wallet/src/provider/` as an audited
   enum variant, not a plugin surface.
2. Add it as a per-network choice in `config.rs` and the `sats providers`
   commands; do not reintroduce user-facing capability routing.
3. Keep resolution pure and network I/O inside driver operations.
4. Give the driver a display-safe URL and keep credentials out of every error
   surface.
5. Test network mismatch, unavailable service, a choice that can't be served,
   and the successful path with deterministic mocks.
6. Update `docs/providers.md`.

### State format change

The pre-release compatibility policy applies: serialized shapes may
change freely, and unsupported development state fails with a clear
error naming the recreate step. Grant records carry
`GRANT_FORMAT_VERSION` (currently 5, a credential and scope without a
budget, with an explicit Alkanes scope); records claiming a newer version
are refused because they may carry restrictions this build cannot see,
and older ones are refused with the recreate step: versions 1 through 3
carried a budget this build would otherwise silently drop, and version 4
let any grant file Alkanes transfers and wraps. Never reuse a retired
version number. Request and event records carry
their own versions and are read tolerantly for the same forward-safety
reason. The one backward-reading exception is the pre-daemon
`wrapped_seed` grant, refused with wallet-rotation guidance. Preserve
atomic writes and restrictive permissions for sensitive files. After
the first release, define backward-reading behavior before changing a
released shape.

## Documentation policy

Public repository documentation describes shipped behavior and stable design
decisions. Do not add private roadmaps, target dates, speculative work queues,
or unaccepted feature designs to the repository. Future work belongs in the
maintainer-provided issue or private project.

Do not document intended behavior as implemented. Source-of-truth order is:

1. tests and typed contracts;
2. implementation;
3. CLI help and MCP schemas;
4. prose documentation.

If these disagree, resolve the disagreement in the same change.

## Verification

Run the focused test first, then the full local gate:

```sh
sh -n setup.sh scripts/test-setup.sh
sh scripts/test-setup.sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --release --locked
cargo clippy -p sats-cli --all-targets --no-default-features -- -D warnings
cargo test -p sats-cli --locked --no-default-features --bins --test alkanes
cargo check -p sats-core --target wasm32-unknown-unknown
cargo check -p sats-playground --target wasm32-unknown-unknown
```

Agent-path work is covered by `crates/sats-wallet/src/request/execute.rs` (unit
tests with a signer probe and crash reconciliation) and
`crates/sats-cli/tests/mcp.rs` (the served process, the CLI approval, and the
observed result, each against its own `SATS_DIR`). `sh scripts/demo-mcp.sh` prints the
same loop as a transcript and is itself a test (`crates/sats-cli/tests/demo.rs`).

After changing `sats-core` or `sats-playground`, regenerate the committed playground
module with `sh scripts/build-playground.sh` (see
[Development](docs/development.md)).

For user-facing changes, also run the freshly built binary through at least
one relevant happy path using an isolated `SATS_DIR`. Never claim a change is
complete based only on compilation.

If an environment cannot run a required check, state exactly what was not run
and why. Do not silently substitute a weaker check.

## Definition of done

- The owning module and security boundary remain clear.
- Focused tests cover success and meaningful failure paths.
- CLI and MCP behavior remain aligned where both apply.
- Serialized and JSON compatibility was considered explicitly.
- Shipped-behavior docs are accurate and contain no roadmap promises.
- The full local verification gate passes, or limitations are reported.
- The built binary was exercised on the changed path when feasible.
