# Architecture

How sats is built: a portable core, a wallet library that every front end
shares, the CLI and MCP server on top of it, and the one spend path that
humans and agents share.

## System shape

```mermaid
flowchart TD
    CLI["Human CLI (send, approve)"] --> Native["sats-wallet workflows"]
    MCP["MCP server (token, no keys)"] --> Requests["request::create"]
    Requests --> State["Store + watch-only wallet"]
    Native --> Exec["request::execute"]
    Native --> Core["sats-core"]
    Exec --> Core
    Exec --> State
    Exec --> Providers["Chain providers"]
    Native --> Providers
```

A human send unseals the seed for one command. An agent never signs: the MCP
server files a request, and `sats agent approve` executes it in the human's
process, for exactly that request. Both paths share preparation, the dust
and unconfirmed-payment exclusions, fee estimation, and the
sign-then-persist-then-broadcast tail.

`sats-core` owns deterministic wallet and authorization behavior.
`sats-wallet` performs it against files, SQLite, and the network: storage,
provider selection, preparation, and the request workflow. `sats-cli` owns
the human: argument parsing, terminal output, passwords, and MCP stdio.

## Crates

### `sats-core`

The portable engine has no filesystem, network, clock, terminal, or async
runtime. Callers pass in time and own the BDK wallet.

| Module | Owns |
|---|---|
| `authz` | Grants and the verdict ladder (every proposal is ask or deny) |
| `request` | The request record and its state machine |
| `intent` | The canonical send intent and its digest |
| `network` | The network policy: test networks only, mainnet refused |
| `event` | Event kinds appended per request transition |
| `token` | Agent tokens: mint, hash, constant-time verify |
| `relay` | The relay protocol: device key, signed capability, sealed filings, signed device calls |
| `verify` | Recomputing a PSBT's payments and fee from the wallet's descriptors |
| `engine` | PSBT preparation and conservative UTXO exclusion |
| `plan` | Prepared spends and finalized transaction records |
| `seed` | BIP-39 mnemonics; BIP-86 public and private descriptors |
| `seal` | Versioned Argon2id/XChaCha20-Poly1305 envelopes |
| `signer` | The `Signer` trait and the local mnemonic signer |
| `error`, `fmt`, `amount` | Typed errors, sat formatting, amount shorthand |

### `sats-wallet`

The native workflow every front end shares. It never talks to the human:
no terminal output, prompts, or password reading. Warnings go through the
`log` facade, sync progress through `provider::Progress`, and the signer
arrives as a factory from a surface that has the human's authorization.
The surface also chooses where the wallet lives: `Store` takes explicit
config and data directories and never looks up a home directory.

| Module | Owns |
|---|---|
| `config` | TOML configuration and network names |
| `wallets` | Named wallets under one data root: names, listing, selection, the pre-wallets layout refusal |
| `store` | Paths, atomic files, permissions, transactions, grants, requests, the event log |
| `walletd` | The SQLite-backed watch-only BDK wallet |
| `provider` | Per-network provider, driver resolution, chain access, Alkanes views |
| `prepare` | The preparation pipeline shared by human sends and approved requests |
| `assets` | Which outputs carry alkanes, and the exclusion sends apply with an Alkanes provider |
| `alkanes` | Contract views and the human-authorized stage/review/commit workflow |
| `request` | Request create, dismiss, reconcile, and the executor (`stage`, `commit`) |
| `spend` | The shared tail: sign, persist, then broadcast; rebroadcast a saved transaction |
| `relay` | The device's side of a relay: link, mint connection codes, sync filings through `request` |

### `sats-cli`

The `sats` binary: the human CLI and the MCP server.

| Module | Owns |
|---|---|
| `main`, `cli` | Flag parsing, network selection, dispatch. `main.rs` is a composition root only. |
| `commands` | Human CLI workflows and their text and JSON output |
| `keys`, `password` | Unsealing the seed; verifying the password without keeping anything |
| `mcp` | The MCP stdio server and tool schemas |
| `ui` | Terminal presentation, the stderr warning sink, and the sync status line |

### `sats-alkanes`

Pure Alkanes encoding: alkane ids, LEB128 varints, cellpacks, the
protostone/runestone envelope and its decoder, bytecode hashing, the
outpoint balance view, transfers and their check, tolerant simulation
views, and the asset names sats knows independently of the indexer: today
frBTC, which input resolves to `32:0` and which flags labels that claim
it. Encodings follow the published alkanes-rs reference, frozen by unit
vectors. Like `sats-core`, it does no I/O. Standard builds include
`sats alkanes balance`, `inspect`, `simulate`, and `send`. There is no
generic contract call: sats signs only operations it composes and verifies.
When the selected provider serves Alkanes, sends exclude asset-bearing
and unknown outputs.

Native Alkanes orchestration lives in `sats-wallet::alkanes`. Its
`human` module stages an unsigned transfer and returns an
immutable typed review. A surface renders that review and obtains explicit
human authorization before consuming the staged operation with a signer
factory. The operation binds its wallet, network, provider, and exact PSBT;
it is not cloneable. The signer is dropped before persistence and broadcast.
The library prints nothing and reads no password. CLI rendering and secret
entry remain in `sats-cli`; no MCP tool invokes this workflow.

The narrow `alkanes::wrapping` module supplies request-bound public facts and
unsigned preparation for `request::execute`. `request_wrap_frbtc` only files
a typed `FrbtcWrap` request; the common human-authorized request executor
stages, verifies, simulates, re-checks, signs, and persists it. Pure wrapping
composition, context protobuf encoding, response decoding, and independent
output checking live in `sats-alkanes::wrap`. The typed contract facts and
intent digest live in `sats-core`; the authorization ladder applies, with
the grant's wrap permission as one of its rungs.

The shared `alkanes::transfer` module prepares and independently verifies
unsigned transfers for human CLI sends and agent approvals. MCP
`request_alkanes_send` only canonicalizes and files the request locally.
`sats-core::intent::AssetTransfer` stores a protocol-qualified asset id and
positive u128 quantity separately from the common BTC postage and fee facts.
The digest binds both. Protocol-specific composition and checking stay in
`sats-alkanes`, and native dispatch in `sats-wallet` refuses unsupported
protocols. The common request executor reviews, rechecks indexed balances,
and uses the same grant ladder and signing boundary as BTC sends. The
ladder's Alkanes rungs read the grant's Alkanes scope: whether transfers
and wraps may be proposed, which assets, and per-request quantity caps.
No agent-facing execution primitive is added.

### `sats-relay`

The keyless relay between sats agent and sats human ([Relay](relay.md)): MCP
Streamable HTTP for agents at `/mcp` (OAuth sign-in only), an OAuth
authorization server whose consent is the pasted capability, a signed device API
(`/v1/inbox`, `/v1/results`), and a SQLite mailbox of sealed filings and
posted results. It depends on `sats-core` only. It doesn't link
`sats-wallet`, so it has no wallet, provider, or signer code.

### `sats-playground`

`sats-core` compiled to WebAssembly for the website playground. Only the
chain is simulated. Planning, UTXO exclusion, signing, sealing, and grant
checks run the same core code as the native binary. A web page has no
process boundary, so the playground demonstrates the grant model without
the separation that enforces it natively. It is not a compatibility surface
and must never gain filesystem, network, or store dependencies.

## Persistent state

`config.toml` lives in the config directory and everything else in the data
directory (see [CLI](cli.md#configuration)). `SATS_DIR` puts both in one
directory. Each named wallet is a folder, `wallets/<name>/`, and the paths
below are relative to it, except `config.toml`, which every wallet shares.

| State | Path | Contents |
|---|---|---|
| Configuration | `config.toml` (owner-only) | Default wallet and network, fee targets, providers and their credentials |
| Seed | `seed.sealed` | Password-sealed mnemonic, shared by every network |
| Wallet | `<network>/wallet.sqlite` | Public descriptors and BDK chain state |
| Transactions | `<network>/transactions/<txid>.json` | Raw signed hex, broadcast status, payment metadata, `origin` |
| Grants | `<network>/grants/<agent>.json` | Mode, limits, accounting, token hash. No key material. |
| Requests | `<network>/agent-requests/<agent>/<id>.json` | Intent digest, idempotency key, state, `grant_id` |
| Request locks | `<network>/agent-requests/<agent>/<id>.lock` | OS file lock held while a process executes or reconciles |
| Event log | `<network>/events/log.jsonl` | Append-only, one JSON line per transition |

Sensitive files are written atomically and owner-only. See
[Security](security.md#keys-and-wallet-state).

## Human send

```mermaid
sequenceDiagram
    participant H as Human
    participant C as CLI
    participant P as Providers
    participant E as Core
    participant S as Store
    H->>C: sats send address amount
    C->>P: sync, fee estimate
    C->>E: prepare PSBT
    C-->>H: amount, fee, confirmation
    C->>E: sign and finalize locally
    C->>S: save pending raw transaction
    C->>P: broadcast transaction
    C->>S: mark transaction broadcast
```

Preparation validates the address before any network I/O and refuses to plan
on stale state. The PSBT stays in memory. Raw signed hex is saved before
broadcast, so a failed broadcast leaves an exact retry.

## Agent request

Plain BTC filing happens in the MCP server and touches only the store:

```mermaid
sequenceDiagram
    participant A as Agent
    participant M as MCP server
    participant S as Store
    participant H as Human (CLI)
    A->>M: request_send(address, amount_sat, idempotency_key)
    M->>S: verify token, canonical intent, ladder
    S-->>M: pending_approval (or denied)
    M-->>A: request_id + status
    H->>H: sats agent approve selects the request for review
    A->>M: check_request until it settles
```

A new `request_wrap_frbtc` filing authenticates and checks for an existing
receipt, reads the frBTC code hash and BTC signer from Subfrost, then
rechecks the grant and files the canonical request under the same
ladder. Repeated calls return the stored receipt without provider access.
Discovery reads public facts only; MCP never prepares a transaction.

Execution happens in the human's process, once, with the password:

```mermaid
sequenceDiagram
    participant H as Human
    participant C as sats agent approve
    participant P as Providers
    participant E as Core
    participant S as Store
    H->>C: sats agent approve (or an explicit id)
    C->>S: claim the request, re-check the grant
    C->>P: sync, fee estimate
    C->>E: prepare PSBT; derive what it pays; ladder on the derived amount
    C-->>H: wallet, network, recipient, amount, fee, total; confirmation and password
    C->>S: under the grant lock: check the grant instance, re-run the ladder, record signing
    C->>E: construct the signer, sign, finalize
    C->>S: save the attributed transaction (before broadcast)
    C->>P: broadcast
    C->>S: record sent, or broadcast_pending
```

The `signing` record is durable before the signer is constructed, which is why `request::execute::commit` takes the signer as a
factory. What happens on failure at each step, and how a crash is
reconciled, is specified in [Security](security.md#approving-a-request).

## Providers

Each network has exactly one provider (mempool.space, Subfrost, or an
Esplora server) for sync, fees, and broadcast.
Alkanes views come from the same provider, which must be Subfrost. Drivers
are audited enums.
Resolution is pure configuration work with no network I/O. Operations check
the network when they run. See [Providers](providers.md).

## Change map

| Change | Owner | Prove it with |
|---|---|---|
| Coin selection, preparation, transaction records | `sats-core::engine`, `plan` | Core unit tests plus CLI and MCP paths |
| Grant rule or accounting | `sats-core::authz` | Decision edge cases, persistence order, MCP denial tests |
| What a PSBT is taken to pay | `sats-core::verify` | Adversarial tests: forged hints, extra outputs, foreign inputs |
| Request creation, execution, reconciliation | `request` | Executor tests with the signer probe; `tests/mcp.rs` |
| CLI command or flag | `cli`, `commands`, `main` | CLI integration test; `docs/cli.md` |
| MCP tool or schema | `mcp::server` | MCP integration test; `docs/mcp.md` |
| Provider driver or choice | `provider`, `config` | Mocked driver; network mismatch, unservable choice, failure tests |
| Persisted state | `store`, `walletd`, core model | Read and atomic-write tests |
| Keys or signing | `seed`, `seal`, `signer`, `keys` | Security unit tests and end-to-end signing |

Read [AGENTS.md](../AGENTS.md) before making any of these changes.
