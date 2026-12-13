# Soroban Shield

A static security scanner for Soroban smart contracts, with a vulnerable and a
fixed demo escrow deployed live on the Stellar testnet. Built for Stellar
Hacks: Full Orbit (DoraHacks).

## Demo video

https://youtu.be/SwKlK8bbh_0

## What it does

Soroban Shield reads a Soroban (Rust) contract and flags risky patterns
before they ship:

- **S1 — missing `require_auth` on state-changing functions (Critical).** Any
  state-changing function that never calls `require_auth` can be called by
  anyone.
- **S2 — unchecked arithmetic on amounts (High).** `+` / `-` on amount values
  without a checked call can overflow or underflow.
- **S3 — unprotected admin functions (High).** Functions named like
  `set_arbiter`, `set_admin`, `upgrade` or `pause` with no auth check.
- **S4 — `unwrap()` / `expect()` on storage reads (Medium).** A missing key
  panics the contract.
- **S5 — ledger timestamp dependence (Low).** Raw `ledger().timestamp()`
  used for a deadline or a decision.
- **S6 — external call before state update (Medium).** A call to another
  contract before the state is written is a reentrancy-shaped pattern.
- **S7 — `initialize()` without an already-initialized guard (Medium).**
  Anyone can re-run setup and take the contract over.

The scanner prints a human report and a JSON report, and exits 1 when a
finding is at or above `--fail-on` (default: high). It is pure Python
standard library — no dependencies.

## The demo contracts

`contracts/` holds an escrow with a buyer, a seller, an arbiter, an amount, a
fee, and a deadline. The same escrow exists twice:

- `escrow-vuln` — intentionally flawed: `release`, `resolve`, `refund`,
  `set_arbiter`, `dispute` and `claim_after_deadline` run with no auth,
  unchecked arithmetic, `unwrap()` on storage, a raw timestamp, and the
  external notifier call happens before the state update.
- `escrow-fixed` — the same escrow, fixed: `require_auth` everywhere,
  checked math, a typed `Error` enum with no unwrap, an initialized guard,
  checks-effects-interactions (state update before the notifier call), and a
  deadline with a 1-hour grace window.
- `notifier` — a minimal helper contract both escrows call (`notify()`
  increments a counter; `count()` reads it).

## Live on Stellar testnet

| Contract | Contract ID |
| --- | --- |
| notifier | `CAYYQR6GJM76EPZB5PKBTEFOXUNIQXKBNHGVS5JKDLDEHJZQAYTEPS3M` |
| escrow-vuln | `CA6IL2YWHATT7HMHMCJTYL4MQQGV76OEF47H7LOFCAAWSNBMFA63VAX3` |
| escrow-fixed | `CA2BCKFGQ5LZ3UEEGG5YDNRZAEGXAEMFIK2H2GGRIHPAWXXJFQYKCFYK` |

View them at https://stellar.expert/explorer/testnet/contract/CAYYQR6GJM76EPZB5PKBTEFOXUNIQXKBNHGVS5JKDLDEHJZQAYTEPS3M
(and the same URL with the other two IDs).

The live demo, all on testnet:

- Vulnerable escrow: an attacker account (not the buyer) called `deposit`
  and then `release` — both succeeded. The escrow paid out to someone who
  was never the buyer. `release` tx:
  `28a0835fdaf8639c55931f63850de11e65d3bd22ad389b828c9c55f0b8045388`
- Fixed escrow: the same attacker called `release` and the transaction
  failed with an auth error. The real buyer then called `release` and it
  succeeded. Attacker `release` tx (failed):
  `991b658e1d86f5b54cb3c18179a8e746cd47fb586f6be84b3f90450506e17f15`;
  buyer `release` tx (success):
  `f3fac2f292fd1273d03991a313e0e5034dad5b06bf75a9c03206f5a97ee7c1eb`
- After the demo both escrows show `released: true`, and the notifier
  counter reads `2` (one call from each release).

Deploy transactions: notifier create
`defdb9c2a8fe81304931c3fd78094db2b3eba87e2ed181d1096ea88950554dd6`,
escrow-vuln create
`ca57ccc0225cfef6eb12ae029ab4c5659b21c1d8840045045004667ed6e06c86`,
escrow-fixed create
`6d19e7c16b06425c2fa15ac1815d23f9fca0db89c4512115605037224df9ac6a`.
Every transaction above is on testnet only — no real funds, no mainnet.

## Run the scanner

```bash
python3 shield/shield.py contracts/escrow-vuln/contracts/escrow/src/lib.rs
python3 shield/shield.py contracts/escrow-fixed/contracts/escrow/src/lib.rs --format json
python3 shield/shield.py contracts/escrow-vuln/contracts/escrow/src/lib.rs --fail-on medium
```

Results on the demo contracts:

- escrow-vuln: **21 findings (6 Critical, 3 High, 11 Medium, 1 Low)**, exit 1.
- escrow-fixed: **1 finding (1 Low — the ledger timestamp in
  `claim_after_deadline`, by design with the 1-hour grace window)**, exit 0.

Run the scanner's own tests:

```bash
python3 shield/test_shield.py
```

## Build and test the contracts

Needs Rust and the Stellar CLI (see https://developers.stellar.org/docs/tools/cli):

```bash
cd contracts/escrow-fixed
stellar contract build
cargo test
```

## How it was built

- Scanner: Python 3, standard library only.
- Contracts: Rust + Soroban SDK, built with `stellar contract build`
  (Stellar CLI 30.0.1, Rust 1.100.1, `wasm32v1-none` target).
- Deployed to Stellar testnet with the official Python `stellar-sdk`
  (the Stellar CLI could not reach the network from the build machine, so
  the SDK drove the RPC directly).

## Author

Muhammad Syarif (lovefratz) — 1.5 years bug bounty, focused on blockchain
smart contracts. GitHub: https://github.com/msyarif628
