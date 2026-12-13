# Soroban Shield — scanner

A static security scanner for Soroban (Stellar) smart contracts written in
Rust. It reads contract source and flags risky patterns, with a severity, a
location, and a fix for each finding. Standard library only — no
dependencies, no network, no account.

## Checks

| ID | Title | Severity |
|----|-------|----------|
| S1 | Missing authorization on a state-changing function | Critical |
| S2 | Unchecked arithmetic on amounts | High |
| S3 | Unprotected admin function | High |
| S4 | Unchecked unwrap / expect | Medium |
| S5 | Ledger timestamp dependence | Low |
| S6 | External call before state update (reentrancy) | Medium |
| S7 | initialize() without an already-initialized guard | Medium |

## Usage

```sh
python3 shield.py scan <path-to-contract-dir-or-.rs-file> [--json] [--fail-on {low,medium,high,critical}]
```

Exit code is 1 when any finding is at least as severe as `--fail-on`
(default: `high`), otherwise 0. A path that cannot be read exits 2.

## Demo results

Against the two escrow contracts in this repo:

```sh
python3 shield.py scan ../contracts/escrow-vuln/contracts/escrow/src/lib.rs
# Findings: 21 (Critical 6, High 3, Medium 11, Low 1) — exit 1

python3 shield.py scan ../contracts/escrow-fixed/contracts/escrow/src/lib.rs
# Findings: 1 (Critical 0, High 0, Medium 0, Low 1) — exit 0
```

The single Low in the fixed contract is the ledger timestamp used for the
escrow deadline — by design, with an explicit 1-hour grace window (see
`claim_after_deadline` in the fixed contract).

## Tests

```sh
python3 test_shield.py
# Ran 5 tests — OK
```

## Limitations

The scanner is pattern-based, not a full semantic analyzer. It can miss
issues (false negatives) and can flag safe code (false positives) — treat
its output as a review checklist, not a proof of security. In particular,
S2 only looks at amount-like variables, and S1 exempts `initialize()` (see
S7) and admin functions (see S3) to avoid double-reporting.
