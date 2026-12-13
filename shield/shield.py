#!/usr/bin/env python3
"""Soroban Shield — a static security scanner for Soroban smart contracts.

Reads Soroban (Rust) contract source and flags risky patterns, with a
severity, a location, and a remediation for each finding.

Checks:
  S1  Missing authorization on a state-changing function (Critical)
  S2  Unchecked arithmetic on amounts in a state-changing function (High)
  S3  Unprotected admin function (High)
  S4  Unchecked unwrap/expect on storage or input (Medium)
  S5  Ledger timestamp used for critical logic (Low)
  S6  External call before state update — reentrancy pattern (Medium)
  S7  initialize() without an already-initialized guard (Medium)

Usage:
  python3 shield.py scan <path> [--json] [--fail-on {low,medium,high,critical}]

Exit code: 1 if any finding has severity >= --fail-on (default: high),
otherwise 0. A scan that cannot read the path exits 2.
"""

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

CHECKS = {
    "S1": ("Missing authorization", "critical",
           "State-changing function does not call require_auth(), so anyone "
           "can invoke it. Add require_auth() for the party allowed to call it."),
    "S2": ("Unchecked arithmetic", "high",
           "Plain + / - / * on an amount in a state-changing function can "
           "overflow or underflow. Use checked_add / checked_sub / checked_mul "
           "and return an error on overflow."),
    "S3": ("Unprotected admin function", "high",
           "An admin-style function (set_*, upgrade, pause, ...) has no "
           "require_auth(). Only the current admin should be able to call it."),
    "S4": ("Unchecked unwrap", "medium",
           "unwrap() / expect() panics on bad input or missing storage, "
           "which aborts the transaction. Return a typed error instead."),
    "S5": ("Ledger timestamp dependence", "low",
           "env.ledger().timestamp() is validator-controlled within a small "
           "window. Do not use a raw timestamp for critical logic; add an "
           "explicit grace window and document the assumption."),
    "S6": ("External call before state update", "medium",
           "A cross-contract call happens before the state write, so a "
           "malicious callee can re-enter before state settles. Follow "
           "checks-effects-interactions: update state first, then call out."),
    "S7": ("Re-initialization risk", "medium",
           "initialize() has no already-initialized guard, so anyone can "
           "re-initialize and overwrite the contract state. Reject a second "
           "initialize() call."),
}

AMOUNT_VARS = r"(?:amount|fee|balance|total|net|price|value)"
ADMIN_NAMES = re.compile(r"^(set_\w+|upgrade|pause|unpause|migrate|set_admin|set_arbiter)$")
FN_RE = re.compile(
    r"(?m)^\s*(?:pub\s+)?fn\s+(\w+)\s*\(", re.MULTILINE
)


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    file: str
    line: int
    function: str
    detail: str
    remediation: str

    def to_dict(self):
        return asdict(self)


def extract_functions(source: str):
    """Yield (name, start_line, body, body_start_line) for each fn."""
    functions = []
    for m in FN_RE.finditer(source):
        name = m.group(1)
        # Find the opening brace of the function body.
        brace = source.find("{", m.end())
        if brace == -1:
            continue
        depth = 0
        i = brace
        while i < len(source):
            ch = source[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = source[brace:i + 1]
        start_line = source.count("\n", 0, m.start()) + 1
        body_start_line = source.count("\n", 0, brace) + 1
        functions.append((name, start_line, body, body_start_line))
    return functions


def line_of(body: str, body_start_line: int, pos: int) -> int:
    return body_start_line + body.count("\n", 0, pos)


def writes_state(body: str) -> bool:
    return bool(re.search(r"\.set\s*\(|\.remove\s*\(|extend_ttl\s*\(", body))


def has_auth(body: str) -> bool:
    return "require_auth" in body


def scan_file(path: Path, rel: str):
    """Scan one .rs file; return a list of Findings."""
    findings = []
    try:
        source = path.read_text(encoding="utf-8", errors="ignore")
    except OSError as e:
        print(f"warning: cannot read {rel}: {e}", file=sys.stderr)
        return findings

    for name, start_line, body, body_start_line in extract_functions(source):
        is_init = name == "initialize"
        state_changing = writes_state(body)

        # S1 — missing authorization on a state-changing function.
        # initialize() is handled by S7; admin functions by S3.
        if (
            state_changing
            and not is_init
            and not ADMIN_NAMES.match(name)
            and not has_auth(body)
        ):
            findings.append(Finding(
                check="S1", title=CHECKS["S1"][0], severity=CHECKS["S1"][1],
                file=rel, line=start_line, function=name,
                detail=f"Function '{name}' writes contract state but never "
                       "calls require_auth().",
                remediation=CHECKS["S1"][2],
            ))

        # S3 — unprotected admin function.
        if ADMIN_NAMES.match(name) and not has_auth(body):
            findings.append(Finding(
                check="S3", title=CHECKS["S3"][0], severity=CHECKS["S3"][1],
                file=rel, line=start_line, function=name,
                detail=f"Admin function '{name}' has no require_auth().",
                remediation=CHECKS["S3"][2],
            ))

        # S7 — initialize() without an already-initialized guard.
        if is_init and state_changing:
            guard = bool(re.search(
                r"AlreadyInitialized|already_init|has\s*\(\s*&STATE|is_initialized",
                body))
            if not guard:
                findings.append(Finding(
                    check="S7", title=CHECKS["S7"][0], severity=CHECKS["S7"][1],
                    file=rel, line=start_line, function=name,
                    detail="initialize() writes state but does not reject a "
                           "second call.",
                    remediation=CHECKS["S7"][2],
                ))

        # S2 — unchecked arithmetic on amounts (state-changing fns only).
        if state_changing:
            for m in re.finditer(
                r"[^\n]*(" + AMOUNT_VARS + r")[^\n]*[+\-*][^\n]*", body
            ):
                line = m.group(0)
                if "checked_" in line or "checked_add" in line:
                    continue
                # Skip the line if the operator is part of a comment.
                code = line.split("//")[0]
                if not re.search(r"[+\-*]", code):
                    continue
                if not re.search(AMOUNT_VARS, code):
                    continue
                findings.append(Finding(
                    check="S2", title=CHECKS["S2"][0], severity=CHECKS["S2"][1],
                    file=rel, line=line_of(body, body_start_line, m.start()),
                    function=name,
                    detail=f"Unchecked arithmetic on an amount: "
                           f"'{code.strip()[:100]}'",
                    remediation=CHECKS["S2"][2],
                ))
                break  # one S2 finding per function is enough

        # S4 — unwrap / expect.
        for m in re.finditer(r"\.(unwrap|expect)\s*\(", body):
            findings.append(Finding(
                check="S4", title=CHECKS["S4"][0], severity=CHECKS["S4"][1],
                file=rel, line=line_of(body, body_start_line, m.start()),
                function=name,
                detail=f".{m.group(1)}() in '{name}' panics on bad input or "
                       "missing storage.",
                remediation=CHECKS["S4"][2],
            ))

        # S5 — ledger timestamp.
        for m in re.finditer(r"ledger\(\)\.timestamp\(\)", body):
            findings.append(Finding(
                check="S5", title=CHECKS["S5"][0], severity=CHECKS["S5"][1],
                file=rel, line=line_of(body, body_start_line, m.start()),
                function=name,
                detail=f"'{name}' reads env.ledger().timestamp() for "
                       "critical logic.",
                remediation=CHECKS["S5"][2],
            ))

        # S6 — external call before the first state write.
        ext = re.search(r"invoke_contract|\.transfer\s*\(", body)
        wr = re.search(r"\.set\s*\(", body)
        if ext and wr and ext.start() < wr.start():
            findings.append(Finding(
                check="S6", title=CHECKS["S6"][0], severity=CHECKS["S6"][1],
                file=rel, line=line_of(body, body_start_line, ext.start()),
                function=name,
                detail=f"'{name}' calls another contract before writing "
                       "state.",
                remediation=CHECKS["S6"][2],
            ))

    return findings


def scan_path(path: Path):
    """Scan a file or directory; return (findings, files_scanned)."""
    if path.is_file():
        files = [path]
        base = path.parent
    else:
        files = sorted(p for p in path.rglob("*.rs") if "target" not in p.parts)
        base = path
    findings = []
    for f in files:
        rel = str(f.relative_to(base)) if f != path else f.name
        findings.extend(scan_file(f, rel))
    return findings, len(files)


def print_report(findings, files_scanned, path_label):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f.severity] += 1
    print(f"Soroban Shield — scan of {path_label}")
    print(f"Files scanned: {files_scanned}")
    print(
        f"Findings: {len(findings)} "
        f"(Critical {counts['critical']}, High {counts['high']}, "
        f"Medium {counts['medium']}, Low {counts['low']})"
    )
    print()
    for sev in ("critical", "high", "medium", "low"):
        for f in findings:
            if f.severity != sev:
                continue
            print(f"[{f.severity.upper()}] {f.check} {f.title}")
            print(f"  {f.file}:{f.line} in {f.function}()")
            print(f"  {f.detail}")
            print(f"  Fix: {f.remediation}")
            print()


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="shield",
        description="Soroban Shield — static security scanner for Soroban contracts.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan", help="Scan a contract directory or .rs file.")
    scan.add_argument("path", help="Directory or .rs file to scan.")
    scan.add_argument("--json", action="store_true", help="Print JSON instead of text.")
    scan.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical"],
        default="high",
        help="Exit 1 if any finding is at least this severe (default: high).",
    )
    args = parser.parse_args(argv)

    path = Path(args.path)
    if not path.exists():
        print(f"error: no such path: {args.path}", file=sys.stderr)
        return 2

    findings, files_scanned = scan_path(path)
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        print_report(findings, files_scanned, args.path)

    threshold = SEVERITY_ORDER[args.fail_on]
    worst = max((SEVERITY_ORDER[f.severity] for f in findings), default=-1)
    return 1 if worst >= threshold else 0


if __name__ == "__main__":
    sys.exit(main())
