#!/usr/bin/env python3
"""Unit tests for Soroban Shield. Run: python3 test_shield.py

Expects the demo contracts at ../contracts/escrow-vuln and
../contracts/escrow-fixed (relative to this file).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import shield

BASE = Path(__file__).parent.parent / "contracts"
VULN = BASE / "escrow-vuln" / "contracts" / "escrow" / "src" / "lib.rs"
FIXED = BASE / "escrow-fixed" / "contracts" / "escrow" / "src" / "lib.rs"


def counts(findings):
    out = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        out[f.severity] += 1
    return out


class TestShield(unittest.TestCase):
    def test_vuln_contract(self):
        findings, n = shield.scan_path(VULN)
        self.assertEqual(n, 1)
        self.assertEqual(len(findings), 21)
        self.assertEqual(counts(findings), {
            "critical": 6, "high": 3, "medium": 11, "low": 1,
        })
        checks = {f.check for f in findings}
        self.assertEqual(checks, {"S1", "S2", "S3", "S4", "S5", "S6", "S7"})

    def test_fixed_contract(self):
        findings, n = shield.scan_path(FIXED)
        self.assertEqual(n, 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(counts(findings), {
            "critical": 0, "high": 0, "medium": 0, "low": 1,
        })
        self.assertEqual(findings[0].check, "S5")

    def test_exit_codes(self):
        # Vuln fails the default (high) threshold; fixed passes it.
        self.assertEqual(shield.main(["scan", str(VULN)]), 1)
        self.assertEqual(shield.main(["scan", str(FIXED)]), 0)
        # Fixed fails only if the threshold is low.
        self.assertEqual(shield.main(["scan", str(FIXED), "--fail-on", "low"]), 1)

    def test_missing_path(self):
        self.assertEqual(shield.main(["scan", "/nonexistent/path.rs"]), 2)

    def test_json_output(self):
        import io
        import json
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            code = shield.main(["scan", str(VULN), "--json"])
        self.assertEqual(code, 1)
        data = json.loads(buf.getvalue())
        self.assertEqual(len(data), 21)
        # First finding is initialize()'s S7 (file order), S1 must be present.
        self.assertEqual(data[0]["check"], "S7")
        self.assertIn("S1", {d["check"] for d in data})


if __name__ == "__main__":
    unittest.main(verbosity=2)
