"""Behaviour tests for the deterministic security gate."""

from __future__ import annotations

import unittest

from harness.gate.scanners import ScanResult
from harness.gate.security_gate import DeterministicSecurityGate, evaluate_gate
from harness.probabilistic.interfaces import GateEvidence, SecurityGate

MANIFEST = {"app.py": "0" * 64, "README.md": "1" * 64}


def clean_inspection(**overrides):
    inspection = {
        "sha256_manifest": dict(MANIFEST),
        "install_scripts": [],
        "hooks": [],
        "binaries": [],
        "symlinks": [],
        "path_traversal": [],
        "integrity_mismatches": [],
    }
    inspection.update(overrides)
    return inspection


def clean_scans():
    return (
        ScanResult("semgrep", True, True, [], "no findings"),
        ScanResult("gitleaks", True, True, [], "no findings"),
        ScanResult("trivy", True, True, [], "no findings"),
    )


def evidence_with(inspection=None, scans=None, dependencies=None):
    return GateEvidence(
        inspection=clean_inspection() if inspection is None else inspection,
        scans=clean_scans() if scans is None else scans,
        dependencies={"reviewed": True} if dependencies is None else dependencies,
    )


class GateProtocolTests(unittest.TestCase):
    def test_gate_satisfies_security_gate_protocol(self):
        self.assertIsInstance(DeterministicSecurityGate(), SecurityGate)

    def test_module_function_matches_gate_class(self):
        evidence = evidence_with()
        self.assertEqual(evaluate_gate(evidence), DeterministicSecurityGate().evaluate(evidence))


class AllowTests(unittest.TestCase):
    def test_clean_evidence_allows(self):
        decision = evaluate_gate(evidence_with())
        self.assertTrue(decision.allow)
        self.assertEqual(decision.reasons, ())

    def test_non_blocking_findings_do_not_block(self):
        scans = (
            ScanResult(
                "semgrep",
                True,
                True,
                [
                    {
                        "severity": "warning",
                        "category": "sast",
                        "where": "app.py:1",
                        "message": "style note",
                    }
                ],
                "1 finding",
            ),
            ScanResult("gitleaks", True, True, [], "no findings"),
            ScanResult(
                "trivy",
                True,
                True,
                [
                    {
                        "severity": "medium",
                        "category": "vuln",
                        "where": "requirements.txt",
                        "message": "CVE-2024-0002 (flask): meh",
                    },
                    {
                        "severity": "medium",
                        "category": "misconfig",
                        "where": "Dockerfile",
                        "message": "DS002: root user",
                    },
                ],
                "2 findings",
            ),
        )
        decision = evaluate_gate(evidence_with(scans=scans))
        self.assertTrue(decision.allow)
        self.assertEqual(decision.reasons, ())

    def test_unavailable_scanner_is_skipped_without_blocking(self):
        scans = (
            ScanResult("semgrep", True, True, [], "no findings"),
            ScanResult("gitleaks", True, True, [], "no findings"),
            ScanResult(
                "trivy",
                False,
                True,
                [],
                "skipped: trivy database not available offline",
            ),
        )
        decision = evaluate_gate(evidence_with(scans=scans))
        self.assertTrue(decision.allow)
        self.assertEqual(decision.reasons, ())


class InspectionBlockingTests(unittest.TestCase):
    def test_inspection_flags_block(self):
        cases = [
            ("install_scripts", "install.sh"),
            ("hooks", "hooks/pre-commit"),
            ("binaries", "bin/tool"),
            ("symlinks", "link-to-etc"),
            ("path_traversal", "../outside"),
        ]
        for flag, entry in cases:
            with self.subTest(flag=flag):
                evidence = evidence_with(inspection=clean_inspection(**{flag: [entry]}))
                decision = evaluate_gate(evidence)
                self.assertFalse(decision.allow)
                self.assertEqual(len(decision.reasons), 1)
                self.assertIn(flag, decision.reasons[0])
                self.assertIn(entry, decision.reasons[0])

    def test_missing_manifest_blocks(self):
        for label, inspection in (
            ("empty", clean_inspection(sha256_manifest={})),
            (
                "absent",
                {k: v for k, v in clean_inspection().items() if k != "sha256_manifest"},
            ),
        ):
            with self.subTest(case=label):
                decision = evaluate_gate(evidence_with(inspection=inspection))
                self.assertFalse(decision.allow)
                self.assertEqual(len(decision.reasons), 1)
                self.assertIn("manifest", decision.reasons[0])

    def test_integrity_mismatches_block(self):
        evidence = evidence_with(
            inspection=clean_inspection(
                integrity_mismatches=["app.py: hash mismatch (expected 0, got 1)"]
            )
        )
        decision = evaluate_gate(evidence)
        self.assertFalse(decision.allow)
        self.assertEqual(len(decision.reasons), 1)
        self.assertIn("app.py", decision.reasons[0])

    def test_malformed_inspection_blocks(self):
        evidence = GateEvidence(inspection=["not", "a", "mapping"], scans=(), dependencies={})
        decision = evaluate_gate(evidence)
        self.assertFalse(decision.allow)
        self.assertTrue(decision.reasons)


def scan_evidence(scan):
    return evidence_with(scans=(ScanResult("semgrep", True, True, [], "ok"), scan))


class ScanBlockingTests(unittest.TestCase):
    def test_semgrep_error_severity_blocks(self):
        finding = {
            "severity": "error",
            "category": "sast",
            "where": "app.py:3",
            "message": "local.rule: Dangerous eval/exec",
        }
        decision = evaluate_gate(
            scan_evidence(ScanResult("semgrep", True, True, [finding], "1 finding"))
        )
        self.assertFalse(decision.allow)
        self.assertEqual(len(decision.reasons), 1)
        self.assertIn("semgrep", decision.reasons[0])
        self.assertIn("app.py:3", decision.reasons[0])

    def test_trivy_high_and_critical_vulnerabilities_block(self):
        for severity in ("high", "critical"):
            with self.subTest(severity=severity):
                finding = {
                    "severity": severity,
                    "category": "vuln",
                    "where": "requirements.txt",
                    "message": f"CVE-2024-0001 (requests): bad",
                }
                decision = evaluate_gate(
                    scan_evidence(ScanResult("trivy", True, True, [finding], "1 finding"))
                )
                self.assertFalse(decision.allow)
                self.assertEqual(len(decision.reasons), 1)
                self.assertIn("trivy", decision.reasons[0])
                self.assertIn("requirements.txt", decision.reasons[0])

    def test_gitleaks_secret_findings_block(self):
        finding = {
            "severity": "high",
            "category": "secret",
            "where": "deploy/config.txt:7",
            "message": "github-pat: Found a token",
        }
        decision = evaluate_gate(
            scan_evidence(ScanResult("gitleaks", True, True, [finding], "1 finding"))
        )
        self.assertFalse(decision.allow)
        self.assertEqual(len(decision.reasons), 1)
        self.assertIn("secret", decision.reasons[0])
        self.assertIn("deploy/config.txt:7", decision.reasons[0])

    def test_trivy_secret_findings_block(self):
        finding = {
            "severity": "high",
            "category": "secret",
            "where": "deploy/config.txt:7",
            "message": "github-pat: GitHub PAT",
        }
        decision = evaluate_gate(
            scan_evidence(ScanResult("trivy", True, True, [finding], "1 finding"))
        )
        self.assertFalse(decision.allow)
        self.assertEqual(len(decision.reasons), 1)
        self.assertIn("secret", decision.reasons[0])
        self.assertIn("deploy/config.txt:7", decision.reasons[0])

    def test_failed_scan_blocks(self):
        decision = evaluate_gate(
            scan_evidence(
                ScanResult("gitleaks", True, False, [], "gitleaks exited 2: fatal")
            )
        )
        self.assertFalse(decision.allow)
        self.assertEqual(len(decision.reasons), 1)
        self.assertIn("gitleaks", decision.reasons[0])
        self.assertIn("failed", decision.reasons[0])

    def test_malformed_scan_evidence_blocks(self):
        decision = evaluate_gate(evidence_with(scans=(object(),)))
        self.assertFalse(decision.allow)
        self.assertTrue(decision.reasons)

    def test_reasons_are_collected_in_deterministic_order(self):
        scans = (
            ScanResult("semgrep", True, True, [], "ok"),
            ScanResult(
                "gitleaks",
                True,
                True,
                [
                    {
                        "severity": "high",
                        "category": "secret",
                        "where": "config.txt:1",
                        "message": "token",
                    }
                ],
                "1 finding",
            ),
            ScanResult("trivy", True, False, [], "trivy exited 1: crash"),
        )
        evidence = evidence_with(
            inspection=clean_inspection(install_scripts=["install.sh"]),
            scans=scans,
        )
        decision = evaluate_gate(evidence)
        self.assertFalse(decision.allow)
        self.assertEqual(len(decision.reasons), 3)
        self.assertIn("install_scripts", decision.reasons[0])
        self.assertIn("gitleaks", decision.reasons[1])
        self.assertIn("trivy", decision.reasons[2])


if __name__ == "__main__":
    unittest.main()
