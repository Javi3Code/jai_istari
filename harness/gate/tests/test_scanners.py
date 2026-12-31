"""Behaviour tests for the scanner wrappers (no network, no required binaries)."""

from __future__ import annotations

import dataclasses
import hashlib
import importlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from harness.gate import GateEvidence, evaluate_gate
from harness.gate import scanners as scanners_module
from harness.gate.scanners import (
    MAX_FINDINGS_PER_SCANNER,
    ScanResult,
    parse_gitleaks_report,
    redact_finding,
    parse_semgrep_output,
    parse_trivy_output,
    run_all_scanners,
    run_gitleaks,
    run_semgrep,
    run_trivy,
)
from harness.scanner_test_doubles import (
    EventuallyReapedScannerProcess as _EventuallyReapedScannerProcess,
    StuckScannerProcess as _StuckScannerProcess,
)

# Both fake shapes below are built from adjacent string literals so the
# source never contains the secret shape verbatim; the runtime values are
# byte-identical to the original single literals.
SECRET_VALUE = "ghp_" "SUPERSECRETVALUE0123456789abcdefghij"

# Obvious fake shape matched only by gitleaks' embedded default rules
# (rule id ``slack-bot-token``), never by the local ruleset.
DEFAULT_ONLY_SECRET = "xoxb-" "123456789012-1234567890123-abcdefghijklmnopqrstuvwx"

GITLEAKS_RULES_PATH = (
    Path(__file__).resolve().parents[1] / "rules" / "gitleaks.toml"
)


def synthetic_secrets() -> dict[str, str]:
    """Obvious fake secret shapes built at runtime (never committed verbatim)."""
    return {
        "github-pat": "ghp_" + "FAKEFAKEFAKE" * 3,
        "aws-access-key-id": "AKIA" + "FAKEKEY" + "0" * 9,
        "private-key": "-----BEGIN RSA " + "PRIVATE KEY-----",
        "generic-api-key": 'api_key = "' + "fake-synthetic-api-key-0123456789" + '"',
        "generic-password": 'password = "' + "fake-synthetic-pass-0123456789" + '"',
    }


def inspection_evidence(name: str) -> dict:
    return {"sha256_manifest": {name: "0" * 64}}


def write_script(bin_dir: Path, name: str, body: str) -> Path:
    path = bin_dir / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


# The stuck/reaped scanner doubles are shared with the deterministic adapter
# tests via harness.scanner_test_doubles (S2/R3-S1): one definition, and a
# pid that can never name a real process group on this host.


class ScanResultTests(unittest.TestCase):
    def test_fields_are_accessible(self):
        result = ScanResult(
            name="semgrep",
            available=True,
            ok=True,
            findings=[{"severity": "error", "where": "a.py:1", "message": "m"}],
            summary="1 finding",
        )
        self.assertEqual(result.name, "semgrep")
        self.assertTrue(result.available)
        self.assertTrue(result.ok)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.summary, "1 finding")


class SemgrepParsingTests(unittest.TestCase):
    def test_parses_results_with_relative_locations(self):
        payload = {
            "results": [
                {
                    "check_id": "rules.dangerous-eval",
                    "path": "/root/app.py",
                    "start": {"line": 4},
                    "extra": {"severity": "ERROR", "message": "Dangerous eval/exec"},
                },
                {
                    "check_id": "rules.note",
                    "path": "/root/nested/x.py",
                    "start": {"line": 9},
                    "extra": {"severity": "INFO", "message": "note"},
                },
            ],
            "errors": [],
        }
        findings = parse_semgrep_output(payload, "/root")
        self.assertEqual(
            findings,
            [
                {
                    "severity": "error",
                    "category": "sast",
                    "where": "app.py:4",
                    "message": "rules.dangerous-eval: Dangerous eval/exec",
                },
                {
                    "severity": "info",
                    "category": "sast",
                    "where": "nested/x.py:9",
                    "message": "rules.note: note",
                },
            ],
        )

    def test_empty_payload_yields_no_findings(self):
        self.assertEqual(parse_semgrep_output({"results": [], "errors": []}, "/root"), [])

    def test_findings_are_bounded(self):
        results = [
            {
                "check_id": f"r{i}",
                "path": "/root/f.py",
                "start": {"line": i + 1},
                "extra": {"severity": "ERROR", "message": "m"},
            }
            for i in range(MAX_FINDINGS_PER_SCANNER + 25)
        ]
        findings = parse_semgrep_output({"results": results}, "/root")
        self.assertEqual(len(findings), MAX_FINDINGS_PER_SCANNER)


class GitleaksParsingTests(unittest.TestCase):
    def test_parses_secret_findings_without_leaking_secret_value(self):
        payload = [
            {
                "RuleID": "github-pat",
                "Description": "Identified a GitHub Personal Access Token",
                "File": "/root/deploy/config.txt",
                "StartLine": 7,
                "Secret": SECRET_VALUE,
                "Match": SECRET_VALUE,
            }
        ]
        findings = parse_gitleaks_report(payload, "/root")
        self.assertEqual(
            findings,
            [
                {
                    "severity": "high",
                    "category": "secret",
                    "where": "deploy/config.txt:7",
                    "message": "github-pat: Identified a GitHub Personal Access Token",
                }
            ],
        )
        self.assertNotIn(SECRET_VALUE, json.dumps(findings))

    def test_empty_report_yields_no_findings(self):
        self.assertEqual(parse_gitleaks_report([], "/root"), [])


class BinaryIndependentRedactionTests(unittest.TestCase):
    """Redaction enforcement that needs no scanner binary.

    Raw ``Secret``/``Match`` fields and secret values must never reach
    serialized gate evidence, whether or not gitleaks/trivy are installed.
    """

    RAW_REPORT = [
        {
            "RuleID": "github-pat",
            "Description": "Found a token",
            "File": "/root/deploy/config.txt",
            "StartLine": 7,
            "EndLine": 7,
            "Secret": SECRET_VALUE,
            "Match": f"token = {SECRET_VALUE}",
            "Author": "someone",
            "Email": "someone@example.invalid",
            "Date": "2026-01-01T00:00:00Z",
            "Fingerprint": "abcd1234",
            "Tags": "key, auth",
        }
    ]

    def test_parsed_findings_carry_only_bounded_keys(self):
        findings = parse_gitleaks_report(self.RAW_REPORT, "/root")
        self.assertEqual(len(findings), 1)
        self.assertEqual(
            set(findings[0]), {"severity", "category", "where", "message"}
        )
        blob = json.dumps(findings)
        self.assertNotIn(SECRET_VALUE, blob)
        self.assertNotIn("Secret", blob)
        self.assertNotIn("Match", blob)

    def test_secret_value_echoed_in_description_is_scrubbed(self):
        payload = [
            dict(self.RAW_REPORT[0], Description=f"leaked {SECRET_VALUE} here")
        ]
        findings = parse_gitleaks_report(payload, "/root")
        self.assertNotIn(SECRET_VALUE, json.dumps(findings))

    def test_trivy_secret_match_never_reaches_findings(self):
        payload = {
            "Results": [
                {
                    "Target": "/root/config.txt",
                    "Secrets": [
                        {
                            "RuleID": "github-pat",
                            "Title": f"token {SECRET_VALUE}",
                            "StartLine": 3,
                            "Severity": "HIGH",
                            "Match": SECRET_VALUE,
                            "Description": "d",
                        }
                    ],
                }
            ]
        }
        findings = parse_trivy_output(payload, "/root")
        blob = json.dumps(findings)
        self.assertNotIn(SECRET_VALUE, blob)
        self.assertNotIn("Match", blob)

    def test_gate_evidence_serialization_never_carries_raw_secret_fields(self):
        result = ScanResult(
            "gitleaks",
            True,
            True,
            parse_gitleaks_report(self.RAW_REPORT, "/root"),
            "1 finding",
        )
        evidence = GateEvidence(
            inspection=inspection_evidence("config.txt"),
            scans=(result,),
            dependencies={},
        )
        decision = evaluate_gate(evidence)
        self.assertFalse(decision.allow)
        evidence_blob = json.dumps(dataclasses.asdict(evidence), default=str)
        decision_blob = json.dumps(dataclasses.asdict(decision))
        for blob in (evidence_blob, decision_blob):
            self.assertNotIn(SECRET_VALUE, blob)
            self.assertNotIn("Secret", blob)
            self.assertNotIn("Match", blob)

    def test_redact_finding_drops_raw_fields(self):
        finding = {
            "severity": "high",
            "category": "secret",
            "where": "a:1",
            "message": "m",
            "Secret": SECRET_VALUE,
            "Match": SECRET_VALUE,
            "Extra": "x",
        }
        self.assertEqual(
            redact_finding(finding),
            {"severity": "high", "category": "secret", "where": "a:1", "message": "m"},
        )


class TrivyParsingTests(unittest.TestCase):
    def test_parses_vulnerabilities_secrets_and_misconfigurations(self):
        payload = {
            "Results": [
                {
                    "Target": "/root/app/requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-0001",
                            "PkgName": "requests",
                            "Severity": "HIGH",
                            "Title": "bad thing",
                        },
                        {
                            "VulnerabilityID": "CVE-2024-0002",
                            "PkgName": "flask",
                            "Severity": "MEDIUM",
                            "Title": "meh",
                        },
                    ],
                },
                {
                    "Target": "/root/deploy/config.txt",
                    "Secrets": [
                        {
                            "RuleID": "github-pat",
                            "Title": "GitHub PAT",
                            "StartLine": 7,
                            "Severity": "HIGH",
                            "Match": SECRET_VALUE,
                        }
                    ],
                },
                {
                    "Target": "/root/Dockerfile",
                    "Misconfigurations": [
                        {"ID": "DS002", "Title": "root user", "Severity": "MEDIUM"}
                    ],
                },
            ]
        }
        findings = parse_trivy_output(payload, "/root")
        self.assertEqual(
            findings,
            [
                {
                    "severity": "high",
                    "category": "vuln",
                    "where": "app/requirements.txt",
                    "message": "CVE-2024-0001 (requests): bad thing",
                },
                {
                    "severity": "medium",
                    "category": "vuln",
                    "where": "app/requirements.txt",
                    "message": "CVE-2024-0002 (flask): meh",
                },
                {
                    "severity": "high",
                    "category": "secret",
                    "where": "deploy/config.txt:7",
                    "message": "github-pat: GitHub PAT",
                },
                {
                    "severity": "medium",
                    "category": "misconfig",
                    "where": "Dockerfile",
                    "message": "DS002: root user",
                },
            ],
        )
        self.assertNotIn(SECRET_VALUE, json.dumps(findings))

    def test_empty_payload_yields_no_findings(self):
        self.assertEqual(parse_trivy_output({}, "/root"), [])


class ScannerProcessTests(unittest.TestCase):
    def test_missing_binaries_are_graceful_skips(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            empty_bin = tmp_path / "bin"
            empty_bin.mkdir()
            env = {"PATH": str(empty_bin), "HOME": str(tmp_path / "home")}
            results = run_all_scanners(root, timeout=30, env=env)
            self.assertEqual([r.name for r in results], ["semgrep", "gitleaks", "trivy"])
            for result in results:
                self.assertFalse(result.available)
                self.assertTrue(result.ok)
                self.assertEqual(result.findings, [])
                self.assertIn("skipped", result.summary)

    def test_semgrep_runs_offline_local_rules_as_list_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo with space"
            root.mkdir()
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            argv_log = tmp_path / "semgrep-argv.txt"
            payload = {
                "results": [
                    {
                        "check_id": "local.rule",
                        "path": str(root / "app.py"),
                        "start": {"line": 2},
                        "extra": {"severity": "ERROR", "message": "bad"},
                    }
                ],
                "errors": [],
            }
            write_script(
                bin_dir,
                "semgrep",
                f"printf '%s\\n' \"$@\" > '{argv_log}'\n"
                f"printf '%s' '{json.dumps(payload)}'\n"
                "exit 0\n",
            )
            env = {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}
            result = run_semgrep(root, timeout=30, env=env)
            self.assertTrue(result.available)
            self.assertTrue(result.ok)
            self.assertEqual(
                result.findings,
                [
                    {
                        "severity": "error",
                        "category": "sast",
                        "where": "app.py:2",
                        "message": "local.rule: bad",
                    }
                ],
            )
            argv = argv_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                argv,
                [
                    "scan",
                    "--config",
                    str(
                        Path(  # rules path is the repository-local ruleset
                            __file__
                        ).resolve().parents[1]
                        / "rules"
                        / "semgrep-local.yaml"
                    ),
                    "--metrics=off",
                    "--disable-version-check",
                    "--json",
                    "--quiet",
                    str(root),
                ],
            )
            self.assertNotIn("auto", argv)
            self.assertNotIn("p/ci", argv)

    def test_semgrep_failure_is_not_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            write_script(bin_dir, "semgrep", "echo 'config failed' >&2\nexit 2\n")
            env = {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}
            result = run_semgrep(root, timeout=30, env=env)
            self.assertTrue(result.available)
            self.assertFalse(result.ok)
            self.assertIn("2", result.summary)

    def test_gitleaks_writes_report_and_redacts_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            argv_log = tmp_path / "gitleaks-argv.txt"
            report_payload = [
                {
                    "RuleID": "github-pat",
                    "Description": "Found a token",
                    "File": str(root / "deploy" / "config.txt"),
                    "StartLine": 7,
                    "Secret": SECRET_VALUE,
                }
            ]
            write_script(
                bin_dir,
                "gitleaks",
                f"printf '%s\\n' \"$@\" > '{argv_log}'\n"
                "out=''\n"
                'while [ $# -gt 0 ]; do\n'
                '  if [ "$1" = "--report-path" ]; then shift; out="$1"; fi\n'
                "  shift\n"
                "done\n"
                f"printf '%s' '{json.dumps(report_payload)}' > \"$out\"\n"
                "exit 0\n",
            )
            env = {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}
            result = run_gitleaks(root, timeout=30, env=env)
            self.assertTrue(result.available)
            self.assertTrue(result.ok)
            self.assertEqual(len(result.findings), 1)
            self.assertEqual(result.findings[0]["category"], "secret")
            self.assertEqual(result.findings[0]["where"], "deploy/config.txt:7")
            self.assertNotIn(SECRET_VALUE, json.dumps(result.findings))
            argv = argv_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(argv[0], "detect")
            self.assertIn("--no-git", argv)
            self.assertIn("--no-banner", argv)
            self.assertEqual(argv[argv.index("--report-format") + 1], "json")
            self.assertEqual(argv[argv.index("--exit-code") + 1], "0")
            self.assertEqual(argv[argv.index("--source") + 1], str(root))

    def test_gitleaks_passes_local_config_argument(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            argv_log = tmp_path / "gitleaks-argv.txt"
            write_script(
                bin_dir,
                "gitleaks",
                f"printf '%s\\n' \"$@\" > '{argv_log}'\n"
                "out=''\n"
                'while [ $# -gt 0 ]; do\n'
                '  if [ "$1" = "--report-path" ]; then shift; out="$1"; fi\n'
                "  shift\n"
                "done\n"
                "printf '%s' '[]' > \"$out\"\n"
                "exit 0\n",
            )
            env = {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}
            result = run_gitleaks(root, timeout=30, env=env)
            self.assertTrue(result.available)
            self.assertTrue(result.ok)
            self.assertEqual(result.findings, [])
            argv = argv_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("--config", argv)
            self.assertEqual(argv[argv.index("--config") + 1], str(GITLEAKS_RULES_PATH))
            self.assertTrue(GITLEAKS_RULES_PATH.is_file())

    def test_gitleaks_nonzero_exit_is_not_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            write_script(bin_dir, "gitleaks", "echo 'fatal error' >&2\nexit 1\n")
            env = {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}
            result = run_gitleaks(root, timeout=30, env=env)
            self.assertTrue(result.available)
            self.assertFalse(result.ok)
            self.assertIn("1", result.summary)

    def test_trivy_reports_findings_from_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            payload = {
                "Results": [
                    {
                        "Target": str(root / "requirements.txt"),
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-0001",
                                "PkgName": "requests",
                                "Severity": "HIGH",
                                "Title": "bad thing",
                            }
                        ],
                    }
                ]
            }
            write_script(bin_dir, "trivy", f"printf '%s' '{json.dumps(payload)}'\nexit 0\n")
            env = {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}
            result = run_trivy(root, timeout=30, env=env)
            self.assertTrue(result.available)
            self.assertTrue(result.ok)
            self.assertEqual(
                result.findings,
                [
                    {
                        "severity": "high",
                        "category": "vuln",
                        "where": "requirements.txt",
                        "message": "CVE-2024-0001 (requests): bad thing",
                    }
                ],
            )

    def test_trivy_missing_database_is_graceful_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            write_script(
                bin_dir,
                "trivy",
                "echo 'fatal error: run error: init error: DB error: database error: "
                "--skip-db-update cannot be specified on the first run' >&2\n"
                "exit 1\n",
            )
            env = {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}
            result = run_trivy(root, timeout=30, env=env)
            self.assertFalse(result.available)
            self.assertTrue(result.ok)
            self.assertEqual(result.findings, [])
            self.assertIn("skipped", result.summary)
            self.assertIn("database", result.summary)

    def test_trivy_other_failure_is_not_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            write_script(bin_dir, "trivy", "echo 'unexpected crash' >&2\nexit 1\n")
            env = {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}
            result = run_trivy(root, timeout=30, env=env)
            self.assertTrue(result.available)
            self.assertFalse(result.ok)
            self.assertIn("1", result.summary)


class ScannerProcessHardeningTests(unittest.TestCase):
    """A3/S3: scanner processes are attack surface — resource limits, result
    provenance and classified failure modes. Every assertion goes through the
    public runner interface; available/ok/summary semantics (and therefore the
    gate's not-scanned/failed contract) stay unchanged."""

    def _env(self, tmp_path: Path) -> dict[str, str]:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        return {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}

    def test_scanner_child_gets_cpu_resource_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            # The fake scanner refuses to succeed unless the CPU rlimit was
            # actually applied to its process, so the limit is observed
            # through the public result, not through internals.
            write_script(
                tmp_path / "bin",
                "semgrep",
                "cpu=$(ulimit -t)\n"
                "if [ \"$cpu\" != \"120\" ]; then\n"
                "  echo \"cpu limit not applied: $cpu\" >&2\n"
                "  exit 2\n"
                "fi\n"
                "printf '%s' '{\"version\": \"1.9.0\", \"results\": []}'\n"
                "exit 0\n",
            )
            result = run_semgrep(root, timeout=30, env=env)
            self.assertTrue(result.ok, result.summary)
            self.assertEqual(result.provenance["scanner_reported"], "1.9.0")

    def test_hung_scanner_timeout_is_classified_failure_never_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            write_script(tmp_path / "bin", "semgrep", "/bin/sleep 60\n")
            result = run_semgrep(root, timeout=1, env=env)
            self.assertTrue(result.available)
            self.assertFalse(result.ok)
            self.assertEqual(result.findings, [])
            self.assertEqual(result.failure["kind"], "timeout")
            self.assertEqual(result.failure["timeout_seconds"], 1)
            self.assertIn("timed out", result.summary)

    def test_hung_scanner_with_children_is_reaped_or_recorded(self):
        # F2/R4-A1: after the timeout kill the scanner must be reaped — or
        # the non-reap recorded honestly in the failure dict, never silently.
        # A hung scanner that spawned children is the exact advisory shape.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            pid_file = tmp_path / "scanner.pid"
            write_script(
                tmp_path / "bin",
                "semgrep",
                f"/bin/sleep 60 &\necho $$ > '{pid_file}'\nwait\n",
            )
            result = run_semgrep(root, timeout=1, env=env)
            self.assertTrue(result.available)
            self.assertFalse(result.ok)
            self.assertEqual(result.findings, [])
            self.assertEqual(result.failure["kind"], "timeout")
            self.assertIn("reaped", result.failure)
            scanner_pid = int(pid_file.read_text().strip())
            try:
                os.waitpid(scanner_pid, os.WNOHANG)
            except ChildProcessError:
                # The harness already reaped the scanner: no zombie left.
                self.assertTrue(result.failure["reaped"])
            else:
                # Not reaped by the harness: the failure dict must say so.
                self.assertFalse(result.failure["reaped"])
                # Reap it here so this test leaves no zombie behind.
                os.waitpid(scanner_pid, 0)

    def test_killed_scanner_is_classified_failure_never_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            write_script(tmp_path / "bin", "semgrep", "kill -9 $$\n")
            result = run_semgrep(root, timeout=30, env=env)
            self.assertTrue(result.available)
            self.assertFalse(result.ok)
            self.assertEqual(result.findings, [])
            self.assertEqual(result.failure["kind"], "killed")
            self.assertEqual(result.failure["signal"], 9)

    def test_crashing_scanner_is_classified_failure_never_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            write_script(tmp_path / "bin", "semgrep", "echo 'config failed' >&2\nexit 2\n")
            result = run_semgrep(root, timeout=30, env=env)
            self.assertTrue(result.available)
            self.assertFalse(result.ok)
            self.assertEqual(result.findings, [])
            self.assertEqual(result.failure["kind"], "crash")
            self.assertEqual(result.failure["exit_code"], 2)

    def test_malformed_output_is_classified_failure_never_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            write_script(tmp_path / "bin", "semgrep", "echo 'not json'\nexit 0\n")
            result = run_semgrep(root, timeout=30, env=env)
            self.assertTrue(result.available)
            self.assertFalse(result.ok)
            self.assertEqual(result.findings, [])
            self.assertEqual(result.failure["kind"], "malformed_output")

    def test_launch_failure_is_classified_runner_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            # Executable but its interpreter does not exist: exec fails.
            binary = tmp_path / "bin" / "semgrep"
            binary.write_text("#!/nonexistent/interpreter\nexit 0\n", encoding="utf-8")
            binary.chmod(0o755)
            result = run_semgrep(root, timeout=30, env=env)
            self.assertTrue(result.available)
            self.assertFalse(result.ok)
            self.assertEqual(result.findings, [])
            self.assertEqual(result.failure["kind"], "runner_error")

    def test_provenance_records_identity_and_reported_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            bin_dir = tmp_path / "bin"
            semgrep = bin_dir / "semgrep"
            write_script(
                bin_dir,
                "semgrep",
                "printf '%s' '{\"version\": \"1.9.0\", \"results\": []}'\nexit 0\n",
            )
            result = run_semgrep(root, timeout=30, env=env)
            self.assertTrue(result.ok, result.summary)
            provenance = result.provenance
            self.assertEqual(provenance["tool"], "semgrep")
            self.assertEqual(provenance["binary"], str(semgrep.resolve()))
            self.assertEqual(
                provenance["binary_sha256"],
                hashlib.sha256(semgrep.read_bytes()).hexdigest(),
            )
            self.assertEqual(provenance["scanner_reported"], "1.9.0")
            trivy = bin_dir / "trivy"
            write_script(
                bin_dir,
                "trivy",
                "printf '%s' '{\"Version\": \"0.50.0\", \"Results\": []}'\nexit 0\n",
            )
            result = run_trivy(root, timeout=30, env=env)
            self.assertTrue(result.ok, result.summary)
            self.assertEqual(result.provenance["tool"], "trivy")
            self.assertEqual(result.provenance["binary"], str(trivy.resolve()))
            self.assertEqual(
                result.provenance["binary_sha256"],
                hashlib.sha256(trivy.read_bytes()).hexdigest(),
            )
            self.assertEqual(result.provenance["scanner_reported"], "0.50.0")

    def test_gitleaks_provenance_records_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            bin_dir = tmp_path / "bin"
            gitleaks = bin_dir / "gitleaks"
            write_script(
                bin_dir,
                "gitleaks",
                "out=''\n"
                'while [ $# -gt 0 ]; do\n'
                '  if [ "$1" = "--report-path" ]; then shift; out="$1"; fi\n'
                "  shift\n"
                "done\n"
                "printf '%s' '[]' > \"$out\"\n"
                "exit 0\n",
            )
            result = run_gitleaks(root, timeout=30, env=env)
            self.assertTrue(result.ok, result.summary)
            self.assertEqual(result.provenance["tool"], "gitleaks")
            self.assertEqual(result.provenance["binary"], str(gitleaks.resolve()))
            self.assertEqual(
                result.provenance["binary_sha256"],
                hashlib.sha256(gitleaks.read_bytes()).hexdigest(),
            )
            # Gitleaks reports carry no version field: no self-reported identity.
            self.assertIsNone(result.provenance.get("scanner_reported"))

    @unittest.skipIf(
        hasattr(os, "geteuid") and os.geteuid() == 0,
        "root bypasses file permissions: an execute-only file is still readable",
    )
    def test_unhashable_binary_is_never_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            marker = tmp_path / "executed-marker"
            binary = tmp_path / "bin" / "semgrep"
            # Executable but not readable: the identity (SHA-256 of the file)
            # cannot be established, so the binary must never be executed.
            binary.write_text(
                f"touch '{marker}'\nprintf '%s' '{{\"results\": []}}'\n", encoding="utf-8"
            )
            binary.chmod(0o111)
            result = run_semgrep(root, timeout=30, env=env)
            self.assertFalse(result.available)
            self.assertTrue(result.ok)
            self.assertIn("skipped", result.summary)
            self.assertIn("identity", result.summary)
            self.assertEqual(result.findings, [])
            self.assertFalse(marker.exists())

    def test_failed_scanner_keeps_gate_semantics_unchanged(self):
        # A scanner that ran and failed stays a blocking failure
        # (available=True, ok=False); the gate contract is untouched.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            write_script(tmp_path / "bin", "semgrep", "exit 2\n")
            failed = run_semgrep(root, timeout=30, env=env)
            self.assertTrue(failed.available)
            self.assertFalse(failed.ok)
            decision = evaluate_gate(
                GateEvidence(
                    inspection=inspection_evidence("repo"),
                    scans=(failed,),
                    dependencies={},
                )
            )
            self.assertFalse(decision.allow)
            self.assertTrue(any("failed" in reason for reason in decision.reasons))


class BoundedReapGraceExpiryTests(unittest.TestCase):
    """F7/R3-A1: ``_bounded_reap``'s grace-period-expiry branch and the
    ``reaped=False`` recording were never executed by any test. These drive a
    child stuck in uninterruptible sleep (a mocked reap failure) through the
    public runner interface and assert the honest evidence, never a clean
    result."""

    def _env(self, tmp_path: Path) -> dict[str, str]:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        return {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}

    def test_grace_period_expiry_records_reaped_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            write_script(
                tmp_path / "bin",
                "semgrep",
                "printf '%s' '{\"results\": []}'\nexit 0\n",
            )
            with mock.patch.object(
                scanners_module.subprocess, "Popen", return_value=_StuckScannerProcess()
            ):
                result = run_semgrep(root, timeout=1, env=env)
            self.assertTrue(result.available)
            self.assertFalse(result.ok)
            self.assertEqual(result.findings, [])
            self.assertEqual(result.failure["kind"], "timeout")
            self.assertEqual(result.failure["timeout_seconds"], 1)
            # The bounded reap deadline expired: the evidence says so.
            self.assertIs(result.failure["reaped"], False)

    def test_grace_period_reap_succeeds_when_child_exits(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            write_script(
                tmp_path / "bin",
                "semgrep",
                "printf '%s' '{\"results\": []}'\nexit 0\n",
            )
            with mock.patch.object(
                scanners_module.subprocess,
                "Popen",
                return_value=_EventuallyReapedScannerProcess(),
            ):
                result = run_semgrep(root, timeout=1, env=env)
            self.assertTrue(result.available)
            self.assertFalse(result.ok)
            self.assertEqual(result.failure["kind"], "timeout")
            # The poll loop observed the exit: the evidence says reaped.
            self.assertIs(result.failure["reaped"], True)


class RootIdentityGateDegradationTests(unittest.TestCase):
    """F9/R4-A5: the "no provenance, no execution" identity gate relies on
    file permissions, so a root deployment silently degrades it — an
    unhashable-to-others binary is still hashed and executed — and the unit
    test proving the non-root behaviour is skipped under root. The scan
    evidence must keep that degradation visible in every deployment shape."""

    def _env(self, tmp_path: Path) -> dict[str, str]:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        return {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}

    def test_root_deployment_records_identity_gate_degradation(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            write_script(
                tmp_path / "bin",
                "semgrep",
                "printf '%s' '{\"results\": []}'\nexit 0\n",
            )
            with mock.patch.object(scanners_module.os, "geteuid", return_value=0):
                result = run_semgrep(root, timeout=30, env=env)
            self.assertTrue(result.ok, result.summary)
            self.assertIn("binary_identity_gate", result.degradations)
            self.assertIn("root", result.degradations["binary_identity_gate"])

    def test_root_deployment_skip_still_records_degradation(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            empty_bin = tmp_path / "bin"
            empty_bin.mkdir()
            env = {"PATH": str(empty_bin), "HOME": str(tmp_path / "home")}
            with mock.patch.object(scanners_module.os, "geteuid", return_value=0):
                result = run_semgrep(root, timeout=30, env=env)
            self.assertFalse(result.available)
            self.assertTrue(result.ok)
            self.assertIn("skipped", result.summary)
            self.assertIn("binary_identity_gate", result.degradations)

    def test_normal_deployment_carries_no_degradation_signal(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._env(tmp_path)
            write_script(
                tmp_path / "bin",
                "semgrep",
                "printf '%s' '{\"results\": []}'\nexit 0\n",
            )
            with mock.patch.object(scanners_module.os, "geteuid", return_value=1000):
                result = run_semgrep(root, timeout=30, env=env)
            self.assertTrue(result.ok, result.summary)
            self.assertEqual(result.degradations, {})


class MissingBinaryAndDatabaseSkipContractTests(unittest.TestCase):
    """A skip is explicit evidence, never an empty clean scan or a finding."""

    def _empty_path_env(self, tmp_path: Path) -> dict[str, str]:
        empty_bin = tmp_path / "bin"
        empty_bin.mkdir(exist_ok=True)
        return {"PATH": str(empty_bin), "HOME": str(tmp_path / "home")}

    def test_each_missing_binary_is_an_explicit_skip_not_a_clean_scan(self):
        runners = (
            ("semgrep", run_semgrep),
            ("gitleaks", run_gitleaks),
            ("trivy", run_trivy),
        )
        for name, runner in runners:
            with self.subTest(scanner=name):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    root = tmp_path / "repo"
                    root.mkdir()
                    result = runner(root, timeout=30, env=self._empty_path_env(tmp_path))
                    self.assertEqual(result.name, name)
                    self.assertFalse(result.available)
                    self.assertTrue(result.ok)
                    # Not a finding.
                    self.assertEqual(result.findings, [])
                    # The detail says skipped explicitly and is never the clean summary.
                    self.assertIn("skipped", result.summary)
                    self.assertIn(name, result.summary)
                    self.assertIn("not found on PATH", result.summary)
                    self.assertNotEqual(result.summary, "no findings")

    def test_missing_offline_trivy_database_is_an_explicit_skip_not_a_clean_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            write_script(
                bin_dir,
                "trivy",
                "echo 'fatal error: run error: init error: DB error: database error: "
                "--skip-db-update cannot be specified on the first run' >&2\n"
                "exit 1\n",
            )
            env = {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}
            result = run_trivy(root, timeout=30, env=env)
            self.assertEqual(result.name, "trivy")
            self.assertFalse(result.available)
            self.assertTrue(result.ok)
            self.assertEqual(result.findings, [])
            self.assertIn("skipped", result.summary)
            self.assertIn("database", result.summary)
            self.assertNotEqual(result.summary, "no findings")

    def test_scanner_that_ran_clean_is_distinct_from_a_skipped_scanner(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            stub_bin = tmp_path / "stub-bin"
            stub_bin.mkdir()
            write_script(
                stub_bin,
                "trivy",
                "printf '%s' '{\"Results\": []}'\nexit 0\n",
            )
            ran_clean = run_trivy(
                root,
                timeout=30,
                env={"PATH": str(stub_bin), "HOME": str(tmp_path / "home")},
            )
            self.assertTrue(ran_clean.available, ran_clean.summary)
            self.assertTrue(ran_clean.ok, ran_clean.summary)
            self.assertEqual(ran_clean.findings, [])
            self.assertEqual(ran_clean.summary, "no findings")
            skipped = run_trivy(root, timeout=30, env=self._empty_path_env(tmp_path))
        self.assertFalse(skipped.available)
        self.assertTrue(skipped.ok)
        self.assertNotEqual(skipped.summary, ran_clean.summary)

    def test_missing_binary_skips_reach_the_gate_as_not_scanned_notes(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            env = self._empty_path_env(tmp_path)
            scans = tuple(run_all_scanners(root, timeout=30, env=env))
        self.assertEqual([scan.name for scan in scans], ["semgrep", "gitleaks", "trivy"])
        decision = evaluate_gate(
            GateEvidence(
                inspection=inspection_evidence("repo"),
                scans=scans,
                dependencies={},
            )
        )
        self.assertTrue(decision.allow, decision.reasons)
        self.assertEqual(len(decision.reasons), 3)
        for scan, note in zip(scans, decision.reasons):
            self.assertFalse(scan.available)
            self.assertTrue(scan.ok)
            self.assertIn(scan.name, note)
            self.assertIn("not scanned", note)
            self.assertIn(scan.summary, note)


class GitleaksConfigTests(unittest.TestCase):
    """The local ruleset must augment, not replace, the embedded defaults."""

    def test_config_extends_embedded_defaults(self):
        config = tomllib.loads(GITLEAKS_RULES_PATH.read_text(encoding="utf-8"))
        self.assertEqual(config.get("extend", {}).get("useDefault"), True)
        # The vetted local rules must survive alongside the extension.
        rule_ids = {rule.get("id") for rule in config.get("rules", [])}
        for expected in (
            "gandalf-github-pat",
            "gandalf-aws-access-key-id",
            "gandalf-private-key-block",
            "gandalf-generic-api-key-assignment",
            "gandalf-generic-password-assignment",
        ):
            self.assertIn(expected, rule_ids)


@unittest.skipUnless(shutil.which("gitleaks"), "gitleaks binary not installed")
class GitleaksRealBinaryTests(unittest.TestCase):
    """Empirical end-to-end checks with the real gitleaks binary (system temp only)."""

    def test_real_gitleaks_flags_synthetic_secrets_and_gate_blocks(self):
        secrets = synthetic_secrets()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "fixture-secrets.txt").write_text(
                "\n".join(secrets.values()) + "\n", encoding="utf-8"
            )
            result = run_gitleaks(root, timeout=60)
            self.assertTrue(result.available, result.summary)
            self.assertTrue(result.ok, result.summary)
            self.assertGreaterEqual(len(result.findings), len(secrets))
            for finding in result.findings:
                self.assertEqual(finding["category"], "secret")
                self.assertTrue(finding["where"].startswith("fixture-secrets.txt:"))
            serialized = json.dumps(result.findings)
            for value in secrets.values():
                self.assertNotIn(value, serialized)
            messages = " ".join(finding["message"] for finding in result.findings)
            for rule_id in (
                "gandalf-github-pat",
                "gandalf-aws-access-key-id",
                "gandalf-private-key-block",
                "gandalf-generic-api-key-assignment",
                "gandalf-generic-password-assignment",
            ):
                self.assertIn(rule_id, messages)
            evidence = GateEvidence(
                inspection=inspection_evidence("fixture-secrets.txt"),
                scans=(result,),
                dependencies={},
            )
            decision = evaluate_gate(evidence)
            self.assertFalse(decision.allow)
            self.assertTrue(any("secret" in reason for reason in decision.reasons))

    def test_real_gitleaks_detects_default_only_secret_shape(self):
        """A secret matched only by embedded default rules must be detected."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "fixture-default-only.txt").write_text(
                f"slack_token = \"{DEFAULT_ONLY_SECRET}\"\n", encoding="utf-8"
            )
            result = run_gitleaks(root, timeout=60)
            self.assertTrue(result.available, result.summary)
            self.assertTrue(result.ok, result.summary)
            messages = " ".join(finding["message"] for finding in result.findings)
            self.assertIn("slack-bot-token", messages)
            self.assertNotIn(DEFAULT_ONLY_SECRET, json.dumps(result.findings))

    def test_real_gitleaks_redacts_secret_values_from_output_and_evidence(self):
        """Secret values never reach scanner output, gate evidence or decisions."""
        secrets = synthetic_secrets()
        all_values = [*secrets.values(), DEFAULT_ONLY_SECRET]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "fixture-secrets.txt").write_text(
                "\n".join(all_values) + "\n", encoding="utf-8"
            )
            result = run_gitleaks(root, timeout=60)
            self.assertTrue(result.available, result.summary)
            self.assertTrue(result.ok, result.summary)
            # Both local and default-only shapes are detected (extended config).
            messages = " ".join(finding["message"] for finding in result.findings)
            self.assertIn("gandalf-github-pat", messages)
            self.assertIn("slack-bot-token", messages)
            # Scanner output carries no secret value and no raw match fields.
            findings_blob = json.dumps(result.findings)
            for value in all_values:
                self.assertNotIn(value, findings_blob)
            self.assertNotIn('"Secret"', findings_blob)
            self.assertNotIn('"Match"', findings_blob)
            # Gate evidence and the decision derived from it stay redacted too.
            evidence = GateEvidence(
                inspection=inspection_evidence("fixture-secrets.txt"),
                scans=(result,),
                dependencies={},
            )
            decision = evaluate_gate(evidence)
            self.assertFalse(decision.allow)
            evidence_blob = json.dumps(dataclasses.asdict(evidence), default=str)
            decision_blob = json.dumps(dataclasses.asdict(decision))
            for value in all_values:
                self.assertNotIn(value, evidence_blob)
                self.assertNotIn(value, decision_blob)
            self.assertNotIn('"Secret"', evidence_blob)
            self.assertNotIn('"Match"', evidence_blob)

    def test_real_gitleaks_clean_tree_has_no_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "hello.py").write_text("print('hello')\n", encoding="utf-8")
            result = run_gitleaks(root, timeout=60)
            self.assertTrue(result.available, result.summary)
            self.assertTrue(result.ok, result.summary)
            self.assertEqual(result.findings, [])
            evidence = GateEvidence(
                inspection=inspection_evidence("hello.py"),
                scans=(result,),
                dependencies={},
            )
            decision = evaluate_gate(evidence)
            self.assertTrue(decision.allow, decision.reasons)


class GuardedResourceImportTests(unittest.TestCase):
    """F4/R3-resource-import-portability: the Unix-only ``resource`` module is
    imported defensively. On a platform without it the module stays
    importable and the scanner limits degrade to a recorded NOT applied."""

    def test_module_stays_importable_without_resource(self):
        real_import = __import__

        def guarded_import(name, *args, **kwargs):
            if name == "resource":
                raise ImportError("simulated platform without the resource module")
            return real_import(name, *args, **kwargs)

        try:
            with mock.patch("builtins.__import__", side_effect=guarded_import):
                reloaded = importlib.reload(scanners_module)
                self.assertIsNone(reloaded.resource)
                # The public surface is intact after the guarded import.
                self.assertTrue(callable(reloaded.run_semgrep))
                self.assertTrue(callable(reloaded.run_gitleaks))
                self.assertTrue(callable(reloaded.run_trivy))
        finally:
            # Restore the real module state for the other tests.
            importlib.reload(scanners_module)

    def test_scanner_limits_degrade_to_recorded_not_applied(self):
        with mock.patch.object(scanners_module, "resource", None):
            outcomes = scanners_module._apply_scanner_limits()
        self.assertEqual(
            sorted(outcomes), ["address_space", "cpu", "file_size"]
        )
        for outcome in outcomes.values():
            self.assertFalse(outcome["applied"])
            self.assertEqual(outcome["status"], "NOT applied")
            self.assertIn("resource module", outcome["error"])


class ScannerLimitPolicyTests(unittest.TestCase):
    """S3 (audit H3): scanner limit policy — a refused mandatory limit blocks
    the launch and is recorded as a failure; a refused optional limit (macOS
    rejects a finite RLIMIT_AS) is recorded in the scan evidence without
    blocking."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / "repo"
        self.root.mkdir()
        (self.root / "hello.py").write_text("print('hello')\n", encoding="utf-8")
        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir()

    def _env(self):
        return {"PATH": str(self.bin_dir), "HOME": str(self.tmp / "home")}

    def test_optional_limit_refusal_is_recorded_in_scan_evidence(self):
        # A3/S5: the launcher applies the limits in the child's own process;
        # an optional limit the kernel refuses (here: a negative
        # address-space value, which setrlimit rejects with its own error) is
        # recorded as NOT applied in the scan evidence and never blocks.
        write_script(
            self.bin_dir,
            "semgrep",
            "printf '%s' '{\"results\": [], \"version\": \"1.0\"}'\nexit 0\n",
        )
        with mock.patch.object(
            scanners_module, "SCANNER_ADDRESS_SPACE_BYTES", -1
        ):
            result = run_semgrep(self.root, timeout=60, env=self._env())
        self.assertTrue(result.ok, result.summary)
        outcomes = result.limit_outcomes
        self.assertEqual(set(outcomes), {"cpu", "address_space", "file_size"})
        self.assertIs(outcomes["address_space"]["applied"], False)
        self.assertEqual(outcomes["address_space"]["status"], "NOT applied")
        self.assertIn("error", outcomes["address_space"])
        self.assertIs(outcomes["cpu"]["applied"], True)
        self.assertIs(outcomes["file_size"]["applied"], True)

    def test_mandatory_limit_refusal_blocks_launch_and_records_failure(self):
        # A3/S5: a mandatory limit the kernel refuses (here: a negative CPU
        # value, which setrlimit rejects) fails the launch closed BEFORE the
        # scanner starts: the refusal is recorded as a runner_error failure
        # with the limit evidence, and the scanner never runs.
        marker = self.tmp / "child-ran.txt"
        write_script(
            self.bin_dir,
            "semgrep",
            f"touch '{marker}'\nprintf '%s' '{{\"results\": []}}'\nexit 0\n",
        )
        with mock.patch.object(scanners_module, "SCANNER_CPU_SECONDS", -1):
            result = run_semgrep(self.root, timeout=60, env=self._env())
        # Fail closed: the scanner never ran and the refusal is evidence.
        self.assertFalse(marker.exists())
        self.assertTrue(result.available)
        self.assertFalse(result.ok)
        self.assertIsNotNone(result.failure)
        self.assertEqual(result.failure["kind"], "runner_error")
        outcomes = result.limit_outcomes
        self.assertIs(outcomes["cpu"]["applied"], False)
        self.assertEqual(outcomes["cpu"]["status"], "NOT applied")


class SpawnSafeLaunchTests(unittest.TestCase):
    """A3/S5: the scanner launch is spawn-safe — no preexec_fn anywhere in
    the launch path; the rlaunch launcher applies the limits in the child's
    own process before exec, so scanners may run from threads in the future.
    """

    def test_launch_path_has_no_preexec_fn(self):
        import ast

        source = (
            Path(__file__).resolve().parents[1] / "scanners.py"
        ).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "preexec_fn":
                self.fail(
                    f"scanners.py still uses preexec_fn at line {node.lineno}"
                )

    def test_scanner_child_never_sees_launcher_import_variables(self):
        # The launcher adds PYTHONPATH (and PYTHONDONTWRITEBYTECODE when the
        # scrubbed env lacks it) only for its own import and removes them
        # before exec: the scanner sees exactly the scrubbed env.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            env_dump = tmp_path / "env.txt"
            # A Python fake scanner: the restricted PATH has no external
            # binaries, and the interpreter path is absolute.
            semgrep = bin_dir / "semgrep"
            semgrep.write_text(
                f"#!{sys.executable}\n"
                "import os, sys\n"
                f"open({str(env_dump)!r}, 'w').write("
                "'\\n'.join(f'{k}={v}' for k, v in sorted(os.environ.items())))\n"
                "sys.stdout.write('{\"results\": []}')\n",
                encoding="utf-8",
            )
            semgrep.chmod(0o755)
            env = {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}
            result = run_semgrep(root, timeout=30, env=env)
            self.assertTrue(result.ok, result.summary)
            dumped = env_dump.read_text(encoding="utf-8")
            self.assertNotIn("PYTHONPATH", dumped)
            self.assertNotIn("PYTHONDONTWRITEBYTECODE", dumped)
            self.assertIn(f"PATH={bin_dir}", dumped)


class LauncherFailureClassificationTests(unittest.TestCase):
    """T16 advisory findings on the spawn-safe launcher parents: the
    resource-None degradation must not regress into a launcher failure
    (R1-resource-none-failclosed), a launcher that dies before writing any
    protocol file must fail closed instead of surfacing as the scanner's own
    exit code (R3-launcher-death-surfaced-as-child-exit), a scanner that ran
    and exited non-zero flows through when only the best-effort "launched"
    status write failed (R4-LAUNCHED-STATUS-BEST-EFFORT), the exec-failure
    and usage-error classifications are pinned end to end
    (R3-untested-exec-failure-classification-in-parents), and a caller-
    supplied PYTHONPATH is preserved only when the repository root is its
    first entry (R4-SCRUBBED-ENV-PYTHONPATH-DROPPED,
    R4-PYTHONPATH-FIRST-ENTRY)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / "repo"
        self.root.mkdir()
        (self.root / "hello.py").write_text("print('hello')\n", encoding="utf-8")
        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir()

    def _env(self):
        return {"PATH": str(self.bin_dir), "HOME": str(self.tmp / "home")}

    def _fake_semgrep(self, body="printf '%s' '{\"results\": []}'\n"):
        write_script(self.bin_dir, "semgrep", body)

    def _fake_popen(self, returncode, stdout="", stderr="", protocol=None):
        """A Popen double whose child writes the given protocol files."""

        def fake(*args, **kwargs):
            if protocol is not None:
                spec = json.loads(args[0][3])
                for key, payload in protocol.items():
                    Path(spec[f"{key}_path"]).write_text(
                        json.dumps(payload), encoding="utf-8"
                    )
            process = mock.Mock()
            process.communicate.return_value = (stdout, stderr)
            process.returncode = returncode
            return process

        return fake

    # R1-resource-none-failclosed: on a platform without the resource module
    # the scanner launches directly and the degradation is recorded; the
    # unconditional post-launch refusal classification must NOT turn it into
    # a runner_error (the baseline graceful degradation is the contract).
    def test_resource_none_path_degrades_gracefully_without_launcher_failure(self):
        self._fake_semgrep()
        with mock.patch.object(scanners_module, "resource", None):
            result = run_semgrep(self.root, timeout=60, env=self._env())
        self.assertTrue(result.ok, result.summary)
        self.assertIsNone(result.failure)
        outcomes = result.limit_outcomes
        self.assertEqual(
            sorted(outcomes), ["address_space", "cpu", "file_size"]
        )
        for outcome in outcomes.values():
            self.assertFalse(outcome["applied"])
            self.assertEqual(outcome["status"], "NOT applied")
            self.assertIn("resource module", outcome["error"])

    # R3-launcher-death-surfaced-as-child-exit: a launcher that dies before
    # writing any protocol file must fail closed with a clear message; its
    # exit code is the launcher's own, never the scanner's.
    def test_launcher_death_without_protocol_files_fails_closed(self):
        self._fake_semgrep("echo scanner-ran\n")
        with mock.patch(
            "subprocess.Popen",
            side_effect=self._fake_popen(9, stderr="launcher boom"),
        ):
            result = run_semgrep(self.root, timeout=60, env=self._env())
        self.assertFalse(result.ok)
        self.assertEqual(result.failure["kind"], "runner_error")
        self.assertIn("launcher died", result.failure["detail"])

    def test_launcher_death_mid_protocol_fails_closed(self):
        # The launcher wrote the startup marker but died before the final
        # protocol state: also launcher death, never the child's exit code.
        self._fake_semgrep()
        with mock.patch(
            "subprocess.Popen",
            side_effect=self._fake_popen(
                1,
                protocol={"status": {"state": "startup"}},
            ),
        ):
            result = run_semgrep(self.root, timeout=60, env=self._env())
        self.assertFalse(result.ok)
        self.assertEqual(result.failure["kind"], "runner_error")
        self.assertIn("launcher died", result.failure["detail"])

    def test_launched_status_passes_the_child_exit_code_through(self):
        # Positive control: a genuine child exit (status "launched") still
        # flows through unchanged — the launcher-death check must not
        # swallow it.
        self._fake_semgrep()
        outcomes = {
            "cpu": {"applied": True, "status": "applied", "value": 120,
                    "mandatory": True},
            "file_size": {"applied": True, "status": "applied", "value": 1,
                          "mandatory": True},
            "address_space": {"applied": False, "status": "NOT applied",
                              "value": 1, "error": "refused",
                              "mandatory": False},
        }
        with mock.patch(
            "subprocess.Popen",
            side_effect=self._fake_popen(
                7,
                protocol={"status": {"state": "launched"},
                          "outcomes": outcomes},
            ),
        ):
            result = run_semgrep(self.root, timeout=60, env=self._env())
        self.assertFalse(result.ok)
        self.assertEqual(result.failure["kind"], "crash")
        self.assertEqual(result.failure["exit_code"], 7)

    # R3-002/R4-outcomes-is-not-post-exec-proof: outcomes are written BEFORE
    # exec — a launcher death after that write, before exec, fails closed as
    # a runner_error, never the scanner's crash.
    def test_launcher_death_after_outcomes_write_fails_closed(self):
        self._fake_semgrep()
        outcomes = {
            "cpu": {"applied": True, "status": "applied", "value": 120,
                    "mandatory": True},
            "file_size": {"applied": True, "status": "applied", "value": 1,
                          "mandatory": True},
            "address_space": {"applied": False, "status": "NOT applied",
                              "value": 1, "error": "refused",
                              "mandatory": False},
        }
        with mock.patch(
            "subprocess.Popen",
            side_effect=self._fake_popen(
                7,
                protocol={"outcomes": outcomes},  # status deliberately absent
            ),
        ):
            result = run_semgrep(self.root, timeout=60, env=self._env())
        self.assertFalse(result.ok)
        self.assertEqual(result.failure["kind"], "runner_error")
        self.assertIn("launcher died", result.failure["detail"])

    def test_startup_marker_with_outcomes_is_not_proof_of_exec(self):
        # Boundary mirror of the preserved mid-protocol death test: the
        # startup marker WITH outcomes is still launcher death — outcomes are
        # written before exec, never proof of exec.
        self._fake_semgrep()
        outcomes = {
            "cpu": {"applied": True, "status": "applied", "value": 120,
                    "mandatory": True},
        }
        with mock.patch(
            "subprocess.Popen",
            side_effect=self._fake_popen(
                3,
                protocol={"status": {"state": "startup"},
                          "outcomes": outcomes},
            ),
        ):
            result = run_semgrep(self.root, timeout=60, env=self._env())
        self.assertFalse(result.ok)
        self.assertEqual(result.failure["kind"], "runner_error")
        self.assertIn("launcher died", result.failure["detail"])

    # R3-untested-exec-failure-classification-in-parents: the exec_failed
    # and usage_error launcher statuses are classified as runner_error
    # end to end, through the public run_semgrep interface.
    def test_exec_failed_status_is_classified_as_runner_error(self):
        self._fake_semgrep()
        with mock.patch(
            "subprocess.Popen",
            side_effect=self._fake_popen(
                73,
                stderr="rlaunch: exec failed: boom",
                protocol={"status": {"state": "exec_failed",
                                     "error": "exec failed: boom"}},
            ),
        ):
            result = run_semgrep(self.root, timeout=60, env=self._env())
        self.assertFalse(result.ok)
        self.assertEqual(result.failure["kind"], "runner_error")
        self.assertIn("exec failed: boom", result.failure["detail"])

    def test_usage_error_status_is_classified_as_runner_error(self):
        self._fake_semgrep()
        with mock.patch(
            "subprocess.Popen",
            side_effect=self._fake_popen(
                64,
                stderr="rlaunch: invalid limits spec: bad",
                protocol={"status": {"state": "usage_error",
                                     "error": "invalid limits spec: bad"}},
            ),
        ):
            result = run_semgrep(self.root, timeout=60, env=self._env())
        self.assertFalse(result.ok)
        self.assertEqual(result.failure["kind"], "runner_error")
        self.assertIn("invalid limits spec: bad", result.failure["detail"])

    # R4-STATUS-WRITE-BEST-EFFORT (parent side): the reserved
    # launch-refusal-unverifiable exit code (and the outcomes marker) fail
    # closed as a refusal, never as the child's exit code.
    def test_refusal_unverifiable_fails_closed(self):
        self._fake_semgrep()
        outcomes = {
            "cpu": {"applied": False, "status": "NOT applied", "value": -1,
                    "error": "ValueError: refused", "mandatory": True,
                    "refusal_unverifiable": True},
        }
        with mock.patch(
            "subprocess.Popen",
            side_effect=self._fake_popen(78, protocol={"outcomes": outcomes}),
        ):
            result = run_semgrep(self.root, timeout=60, env=self._env())
        self.assertFalse(result.ok)
        self.assertEqual(result.failure["kind"], "runner_error")
        self.assertIn("refused", result.failure["detail"])

    # R4-SCRUBBED-ENV-PYTHONPATH-DROPPED: a caller-supplied PYTHONPATH that
    # reached the scanner at baseline is preserved when it is safe for the
    # launcher's own import; the repo-root default + pop is kept when the
    # caller did not set one (or when passing it through would be unsafe).
    def test_launcher_env_preserves_caller_pythonpath_when_safe(self):
        caller = str(scanners_module._REPO_ROOT) + os.pathsep + "/caller/lib"
        launcher_env, pop_env = scanners_module._launcher_env(
            {"PYTHONPATH": caller}
        )
        self.assertEqual(launcher_env["PYTHONPATH"], caller)
        self.assertNotIn("PYTHONPATH", pop_env)

    def test_launcher_env_defaults_pythonpath_to_repo_root_when_caller_unset(self):
        launcher_env, pop_env = scanners_module._launcher_env({})
        self.assertEqual(
            launcher_env["PYTHONPATH"], scanners_module._REPO_ROOT
        )
        self.assertIn("PYTHONPATH", pop_env)

    def test_launcher_env_drops_caller_pythonpath_that_cannot_resolve_launcher(self):
        # A caller PYTHONPATH without the repository root cannot resolve the
        # launcher module: the repo-root default + pop is kept (fail safe).
        launcher_env, pop_env = scanners_module._launcher_env(
            {"PYTHONPATH": "/somewhere/else"}
        )
        self.assertEqual(
            launcher_env["PYTHONPATH"], scanners_module._REPO_ROOT
        )
        self.assertIn("PYTHONPATH", pop_env)

    def test_launcher_env_drops_caller_pythonpath_with_entries_before_repo_root(self):
        # R4-PYTHONPATH-FIRST-ENTRY: a caller PYTHONPATH whose repository
        # root is NOT the first entry is unsafe to pass through:
        # PYTHONPATH is searched in order, so any entry preceding the
        # repository root shadows the launcher module (and every other
        # PYTHONPATH import the launcher and the scanner make) — a
        # caller-controlled directory earlier in the list could resolve
        # harness.deterministic.rlaunch to its own code. The repo-root
        # default + pop is kept (fail safe) even though the repository root
        # appears somewhere in the list.
        caller = "/caller/lib" + os.pathsep + str(scanners_module._REPO_ROOT)
        launcher_env, pop_env = scanners_module._launcher_env(
            {"PYTHONPATH": caller}
        )
        self.assertEqual(
            launcher_env["PYTHONPATH"], scanners_module._REPO_ROOT
        )
        self.assertIn("PYTHONPATH", pop_env)

    def test_launcher_env_drops_caller_pythonpath_with_empty_leading_entry(self):
        # Boundary: an empty leading PYTHONPATH entry means the cwd, which
        # can shadow the launcher module just like any other earlier entry:
        # the pass-through is unsafe, the repo-root default + pop is kept.
        caller = os.pathsep + str(scanners_module._REPO_ROOT)
        launcher_env, pop_env = scanners_module._launcher_env(
            {"PYTHONPATH": caller}
        )
        self.assertEqual(
            launcher_env["PYTHONPATH"], scanners_module._REPO_ROOT
        )
        self.assertIn("PYTHONPATH", pop_env)

    def test_scanner_sees_caller_pythonpath_end_to_end(self):
        env_dump = self.tmp / "env.txt"
        semgrep = self.bin_dir / "semgrep"
        semgrep.write_text(
            f"#!{sys.executable}\n"
            "import os, sys\n"
            f"open({str(env_dump)!r}, 'w').write("
            "os.environ.get('PYTHONPATH', '<unset>'))\n"
            "sys.stdout.write('{\"results\": []}')\n",
            encoding="utf-8",
        )
        semgrep.chmod(0o755)
        caller = (
            str(scanners_module._REPO_ROOT)
            + os.pathsep
            + "/caller/lib"
        )
        env = {"PATH": str(self.bin_dir), "HOME": str(self.tmp / "home"),
               "PYTHONPATH": caller}
        result = run_semgrep(self.root, timeout=60, env=env)
        self.assertTrue(result.ok, result.summary)
        self.assertEqual(env_dump.read_text(encoding="utf-8"), caller)


class LauncherStartupCostTests(unittest.TestCase):
    """R4-LAUNCHER-STARTUP-LATENCY: the launcher's added interpreter startup
    is bounded, and the launcher module stays self-contained (its entry
    imports no heavy harness packages)."""

    def test_launcher_module_is_self_contained_stdlib_only(self):
        import ast

        source = (
            Path(__file__).resolve().parents[2]
            / "deterministic"
            / "rlaunch.py"
        ).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertFalse(
                        alias.name.startswith("harness"),
                        f"rlaunch.py imports {alias.name}",
                    )
            elif isinstance(node, ast.ImportFrom):
                self.assertFalse(
                    (node.module or "").startswith("harness"),
                    f"rlaunch.py imports from {node.module}",
                )

    def test_launcher_startup_cost_is_bounded(self):
        import time

        repo_root = Path(__file__).resolve().parents[3]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            spec = json.dumps(
                {
                    "limits": {},
                    "mandatory": [],
                    "outcomes_path": str(tmp_path / "outcomes.json"),
                    "status_path": str(tmp_path / "status.json"),
                }
            )
            start = time.monotonic()
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "harness.deterministic.rlaunch",
                    spec,
                    "--",
                    "/usr/bin/true",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                env={"PYTHONPATH": str(repo_root)},
                cwd=tmp,
            )
            elapsed = time.monotonic() - start
        self.assertEqual(completed.returncode, 0, completed.stderr)
        # The added interpreter startup is bounded well under one second on
        # this host; the budget leaves generous headroom for slow CI.
        self.assertLess(elapsed, 5.0)


class ScannerRegistryTests(unittest.TestCase):
    """S4: one declarative scanner registry is the single source.

    ``harness/gate/scanner_registry.py`` declares the first-priority suite
    ONCE — name, binary, network class and offline guarantee — and every
    exported scanner list derives from it: no module redefines the suite,
    and every scanner declares a non-empty binary and a network class
    (all three ``none``: they run strictly offline via their existing
    flags, which this change must not touch).
    """

    def _registry(self):
        from harness.gate import scanner_registry

        return scanner_registry

    def test_registry_declares_the_three_scanners_in_fixed_order(self):
        registry = self._registry()
        self.assertEqual(
            tuple(spec.name for spec in registry.SCANNERS),
            ("semgrep", "gitleaks", "trivy"),
        )

    def test_every_spec_declares_non_empty_binary_and_network_class(self):
        registry = self._registry()
        self.assertGreaterEqual(len(registry.SCANNERS), 3)
        for spec in registry.SCANNERS:
            self.assertTrue(spec.name.strip(), "empty scanner name")
            self.assertTrue(spec.binary.strip(), f"{spec.name}: empty binary")
            self.assertTrue(
                spec.network_class.strip(),
                f"{spec.name}: empty network class",
            )
            self.assertTrue(
                spec.offline_guarantee.strip(),
                f"{spec.name}: empty offline guarantee",
            )

    def test_every_spec_declares_network_class_none(self):
        registry = self._registry()
        for spec in registry.SCANNERS:
            self.assertEqual(spec.network_class, "none", spec.name)

    def test_scanners_module_does_not_redefine_scanner_names(self):
        import ast
        import inspect

        registry = self._registry()
        names = {spec.name for spec in registry.SCANNERS}
        tree = ast.parse(inspect.getsource(scanners_module))
        for node in tree.body:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            if node.value is None:
                continue
            literals = {
                item.value
                for item in ast.walk(node.value)
                if isinstance(item, ast.Constant) and isinstance(item.value, str)
            }
            self.assertFalse(
                literals & names,
                f"scanners.py module level redefines scanner names: "
                f"{sorted(literals & names)}",
            )

    def test_evaluate_repo_scanner_names_derive_from_registry(self):
        from harness.flows import evaluate_repo

        registry = self._registry()
        self.assertIsInstance(evaluate_repo.SCANNER_NAMES, tuple)
        self.assertEqual(
            evaluate_repo.SCANNER_NAMES,
            tuple(spec.name for spec in registry.SCANNERS),
        )

    def test_existing_offline_flags_are_still_passed(self):
        """PRESERVE: the offline flags of every runner still reach argv."""
        cases = (
            ("semgrep", run_semgrep, ("--disable-version-check",)),
            ("gitleaks", run_gitleaks, ("--no-git",)),
            ("trivy", run_trivy, ("--offline-scan", "--skip-db-update")),
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "repo"
            root.mkdir()
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            for name, runner, flags in cases:
                with self.subTest(scanner=name):
                    argv_log = tmp_path / f"{name}-argv.txt"
                    if name == "gitleaks":
                        body = (
                            f"printf '%s\\n' \"$@\" > '{argv_log}'\n"
                            "out=''\n"
                            'while [ $# -gt 0 ]; do\n'
                            '  if [ "$1" = "--report-path" ]; then shift; out="$1"; fi\n'
                            "  shift\n"
                            "done\n"
                            "printf '[]' > \"$out\"\n"
                            "exit 0\n"
                        )
                    else:
                        payload = (
                            '{"results": []}' if name == "semgrep"
                            else '{"Results": []}'
                        )
                        body = (
                            f"printf '%s\\n' \"$@\" > '{argv_log}'\n"
                            f"printf '%s' '{payload}'\n"
                            "exit 0\n"
                        )
                    write_script(bin_dir, name, body)
                    env = {"PATH": str(bin_dir), "HOME": str(tmp_path / "home")}
                    result = runner(root, timeout=30, env=env)
                    argv = argv_log.read_text(encoding="utf-8").splitlines()
                    for flag in flags:
                        self.assertIn(flag, argv)
                    self.assertTrue(result.available)
                    self.assertTrue(result.ok)


class SharedScannerDoubleTests(unittest.TestCase):
    """S2/R3-S1: the shared reap test doubles must use a pid that can never
    name a real process or process group on this host, so the production
    ``os.getpgid``/``os.killpg`` path falls back harmlessly instead of
    targeting an unrelated process group."""

    def test_double_pid_cannot_name_a_real_process_group(self):
        from harness.scanner_test_doubles import FAKE_SCANNER_PID

        # Above any kernel pid space: Linux kernel.pid_max caps at 4194304,
        # this host's macOS kern.maxproc is 16000.
        self.assertGreater(FAKE_SCANNER_PID, 4194304)
        with self.assertRaises(ProcessLookupError):
            os.getpgid(FAKE_SCANNER_PID)


if __name__ == "__main__":
    unittest.main()
