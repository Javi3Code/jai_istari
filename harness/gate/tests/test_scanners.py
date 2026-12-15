"""Behaviour tests for the scanner wrappers (no network, no required binaries)."""

from __future__ import annotations

import json
import stat
import tempfile
import unittest
from pathlib import Path

from harness.gate.scanners import (
    MAX_FINDINGS_PER_SCANNER,
    ScanResult,
    parse_gitleaks_report,
    parse_semgrep_output,
    parse_trivy_output,
    run_all_scanners,
    run_gitleaks,
    run_semgrep,
    run_trivy,
)

SECRET_VALUE = "ghp_" "SUPERSECRETVALUE0123456789abcdefghij"


def write_script(bin_dir: Path, name: str, body: str) -> Path:
    path = bin_dir / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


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


if __name__ == "__main__":
    unittest.main()
