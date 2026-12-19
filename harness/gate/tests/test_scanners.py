"""Behaviour tests for the scanner wrappers (no network, no required binaries)."""

from __future__ import annotations

import dataclasses
import json
import shutil
import stat
import tempfile
import tomllib
import unittest
from pathlib import Path

from harness.gate import GateEvidence, evaluate_gate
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


if __name__ == "__main__":
    unittest.main()
