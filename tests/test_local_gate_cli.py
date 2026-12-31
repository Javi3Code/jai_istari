"""Tests for the local-tree gate CLI (W3 T3.2).

The CLI runs the first-priority scanner suite and the deterministic security
gate over a local directory and emits a deterministic JSON decision. Every
test asserts the observable contract: exit codes (0 allow / 1 denied /
2 usage-IO), JSON shape, skip != clean preservation (the gate's "not scanned"
notes verbatim in ``reasons`` plus the ``skip_is_not_clean`` marker), strict
profile required-scanner coverage, and zero ``api.github.com`` traffic (no
network module import, no urlopen/socket use).

Scanner invocations are patched in-process for determinism; one subprocess
test exercises the real end-to-end command over a fixture tree.
"""

import ast
import contextlib
import inspect
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from harness.gate.local_gate_cli import main  # noqa: E402
from harness.gate.scanners import ScanResult  # noqa: E402
from harness.gate.security_gate import (  # noqa: E402
    EXPLORATORY_INCOMPLETE_MARKER,
    STRICT_EMPTY_SCANS_REASON,
)
from harness.flows import evaluate_repo  # noqa: E402


def run_cli(*args, timeout=240):
    """Run the local-tree gate CLI as a subprocess in the repo root."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    return subprocess.run(
        [sys.executable, "-m", "harness.gate.local_gate_cli", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=str(ROOT),
        env=env,
    )


def clean_scan(name="semgrep", summary="no findings"):
    return ScanResult(
        name=name, available=True, ok=True, findings=[], summary=summary
    )


def skipped_scan(name="trivy", summary="trivy database missing; skipped"):
    return ScanResult(
        name=name, available=False, ok=True, findings=[], summary=summary
    )


def failed_scan(name="gitleaks", summary="gitleaks exited 2: crash"):
    return ScanResult(
        name=name,
        available=True,
        ok=False,
        findings=[],
        summary=summary,
        failure={"kind": "crash"},
    )


class LocalGateCliTestCase(unittest.TestCase):
    """Base case with an isolated fixture tree and patched scanners."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.tree = self.tmp / "fixture"
        self.tree.mkdir()
        (self.tree / "README.md").write_text("# fixture\n", encoding="utf-8")
        (self.tree / "app.py").write_text(
            "print('hello')\n", encoding="utf-8"
        )

    def run_main(self, *args, scans=None, profile=None):
        """Run main(argv) in-process with run_all_scanners patched."""
        argv = [str(self.tree)]
        if profile is not None:
            argv += ["--profile", profile]
        argv += list(args)
        fake = mock.Mock(return_value=list(scans or []))
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch(
            "harness.gate.local_gate_cli.run_all_scanners", fake
        ), mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue(), fake


class UsageErrorTests(LocalGateCliTestCase):
    def test_missing_directory_exits_2_with_stderr_message(self):
        missing = self.tmp / "does-not-exist"
        fake = mock.Mock(return_value=[])
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch(
            "harness.gate.local_gate_cli.run_all_scanners", fake
        ), mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            code = main([str(missing)])
        self.assertEqual(code, 2)
        self.assertIn("does-not-exist", stderr.getvalue())
        self.assertEqual(stdout.getvalue(), "")
        fake.assert_not_called()

    def test_path_is_file_not_directory_exits_2(self):
        a_file = self.tree / "README.md"
        fake = mock.Mock(return_value=[])
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch(
            "harness.gate.local_gate_cli.run_all_scanners", fake
        ), mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            code = main([str(a_file)])
        self.assertEqual(code, 2)
        self.assertIn("directory", stderr.getvalue())
        fake.assert_not_called()

    def test_invalid_profile_exits_2(self):
        with self.assertRaises(SystemExit) as ctx:
            main([str(self.tree), "--profile", "paranoid"])
        self.assertEqual(ctx.exception.code, 2)

    def test_non_positive_timeout_exits_2(self):
        fake = mock.Mock(return_value=[])
        stderr = io.StringIO()
        with mock.patch(
            "harness.gate.local_gate_cli.run_all_scanners", fake
        ), mock.patch("sys.stderr", stderr):
            code = main([str(self.tree), "--timeout", "0"])
        self.assertEqual(code, 2)
        self.assertIn("timeout", stderr.getvalue().lower())
        fake.assert_not_called()

    def test_subprocess_usage_error_exits_2(self):
        proc = run_cli(str(self.tmp / "nope"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("nope", proc.stderr)


class DecisionShapeTests(LocalGateCliTestCase):
    def test_clean_tree_allows_and_json_parses(self):
        code, out, err, fake = self.run_main(
            scans=[clean_scan("semgrep"), clean_scan("gitleaks"),
                   clean_scan("trivy")]
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertTrue(payload["allow"])
        self.assertEqual(payload["reasons"], [])
        self.assertEqual(payload["profile"], "normal")
        self.assertTrue(payload["skip_is_not_clean"])
        self.assertEqual(len(payload["scans"]), 3)
        fake.assert_called_once()
        args, kwargs = fake.call_args
        self.assertEqual(str(args[0]), str(self.tree))
        self.assertIn("timeout", kwargs)

    def test_scan_entries_carry_name_available_ok_summary_failure_degradations(self):
        degraded = ScanResult(
            name="trivy",
            available=True,
            ok=True,
            findings=[],
            summary="no findings",
            degradations={"identity_gate": "root run"},
        )
        code, out, _, _ = self.run_main(
            scans=[clean_scan("semgrep"), clean_scan("gitleaks"), degraded]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        by_name = {s["name"]: s for s in payload["scans"]}
        for name in ("semgrep", "gitleaks", "trivy"):
            entry = by_name[name]
            for key in ("name", "available", "ok", "summary", "failure",
                        "degradations"):
                self.assertIn(key, entry)
        self.assertEqual(by_name["trivy"]["degradations"],
                         {"identity_gate": "root run"})

    def test_failed_scan_denies_and_exit_code_1(self):
        code, out, _, _ = self.run_main(
            scans=[clean_scan("semgrep"), failed_scan("gitleaks"),
                   clean_scan("trivy")]
        )
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertFalse(payload["allow"])
        self.assertTrue(any("gitleaks" in r and "failed" in r
                            for r in payload["reasons"]))

    def test_output_is_deterministic_across_runs(self):
        scans = [clean_scan("semgrep"), clean_scan("gitleaks"),
                 skipped_scan("trivy")]
        _, out1, _, _ = self.run_main(scans=scans)
        _, out2, _, _ = self.run_main(scans=scans)
        self.assertEqual(out1, out2)
        json.loads(out1)  # both parses

    def test_out_path_writes_json_and_leaves_stdout_clean(self):
        out_file = self.tmp / "decision.json"
        code, out, err, _ = self.run_main(
            "--out", str(out_file),
            scans=[clean_scan("semgrep"), clean_scan("gitleaks"),
                   clean_scan("trivy")],
        )
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        payload = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertTrue(payload["allow"])

    def test_unwritable_out_path_exits_2(self):
        bad = self.tmp / "no-such-dir" / "decision.json"
        code, _, err, _ = self.run_main(
            "--out", str(bad),
            scans=[clean_scan("semgrep"), clean_scan("gitleaks"),
                   clean_scan("trivy")],
        )
        self.assertEqual(code, 2)
        self.assertIn("decision.json", err)


class SkipIsNotCleanTests(LocalGateCliTestCase):
    def test_unavailable_scanner_note_preserved_verbatim_in_reasons(self):
        from harness.gate.security_gate import _scan_outcome

        scan = skipped_scan("trivy", "trivy database missing; skipped")
        _, expected_note = _scan_outcome(scan)
        self.assertIsNotNone(expected_note)

        code, out, _, _ = self.run_main(
            scans=[clean_scan("semgrep"), clean_scan("gitleaks"), scan]
        )
        # normal profile: a graceful skip does not block, ...
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertTrue(payload["allow"])
        # ... but the skip is durable evidence, never a clean pass.
        self.assertIn(expected_note, payload["reasons"])
        self.assertTrue(payload["skip_is_not_clean"])

    def test_strict_profile_does_not_launder_missing_scanner(self):
        code, out, _, _ = self.run_main(
            profile="strict",
            scans=[clean_scan("semgrep"), clean_scan("gitleaks")],
        )
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertFalse(payload["allow"])
        self.assertIn(
            "scans: strict profile: required scanner missing: trivy",
            payload["reasons"],
        )

    def test_strict_profile_unavailable_scanner_blocks(self):
        code, out, _, _ = self.run_main(
            profile="strict",
            scans=[clean_scan("semgrep"), clean_scan("gitleaks"),
                   skipped_scan("trivy")],
        )
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertFalse(payload["allow"])
        self.assertTrue(any("strict profile" in r and "trivy" in r
                            for r in payload["reasons"]))

    def test_strict_profile_empty_scans_blocks(self):
        code, out, _, _ = self.run_main(profile="strict", scans=[])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertFalse(payload["allow"])
        self.assertIn(STRICT_EMPTY_SCANS_REASON, payload["reasons"])

    def test_exploratory_profile_marks_incomplete_evaluation(self):
        code, out, _, _ = self.run_main(
            profile="exploratory",
            scans=[clean_scan("semgrep"), clean_scan("gitleaks"),
                   skipped_scan("trivy")],
        )
        payload = json.loads(out)
        self.assertEqual(code, 0)  # exploratory permits incomplete results
        self.assertIn(EXPLORATORY_INCOMPLETE_MARKER, payload["reasons"])


class PreserveGateSemanticsTests(LocalGateCliTestCase):
    """PRESERVE: the reused gate's blocking semantics still hold via the CLI."""

    def test_secret_finding_still_blocks(self):
        gitleaks = ScanResult(
            name="gitleaks",
            available=True,
            ok=True,
            findings=[{"severity": "high", "category": "secret",
                       "where": "app.py:1", "message": "token"}],
            summary="1 finding",
        )
        code, out, _, _ = self.run_main(
            scans=[clean_scan("semgrep"), gitleaks, clean_scan("trivy")]
        )
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertFalse(payload["allow"])
        self.assertTrue(any("secret" in r for r in payload["reasons"]))

    def test_inspection_evidence_is_local_only_and_truthful(self):
        code, out, _, _ = self.run_main(
            scans=[clean_scan("semgrep"), clean_scan("gitleaks"),
                   clean_scan("trivy")]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertTrue(payload["local_only"])
        inspection = payload["inspection"]
        self.assertTrue(inspection["local_only"])
        # The manifest covers the fixture's regular files, nothing invented.
        self.assertEqual(
            sorted(inspection["sha256_manifest"]),
            ["README.md", "app.py"],
        )
        # No owner/repo/commit facts are invented for a local tree.
        for forbidden in ("owner", "repo", "commit"):
            self.assertNotIn(forbidden, payload)
            self.assertNotIn(forbidden, inspection)


class NoNetworkTests(LocalGateCliTestCase):
    def test_no_urlopen_or_socket_during_a_gate_run(self):
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=AssertionError("network must not be used"),
        ), mock.patch(
            "socket.socket",
            side_effect=AssertionError("network must not be used"),
        ), mock.patch(
            "socket.create_connection",
            side_effect=AssertionError("network must not be used"),
        ):
            code, out, _, _ = self.run_main(
                scans=[clean_scan("semgrep"), clean_scan("gitleaks"),
                       clean_scan("trivy")]
            )
        self.assertEqual(code, 0)
        json.loads(out)

    def test_module_imports_no_network_and_mentions_no_github(self):
        import harness.gate.local_gate_cli as cli_module

        tree = ast.parse(inspect.getsource(cli_module))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        allowed = {
            "__future__",
            "argparse",
            "hashlib",
            "json",
            "os",
            "sys",
            "pathlib",
            "typing",
            "harness.gate.scanners",
            "harness.gate.security_gate",
            "harness.probabilistic.interfaces",
        }
        self.assertTrue(
            imported <= allowed,
            f"unexpected imports: {sorted(imported - allowed)}",
        )
        source = inspect.getsource(cli_module).lower()
        self.assertNotIn("api.github.com", source)
        self.assertNotIn("github.com", source)


class SubprocessEndToEndTests(LocalGateCliTestCase):
    def test_one_command_over_fixture_tree_yields_json_and_exit_code(self):
        proc = run_cli(str(self.tree))
        self.assertIn(proc.returncode, (0, 1))
        payload = json.loads(proc.stdout)
        self.assertEqual(
            proc.returncode, 0 if payload["allow"] else 1
        )
        self.assertTrue(payload["skip_is_not_clean"])
        self.assertEqual(payload["profile"], "normal")
        self.assertIn("reasons", payload)
        self.assertEqual(len(payload["scans"]), 3)
        # skip != clean: if any scanner was skipped, its note is in reasons.
        for entry in payload["scans"]:
            if entry["available"] is False:
                self.assertTrue(
                    any("not scanned" in r for r in payload["reasons"])
                )

    def test_strict_profile_subprocess_denies_when_scanner_skipped(self):
        proc = run_cli(str(self.tree), "--profile", "strict")
        self.assertIn(proc.returncode, (0, 1))
        payload = json.loads(proc.stdout)
        self.assertEqual(
            proc.returncode, 0 if payload["allow"] else 1
        )
        if not payload["allow"]:
            self.assertTrue(
                any("strict profile" in r for r in payload["reasons"])
            )


class ScannerEvidenceNetworkClassTests(unittest.TestCase):
    """S4: the evidence scanner rows carry the declared network class.

    The Markdown evidence's scanner table gains the registry-declared
    network class as an ADDITIVE column: every existing field and claim
    stays exactly as before, and the declared class is shown even for a
    scanner that was not observed (it is a declaration, not an
    observation).
    """

    HEADER = "| Scanner | Version | Available | OK | Findings | Summary | Network |"

    def _report(self, scanners):
        return {
            "candidate": {"owner": "acme", "repo": "widget", "commit": "b" * 40},
            "passed": True,
            "phases": [],
            "evidence": {
                "scan": {
                    "gate": {"allow": True, "reasons": []},
                    "gate_profile": "strict",
                    "scanners": scanners,
                }
            },
        }

    def _row(self, text, name):
        rows = [
            line for line in text.splitlines() if line.startswith(f"| {name} |")
        ]
        self.assertEqual(len(rows), 1, f"expected exactly one {name} row")
        return rows[0]

    def test_scanner_rows_carry_the_declared_network_class(self):
        report = self._report(
            [
                {"name": "semgrep", "available": True, "ok": True,
                 "findings": 0, "summary": "no findings"},
                {"name": "gitleaks", "available": False, "ok": True,
                 "findings": 0,
                 "summary": "skipped: gitleaks binary not found on PATH"},
                {"name": "trivy", "available": True, "ok": True,
                 "findings": 2, "summary": "2 finding(s)"},
            ]
        )
        text = evaluate_repo.render_evidence(
            report,
            command="cmd",
            scanner_versions={"semgrep": "1.0"},
            generated_at="2026-12-31T00:00:00Z",
        )
        self.assertIn("## Scanner versions and availability", text)
        self.assertIn(self.HEADER, text)
        # Every row carries the declared network class as its last cell.
        for name, fragment in (
            ("semgrep", "no findings"),
            ("gitleaks", "skipped: gitleaks binary not found on PATH"),
            ("trivy", "2 finding(s)"),
        ):
            row = self._row(text, name)
            self.assertTrue(row.endswith("| none |"), row)
            # The pre-existing cells are unchanged.
            self.assertIn(fragment, row)
        self.assertIn("| 1.0 |", self._row(text, "semgrep"))
        self.assertIn("False", self._row(text, "gitleaks"))

    def test_unobserved_scanners_still_show_the_declared_class(self):
        report = self._report([])
        report["evidence"]["scan"] = {}
        text = evaluate_repo.render_evidence(
            report,
            command="cmd",
            scanner_versions={},
            generated_at="2026-12-31T00:00:00Z",
        )
        self.assertIn(self.HEADER, text)
        for name in ("semgrep", "gitleaks", "trivy"):
            self.assertEqual(
                self._row(text, name),
                f"| {name} | unknown | not observed | not observed | "
                f"not observed | not observed | none |",
            )


if __name__ == "__main__":
    unittest.main()