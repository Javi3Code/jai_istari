"""Behavior tests for the thin agentic flow driver (no network, no sandbox)."""

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from harness.deterministic.models import Candidate, PhaseResult, PipelineResult
from harness.deterministic.phases import PHASES
from harness.deterministic.pipeline import PhaseAdapters
from harness.flows import evaluate_repo

COMMIT = "e523c8cad4d971241819bf39c5dd473a39dabbd8"


def phase_evidence(number):
    return {
        1: {
            "url": "https://github.com/octocat/Hello-World",
            "query": "small repo",
            "owner": "octocat",
            "repo": "Hello-World",
        },
        2: {
            "url": "https://api.github.com/repos/octocat/Hello-World",
            "full_name": "octocat/Hello-World",
            "verified": True,
            "default_branch": "main",
        },
        3: {
            "commit": COMMIT,
            "tarball_url": (
                "https://api.github.com/repos/octocat/Hello-World/tarball/" + COMMIT
            ),
            "tarball_bytes": 1234,
            "tarball_sha256": "a" * 64,
            "files_extracted": 3,
            "executed": False,
        },
        4: {
            "file_count": 3,
            "total_bytes": 300,
            "no_execution": True,
            "executed": False,
            "flags": {
                "install_scripts": [],
                "hooks": [],
                "binaries": [],
                "symlinks": [],
                "path_traversal": [],
            },
        },
        5: {
            "scanners": [
                {
                    "name": "semgrep",
                    "available": True,
                    "ok": True,
                    "findings": 0,
                    "summary": "no findings",
                },
                {
                    "name": "gitleaks",
                    "available": True,
                    "ok": True,
                    "findings": 0,
                    "summary": "no findings",
                },
                {
                    "name": "trivy",
                    "available": False,
                    "ok": True,
                    "findings": 0,
                    "summary": "skipped: trivy vulnerability database not available offline",
                },
            ],
            "gate": {"allow": True, "reasons": []},
            "analysis_completed": True,
        },
        6: {
            "manifests": [],
            "declared": [],
            "risks": [],
            "blocking": [],
            "assessed": True,
        },
        7: {
            "scratch": "/tmp/gandalf-sandbox-x",
            "root": "/tmp/gandalf-sandbox-x/repo",
            "work": "/tmp/gandalf-sandbox-x/work",
            "profile_path": "/tmp/gandalf-sandbox-x/sandbox.sb",
            "sandbox_exec": "/usr/bin/sandbox-exec",
            "sandbox_exec_available": True,
            "limits": {
                "cpu_seconds": 30,
                "address_space_bytes": 4294967296,
                "file_size_bytes": 67108864,
                "wall_seconds": 30,
            },
            "uid": 501,
            "unprivileged": True,
            "network": "denied",
            "writes": "scratch-only",
            "read_only_copy": True,
        },
        8: {
            "commands": [
                {
                    "path": "tests/test_ok.py",
                    "argv": [
                        "/usr/bin/python3",
                        "-m",
                        "unittest",
                        "discover",
                        "-s",
                        "/tmp/gandalf-sandbox-x/repo/tests",
                        "-p",
                        "test_ok.py",
                    ],
                }
            ],
            "results": [
                {
                    "argv": [
                        "/usr/bin/python3",
                        "-m",
                        "unittest",
                        "discover",
                        "-s",
                        "/tmp/gandalf-sandbox-x/repo/tests",
                        "-p",
                        "test_ok.py",
                    ],
                    "path": "tests/test_ok.py",
                    "exit_code": 0,
                    "timed_out": False,
                    "stdout": "",
                    "stderr": "Ran 3 tests in 0.002s\n\nOK\n",
                }
            ],
            "env_keys": [
                "HOME",
                "LANG",
                "PATH",
                "PYTHONDONTWRITEBYTECODE",
                "TMPDIR",
            ],
            "no_secrets": True,
            "passed_tests": True,
            "trusted_runner": ["/usr/bin/python3", "-m", "unittest", "discover"],
            "timeout_seconds": 30,
        },
        9: {
            "verdict": "Evidence verified",
            "ok": True,
            "checks": [{"name": "tests", "ok": True, "detail": "all passed"}],
            "checks_failed": [],
            "conditions": [
                {
                    "number": spec.number,
                    "name": spec.name,
                    "condition": spec.condition_to_advance,
                    "ok": True,
                }
                for spec in PHASES
            ],
            "commit": COMMIT,
            "tarball_sha256": "a" * 64,
        },
    }[number]


def sample_report(phase_count=9, fail_at=None):
    candidate = Candidate(
        owner="octocat", repo="Hello-World", commit=COMMIT, query="small repo"
    )
    phases = []
    conditions = []
    evidence = {"workdir": "/tmp/gandalf-flow-x", "phase_conditions": conditions}
    for spec in PHASES[:phase_count]:
        passed = spec.number != fail_at
        phases.append(
            {
                "number": spec.number,
                "name": spec.name,
                "passed": passed,
                "condition": spec.condition_to_advance,
                "evidence": phase_evidence(spec.number),
            }
        )
        conditions.append(
            {
                "number": spec.number,
                "name": spec.name,
                "condition": spec.condition_to_advance,
                "passed": passed,
            }
        )
        evidence[spec.name.replace(" ", "_")] = phase_evidence(spec.number)
        if not passed:
            break
    passed = phase_count == 9 and fail_at is None
    return {
        "candidate": candidate.to_dict(),
        "passed": passed,
        "phases": phases,
        "evidence": evidence,
    }


class FakeSandbox:
    def __init__(self, scratch):
        self.scratch = Path(scratch)
        self.destroyed = False

    def destroy(self):
        self.destroyed = True
        shutil.rmtree(self.scratch, ignore_errors=True)


def fake_adapters(sandbox_holder=None):
    def make(number):
        def adapter(ctx):
            spec = PHASES[number - 1]
            evidence = {"phase": number}
            if number == 7 and sandbox_holder is not None:
                evidence = {"sandbox": sandbox_holder["sandbox"], "unprivileged": True}
            return PhaseResult(
                number=spec.number,
                name=spec.name,
                passed=True,
                condition=spec.condition_to_advance,
                evidence=evidence,
            )

        return adapter

    return PhaseAdapters(
        search=make(1),
        verify=make(2),
        download=make(3),
        inspect=make(4),
        static_scan=make(5),
        dependency_review=make(6),
        build_sandbox=make(7),
        run_tests=make(8),
        verify_outputs=make(9),
    )


class TestRenderEvidence(unittest.TestCase):
    def test_renders_required_sections_for_a_passing_run(self):
        report = sample_report()
        text = evaluate_repo.render_evidence(
            report,
            command="python3 -m harness.flows.evaluate_repo --owner octocat --repo Hello-World --commit " + COMMIT,
            scanner_versions={
                "semgrep": "1.188.0",
                "gitleaks": "8.30.1",
                "trivy": "0.77.0",
            },
            observations={
                "sandbox_scratch_removed": True,
                "workdir_removed": True,
            },
            generated_at="2026-12-15T12:00:00Z",
        )
        self.assertIn("2026-12-15T12:00:00Z", text)
        self.assertIn("PASSED (9/9 phases executed)", text)
        self.assertIn(
            "python3 -m harness.flows.evaluate_repo --owner octocat", text
        )
        for spec in PHASES:
            row = (
                f"| {spec.number} | {spec.name} | {spec.action} | "
                f"{spec.condition_to_advance} |"
            )
            self.assertIn(row, text)
        self.assertEqual(
            len([line for line in text.splitlines() if line.startswith("| ") and line[2:3].isdigit()]),
            9,
        )
        self.assertIn("## Security gate", text)
        self.assertIn("allow: `True`", text)
        self.assertIn("## Sandbox evidence", text)
        self.assertIn("network: `denied`", text)
        self.assertIn("uid: `501`", text)
        self.assertIn("sandbox-exec", text)
        self.assertIn("## Test totals", text)
        self.assertIn("Ran 3 tests", text)
        self.assertIn("OK", text)
        self.assertIn("## Scanner versions and availability", text)
        self.assertIn("semgrep", text)
        self.assertIn("1.188.0", text)
        self.assertIn("8.30.1", text)
        self.assertIn("0.77.0", text)
        self.assertIn("## Limitations", text)
        self.assertIn("trivy vulnerability database not available offline", text)
        self.assertIn("Seatbelt", text)
        self.assertIn("model-based", text)
        self.assertIn("sandbox scratch removed after run: `True`", text)
        self.assertIn("workdir removed after run: `True`", text)

    def test_marks_unrun_phases_and_failed_result(self):
        report = sample_report(phase_count=3, fail_at=3)
        text = evaluate_repo.render_evidence(
            report,
            command="python3 -m harness.flows.evaluate_repo ...",
            scanner_versions={"semgrep": "unavailable"},
            generated_at="2026-12-15T12:00:00Z",
        )
        self.assertIn("FAILED (3/9 phases executed)", text)
        self.assertIn("| 3 | download |", text)
        self.assertIn("| fail |", text)
        self.assertIn("| 9 | verify results | Verify results | Evidence verified | not run |", text)
        self.assertEqual(
            len([line for line in text.splitlines() if line.startswith("| ") and line[2:3].isdigit()]),
            9,
        )
        self.assertIn("semgrep", text)
        self.assertIn("unavailable", text)

    def test_sandbox_wrapped_result_argv_is_recognized_as_allowlisted(self):
        report = sample_report()
        report["evidence"]["run_tests"]["results"][0]["argv"] = [
            "/usr/bin/sandbox-exec",
            "-f",
            "/tmp/gandalf-sandbox-x/sandbox.sb",
            "/usr/bin/python3",
            "-m",
            "unittest",
            "discover",
            "-s",
            "/tmp/gandalf-sandbox-x/repo/tests",
            "-p",
            "test_ok.py",
        ]
        text = evaluate_repo.render_evidence(
            report,
            command="cmd",
            scanner_versions={},
            generated_at="2026-12-15T12:00:00Z",
        )
        self.assertIn(
            "Only trusted allowlisted unittest commands inside sandbox-exec: `True`",
            text,
        )
        self.assertIn(
            "No install/build script or Git hook executed: `True`", text
        )

        bad = sample_report()
        bad["evidence"]["run_tests"]["results"][0]["argv"] = [
            "/usr/bin/sandbox-exec",
            "-f",
            "/tmp/gandalf-sandbox-x/sandbox.sb",
            "/bin/sh",
            "-c",
            "install.sh",
        ]
        bad_text = evaluate_repo.render_evidence(
            bad,
            command="cmd",
            scanner_versions={},
            generated_at="2026-12-15T12:00:00Z",
        )
        self.assertIn(
            "Only trusted allowlisted unittest commands inside sandbox-exec: `False`",
            bad_text,
        )

    def test_test_stderr_tail_keeps_the_failure_cause(self):
        report = sample_report()
        report["evidence"]["run_tests"]["results"][0]["stderr"] = (
            "E\n"
            + "noise " * 120
            + "ModuleNotFoundError: No module named '_tkinter'\n"
            "Ran 1 test in 0.000s\n\nFAILED (errors=1)\n"
        )
        text = evaluate_repo.render_evidence(
            report,
            command="cmd",
            scanner_versions={},
            generated_at="2026-12-15T12:00:00Z",
        )
        row = [line for line in text.splitlines() if line.startswith("- stderr tail:")]
        self.assertEqual(len(row), 1)
        self.assertIn("ModuleNotFoundError: No module named '_tkinter'", row[0])
        self.assertIn("FAILED (errors=1)", row[0])

    def test_limitation_claim_requires_positive_allowlist_result(self):
        claim = "only allowlisted `python -m unittest discover` commands ran inside"

        def render(report):
            return evaluate_repo.render_evidence(
                report, command="cmd", scanner_versions={}, generated_at="2026-12-15T12:00:00Z"
            )

        self.assertIn(claim, render(sample_report()))
        bad = sample_report()
        bad["evidence"]["run_tests"]["results"][0]["argv"] = [
            "/usr/bin/sandbox-exec", "-f", "/tmp/x/sandbox.sb", "/bin/sh", "-c", "install.sh"
        ]
        self.assertNotIn(claim, render(bad)); self.assertIn("Unverified", render(bad))
        leaky = sample_report(); leaky["evidence"]["run_tests"]["no_secrets"] = False
        self.assertNotIn(claim, render(leaky)); self.assertIn("Unverified", render(leaky))

    def test_partial_report_does_not_claim_unobserved_invariants(self):
        report = sample_report(phase_count=5, fail_at=5)
        text = evaluate_repo.render_evidence(
            report,
            command="python3 -m harness.flows.evaluate_repo ...",
            scanner_versions={},
            generated_at="2026-12-15T12:00:00Z",
        )
        self.assertIn("phase 7 did not run", text)
        self.assertIn("phase 8 did not run", text)
        self.assertIn("sandbox scratch removed after run: not observed", text)
        self.assertIn("network denied and scrubbed env: not observed", text.lower())
        self.assertNotIn(
            "Only trusted allowlisted unittest commands inside sandbox-exec: `False`",
            text,
        )
        self.assertNotIn("network: `None`", text)
        self.assertNotIn("sandbox-exec: `None`", text)

    def test_escapes_pipes_in_evidence_cells(self):
        report = sample_report()
        report["phases"][4]["evidence"]["gate"]["reasons"] = ["a | b"]
        text = evaluate_repo.render_evidence(
            report, command="cmd", scanner_versions={}, generated_at="2026-12-15T12:00:00Z"
        )
        rows = [line for line in text.splitlines() if line.startswith("| 5 |")]
        self.assertEqual(len(rows), 1)
        self.assertIn("a \\| b", rows[0])


class TestRunEvaluation(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)

    def test_destroys_sandbox_and_removes_owned_workdir(self):
        scratch = self.base / "gandalf-sandbox-test"
        (scratch / "work").mkdir(parents=True)
        sandbox = FakeSandbox(scratch)
        workdir = self.base / "gandalf-flow-test"
        workdir.mkdir()
        candidate = Candidate(
            owner="octocat", repo="Hello-World", commit=COMMIT, query="q"
        )
        with mock.patch.object(
            evaluate_repo.tempfile, "mkdtemp", return_value=str(workdir)
        ):
            result = evaluate_repo.run_evaluation(
                candidate, adapters=fake_adapters({"sandbox": sandbox})
            )
        self.assertTrue(result.passed)
        self.assertTrue(sandbox.destroyed)
        self.assertFalse(scratch.exists())
        self.assertFalse(workdir.exists())

    def test_destroys_sandbox_even_when_pipeline_fails(self):
        scratch = self.base / "gandalf-sandbox-fail"
        (scratch / "work").mkdir(parents=True)
        sandbox = FakeSandbox(scratch)
        candidate = Candidate(
            owner="bad/owner", repo="Hello-World", commit=COMMIT, query="q"
        )
        adapters = fake_adapters({"sandbox": sandbox})

        def failing_search(ctx):
            spec = PHASES[0]
            return PhaseResult(
                number=spec.number,
                name=spec.name,
                passed=False,
                condition=spec.condition_to_advance,
                evidence={"error": "invalid owner"},
            )

        adapters.search = failing_search
        workdir = self.base / "gandalf-flow-fail"
        workdir.mkdir()
        with mock.patch.object(
            evaluate_repo.tempfile, "mkdtemp", return_value=str(workdir)
        ):
            result = evaluate_repo.run_evaluation(candidate, adapters=adapters)
        self.assertFalse(result.passed)
        self.assertEqual(len(result.phases), 1)
        self.assertFalse(workdir.exists())


class TestCli(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)

    def _fake_result(self, passed=True):
        result = PipelineResult(
            candidate=Candidate(
                owner="octocat", repo="Hello-World", commit=COMMIT, query=""
            ),
            phases=[],
            passed=passed,
            evidence={},
        )
        result.to_dict = lambda: sample_report()
        return result

    def test_writes_report_and_evidence_and_exits_zero_on_pass(self):
        report_path = self.base / "out" / "report.json"
        evidence_path = self.base / "out" / "evidence.md"
        stdout = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result(True)
        ) as runner, mock.patch.object(
            evaluate_repo,
            "probe_scanner_versions",
            return_value={"semgrep": "1.188.0", "gitleaks": "8.30.1", "trivy": "0.77.0"},
        ), redirect_stdout(stdout):
            code = evaluate_repo.main(
                [
                    "--owner",
                    "octocat",
                    "--repo",
                    "Hello-World",
                    "--commit",
                    COMMIT,
                    "--query",
                    "small repo",
                    "--report",
                    str(report_path),
                    "--evidence",
                    str(evidence_path),
                ]
            )
        self.assertEqual(code, 0)
        candidate = runner.call_args.args[0]
        self.assertEqual(candidate.owner, "octocat")
        self.assertEqual(candidate.repo, "Hello-World")
        self.assertEqual(candidate.commit, COMMIT)
        self.assertEqual(candidate.query, "small repo")
        self.assertTrue(report_path.is_file())
        written = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(written, sample_report())
        self.assertEqual(json.loads(stdout.getvalue()), sample_report())
        self.assertTrue(evidence_path.is_file())
        markdown = evidence_path.read_text(encoding="utf-8")
        self.assertIn("## Limitations", markdown)
        self.assertIn("--owner octocat", markdown)

    def test_exits_one_on_failed_pipeline_and_still_writes_artifacts(self):
        report_path = self.base / "report.json"
        evidence_path = self.base / "evidence.md"
        stdout = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result(False)
        ), mock.patch.object(
            evaluate_repo, "probe_scanner_versions", return_value={}
        ), redirect_stdout(stdout):
            code = evaluate_repo.main(
                [
                    "--owner",
                    "octocat",
                    "--repo",
                    "Hello-World",
                    "--commit",
                    COMMIT,
                    "--report",
                    str(report_path),
                    "--evidence",
                    str(evidence_path),
                ]
            )
        self.assertEqual(code, 1)
        self.assertTrue(report_path.is_file())
        self.assertTrue(evidence_path.is_file())

    def test_rejects_unpinned_commit_before_running(self):
        with mock.patch.object(
            evaluate_repo, "run_evaluation", side_effect=AssertionError("ran")
        ):
            with self.assertRaises(SystemExit) as ctx:
                evaluate_repo.main(
                    ["--owner", "octocat", "--repo", "Hello-World", "--commit", "main"]
                )
        self.assertEqual(ctx.exception.code, 2)

    def test_without_report_or_evidence_paths_runs_cleanly(self):
        stdout = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result(True)
        ) as runner, redirect_stdout(stdout):
            code = evaluate_repo.main(
                ["--owner", "octocat", "--repo", "Hello-World", "--commit", COMMIT]
            )
        self.assertEqual(code, 0)
        self.assertEqual(runner.call_args.args[0].query, "")
        self.assertEqual(json.loads(stdout.getvalue()), sample_report())


if __name__ == "__main__":
    unittest.main()
