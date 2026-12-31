"""Output-boundary tests for the two acquisition CLIs (T1, S1/S3).

Report/evidence I/O failures at the public CLI boundary must return the
documented nonzero exit code 2 with one concise, action-specific stderr
line — never a traceback, never a misleading success — while successful
outputs, failure verdicts and defaults stay unchanged.

Every test goes through the public ``main()`` interface with harmless
system-temp fixtures and mocks for the external effects: no network, no
real scanners, no sandbox. The pipeline itself is replaced by a fake that
returns a fixed ``PipelineResult``; ``probe_scanner_versions`` is mocked
for the evidence path.
"""

import contextlib
import importlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness.deterministic.models import Candidate, PipelineResult
from harness.flows import evaluate_repo

COMMIT = "a" * 40


def fake_result(passed=True):
    """A minimal PipelineResult whose to_dict is a JSON-safe report."""
    result = PipelineResult(
        candidate=Candidate(
            owner="octocat", repo="Hello-World", commit=COMMIT, query=""
        ),
        phases=[],
        passed=passed,
        evidence={},
    )
    result.to_dict = lambda: {
        "candidate": result.candidate.to_dict(),
        "passed": passed,
        "phases": [],
        "evidence": {},
    }
    return result


class OutputBoundaryMixin:
    """System-temp scratch plus a blocked-path helper.

    A regular file used as a parent directory makes ``mkdir(parents=True)``
    raise ``NotADirectoryError`` (an ``OSError``), which is the harmless,
    permission-independent way to force an output-write failure.
    """

    def setUp(self):
        super().setUp()
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)

    def blocked_path(self, name="report.json"):
        """Returns ``(blocked_path, blocker_file)``; mkdir under it fails."""
        blocker = self.base / "blocker"
        blocker.write_text("not a directory", encoding="utf-8")
        return blocker / "nested" / name, blocker


class TestDeterministicCliOutput(OutputBoundaryMixin, unittest.TestCase):
    """``python3 -m harness.deterministic --report`` output boundary."""

    def setUp(self):
        super().setUp()
        self.cli = importlib.import_module("harness.deterministic.__main__")

    def _base_argv(self):
        return ["--owner", "octocat", "--repo", "Hello-World", "--commit", COMMIT]

    def _run(self, argv, passed=True):
        class FakePipeline:
            def __init__(self, adapters):
                self.adapters = adapters

            def run(self, candidate, workdir=None, capability_policy=None,
                    capability_request=None):
                return fake_result(passed)

        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(
            self.cli, "default_adapters", return_value=None
        ), mock.patch.object(self.cli, "Pipeline", FakePipeline), (
            contextlib.redirect_stdout(stdout)
        ), contextlib.redirect_stderr(stderr):
            code = self.cli.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_report_write_failure_returns_two_with_concise_stderr(self):
        # A report mkdir/write OSError is the documented exit-2 boundary:
        # one concise action-specific stderr line, no traceback, no
        # misleading success on stdout, and the rejected output leaves
        # stored state unchanged.
        report_path, blocker = self.blocked_path()
        code, stdout, stderr = self._run(
            self._base_argv() + ["--report", str(report_path)]
        )
        self.assertEqual(code, 2)
        self.assertIn("report", stderr)
        self.assertIn(str(report_path), stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertEqual(stdout, "")
        # Rejected output leaves stored data unchanged: the blocker file is
        # byte-identical and no partial directory was created.
        self.assertEqual(blocker.read_text(encoding="utf-8"), "not a directory")
        self.assertFalse((self.base / "blocker" / "nested").exists())

    def test_report_write_failure_covers_encoding_errors(self):
        # An encoding failure while writing the report is the same
        # documented exit-2 boundary, never a traceback.
        report_path = self.base / "report.json"
        with mock.patch.object(
            Path,
            "write_text",
            side_effect=UnicodeEncodeError(
                "utf-8", "\ud800", 0, 1, "surrogates not allowed"
            ),
        ):
            code, stdout, stderr = self._run(
                self._base_argv() + ["--report", str(report_path)]
            )
        self.assertEqual(code, 2)
        self.assertIn("report", stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertEqual(stdout, "")
        self.assertFalse(report_path.exists())

    def test_successful_report_write_regression(self):
        # Successful output is preserved: exit 0, the report file matches
        # stdout, and the run verdict is unchanged.
        report_path = self.base / "out" / "report.json"
        code, stdout, stderr = self._run(
            self._base_argv() + ["--report", str(report_path)]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        written = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(written, json.loads(stdout))
        self.assertTrue(written["passed"])

    def test_failed_pipeline_verdict_and_report_write_are_preserved(self):
        # A failing pipeline keeps its verdict (exit 1) and still writes
        # the report — the output boundary never rewrites the verdict.
        report_path = self.base / "report.json"
        code, stdout, stderr = self._run(
            self._base_argv() + ["--report", str(report_path)], passed=False
        )
        self.assertEqual(code, 1)
        self.assertEqual(stderr, "")
        written = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertFalse(written["passed"])
        self.assertFalse(json.loads(stdout)["passed"])


class TestEvaluateRepoCliOutput(OutputBoundaryMixin, unittest.TestCase):
    """``python3 -m harness.flows.evaluate_repo`` report/evidence boundary."""

    def _base_argv(self):
        return ["--owner", "octocat", "--repo", "Hello-World", "--commit", COMMIT]

    def _run(self, argv, passed=True, versions=None):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=fake_result(passed)
        ), mock.patch.object(
            evaluate_repo,
            "probe_scanner_versions",
            return_value=(
                versions
                if versions is not None
                else {name: "unavailable" for name in evaluate_repo.SCANNER_NAMES}
            ),
        ), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = evaluate_repo.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_report_write_failure_returns_two_with_concise_stderr(self):
        report_path, blocker = self.blocked_path()
        code, stdout, stderr = self._run(
            self._base_argv() + ["--report", str(report_path)]
        )
        self.assertEqual(code, 2)
        self.assertIn("report", stderr)
        self.assertIn(str(report_path), stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertEqual(stdout, "")
        self.assertEqual(blocker.read_text(encoding="utf-8"), "not a directory")
        self.assertFalse((self.base / "blocker" / "nested").exists())

    def test_evidence_write_failure_returns_two_with_concise_stderr(self):
        evidence_path, blocker = self.blocked_path("evidence.md")
        code, stdout, stderr = self._run(
            self._base_argv() + ["--evidence", str(evidence_path)]
        )
        self.assertEqual(code, 2)
        self.assertIn("evidence", stderr)
        self.assertIn(str(evidence_path), stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertEqual(stdout, "")
        self.assertEqual(blocker.read_text(encoding="utf-8"), "not a directory")
        self.assertFalse((self.base / "blocker" / "nested").exists())

    def test_evidence_failure_identifies_the_report_already_written(self):
        report = self.base / "report.json"
        evidence, blocker = self.blocked_path("evidence.md")
        code, stdout, stderr = self._run(
            self._base_argv() + ["--report", str(report), "--evidence", str(evidence)]
        )
        self.assertEqual((code, stdout), (2, ""))
        self.assertEqual(len(stderr.splitlines()), 1)
        self.assertTrue(stderr.startswith(f"error: could not write evidence to {evidence}: "))
        self.assertTrue(stderr.endswith(f"; report already written to {report}\n"), stderr)
        self.assertTrue(json.loads(report.read_text(encoding="utf-8"))["passed"])
        self.assertEqual(blocker.read_text(encoding="utf-8"), "not a directory")
        self.assertFalse(evidence.exists())

    def test_successful_report_and_evidence_regression(self):
        # Successful output is preserved: exit 0, both artifacts written,
        # stdout carries the JSON report, and the evidence is Markdown.
        report_path = self.base / "out" / "report.json"
        evidence_path = self.base / "out" / "evidence.md"
        code, stdout, stderr = self._run(
            self._base_argv()
            + ["--report", str(report_path), "--evidence", str(evidence_path)]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        written = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(written, json.loads(stdout))
        self.assertTrue(written["passed"])
        markdown = evidence_path.read_text(encoding="utf-8")
        self.assertTrue(markdown.startswith("# Repository evaluation"))

    def test_failed_pipeline_verdict_and_artifacts_are_preserved(self):
        # A failing pipeline keeps its verdict (exit 1) and still writes
        # both artifacts.
        report_path = self.base / "report.json"
        evidence_path = self.base / "evidence.md"
        code, stdout, stderr = self._run(
            self._base_argv()
            + ["--report", str(report_path), "--evidence", str(evidence_path)],
            passed=False,
        )
        self.assertEqual(code, 1)
        self.assertEqual(stderr, "")
        self.assertFalse(json.loads(report_path.read_text(encoding="utf-8"))["passed"])
        self.assertTrue(evidence_path.is_file())

    def test_written_evidence_contains_the_coverage_ledger(self):
        # S5: the evidence written through the public CLI carries the
        # coverage ledger: every phase of the table and every registered
        # scanner is listed with an explicit verdict, never omitted. The
        # verdict and the exit code are unchanged.
        evidence_path = self.base / "evidence.md"
        code, stdout, stderr = self._run(
            self._base_argv() + ["--evidence", str(evidence_path)]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        markdown = evidence_path.read_text(encoding="utf-8")
        self.assertIn("## Coverage ledger", markdown)
        # fake_result records no phases and no evidence: every phase of the
        # table is listed (not executed) and every registered scanner is
        # listed (not observed) — nothing silently omitted.
        for number in range(1, 10):
            self.assertIn(f"| Phase {number} |", markdown)
        self.assertIn("| not executed |", markdown)
        for name in evaluate_repo.SCANNER_NAMES:
            self.assertIn(f"| Scanner {name} | not observed |", markdown)
        self.assertIn("### Totals", markdown)


if __name__ == "__main__":
    unittest.main()
