"""S4 wiring tests for the flow entry point (``harness.flows.evaluate_repo``).

The parent task scoped T2 tests to ``harness/deterministic/tests/`` and
``harness/gate/tests/``; ``harness/flows/tests/`` is not an allowed edit
surface, so the flow-level wiring tests (run_evaluation profile threading,
the flow CLI option and the Markdown evidence visibility) live here.
"""

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from harness.deterministic.models import Candidate, PhaseResult, PipelineResult
from harness.deterministic.phases import PHASES
from harness.deterministic.pipeline import PhaseAdapters
from harness.flows import evaluate_repo

COMMIT = "e523c8cad4d971241819bf39c5dd473a39dabbd8"


def passing_adapters():
    """Nine fake adapters that all pass, for run_evaluation wiring tests."""

    def make(number):
        def adapter(ctx):
            spec = PHASES[number - 1]
            return PhaseResult(
                number=spec.number,
                name=spec.name,
                passed=True,
                condition=spec.condition_to_advance,
                evidence={"phase": number},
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


class TestRunEvaluationProfileWiring(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)

    def _candidate(self):
        return Candidate(
            owner="octocat", repo="Hello-World", commit=COMMIT, query=""
        )

    def test_default_profile_is_strict(self):
        workdir = self.base / "w-default"
        workdir.mkdir()
        with mock.patch.object(
            evaluate_repo, "default_adapters", return_value=passing_adapters()
        ) as factory:
            result = evaluate_repo.run_evaluation(
                self._candidate(), workdir=workdir
            )
        self.assertTrue(result.passed)
        factory.assert_called_once_with(gate_profile="strict")

    def test_explicit_profile_is_threaded_to_default_adapters(self):
        workdir = self.base / "w-explicit"
        workdir.mkdir()
        with mock.patch.object(
            evaluate_repo, "default_adapters", return_value=passing_adapters()
        ) as factory:
            result = evaluate_repo.run_evaluation(
                self._candidate(), workdir=workdir, gate_profile="normal"
            )
        self.assertTrue(result.passed)
        factory.assert_called_once_with(gate_profile="normal")

    def test_injected_adapters_take_precedence_over_the_profile(self):
        # An explicitly injected adapter bundle carries its own profile
        # binding; default_adapters is never consulted.
        workdir = self.base / "w-injected"
        workdir.mkdir()
        with mock.patch.object(evaluate_repo, "default_adapters") as factory:
            result = evaluate_repo.run_evaluation(
                self._candidate(),
                adapters=passing_adapters(),
                workdir=workdir,
            )
        self.assertTrue(result.passed)
        factory.assert_not_called()

    def test_invalid_profile_fails_setup_and_records_cleanup(self):
        workdir = self.base / "w-invalid"
        workdir.mkdir()
        cleanup_failures: list[str] = []
        # The driver owns the workdir when none is supplied (mkdtemp mocked
        # to a known path), so the setup failure must still remove it.
        with mock.patch.object(
            evaluate_repo.tempfile, "mkdtemp", return_value=str(workdir)
        ):
            with self.assertRaises(ValueError):
                evaluate_repo.run_evaluation(
                    self._candidate(),
                    gate_profile="permissive",
                    cleanup_failures=cleanup_failures,
                )
        # The setup failure leaves a trace and the owned workdir is removed.
        self.assertFalse(workdir.exists())
        self.assertEqual(len(cleanup_failures), 1)
        self.assertIn("setup failed: ValueError", cleanup_failures[0])
        self.assertIn("permissive", cleanup_failures[0])


class TestCliProfileWiring(unittest.TestCase):
    def _fake_result(self):
        result = PipelineResult(
            candidate=Candidate(
                owner="octocat", repo="Hello-World", commit=COMMIT, query=""
            ),
            phases=[],
            passed=True,
            evidence={},
        )
        result.to_dict = lambda: {
            "candidate": {},
            "passed": True,
            "phases": [],
            "evidence": {},
        }
        return result

    def _base_argv(self):
        return ["--owner", "octocat", "--repo", "Hello-World", "--commit", COMMIT]

    def test_rejects_invalid_gate_profile_before_running(self):
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(
                self._base_argv() + ["--gate-profile", "permissive"]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("gate-profile", stderr.getvalue())
        runner.assert_not_called()

    def test_default_profile_is_strict_at_the_cli(self):
        stdout = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result()
        ) as runner, redirect_stdout(stdout):
            code = evaluate_repo.main(self._base_argv())
        self.assertEqual(code, 0)
        self.assertEqual(runner.call_args.kwargs.get("gate_profile"), "strict")

    def test_gate_profile_option_is_threaded_to_run_evaluation(self):
        stdout = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result()
        ) as runner, redirect_stdout(stdout):
            code = evaluate_repo.main(
                self._base_argv() + ["--gate-profile", "exploratory"]
            )
        self.assertEqual(code, 0)
        self.assertEqual(
            runner.call_args.kwargs.get("gate_profile"), "exploratory"
        )


class TestRenderProfileVisibility(unittest.TestCase):
    """The Markdown evidence must expose the selected gate profile and the
    phase-8 test outcome through the public rendering interface."""

    def _report(self, scan_extra=None, run_tests_extra=None):
        scan_evidence = {
            "gate": {"allow": True, "reasons": []},
            "scanners": [],
            "analysis_completed": True,
        }
        scan_evidence.update(scan_extra or {})
        run_tests_evidence = {
            "commands": [],
            "results": [],
            "no_secrets": True,
        }
        run_tests_evidence.update(run_tests_extra or {})
        return {
            "candidate": {
                "owner": "o",
                "repo": "r",
                "commit": COMMIT,
                "query": "",
            },
            "passed": False,
            "phases": [],
            "evidence": {
                "scan": scan_evidence,
                "run_tests": run_tests_evidence,
            },
        }

    def _render(self, report):
        return evaluate_repo.render_evidence(
            report, command="cmd", scanner_versions={}, generated_at="2026-12-20T00:00:00Z"
        )

    def test_gate_profile_and_test_outcome_are_rendered(self):
        text = self._render(
            self._report(
                scan_extra={"gate_profile": "strict"},
                run_tests_extra={
                    "test_outcome": "NOT APPLICABLE",
                    "passed_tests": None,
                },
            )
        )
        self.assertIn("Gate profile: `strict`", text)
        self.assertIn("test_outcome: `NOT APPLICABLE`", text)

    def test_missing_profile_and_outcome_render_as_not_observed(self):
        text = self._render(self._report())
        self.assertIn("Gate profile: not observed", text)
        self.assertIn("test_outcome: not observed", text)


if __name__ == "__main__":
    unittest.main()