"""CLI wiring tests for ``--provenance-manifest`` (T2, S1/S3).

Both acquisition CLIs (``python3 -m harness.deterministic`` and
``python3 -m harness.flows.evaluate_repo``) expose the optional
``--provenance-manifest PATH`` flag, which wires the existing opt-in
phase-9 digest check through ``default_adapters(provenance=...)`` with no
override root, no grants, no signature claims and no external tooling: a
trusted independent Saruman SHA-256 manifest checks integrity only at
phase 9 — not authenticity and never a pre-execution guarantee.

Every test goes through the public ``main()`` interface with harmless
system-temp fixtures: the real ``default_adapters`` bundle is built (the
fake pipeline only captures it), and the real phase-9 adapter plus the
real Saruman SBOM/provenance logic verify a fixture tree. No network, no
real scanners, no sandbox execution. Explicit empty input is a usage
error (exit 2, nothing runs); missing, malformed and mismatched inputs
fail phase 9 closed (exit 1) — a check is never silently skipped.

The ``run_evaluation`` API stays unchanged: the flow CLI builds the
provenance-enabled bundle for the explicit flag and injects it through the
existing ``adapters=`` parameter, so the real ``run_evaluation`` path —
including its dataclass replacement — keeps the phase-9 provenance binding
and the previous no-flag calls and cleanup.

The ``istari`` imports below are function-local on purpose: the repository
invariant (``tests/test_governance_import_invariant.py``) forbids
module-level ``istari`` imports anywhere under ``harness/`` — test files
included.
"""

import contextlib
import hashlib
import importlib
import inspect
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness.deterministic.adapters import default_adapters
from harness.deterministic.models import (
    Candidate,
    PipelineContext,
    PipelineResult,
)
from harness.deterministic.phases import PHASES
from harness.flows import evaluate_repo

COMMIT = "b" * 40


def make_candidate():
    return Candidate(
        owner="octocat", repo="Hello-World", commit=COMMIT, query=""
    )


class ProvenanceFixtureMixin:
    """Shared fixture: a Saruman manifest over a fixture tree plus a fake
    pipeline that captures the real adapter bundle and runs the real
    phase-9 adapter against the fixture evidence."""

    def setUp(self):
        super().setUp()
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        # The fixture tree the manifest describes (the "acquired" tree).
        self.repo = self.base / "repo"
        self.repo.mkdir()
        (self.repo / "README.md").write_bytes(b"# demo\n")
        src = self.repo / "src"
        src.mkdir()
        (src / "app.py").write_bytes(b"print('hello')\n")
        # Function-local import: the harness import invariant forbids
        # module-level istari imports under harness/ (tests included).
        from istari.saruman import sbom as _sbom

        self.manifest = self.base / "sbom.json"
        _sbom.write_manifest(self.repo, self.manifest)
        self.tarball = self.base / "tarball.tar.gz"
        self.tarball.write_bytes(b"tarball-bytes")
        self.tarball_sha = hashlib.sha256(b"tarball-bytes").hexdigest()
        self.workdir = self.base / "work"
        self.captured = None  # adapter bundle captured by the fake pipeline

    def _evidence(self):
        """Complete phase-1..8 evidence for the real phase-9 adapter."""
        return {
            "phase_conditions": [
                {
                    "number": spec.number,
                    "name": spec.name,
                    "condition": spec.condition_to_advance,
                    "passed": True,
                }
                for spec in PHASES[:8]
            ],
            "download": {
                "commit": COMMIT,
                "tarball_sha256": self.tarball_sha,
                "tarball_path": str(self.tarball),
                "root": str(self.repo),
            },
            "inspect": {"no_execution": True, "file_count": 2, "inventory": []},
            "scan": {
                "analysis_completed": True,
                "scanners": [
                    {
                        "name": "semgrep",
                        "available": True,
                        "ok": True,
                        "findings": 0,
                        "summary": "clean",
                    }
                ],
                "gate": {"allow": True, "reasons": ["clean"]},
            },
            "dependency_review": {
                "manifests": [],
                "declared": [],
                "risks": [],
                "blocking": [],
                "assessed": True,
            },
            "build_sandbox": {"unprivileged": True, "network": "denied"},
            "run_tests": {
                "commands": [{"argv": ["python3", "-m", "unittest"]}],
                "results": [
                    {
                        "argv": ["python3", "-m", "unittest"],
                        "exit_code": 0,
                        "timed_out": False,
                    }
                ],
                "no_secrets": True,
                "passed_tests": True,
                "test_outcome": "passed",
            },
        }

    def _fake_pipeline_class(self):
        outer = self

        class FakePipeline:
            def __init__(self, adapters):
                outer.captured = adapters

            def run(
                self,
                candidate,
                workdir=None,
                capability_policy=None,
                capability_request=None,
            ):
                ctx = PipelineContext(
                    candidate=candidate,
                    workdir=outer.workdir,
                    evidence=outer._evidence(),
                )
                # The real phase-9 adapter (the bundle's verify_outputs),
                # with the real Saruman digest verification underneath.
                phase9 = outer.captured.verify_outputs(ctx)
                result = PipelineResult(
                    candidate=candidate,
                    phases=[phase9],
                    passed=phase9.passed,
                    evidence=dict(phase9.evidence),
                )
                result.to_dict = lambda: {
                    "candidate": candidate.to_dict(),
                    "passed": phase9.passed,
                    "phases": [],
                    "evidence": phase9.evidence,
                }
                return result

        return FakePipeline

    def _base_argv(self):
        return ["--owner", "octocat", "--repo", "Hello-World", "--commit", COMMIT]


class ProvenanceCliChecksMixin:
    """The behavior checks every acquisition CLI must satisfy."""

    def _run_cli(self, argv):
        raise NotImplementedError

    def _report(self, stdout):
        return json.loads(stdout)

    def test_no_flag_keeps_phase9_provenance_free(self):
        # Regression: without the flag the run is exactly the previous
        # behavior — no provenance config, no provenance evidence.
        code, stdout, stderr = self._run_cli(self._base_argv())
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertIsNone(self.captured.provenance)
        report = self._report(stdout)
        self.assertTrue(report["passed"])
        self.assertNotIn("provenance", report["evidence"])

    def test_valid_manifest_verifies_phase9_through_cli(self):
        # A trusted independent Saruman manifest checks integrity only:
        # a matching tree verifies phase 9 and the run passes.
        code, stdout, stderr = self._run_cli(
            self._base_argv() + ["--provenance-manifest", str(self.manifest)]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertEqual(
            self.captured.provenance, {"manifest_path": str(self.manifest)}
        )
        report = self._report(stdout)
        self.assertTrue(report["passed"])
        prov = report["evidence"]["provenance"]
        self.assertEqual(prov["status"], "verified")
        self.assertEqual(prov["reasons"], [])
        provenance_check = next(
            check
            for check in report["evidence"]["checks"]
            if check["name"] == "provenance"
        )
        self.assertTrue(provenance_check["ok"])
        self.assertEqual(report["evidence"]["verdict"], "Evidence verified")

    def test_tampered_tree_denies_phase9_and_exits_one(self):
        # A mismatch between the tree and the manifest fails phase 9
        # closed: exit 1, denied status, the mismatch is recorded.
        (self.repo / "src" / "app.py").write_bytes(b"print('tampered')\n")
        code, stdout, stderr = self._run_cli(
            self._base_argv() + ["--provenance-manifest", str(self.manifest)]
        )
        self.assertEqual(code, 1)
        self.assertEqual(stderr, "")
        report = self._report(stdout)
        self.assertFalse(report["passed"])
        prov = report["evidence"]["provenance"]
        self.assertEqual(prov["status"], "denied")
        self.assertTrue(
            any("digest_mismatch" in reason for reason in prov["reasons"])
        )
        self.assertIn("provenance", report["evidence"]["checks_failed"])
        self.assertEqual(report["evidence"]["verdict"], "Evidence not verified")

    def test_missing_manifest_denies_phase9(self):
        # A missing manifest is never a silent skip: phase 9 denies.
        code, stdout, stderr = self._run_cli(
            self._base_argv()
            + ["--provenance-manifest", str(self.base / "absent.json")]
        )
        self.assertEqual(code, 1)
        self.assertEqual(stderr, "")
        report = self._report(stdout)
        self.assertFalse(report["passed"])
        prov = report["evidence"]["provenance"]
        self.assertEqual(prov["status"], "denied")
        self.assertIn("sbom_manifest_invalid", prov["reasons"])

    def test_malformed_manifest_denies_phase9(self):
        # Malformed manifest input fails closed, never skips.
        bad = self.base / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        code, stdout, stderr = self._run_cli(
            self._base_argv() + ["--provenance-manifest", str(bad)]
        )
        self.assertEqual(code, 1)
        self.assertEqual(stderr, "")
        report = self._report(stdout)
        self.assertFalse(report["passed"])
        prov = report["evidence"]["provenance"]
        self.assertEqual(prov["status"], "denied")
        self.assertIn("sbom_manifest_invalid", prov["reasons"])

    def test_empty_manifest_value_is_usage_error(self):
        # Explicit empty/whitespace input is a usage error (exit 2): the
        # check is never silently skipped, nothing runs, nothing prints.
        for empty in ("", "   "):
            with self.subTest(empty=empty):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with (
                    mock.patch.object(self._module, "Pipeline") as pipeline,
                    contextlib.redirect_stdout(stdout),
                    contextlib.redirect_stderr(stderr),
                    self.assertRaises(SystemExit) as ctx,
                ):
                    self._module.main(self._base_argv() + ["--provenance-manifest", empty])
                self.assertEqual(ctx.exception.code, 2)
                self.assertIn("--provenance-manifest", stderr.getvalue())
                self.assertNotIn("Traceback", stderr.getvalue())
                self.assertEqual(stdout.getvalue(), "")
                pipeline.assert_not_called()

    def test_help_documents_provenance_manifest(self):
        stdout = io.StringIO()
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stdout(stdout):
                self._module.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("--provenance-manifest", stdout.getvalue())

    def test_empty_manifest_is_resolved_before_capability_governance(self):
        # S2 (T1): the shared manifest resolution runs EARLY during
        # argument resolution — right after parse_args, before the
        # capability governance resolution and before any adapters/pipeline
        # work. An empty value is therefore the reported usage error even
        # when the capability policy is invalid at the same time; the
        # governance error must not preempt it.
        bad = self.base / "bad-policy.json"
        bad.write_text("{ not json", encoding="utf-8")
        stderr = io.StringIO()
        with (
            mock.patch.object(self._module, "default_adapters") as factory,
            mock.patch.object(self._module, "Pipeline") as pipeline,
            contextlib.redirect_stderr(stderr),
            self.assertRaises(SystemExit) as ctx,
        ):
            self._module.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(bad),
                    "--provenance-manifest",
                    "",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        stderr_text = stderr.getvalue()
        self.assertIn("--provenance-manifest", stderr_text)
        # The reported error is the provenance one, never the governance one.
        self.assertNotIn("error: --capability-policy", stderr_text)
        self.assertTrue(
            stderr_text.rstrip().endswith(
                "error: --provenance-manifest must not be empty; omit the "
                "flag to skip provenance verification"
            ),
            stderr_text,
        )
        self.assertNotIn("Traceback", stderr_text)
        factory.assert_not_called()
        pipeline.assert_not_called()

    def test_valid_manifest_still_reaches_governance_error(self):
        # Early resolution never swallows a later governance error: with a
        # valid manifest the run still fails closed on the invalid policy.
        bad = self.base / "bad-policy.json"
        bad.write_text("{ not json", encoding="utf-8")
        stderr = io.StringIO()
        with (
            mock.patch.object(self._module, "Pipeline") as pipeline,
            contextlib.redirect_stderr(stderr),
            self.assertRaises(SystemExit) as ctx,
        ):
            self._module.main(
                self._base_argv()
                + [
                    "--provenance-manifest",
                    str(self.manifest),
                    "--capability-policy",
                    str(bad),
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-policy", stderr.getvalue())
        pipeline.assert_not_called()


class TestSharedCliOptionDefinitions(unittest.TestCase):
    """S2 (T1): both acquisition CLIs resolve the shared acquisition
    arguments — including ``--provenance-manifest`` — from ONE shared
    definition, so no verbatim duplicate argument definition is left in
    either CLI and the surface can never drift between them."""

    SHARED_FLAGS = (
        "--owner",
        "--repo",
        "--commit",
        "--query",
        "--gate-profile",
        "--report",
        "--provenance-manifest",
    )

    @staticmethod
    def _actions_by_flag(parser):
        by_flag = {}
        for action in parser._actions:
            for option in action.option_strings:
                by_flag[option] = action
        return by_flag

    def test_shared_helper_exists_and_defines_every_shared_flag(self):
        # Function-local import: before the single shared definition
        # exists this fails (RED); after it exists it pins the single
        # source every CLI entry point builds its parser from.
        import argparse

        from harness.deterministic.capability_governance import (
            add_shared_arguments,
        )

        parser = argparse.ArgumentParser(prog="probe")
        add_shared_arguments(parser)
        by_flag = self._actions_by_flag(parser)
        for flag in self.SHARED_FLAGS:
            self.assertIn(flag, by_flag)

    def test_both_clis_define_the_shared_flags_identically(self):
        # The two public parsers expose identical definitions (names,
        # defaults, metavars, choices and help text) for every shared
        # flag — one shared definition, no verbatim duplicates.
        cli = importlib.import_module("harness.deterministic.__main__")
        det = self._actions_by_flag(cli.build_parser())
        flow = self._actions_by_flag(evaluate_repo.build_parser())
        for flag in self.SHARED_FLAGS:
            with self.subTest(flag=flag):
                first = det.get(flag)
                second = flow.get(flag)
                self.assertIsNotNone(first)
                self.assertIsNotNone(second)
                self.assertEqual(
                    (
                        first.option_strings,
                        first.default,
                        first.metavar,
                        first.choices,
                        first.help,
                        first.required,
                    ),
                    (
                        second.option_strings,
                        second.default,
                        second.metavar,
                        second.choices,
                        second.help,
                        second.required,
                    ),
                )


class TestDeterministicCliProvenance(
    ProvenanceFixtureMixin, ProvenanceCliChecksMixin, unittest.TestCase
):
    """``python3 -m harness.deterministic --provenance-manifest``."""

    def setUp(self):
        super().setUp()
        self.cli = importlib.import_module("harness.deterministic.__main__")
        self._module = self.cli

    def _run_cli(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(
            self.cli, "Pipeline", self._fake_pipeline_class()
        ), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(
            stderr
        ):
            code = self.cli.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()


class TestEvaluateRepoCliProvenance(
    ProvenanceFixtureMixin, ProvenanceCliChecksMixin, unittest.TestCase
):
    """``python3 -m harness.flows.evaluate_repo --provenance-manifest``."""

    def setUp(self):
        super().setUp()
        self._module = evaluate_repo

    def _run_cli(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "Pipeline", self._fake_pipeline_class()
        ), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(
            stderr
        ):
            code = evaluate_repo.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()


class TestRunEvaluationProvenanceInjection(
    ProvenanceFixtureMixin, unittest.TestCase
):
    """The ``run_evaluation`` API stays unchanged.

    The flow CLI builds the provenance-enabled bundle for the explicit
    flag and injects it through the existing ``adapters=`` parameter; the
    real ``run_evaluation`` path — including its dataclass replacement of
    ``build_sandbox`` — must keep the phase-9 provenance binding. No test
    here enforces a general ``run_evaluation`` provenance kwarg.
    """

    def test_run_evaluation_signature_has_no_provenance_kwarg(self):
        params = inspect.signature(evaluate_repo.run_evaluation).parameters
        self.assertNotIn("provenance", params)

    def test_injected_provenance_bundle_runs_real_phase9(self):
        # The real run_evaluation path with the injected bundle: the
        # dataclass replacement inside run_evaluation preserves the
        # provenance field, and the real phase-9 adapter verifies the
        # fixture tree against the real Saruman manifest.
        config = {"manifest_path": str(self.manifest)}
        bundle = default_adapters(gate_profile="strict", provenance=config)
        with mock.patch.object(
            evaluate_repo, "Pipeline", self._fake_pipeline_class()
        ):
            result = evaluate_repo.run_evaluation(
                make_candidate(), workdir=self.workdir, adapters=bundle
            )
        self.assertTrue(result.passed)
        # The captured bundle is the replaced one: provenance survived.
        self.assertEqual(self.captured.provenance, config)
        prov = result.evidence["provenance"]
        self.assertEqual(prov["status"], "verified")
        self.assertEqual(prov["reasons"], [])

    def test_injected_bundle_tamper_still_denies_phase9(self):
        # Fail closed through the same real path: a tampered tree denies
        # phase 9 even with the injected bundle.
        (self.repo / "src" / "app.py").write_bytes(b"print('tampered')\n")
        config = {"manifest_path": str(self.manifest)}
        bundle = default_adapters(gate_profile="strict", provenance=config)
        with mock.patch.object(
            evaluate_repo, "Pipeline", self._fake_pipeline_class()
        ):
            result = evaluate_repo.run_evaluation(
                make_candidate(), workdir=self.workdir, adapters=bundle
            )
        self.assertFalse(result.passed)
        prov = result.evidence["provenance"]
        self.assertEqual(prov["status"], "denied")
        self.assertTrue(
            any("digest_mismatch" in reason for reason in prov["reasons"])
        )


if __name__ == "__main__":
    unittest.main()