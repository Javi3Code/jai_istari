"""End-to-end tests for capability governance at the public CLI entry points.

The capability policy governance that ``Pipeline.run()`` implements must be
exposed through the public CLI entry points — ``harness.deterministic.__main__``
(CLI arguments) and ``harness.flows.evaluate_repo.run_evaluation()``
(``capability_policy`` / ``capability_request`` parameters) — fail closed,
with no automatic policy loading: the policy path comes only from explicit
operator-supplied external configuration (S1/S5), and the CLI path preserves
the deny-before-any-phase semantics end to end (S2/S3).

Every test goes through the public interface (CLI ``main()`` invocations and
``run_evaluation()``), never internal storage. No network, no sandbox, no
real scanners: the pipeline is exercised with recording fake adapters and
the real deterministic ``Pipeline``.

S4 obligations covered:

(a) a policy without a request denies execution before any phase runs;
(b) an unauthorized request blocks the security phase;
(c) an evaluator exception never becomes an authorization (fail closed);
(d) the evidence records governance active vs inactive distinctly;
(e) with no policy supplied, behavior is unchanged (no-governance execution
    stays distinct from governed execution).

W4 security-advisory obligations (review-013cbdaa5598093b follow-up) covered
here through the public interface:

(S1) the capability-approval-token scrub is one shared helper used by BOTH
CLI entry points; the recorded command line never echoes the token, in
either literal flag spelling;
(S2) an empty or whitespace-only --capability-approval-token is rejected
fail closed (exit 2) before any governance evaluation;
(S3) a policy-loader defect is reported as a loader defect, never conflated
with a governance denial (both fail closed);
(S4) a missing istari package yields a clean fail-closed error (exit 2),
never a raw ModuleNotFoundError traceback (exit 1);
(S5) the scrub, empty-token, loader-defect and missing-istari paths are
pinned through the public CLI interface, not self-referential helper calls.
"""

import contextlib
import importlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness.deterministic.capability_governance import (
    TOKEN_REDACTED,
    scrub_capability_approval_token,
)
from harness.deterministic.models import (
    Candidate,
    CapabilityRequest,
    PhaseResult,
    PipelineResult,
)
from harness.deterministic.phases import PHASES
from harness.deterministic.pipeline import PhaseAdapters
from harness.flows import evaluate_repo
from istari.palantir.capabilities import CapabilityPolicy, load_policy

COMMIT = "a" * 40
REPO_ROOT = Path(__file__).resolve().parents[1]

# An operator policy granting gandalf a low-risk read-only static_scan on
# octocat/* resources. Anything else (other wizards, other tools, other
# resources) is denied fail closed.
ALLOW_POLICY = {
    "version": 1,
    "wizards": {
        "gandalf": [
            {
                "name": "static_scan",
                "risk": "low",
                "read_only": True,
                "resource_pattern": "octocat/*",
                "needs_approval": False,
            }
        ]
    },
}

# W2/T2.1: an operator policy whose optional ``domain_root`` block declares
# the Bombadil standing grants OUTSIDE the work tree. The deny-only check
# composes on top of the wizard allowlist: an in-domain request passes,
# anything that widens (unknown domain or undeclared capability) blocks.
DOMAIN_ROOT_POLICY = {
    "version": 1,
    "wizards": {
        "gandalf": [
            {
                "name": "static_scan",
                "risk": "low",
                "read_only": True,
                "resource_pattern": "octocat/*",
                "needs_approval": False,
            }
        ]
    },
    "domain_root": {
        "name": "bombadil",
        "grants": [{"domain": "octocat", "capabilities": ["static_scan"]}],
    },
}


def make_candidate():
    return Candidate(
        owner="octocat", repo="Hello-World", commit=COMMIT, query="small repo"
    )


def recording_adapters(records):
    """Nine fake adapters that all pass and record their call order."""

    def make(number):
        spec = PHASES[number - 1]

        def adapter(ctx):
            records.append(spec.name)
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


class RaisingPolicy:
    """Duck-typed capability evaluator that always raises."""

    def __init__(self, message="evaluator exploded"):
        self._message = message

    def evaluate(self, wizard, tool, approval_token=None, resource=None):
        raise RuntimeError(self._message)


class _PassPipeline:
    """Fake Pipeline that always passes; used for report-shape tests."""

    def __init__(self, adapters):
        self.adapters = adapters

    def run(self, candidate, workdir=None, capability_policy=None,
            capability_request=None):
        return PipelineResult(
            candidate=candidate,
            phases=[],
            passed=True,
            evidence={},
        )


class PolicyFileMixin:
    """Writes operator policy files OUTSIDE the repository working tree."""

    def setUp(self):
        super().setUp()
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)

    def write_policy(self, document=None):
        path = self.base / "operator-policy.json"
        path.write_text(
            json.dumps(document if document is not None else ALLOW_POLICY),
            encoding="utf-8",
        )
        return path


class TestDeterministicCliWiring(PolicyFileMixin, unittest.TestCase):
    """The ``harness.deterministic`` CLI exposes the policy/request and
    threads them into ``Pipeline.run()`` without ever auto-loading a policy
    or modifying the policy file (S1/S5)."""

    def setUp(self):
        super().setUp()
        self.cli = importlib.import_module("harness.deterministic.__main__")

    def _base_argv(self):
        return ["--owner", "octocat", "--repo", "Hello-World", "--commit", COMMIT]

    def _run_capturing_pipeline(self, argv):
        """Runs the CLI with a fake Pipeline that records run() kwargs."""
        calls = {}

        class FakePipeline:
            def __init__(self, adapters):
                calls["adapters"] = adapters

            def run(self, candidate, workdir=None, capability_policy=None,
                    capability_request=None):
                calls["capability_policy"] = capability_policy
                calls["capability_request"] = capability_request
                return PipelineResult(
                    candidate=candidate,
                    phases=[],
                    passed=True,
                    evidence={},
                )

        stdout = io.StringIO()
        with mock.patch.object(
            self.cli, "default_adapters", return_value=None
        ), mock.patch.object(self.cli, "Pipeline", FakePipeline), (
            contextlib.redirect_stdout(stdout)
        ):
            code = self.cli.main(argv)
        self.assertEqual(code, 0)
        return calls

    def test_without_policy_arguments_no_policy_is_supplied(self):
        calls = self._run_capturing_pipeline(self._base_argv())
        self.assertIsNone(calls["capability_policy"])
        self.assertIsNone(calls["capability_request"])

    def test_policy_and_request_arguments_are_threaded_into_pipeline_run(self):
        policy_path = self.write_policy()
        calls = self._run_capturing_pipeline(
            self._base_argv()
            + [
                "--capability-policy",
                str(policy_path),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "static_scan",
                "--capability-resource",
                "octocat/Hello-World",
            ]
        )
        self.assertIsInstance(calls["capability_policy"], CapabilityPolicy)
        request = calls["capability_request"]
        self.assertIsInstance(request, CapabilityRequest)
        self.assertEqual(request.wizard, "gandalf")
        self.assertEqual(request.tool, "static_scan")
        self.assertEqual(request.resource, "octocat/Hello-World")
        self.assertIsNone(request.approval_token)

    def test_approval_token_argument_is_threaded(self):
        policy_path = self.write_policy()
        calls = self._run_capturing_pipeline(
            self._base_argv()
            + [
                "--capability-policy",
                str(policy_path),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "static_scan",
                "--capability-approval-token",
                "token-1",
            ]
        )
        self.assertEqual(calls["capability_request"].approval_token, "token-1")

    def test_request_without_policy_is_rejected(self):
        # A capability request with no policy would run ungoverned; the CLI
        # must refuse the half-configured state instead (fail closed).
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv()
                + ["--capability-wizard", "gandalf", "--capability-tool", "static_scan"]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("capability-policy", stderr.getvalue())
        factory.assert_not_called()

    def test_incomplete_request_is_rejected(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv() + ["--capability-wizard", "gandalf"]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-tool", stderr.getvalue())

    def test_policy_inside_repository_is_rejected(self):
        # S5: the policy path comes only from explicit operator-supplied
        # external configuration; an in-tree file is agent-writable and is
        # rejected before the run (the path need not even exist).
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(REPO_ROOT / "tests" / "nonexistent-operator-policy.json"),
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("repository working tree", stderr.getvalue())
        factory.assert_not_called()

    def test_missing_policy_file_is_rejected(self):
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(self.base / "missing-policy.json"),
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("not found", stderr.getvalue())
        factory.assert_not_called()

    def test_policy_requiring_unbound_validator_is_rejected(self):
        # A policy declaring approval_validator: true cannot be satisfied by
        # CLI configuration alone; loading fails closed.
        policy_path = self.write_policy(
            {
                "version": 1,
                "approval_validator": True,
                "wizards": {"gandalf": []},
            }
        )
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("approval_validator", stderr.getvalue())
        factory.assert_not_called()

    def test_cli_does_not_modify_the_policy_file(self):
        # S5: the agent must not be able to modify the policy through the
        # CLI; a governed run leaves the policy file byte-identical.
        policy_path = self.write_policy()
        before = policy_path.read_bytes()
        self._run_capturing_pipeline(
            self._base_argv()
            + [
                "--capability-policy",
                str(policy_path),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "static_scan",
            ]
        )
        self.assertEqual(policy_path.read_bytes(), before)

    def test_empty_policy_value_is_rejected(self):
        # Advisory 1: an empty --capability-policy value is a usage error
        # (exit 2) before any run — never a silent ungoverned run.
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(self._base_argv() + ["--capability-policy", ""])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("empty or whitespace-only", stderr.getvalue())
        factory.assert_not_called()

    def test_whitespace_only_policy_value_is_rejected(self):
        # Advisory 1: whitespace-only is the same usage error as empty.
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(self._base_argv() + ["--capability-policy", "   "])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("empty or whitespace-only", stderr.getvalue())
        factory.assert_not_called()

    def test_malformed_policy_file_is_rejected(self):
        # S7: ANY failure while loading the operator policy path becomes the
        # documented exit-2 usage error, fail closed — not only
        # CapabilityPolicyError. Malformed JSON is one such failure.
        policy_path = self.base / "malformed-policy.json"
        policy_path.write_text("{ this is not valid JSON", encoding="utf-8")
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-policy", stderr.getvalue())
        factory.assert_not_called()

    def test_unreadable_policy_file_is_rejected(self):
        # S7: an unreadable policy path (here: a directory) fails closed with
        # the same exit-2 usage error.
        unreadable = self.base / "a-directory"
        unreadable.mkdir()
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv() + ["--capability-policy", str(unreadable)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-policy", stderr.getvalue())
        factory.assert_not_called()

    def test_non_utf8_policy_file_is_rejected(self):
        # S7: non-policy content (invalid UTF-8) is the same exit-2 usage
        # error; the load failure never escapes as an unhandled exception.
        policy_path = self.base / "binary-policy.json"
        policy_path.write_bytes(b"\xff\xfe\x00 not utf-8 at all")
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-policy", stderr.getvalue())
        factory.assert_not_called()

    def test_empty_wizard_value_is_rejected(self):
        # S8: an explicitly empty --capability-wizard is a usage error
        # (exit 2), consistent with the empty-policy check — never silently
        # dropped into an ungoverned run.
        policy_path = self.write_policy()
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(policy_path),
                    "--capability-wizard",
                    "",
                    "--capability-tool",
                    "static_scan",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-wizard", stderr.getvalue())
        factory.assert_not_called()

    def test_empty_tool_value_is_rejected(self):
        # S8: the same usage error for an explicitly empty --capability-tool.
        policy_path = self.write_policy()
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(policy_path),
                    "--capability-wizard",
                    "gandalf",
                    "--capability-tool",
                    "",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-tool", stderr.getvalue())
        factory.assert_not_called()

    def test_empty_resource_value_is_rejected(self):
        # S8: the same usage error for an explicitly empty
        # --capability-resource, even inside an otherwise complete request.
        policy_path = self.write_policy()
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(policy_path),
                    "--capability-wizard",
                    "gandalf",
                    "--capability-tool",
                    "static_scan",
                    "--capability-resource",
                    "",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-resource", stderr.getvalue())
        factory.assert_not_called()

    def test_whitespace_only_wizard_value_is_rejected(self):
        # S8: whitespace-only is the same usage error as empty, consistent
        # with the empty-policy check.
        policy_path = self.write_policy()
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(policy_path),
                    "--capability-wizard",
                    "   ",
                    "--capability-tool",
                    "static_scan",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-wizard", stderr.getvalue())
        factory.assert_not_called()

    def test_symlink_into_repository_is_rejected(self):
        # Advisory 2: a symlink from outside the repo pointing INTO the
        # repository working tree is rejected by load_policy's resolve():
        # the resolved target is agent-writable, so the run never starts.
        # The anchor is this test module itself — a file this candidate owns,
        # stable in a fresh clone (S13).
        link = self.base / "policy-link.json"
        link.symlink_to(Path(__file__).resolve())
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv() + ["--capability-policy", str(link)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("repository working tree", stderr.getvalue())
        factory.assert_not_called()

    def test_help_text_documents_the_capability_arguments(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), self.assertRaises(SystemExit):
            self.cli.main(["--help"])
        help_text = stdout.getvalue()
        for flag in (
            "--capability-policy",
            "--capability-wizard",
            "--capability-tool",
            "--capability-resource",
            "--capability-approval-token",
        ):
            self.assertIn(flag, help_text)

    # -- W4 security advisories (S1-S5) ------------------------------------

    def _run_capturing_report(self, argv):
        """Runs the CLI with a passing fake pipeline; returns the report."""
        stdout = io.StringIO()
        with mock.patch.object(
            self.cli, "default_adapters", return_value=None
        ), mock.patch.object(self.cli, "Pipeline", _PassPipeline), (
            contextlib.redirect_stdout(stdout)
        ):
            code = self.cli.main(argv)
        self.assertEqual(code, 0)
        return json.loads(stdout.getvalue())

    def test_empty_approval_token_value_is_rejected(self):
        # S2: an explicitly empty --capability-approval-token is a usage
        # error (exit 2), rejected fail closed before any governance
        # evaluation — never silently accepted.
        stderr = io.StringIO()
        with mock.patch.object(
            self.cli, "default_adapters", return_value=None
        ), mock.patch.object(self.cli, "Pipeline", _PassPipeline), (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv() + ["--capability-approval-token", ""]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-approval-token", stderr.getvalue())
        self.assertIn("empty or whitespace-only", stderr.getvalue())

    def test_whitespace_only_approval_token_value_is_rejected(self):
        # S2: whitespace-only is the same usage error as empty.
        stderr = io.StringIO()
        with mock.patch.object(
            self.cli, "default_adapters", return_value=None
        ), mock.patch.object(self.cli, "Pipeline", _PassPipeline), (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv() + ["--capability-approval-token", "   "]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-approval-token", stderr.getvalue())

    def test_empty_token_with_invalid_policy_still_fails_closed(self):
        # S2 advisory: an empty token with an invalid policy fails closed;
        # the token check takes precedence over the policy load (S2 error
        # precedence, review-15a49d9) — the empty-token usage error is the
        # one reported, and the run never starts.
        bad = self.base / "bad.json"; bad.write_text("{ not json")
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(self._base_argv()
                + ["--capability-policy", str(bad), "--capability-approval-token", ""])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("error: --capability-approval-token", stderr.getvalue())
        factory.assert_not_called()

    def test_empty_token_precedence_over_policy_load_error(self):
        # review-15a49d9 S2 error precedence: an empty --capability-approval-
        # token is rejected BEFORE any governance evaluation, so with an
        # invalid policy the reported error is the empty-token usage error,
        # never the policy-load error. Both fail closed; the precedence is
        # what this test pins.
        bad = self.base / "bad.json"; bad.write_text("{ not json")
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(self._base_argv()
                + ["--capability-policy", str(bad), "--capability-approval-token", ""])
        self.assertEqual(ctx.exception.code, 2)
        stderr_text = stderr.getvalue()
        self.assertIn("error: --capability-approval-token", stderr_text)
        self.assertIn("empty or whitespace-only", stderr_text)
        # The policy-load error must NOT be the reported error.
        self.assertNotIn("error: --capability-policy", stderr_text)
        factory.assert_not_called()

    def test_recorded_command_scrubs_the_approval_token(self):
        # S1/S5 through the public interface: the deterministic CLI records
        # the command line with the approval token scrubbed; the token value
        # never appears in the durable report.
        token = "super-secret-token-xyz789"
        report = self._run_capturing_report(
            self._base_argv()
            + [
                "--capability-policy",
                str(self.write_policy()),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "static_scan",
                "--capability-approval-token",
                token,
            ]
        )
        self.assertNotIn(token, json.dumps(report))
        self.assertIn("--capability-approval-token", report["command"])
        self.assertIn("[REDACTED]", report["command"])

    def test_recorded_command_scrubs_inline_approval_token(self):
        # S1/S5: the --flag=value form is scrubbed as well.
        token = "inline-secret-token-xyz789"
        report = self._run_capturing_report(
            self._base_argv()
            + [
                "--capability-policy",
                str(self.write_policy()),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "static_scan",
                f"--capability-approval-token={token}",
            ]
        )
        self.assertNotIn(token, json.dumps(report))
        self.assertIn("--capability-approval-token=", report["command"])
        self.assertIn("[REDACTED]", report["command"])

    def test_recorded_command_scrubs_abbreviated_approval_token(self):
        # R1-approval-token-abbrev-exposure: argparse accepts unambiguous
        # long-option abbreviations, so an abbreviated approval-token flag
        # (e.g. --capability-a) must be scrubbed in the durable report
        # exactly like the full spelling — the secret never appears.
        token = "abbrev-secret-token-xyz789"
        report = self._run_capturing_report(
            self._base_argv()
            + [
                "--capability-policy",
                str(self.write_policy()),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "static_scan",
                "--capability-a",
                token,
            ]
        )
        self.assertNotIn(token, json.dumps(report))
        self.assertIn("[REDACTED]", report["command"])

    def test_recorded_command_scrubs_abbreviated_inline_approval_token(self):
        # R1-approval-token-abbrev-exposure: the abbreviated inline
        # --capability-approval-tok=SECRET form is scrubbed as well.
        token = "abbrev-inline-secret-token-xyz789"
        report = self._run_capturing_report(
            self._base_argv()
            + [
                "--capability-policy",
                str(self.write_policy()),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "static_scan",
                f"--capability-approval-tok={token}",
            ]
        )
        self.assertNotIn(token, json.dumps(report))
        self.assertIn("[REDACTED]", report["command"])

    def test_recorded_command_redacts_only_the_token_and_keeps_other_values(self):
        # S3 (T1) through the public CLI surface: the approval-token
        # value is scrubbed for the full flag spelling, the inline
        # --flag=VALUE form and an argparse abbreviation — and nothing
        # else. Every other argument value survives verbatim in the
        # durable recorded command line.
        t_full = "full-secret-token-xyz789"
        t_inline = "inline-secret-token-xyz789"
        t_abbrev = "abbrev-secret-token-xyz789"
        policy_path = self.write_policy()
        report = self._run_capturing_report(
            self._base_argv()
            + [
                "--capability-policy",
                str(policy_path),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "static_scan",
                "--capability-resource",
                "octocat/Hello-World",
                "--query",
                "keep-me-query",
                "--capability-approval-token",
                t_full,
                f"--capability-approval-token={t_inline}",
                "--capability-a",
                t_abbrev,
            ]
        )
        command = report["command"]
        durable = json.dumps(report)
        for token in (t_full, t_inline, t_abbrev):
            self.assertNotIn(token, command)
            self.assertNotIn(token, durable)
        # Exactly the three token values are redacted — no more.
        self.assertEqual(command.count("[REDACTED]"), 3)
        # No other argument value is redacted or lost.
        for value in (
            "octocat",
            "Hello-World",
            COMMIT,
            "keep-me-query",
            str(policy_path),
            "gandalf",
            "static_scan",
            "octocat/Hello-World",
        ):
            self.assertIn(value, command)

    def test_loader_defect_is_reported_as_such(self):
        # S3: a failure of the policy loader itself is a loader defect,
        # reported as such — never conflated with a governance denial —
        # and still fails closed (exit 2).
        policy_path = self.write_policy()
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), mock.patch(
            "istari.palantir.capabilities.load_policy",
            side_effect=RuntimeError("loader exploded"),
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        stderr_text = stderr.getvalue()
        self.assertIn("loader defect", stderr_text)
        self.assertIn("RuntimeError", stderr_text)
        self.assertIn("loader exploded", stderr_text)
        factory.assert_not_called()

    def test_governance_denial_is_not_reported_as_loader_defect(self):
        # S3: the two failure classes stay distinct — invalid policy content
        # is a governance denial, never reported as a loader defect.
        policy_path = self.base / "malformed-policy.json"
        policy_path.write_text("{ this is not valid JSON", encoding="utf-8")
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-policy", stderr.getvalue())
        self.assertNotIn("loader defect", stderr.getvalue())
        factory.assert_not_called()

    def test_missing_istari_package_is_clean_fail_closed_error(self):
        # S4: a missing istari package yields a clean fail-closed usage
        # error (exit 2), never a raw ModuleNotFoundError traceback (exit 1).
        import builtins

        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name == "istari" or name.startswith("istari."):
                raise ModuleNotFoundError(f"No module named {name!r}", name=name)
            return real_import(name, *args, **kwargs)

        policy_path = self.write_policy()
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), mock.patch.object(builtins, "__import__", fake_import), self.assertRaises(
            SystemExit
        ) as ctx:
            self.cli.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("istari", stderr.getvalue())
        factory.assert_not_called()

    def test_loader_side_missing_dependency_is_reported_as_loader_defect(self):
        # R3-E / R4-POLICY-CLASSIFIER-MISATTRIBUTES-LOADER-IMPORT-FAILURE:
        # a ModuleNotFoundError raised by load_policy itself (a loader-side
        # missing transitive dependency) is a LOADER DEFECT, never
        # mislabelled as an unavailable governance path. The
        # ModuleNotFoundError handler must wrap ONLY the istari import, not
        # the load_policy call. Still fails closed (exit 2).
        policy_path = self.write_policy()
        stderr = io.StringIO()
        with mock.patch.object(self.cli, "default_adapters") as factory, (
            contextlib.redirect_stderr(stderr)
        ), mock.patch(
            "istari.palantir.capabilities.load_policy",
            side_effect=ModuleNotFoundError("No module named 'json5'", name="json5"),
        ), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        stderr_text = stderr.getvalue()
        self.assertIn("loader defect", stderr_text)
        self.assertIn("ModuleNotFoundError", stderr_text)
        self.assertIn("json5", stderr_text)
        # Never mislabelled as an unavailable governance path.
        self.assertNotIn("istari package is required", stderr_text)
        factory.assert_not_called()


class TestDeterministicCliGovernanceBehavior(PolicyFileMixin, unittest.TestCase):
    """S4(a), S4(b), S4(d), S4(e) end to end through the
    ``harness.deterministic`` CLI with the REAL pipeline and fake adapters."""

    def setUp(self):
        super().setUp()
        self.cli = importlib.import_module("harness.deterministic.__main__")

    def _run_cli(self, argv, records):
        stdout = io.StringIO()
        with mock.patch.object(
            self.cli,
            "default_adapters",
            side_effect=lambda gate_profile="strict": recording_adapters(records),
        ), contextlib.redirect_stdout(stdout):
            code = self.cli.main(argv)
        return code, json.loads(stdout.getvalue())

    def _base_argv(self):
        return ["--owner", "octocat", "--repo", "Hello-World", "--commit", COMMIT]

    def test_policy_without_request_denies_before_any_phase(self):
        # S4(a): a supplied policy without a request denies the run before
        # any phase executes.
        policy_path = self.write_policy()
        records = []
        code, report = self._run_cli(
            self._base_argv() + ["--capability-policy", str(policy_path)], records
        )
        self.assertEqual(code, 1)
        self.assertFalse(report["passed"])
        self.assertEqual(report["phases"], [])
        self.assertEqual(records, [])
        governance = report["evidence"]["capability_governance"]
        self.assertTrue(governance["active"])
        self.assertFalse(governance["allow"])
        self.assertTrue(governance["reasons"])
        self.assertIn(
            "without a capability request", " ".join(governance["reasons"])
        )

    def test_unauthorized_request_blocks_before_security_phase(self):
        # S4(b): a request the policy does not grant blocks the run before
        # the security phase (phase 5) — indeed before any phase.
        policy_path = self.write_policy()
        records = []
        code, report = self._run_cli(
            self._base_argv()
            + [
                "--capability-policy",
                str(policy_path),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "deploy",
            ],
            records,
        )
        self.assertEqual(code, 1)
        self.assertFalse(report["passed"])
        self.assertEqual(report["phases"], [])
        self.assertEqual(records, [])
        self.assertNotIn("scan", records)
        governance = report["evidence"]["capability_governance"]
        self.assertTrue(governance["active"])
        self.assertFalse(governance["allow"])
        self.assertIn("unknown tool: deploy", " ".join(governance["reasons"]))

    def test_governance_active_and_inactive_are_distinct_in_evidence(self):
        # S4(d): the evidence records governance active vs inactive
        # distinctly, and the two records are not interchangeable.
        policy_path = self.write_policy()
        records_a = []
        code_a, report_a = self._run_cli(self._base_argv(), records_a)
        self.assertEqual(code_a, 0)
        self.assertEqual(report_a["evidence"]["capability_governance"], {"active": False})

        records_b = []
        code_b, report_b = self._run_cli(
            self._base_argv()
            + [
                "--capability-policy",
                str(policy_path),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "static_scan",
                "--capability-resource",
                "octocat/Hello-World",
            ],
            records_b,
        )
        self.assertEqual(code_b, 0)
        self.assertEqual(
            report_b["evidence"]["capability_governance"],
            {"active": True, "allow": True, "reasons": []},
        )
        self.assertNotEqual(
            report_a["evidence"]["capability_governance"],
            report_b["evidence"]["capability_governance"],
        )

    def test_authorized_request_proceeds_through_all_phases(self):
        # A granted request does not block the run: all nine phases execute.
        policy_path = self.write_policy()
        records = []
        code, report = self._run_cli(
            self._base_argv()
            + [
                "--capability-policy",
                str(policy_path),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "static_scan",
                "--capability-resource",
                "octocat/Hello-World",
            ],
            records,
        )
        self.assertEqual(code, 0)
        self.assertTrue(report["passed"])
        self.assertEqual(len(report["phases"]), 9)
        self.assertEqual(
            records,
            [
                "search",
                "verify",
                "download",
                "inspect",
                "scan",
                "dependency review",
                "build sandbox",
                "run tests",
                "verify results",
            ],
        )


class TestDomainRootCliGovernance(PolicyFileMixin, unittest.TestCase):
    """W2/T2.1 end to end through the ``harness.deterministic`` CLI with
    the REAL pipeline and fake adapters: a policy file declaring the
    optional ``domain_root`` standing-grant block outside the work tree
    activates the deny-only Bombadil check — an in-domain resource passes,
    an unknown domain or an undeclared capability widens and blocks, an
    invalid block is a fail-closed usage error, and the existing
    deny-by-default behaviors are unchanged.
    """

    def setUp(self):
        super().setUp()
        self.cli = importlib.import_module("harness.deterministic.__main__")

    def _run_cli(self, argv, records):
        stdout = io.StringIO()
        with mock.patch.object(
            self.cli,
            "default_adapters",
            side_effect=lambda gate_profile="strict": recording_adapters(records),
        ), contextlib.redirect_stdout(stdout):
            code = self.cli.main(argv)
        return code, json.loads(stdout.getvalue())

    def _base_argv(self):
        return ["--owner", "octocat", "--repo", "Hello-World", "--commit", COMMIT]

    def _write(self, document):
        path = self.base / "domain-root-policy.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_in_domain_request_passes_all_phases(self):
        policy_path = self._write(DOMAIN_ROOT_POLICY)
        records = []
        code, report = self._run_cli(
            self._base_argv()
            + [
                "--capability-policy",
                str(policy_path),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "static_scan",
                "--capability-resource",
                "octocat/Hello-World",
            ],
            records,
        )
        self.assertEqual(code, 0)
        self.assertTrue(report["passed"])
        self.assertEqual(len(report["phases"]), 9)
        self.assertEqual(
            report["evidence"]["capability_governance"],
            {"active": True, "allow": True, "reasons": []},
        )

    def test_unknown_domain_widens_and_blocks(self):
        # The resource matches the wizard grant's pattern, but its domain
        # is not declared in the standing grants: the deny-only check
        # widens and blocks before any phase.
        document = json.loads(json.dumps(DOMAIN_ROOT_POLICY))
        document["domain_root"]["grants"] = [
            {"domain": "hello-world", "capabilities": ["static_scan"]}
        ]
        policy_path = self._write(document)
        records = []
        code, report = self._run_cli(
            self._base_argv()
            + [
                "--capability-policy",
                str(policy_path),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "static_scan",
                "--capability-resource",
                "octocat/Hello-World",
            ],
            records,
        )
        self.assertEqual(code, 1)
        self.assertFalse(report["passed"])
        self.assertEqual(report["phases"], [])
        self.assertEqual(records, [])
        governance = report["evidence"]["capability_governance"]
        self.assertTrue(governance["active"])
        self.assertFalse(governance["allow"])
        self.assertIn("widens", " ".join(governance["reasons"]))

    def test_unknown_capability_widens_and_blocks(self):
        # The domain is declared but the requested capability is not in
        # its standing grant: widening, blocked fail closed.
        document = json.loads(json.dumps(DOMAIN_ROOT_POLICY))
        document["domain_root"]["grants"] = [
            {"domain": "octocat", "capabilities": ["dependency_review"]}
        ]
        policy_path = self._write(document)
        records = []
        code, report = self._run_cli(
            self._base_argv()
            + [
                "--capability-policy",
                str(policy_path),
                "--capability-wizard",
                "gandalf",
                "--capability-tool",
                "static_scan",
                "--capability-resource",
                "octocat/Hello-World",
            ],
            records,
        )
        self.assertEqual(code, 1)
        self.assertFalse(report["passed"])
        self.assertEqual(report["phases"], [])
        self.assertEqual(records, [])
        governance = report["evidence"]["capability_governance"]
        self.assertTrue(governance["active"])
        self.assertFalse(governance["allow"])
        self.assertIn("widens", " ".join(governance["reasons"]))

    def test_invalid_domain_root_is_fail_closed_usage_error(self):
        # A ``..`` domain in the standing-grant block is rejected at load
        # time: the documented exit-2 usage error, fail closed, before any
        # phase or adapter runs.
        document = json.loads(json.dumps(DOMAIN_ROOT_POLICY))
        document["domain_root"]["grants"] = [
            {"domain": "../etc", "capabilities": ["static_scan"]}
        ]
        policy_path = self._write(document)
        stderr = io.StringIO()
        with mock.patch.object(
            self.cli, "default_adapters"
        ) as factory, contextlib.redirect_stderr(stderr), self.assertRaises(
            SystemExit
        ) as ctx:
            self.cli.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-policy", stderr.getvalue())
        self.assertIn("domain_root", stderr.getvalue())
        factory.assert_not_called()

    def test_help_text_mentions_the_domain_root_block(self):
        # The --capability-policy help documents the optional
        # domain_root standing-grant block (no new CLI flag).
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), self.assertRaises(SystemExit):
            self.cli.main(["--help"])
        self.assertIn("domain_root", stdout.getvalue())


class TestRunEvaluationGovernance(PolicyFileMixin, unittest.TestCase):
    """S4(a)-(e) through ``run_evaluation()``: the ``capability_policy`` /
    ``capability_request`` parameters reach ``Pipeline.run()`` and preserve
    the fail-closed semantics end to end."""

    def _run(self, records, workdir_name, **kwargs):
        workdir = self.base / workdir_name
        workdir.mkdir()
        return evaluate_repo.run_evaluation(
            make_candidate(),
            adapters=recording_adapters(records),
            workdir=workdir,
            **kwargs,
        )

    def test_policy_without_request_denies_before_any_phase(self):
        # S4(a)
        policy = load_policy(self.write_policy())
        records = []
        result = self._run(records, "w-a", capability_policy=policy)
        self.assertFalse(result.passed)
        self.assertEqual(result.phases, [])
        self.assertEqual(records, [])
        governance = result.evidence["capability_governance"]
        self.assertTrue(governance["active"])
        self.assertFalse(governance["allow"])
        self.assertTrue(governance["reasons"])

    def test_denied_request_blocks_before_security_phase(self):
        # S4(b)
        policy = load_policy(self.write_policy())
        records = []
        result = self._run(
            records,
            "w-b",
            capability_policy=policy,
            capability_request=CapabilityRequest(wizard="sauron", tool="static_scan"),
        )
        self.assertFalse(result.passed)
        self.assertEqual(result.phases, [])
        self.assertEqual(records, [])
        governance = result.evidence["capability_governance"]
        self.assertTrue(governance["active"])
        self.assertFalse(governance["allow"])
        self.assertIn("unknown wizard: sauron", " ".join(governance["reasons"]))

    def test_raising_policy_never_becomes_authorization(self):
        # S4(c): an evaluator exception fails closed; it never allows the run.
        records = []
        result = self._run(
            records,
            "w-c",
            capability_policy=RaisingPolicy(),
            capability_request=CapabilityRequest(wizard="gandalf", tool="static_scan"),
        )
        self.assertFalse(result.passed)
        self.assertEqual(result.phases, [])
        self.assertEqual(records, [])
        governance = result.evidence["capability_governance"]
        self.assertTrue(governance["active"])
        self.assertFalse(governance["allow"])
        self.assertIn("RuntimeError", " ".join(governance["reasons"]))

    def test_exception_embedding_token_never_leaks_into_evidence(self):
        # S4(c) safety: a governance failure whose message embeds the
        # approval token must not persist the token in durable evidence.
        token = "super-secret-token-abc123"
        records = []
        result = self._run(
            records,
            "w-c2",
            capability_policy=RaisingPolicy(f"rejected approval token {token}"),
            capability_request=CapabilityRequest(
                wizard="gandalf", tool="static_scan", approval_token=token
            ),
        )
        self.assertFalse(result.passed)
        self.assertNotIn(token, json.dumps(result.to_dict()))

    def test_evidence_records_governance_active_and_inactive_distinctly(self):
        # S4(d)
        policy = load_policy(self.write_policy())
        request = CapabilityRequest(
            wizard="gandalf", tool="static_scan", resource="octocat/Hello-World"
        )
        inactive = self._run([], "w-d1").evidence["capability_governance"]
        active_allowed = self._run(
            [], "w-d2", capability_policy=policy, capability_request=request
        ).evidence["capability_governance"]
        active_denied = self._run(
            [],
            "w-d3",
            capability_policy=policy,
            capability_request=CapabilityRequest(wizard="sauron", tool="static_scan"),
        ).evidence["capability_governance"]
        self.assertEqual(inactive, {"active": False})
        self.assertEqual(active_allowed, {"active": True, "allow": True, "reasons": []})
        self.assertTrue(active_denied["active"])
        self.assertFalse(active_denied["allow"])
        self.assertTrue(active_denied["reasons"])
        self.assertNotEqual(inactive, active_allowed)
        self.assertNotEqual(inactive, active_denied)
        self.assertNotEqual(active_allowed, active_denied)
        # All three records are durable-evidence serializable.
        for record in (inactive, active_allowed, active_denied):
            json.dumps(record)

    def test_no_policy_leaves_behavior_unchanged(self):
        # S4(e): with no policy supplied the nine-phase run proceeds exactly
        # as before, and the evidence records governance as inactive — the
        # no-governance run stays distinct from a governed one.
        records = []
        result = self._run(records, "w-e1")
        self.assertTrue(result.passed)
        self.assertEqual(len(result.phases), 9)
        self.assertEqual(
            records,
            [
                "search",
                "verify",
                "download",
                "inspect",
                "scan",
                "dependency review",
                "build sandbox",
                "run tests",
                "verify results",
            ],
        )
        self.assertEqual(result.evidence["capability_governance"], {"active": False})

        # A governed run with a granted request also proceeds through all
        # nine phases; the ONLY difference is the governance record.
        policy = load_policy(self.write_policy())
        records_g = []
        governed = self._run(
            records_g,
            "w-e2",
            capability_policy=policy,
            capability_request=CapabilityRequest(
                wizard="gandalf", tool="static_scan", resource="octocat/Hello-World"
            ),
        )
        self.assertTrue(governed.passed)
        self.assertEqual(len(governed.phases), 9)
        self.assertEqual(records_g, records)
        self.assertEqual(
            governed.evidence["capability_governance"],
            {"active": True, "allow": True, "reasons": []},
        )
        self.assertNotEqual(
            result.evidence["capability_governance"],
            governed.evidence["capability_governance"],
        )


class TestEvaluateRepoCliWiring(PolicyFileMixin, unittest.TestCase):
    """The ``harness.flows.evaluate_repo`` CLI threads the policy/request
    into ``run_evaluation()`` and refuses the half-configured states."""

    def _base_argv(self):
        return ["--owner", "octocat", "--repo", "Hello-World", "--commit", COMMIT]

    def _fake_result(self):
        result = PipelineResult(
            candidate=make_candidate(), phases=[], passed=True, evidence={}
        )
        result.to_dict = lambda: {
            "candidate": {},
            "passed": True,
            "phases": [],
            "evidence": {},
        }
        return result

    def test_policy_and_request_arguments_are_threaded_into_run_evaluation(self):
        policy_path = self.write_policy()
        stdout = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result()
        ) as runner, contextlib.redirect_stdout(stdout):
            code = evaluate_repo.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(policy_path),
                    "--capability-wizard",
                    "gandalf",
                    "--capability-tool",
                    "static_scan",
                    "--capability-resource",
                    "octocat/Hello-World",
                    "--capability-approval-token",
                    "token-1",
                ]
            )
        self.assertEqual(code, 0)
        kwargs = runner.call_args.kwargs
        self.assertIsInstance(kwargs.get("capability_policy"), CapabilityPolicy)
        request = kwargs.get("capability_request")
        self.assertIsInstance(request, CapabilityRequest)
        self.assertEqual(request.wizard, "gandalf")
        self.assertEqual(request.tool, "static_scan")
        self.assertEqual(request.resource, "octocat/Hello-World")
        self.assertEqual(request.approval_token, "token-1")

    def test_without_policy_arguments_none_is_passed(self):
        stdout = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result()
        ) as runner, contextlib.redirect_stdout(stdout):
            code = evaluate_repo.main(self._base_argv())
        self.assertEqual(code, 0)
        kwargs = runner.call_args.kwargs
        self.assertIsNone(kwargs.get("capability_policy"))
        self.assertIsNone(kwargs.get("capability_request"))

    def test_request_without_policy_is_rejected(self):
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(
                self._base_argv()
                + ["--capability-wizard", "gandalf", "--capability-tool", "static_scan"]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("capability-policy", stderr.getvalue())
        runner.assert_not_called()

    def test_in_repo_policy_is_rejected(self):
        # S5 at the flow CLI as well.
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(REPO_ROOT / "tests" / "nonexistent-operator-policy.json"),
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("repository working tree", stderr.getvalue())
        runner.assert_not_called()

    def test_empty_policy_value_is_rejected(self):
        # Advisory 1 at the flow CLI: empty is a usage error, never a
        # silent ungoverned run.
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(self._base_argv() + ["--capability-policy", ""])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("empty or whitespace-only", stderr.getvalue())
        runner.assert_not_called()

    def test_malformed_policy_file_is_rejected(self):
        # S7 at the flow CLI: ANY policy-load failure is the exit-2 usage
        # error, fail closed.
        policy_path = self.base / "malformed-policy.json"
        policy_path.write_text("{ this is not valid JSON", encoding="utf-8")
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-policy", stderr.getvalue())
        runner.assert_not_called()

    def test_unreadable_policy_file_is_rejected(self):
        # S7 at the flow CLI: an unreadable policy path fails closed.
        unreadable = self.base / "a-directory"
        unreadable.mkdir()
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(
                self._base_argv() + ["--capability-policy", str(unreadable)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-policy", stderr.getvalue())
        runner.assert_not_called()

    def test_non_utf8_policy_file_is_rejected(self):
        # S7 at the flow CLI: non-policy content never escapes as an
        # unhandled exception.
        policy_path = self.base / "binary-policy.json"
        policy_path.write_bytes(b"\xff\xfe\x00 not utf-8 at all")
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-policy", stderr.getvalue())
        runner.assert_not_called()

    def test_empty_wizard_value_is_rejected(self):
        # S8 at the flow CLI: an explicitly empty request field is a usage
        # error, never silently dropped.
        policy_path = self.write_policy()
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(policy_path),
                    "--capability-wizard",
                    "",
                    "--capability-tool",
                    "static_scan",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-wizard", stderr.getvalue())
        runner.assert_not_called()

    def test_empty_tool_value_is_rejected(self):
        # S8 at the flow CLI.
        policy_path = self.write_policy()
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(policy_path),
                    "--capability-wizard",
                    "gandalf",
                    "--capability-tool",
                    "",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-tool", stderr.getvalue())
        runner.assert_not_called()

    def test_empty_resource_value_is_rejected(self):
        # S8 at the flow CLI.
        policy_path = self.write_policy()
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(policy_path),
                    "--capability-wizard",
                    "gandalf",
                    "--capability-tool",
                    "static_scan",
                    "--capability-resource",
                    "",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-resource", stderr.getvalue())
        runner.assert_not_called()

    def test_recorded_evidence_scrubs_the_approval_token(self):
        # S1/S5 through the public interface: the flow CLI records the
        # command line in the Markdown evidence with the approval token
        # scrubbed; the token value never appears in the durable evidence.
        token = "super-secret-token-xyz789"
        evidence_path = self.base / "evidence.md"
        stdout = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result()
        ), mock.patch.object(
            evaluate_repo, "probe_scanner_versions", return_value={}
        ), contextlib.redirect_stdout(stdout):
            code = evaluate_repo.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(self.write_policy()),
                    "--capability-wizard",
                    "gandalf",
                    "--capability-tool",
                    "static_scan",
                    "--capability-approval-token",
                    token,
                    "--evidence",
                    str(evidence_path),
                ]
            )
        self.assertEqual(code, 0)
        markdown = evidence_path.read_text(encoding="utf-8")
        self.assertNotIn(token, markdown)
        self.assertIn("--capability-approval-token", markdown)
        self.assertIn("[REDACTED]", markdown)

    def test_recorded_evidence_scrubs_inline_approval_token(self):
        # S1/S5: the --flag=value form is scrubbed as well.
        token = "inline-secret-token-xyz789"
        evidence_path = self.base / "evidence.md"
        stdout = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result()
        ), mock.patch.object(
            evaluate_repo, "probe_scanner_versions", return_value={}
        ), contextlib.redirect_stdout(stdout):
            code = evaluate_repo.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(self.write_policy()),
                    "--capability-wizard",
                    "gandalf",
                    "--capability-tool",
                    "static_scan",
                    f"--capability-approval-token={token}",
                    "--evidence",
                    str(evidence_path),
                ]
            )
        self.assertEqual(code, 0)
        markdown = evidence_path.read_text(encoding="utf-8")
        self.assertNotIn(token, markdown)
        self.assertIn("--capability-approval-token=", markdown)
        self.assertIn("[REDACTED]", markdown)

    def test_recorded_evidence_redacts_only_the_token_and_keeps_other_values(self):
        # S3 (T1) through the public CLI surface: the flow CLI records
        # the command line in the Markdown evidence with the approval
        # token scrubbed for the full flag spelling, the inline
        # --flag=VALUE form and an argparse abbreviation — and nothing
        # else. Every other argument value survives verbatim.
        t_full = "full-flow-secret-token-xyz789"
        t_inline = "inline-flow-secret-token-xyz789"
        t_abbrev = "abbrev-flow-secret-token-xyz789"
        policy_path = self.write_policy()
        evidence_path = self.base / "evidence.md"
        stdout = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result()
        ), mock.patch.object(
            evaluate_repo, "probe_scanner_versions", return_value={}
        ), contextlib.redirect_stdout(stdout):
            code = evaluate_repo.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(policy_path),
                    "--capability-wizard",
                    "gandalf",
                    "--capability-tool",
                    "static_scan",
                    "--capability-resource",
                    "octocat/Hello-World",
                    "--query",
                    "keep-me-query",
                    "--capability-approval-token",
                    t_full,
                    f"--capability-approval-token={t_inline}",
                    "--capability-a",
                    t_abbrev,
                    "--evidence",
                    str(evidence_path),
                ]
            )
        self.assertEqual(code, 0)
        markdown = evidence_path.read_text(encoding="utf-8")
        for token in (t_full, t_inline, t_abbrev):
            self.assertNotIn(token, markdown)
        # Exactly the three token values are redacted — no more.
        self.assertEqual(markdown.count("[REDACTED]"), 3)
        # No other argument value is redacted or lost.
        for value in (
            "octocat",
            "Hello-World",
            COMMIT,
            "keep-me-query",
            str(policy_path),
            "gandalf",
            "static_scan",
            "octocat/Hello-World",
        ):
            self.assertIn(value, markdown)

    def test_empty_approval_token_value_is_rejected(self):
        # S2 at the flow CLI as well: an explicitly empty
        # --capability-approval-token is a usage error (exit 2), rejected
        # fail closed before any governance evaluation.
        stderr = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result()
        ) as runner, contextlib.redirect_stderr(stderr), self.assertRaises(
            SystemExit
        ) as ctx:
            evaluate_repo.main(
                self._base_argv() + ["--capability-approval-token", ""]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-approval-token", stderr.getvalue())
        runner.assert_not_called()

    def test_recorded_evidence_scrubs_abbreviated_approval_token(self):
        # R1-flow-cli-token-exposure pin at the flow CLI: an abbreviated
        # approval-token flag (e.g. --capability-a) is scrubbed from the
        # recorded Markdown evidence exactly like the full spelling — the
        # token never appears in durable evidence.
        token = "abbrev-flow-secret-token-xyz789"
        evidence_path = self.base / "evidence.md"
        stdout = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result()
        ), mock.patch.object(
            evaluate_repo, "probe_scanner_versions", return_value={}
        ), contextlib.redirect_stdout(stdout):
            code = evaluate_repo.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(self.write_policy()),
                    "--capability-wizard",
                    "gandalf",
                    "--capability-tool",
                    "static_scan",
                    "--capability-a",
                    token,
                    "--evidence",
                    str(evidence_path),
                ]
            )
        self.assertEqual(code, 0)
        markdown = evidence_path.read_text(encoding="utf-8")
        self.assertNotIn(token, markdown)
        self.assertIn("[REDACTED]", markdown)

    def test_recorded_evidence_scrubs_abbreviated_inline_approval_token(self):
        # R1-flow-cli-token-exposure pin at the flow CLI: the abbreviated
        # inline --capability-approval-tok=SECRET form is scrubbed as well.
        token = "abbrev-inline-flow-secret-xyz789"
        evidence_path = self.base / "evidence.md"
        stdout = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result()
        ), mock.patch.object(
            evaluate_repo, "probe_scanner_versions", return_value={}
        ), contextlib.redirect_stdout(stdout):
            code = evaluate_repo.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(self.write_policy()),
                    "--capability-wizard",
                    "gandalf",
                    "--capability-tool",
                    "static_scan",
                    f"--capability-approval-tok={token}",
                    "--evidence",
                    str(evidence_path),
                ]
            )
        self.assertEqual(code, 0)
        markdown = evidence_path.read_text(encoding="utf-8")
        self.assertNotIn(token, markdown)
        self.assertIn("[REDACTED]", markdown)

    def test_json_report_never_contains_the_approval_token(self):
        # R1-flow-cli-token-exposure pin at the flow CLI: the durable JSON
        # report (stdout and --report file) never contains the approval
        # token in any form, while the Markdown evidence carries the
        # scrubbed command line.
        token = "report-secret-token-xyz789"
        report_path = self.base / "report.json"
        evidence_path = self.base / "evidence.md"
        stdout = io.StringIO()
        with mock.patch.object(
            evaluate_repo, "run_evaluation", return_value=self._fake_result()
        ), mock.patch.object(
            evaluate_repo, "probe_scanner_versions", return_value={}
        ), contextlib.redirect_stdout(stdout):
            code = evaluate_repo.main(
                self._base_argv()
                + [
                    "--capability-policy",
                    str(self.write_policy()),
                    "--capability-wizard",
                    "gandalf",
                    "--capability-tool",
                    "static_scan",
                    "--capability-approval-token",
                    token,
                    "--report",
                    str(report_path),
                    "--evidence",
                    str(evidence_path),
                ]
            )
        self.assertEqual(code, 0)
        self.assertNotIn(token, stdout.getvalue())
        self.assertNotIn(token, report_path.read_text(encoding="utf-8"))
        markdown = evidence_path.read_text(encoding="utf-8")
        self.assertNotIn(token, markdown)
        self.assertIn("[REDACTED]", markdown)

    def test_loader_defect_is_reported_as_such(self):
        # S3 at the flow CLI: a failure of the policy loader itself is a
        # loader defect, reported as such — never conflated with a
        # governance denial — and still fails closed (exit 2).
        policy_path = self.write_policy()
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), mock.patch(
            "istari.palantir.capabilities.load_policy",
            side_effect=RuntimeError("loader exploded"),
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        stderr_text = stderr.getvalue()
        self.assertIn("loader defect", stderr_text)
        self.assertIn("RuntimeError", stderr_text)
        self.assertIn("loader exploded", stderr_text)
        runner.assert_not_called()

    def test_governance_denial_is_not_reported_as_loader_defect(self):
        # S3 at the flow CLI: invalid policy content is a governance
        # denial, never reported as a loader defect.
        policy_path = self.base / "malformed-policy.json"
        policy_path.write_text("{ this is not valid JSON", encoding="utf-8")
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--capability-policy", stderr.getvalue())
        self.assertNotIn("loader defect", stderr.getvalue())
        runner.assert_not_called()

    def test_missing_istari_package_is_clean_fail_closed_error(self):
        # S4 at the flow CLI: a missing istari package yields a clean
        # fail-closed usage error (exit 2), never a raw ModuleNotFoundError
        # traceback (exit 1).
        import builtins

        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name == "istari" or name.startswith("istari."):
                raise ModuleNotFoundError(f"No module named {name!r}", name=name)
            return real_import(name, *args, **kwargs)

        policy_path = self.write_policy()
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), mock.patch.object(builtins, "__import__", fake_import), self.assertRaises(
            SystemExit
        ) as ctx:
            evaluate_repo.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("istari", stderr.getvalue())
        runner.assert_not_called()

    def test_loader_side_missing_dependency_is_reported_as_loader_defect(self):
        # R3-E / R4-POLICY-CLASSIFIER-MISATTRIBUTES-LOADER-IMPORT-FAILURE
        # at the flow CLI: a ModuleNotFoundError raised by load_policy
        # itself (a loader-side missing transitive dependency) is a LOADER
        # DEFECT, never mislabelled as an unavailable governance path.
        # Still fails closed (exit 2).
        policy_path = self.write_policy()
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), mock.patch(
            "istari.palantir.capabilities.load_policy",
            side_effect=ModuleNotFoundError("No module named 'json5'", name="json5"),
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(
                self._base_argv() + ["--capability-policy", str(policy_path)]
            )
        self.assertEqual(ctx.exception.code, 2)
        stderr_text = stderr.getvalue()
        self.assertIn("loader defect", stderr_text)
        self.assertIn("ModuleNotFoundError", stderr_text)
        self.assertIn("json5", stderr_text)
        # Never mislabelled as an unavailable governance path.
        self.assertNotIn("istari package is required", stderr_text)
        runner.assert_not_called()

    def test_empty_token_precedence_over_policy_load_error(self):
        # review-15a49d9 S2 error precedence at the flow CLI: an empty
        # --capability-approval-token is rejected BEFORE any governance
        # evaluation, so with an invalid policy the reported error is the
        # empty-token usage error, never the policy-load error.
        bad = self.base / "bad.json"; bad.write_text("{ not json")
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(self._base_argv()
                + ["--capability-policy", str(bad), "--capability-approval-token", ""])
        self.assertEqual(ctx.exception.code, 2)
        stderr_text = stderr.getvalue()
        self.assertIn("error: --capability-approval-token", stderr_text)
        self.assertIn("empty or whitespace-only", stderr_text)
        self.assertNotIn("error: --capability-policy", stderr_text)
        runner.assert_not_called()

    def test_symlink_into_repository_is_rejected(self):
        # Advisory 2 at the flow CLI: the same resolve()-based rejection.
        # The anchor is this test module itself — a file this candidate owns,
        # stable in a fresh clone (S13).
        link = self.base / "policy-link.json"
        link.symlink_to(Path(__file__).resolve())
        stderr = io.StringIO()
        with mock.patch.object(evaluate_repo, "run_evaluation") as runner, (
            contextlib.redirect_stderr(stderr)
        ), self.assertRaises(SystemExit) as ctx:
            evaluate_repo.main(
                self._base_argv() + ["--capability-policy", str(link)]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("repository working tree", stderr.getvalue())
        runner.assert_not_called()

    def test_help_text_documents_the_capability_arguments(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), self.assertRaises(SystemExit):
            evaluate_repo.main(["--help"])
        help_text = stdout.getvalue()
        for flag in (
            "--capability-policy",
            "--capability-wizard",
            "--capability-tool",
            "--capability-resource",
            "--capability-approval-token",
        ):
            self.assertIn(flag, help_text)


class TestApprovalTokenScrubAbbreviations(unittest.TestCase):
    """R1-approval-token-abbrev-exposure: the shared scrub helper must
    redact the approval-token value for ANY argparse-acceptable
    abbreviation of the flag, not just the exact spelling. argparse
    accepts unambiguous long-option abbreviations, so ``--capability-a
    SECRET`` and ``--capability-approval-tok=SECRET`` reach the CLI and
    the recorded command line must never echo the token."""

    def test_abbreviated_flag_space_form_redacts_value(self):
        # --capability-a is a unique prefix of the approval-token flag;
        # its value must be redacted.
        self.assertEqual(
            scrub_capability_approval_token(["--capability-a", "SECRET"]),
            ["--capability-a", TOKEN_REDACTED],
        )

    def test_abbreviated_flag_inline_form_redacts_value(self):
        self.assertEqual(
            scrub_capability_approval_token(["--capability-approval-tok=SECRET"]),
            ["--capability-approval-tok=" + TOKEN_REDACTED],
        )

    def test_full_flag_forms_still_redacted(self):
        # Regression: the exact spellings keep their existing behavior.
        self.assertEqual(
            scrub_capability_approval_token(
                ["--capability-approval-token", "SECRET"]
            ),
            ["--capability-approval-token", TOKEN_REDACTED],
        )
        self.assertEqual(
            scrub_capability_approval_token(["--capability-approval-token=SECRET"]),
            ["--capability-approval-token=" + TOKEN_REDACTED],
        )

    def test_bare_end_of_options_marker_is_not_a_flag(self):
        # "--" is the end-of-options marker, not a flag prefix: it must
        # never consume the following value as a token.
        self.assertEqual(
            scrub_capability_approval_token(["--", "SECRET"]),
            ["--", "SECRET"],
        )

    def test_other_capability_flag_values_are_kept(self):
        # The other capability flags are NOT prefixes of the approval-token
        # flag: their values are kept verbatim.
        parts = [
            "--capability-policy",
            "/p.json",
            "--capability-wizard",
            "gandalf",
            "--capability-tool",
            "semgrep",
            "--capability-resource",
            "repo",
        ]
        self.assertEqual(scrub_capability_approval_token(parts), parts)

    def test_non_capability_arguments_are_kept(self):
        parts = ["--owner", "o", "--repo", "r"]
        self.assertEqual(scrub_capability_approval_token(parts), parts)

    def test_mixed_command_only_token_redacted(self):
        # An abbreviated approval token among other args: only the token
        # value is redacted, everything else stays verbatim.
        self.assertEqual(
            scrub_capability_approval_token(
                ["--owner", "o", "--capability-a", "SECRET", "--repo", "r"]
            ),
            ["--owner", "o", "--capability-a", TOKEN_REDACTED, "--repo", "r"],
        )


if __name__ == "__main__":
    unittest.main()