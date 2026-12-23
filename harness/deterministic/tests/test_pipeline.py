"""Behavior tests for the 9-phase deterministic pipeline and its CLI."""

import contextlib
import importlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from harness.deterministic.models import (
    Candidate,
    CapabilityRequest,
    PhaseResult,
    PipelineContext,
    PipelineResult,
)
from harness.deterministic.phases import PHASES
from harness.deterministic.pipeline import ADAPTER_NAMES, PhaseAdapters, Pipeline

EXPECTED_PHASES = [
    (1, "search", "Search for the repository", "URL identified"),
    (2, "verify", "Query the GitHub API", "Owner and repo verified"),
    (3, "download", "Download the code", "Commit pinned"),
    (4, "inspect", "Inspect files", "No execution"),
    (5, "scan", "Scan the code", "Analysis completed"),
    (6, "dependency review", "Review dependencies", "Risks assessed"),
    (7, "build sandbox", "Build the sandbox", "Unprivileged"),
    (8, "run tests", "Run tests", "No access to secrets"),
    (9, "verify results", "Verify results", "Evidence verified"),
]

EXPECTED_ADAPTERS = (
    "search",
    "verify",
    "download",
    "inspect",
    "static_scan",
    "dependency_review",
    "build_sandbox",
    "run_tests",
    "verify_outputs",
)


def make_candidate(commit="a" * 40):
    return Candidate(owner="octocat", repo="Hello-World", commit=commit, query="small repo")


class _RecordingPolicy:
    """Duck-typed capability evaluator that records the forwarded request."""

    def __init__(self, decision):
        self._decision = decision
        self.calls = []

    def evaluate(self, wizard, tool, approval_token=None, resource=None):
        self.calls.append(
            {
                "wizard": wizard,
                "tool": tool,
                "approval_token": approval_token,
                "resource": resource,
            }
        )
        if isinstance(self._decision, BaseException):
            raise self._decision
        return self._decision


class _RaisingPolicy:
    """Duck-typed capability evaluator that always raises."""

    def evaluate(self, wizard, tool, approval_token=None, resource=None):
        raise RuntimeError("evaluator exploded")


def _allow_decision():
    return SimpleNamespace(allowed=True, reason="granted")


def _deny_decision(reason):
    return SimpleNamespace(allowed=False, reason=reason)


def make_adapters(records, override=None):
    """Build nine fake adapters that record their call order."""
    override = override or {}
    callables = {}
    for index, (number, name, _action, condition) in enumerate(EXPECTED_PHASES):
        adapter_name = EXPECTED_ADAPTERS[index]

        def build(adapter_name=adapter_name, number=number, name=name, condition=condition):
            def adapter(ctx):
                records.append(adapter_name)
                if adapter_name in override:
                    return override[adapter_name](ctx)
                return PhaseResult(
                    number=number,
                    name=name,
                    passed=True,
                    condition=condition,
                    evidence={f"marker_{number}": number},
                )

            return adapter

        callables[adapter_name] = build()
    return PhaseAdapters(**callables)


class TestPhasesSpec(unittest.TestCase):
    def test_phases_match_master_skill_table(self):
        found = [
            (p.number, p.name, p.action, p.condition_to_advance) for p in PHASES
        ]
        self.assertEqual(found, EXPECTED_PHASES)

    def test_adapter_names_are_exactly_nine_and_ordered(self):
        self.assertEqual(ADAPTER_NAMES, EXPECTED_ADAPTERS)
        self.assertEqual(tuple(PhaseAdapters.__dataclass_fields__), EXPECTED_ADAPTERS)
        with self.assertRaises(TypeError):
            PhaseAdapters()


class TestPipeline(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name)

    def test_runs_nine_phases_in_order_with_conditions(self):
        records = []
        result = Pipeline(make_adapters(records)).run(make_candidate(), workdir=self.workdir)
        self.assertTrue(result.passed)
        self.assertEqual(records, list(EXPECTED_ADAPTERS))
        self.assertEqual(len(result.phases), 9)
        for phase, (number, name, _action, condition) in zip(result.phases, EXPECTED_PHASES):
            self.assertEqual(phase.number, number)
            self.assertEqual(phase.name, name)
            self.assertEqual(phase.condition, condition)
            self.assertTrue(phase.passed)
        self.assertEqual(result.candidate.owner, "octocat")

    def test_evidence_accumulates_for_later_phases(self):
        records = []
        seen = {}

        def verify_outputs(ctx):
            seen["keys"] = sorted(ctx.evidence)
            return PhaseResult(
                number=9,
                name="verify results",
                passed=True,
                condition="Evidence verified",
                evidence={"marker_9": 9},
            )

        adapters = make_adapters(records, override={"verify_outputs": verify_outputs})
        result = Pipeline(adapters).run(make_candidate(), workdir=self.workdir)
        self.assertTrue(result.passed)
        for key in (
            "search",
            "verify",
            "download",
            "inspect",
            "scan",
            "dependency_review",
            "build_sandbox",
            "run_tests",
        ):
            self.assertIn(key, seen["keys"])
        self.assertEqual(result.evidence["inspect"]["marker_4"], 4)
        self.assertEqual(
            seen["keys"],
            sorted(
                [
                    "workdir",
                    "phase_conditions",
                    # S1: capability governance state is durable evidence
                    # even when no policy is supplied (governance inactive).
                    "capability_governance",
                    "search",
                    "verify",
                    "download",
                    "inspect",
                    "scan",
                    "dependency_review",
                    "build_sandbox",
                    "run_tests",
                ]
            ),
        )

    def test_stops_at_first_failure_and_never_runs_later_phases(self):
        records = []

        def failing_inspect(ctx):
            return PhaseResult(
                number=4,
                name="inspect",
                passed=False,
                condition="No execution",
                evidence={"blocker": "inventory empty"},
            )

        adapters = make_adapters(records, override={"inspect": failing_inspect})
        result = Pipeline(adapters).run(make_candidate(), workdir=self.workdir)
        self.assertFalse(result.passed)
        self.assertEqual(records, ["search", "verify", "download", "inspect"])
        self.assertEqual(len(result.phases), 4)
        self.assertFalse(result.phases[3].passed)
        self.assertEqual(result.phases[3].evidence["blocker"], "inventory empty")
        self.assertEqual(len(result.evidence["phase_conditions"]), 4)

    def test_wrong_phase_number_is_a_contract_violation(self):
        records = []

        def bad_number(ctx):
            return PhaseResult(
                number=9,
                name="download",
                passed=True,
                condition="Commit pinned",
                evidence={},
            )

        adapters = make_adapters(records, override={"download": bad_number})
        result = Pipeline(adapters).run(make_candidate(), workdir=self.workdir)
        self.assertFalse(result.passed)
        self.assertEqual(records, ["search", "verify", "download"])
        self.assertEqual(len(result.phases), 3)
        self.assertFalse(result.phases[2].passed)
        self.assertEqual(result.phases[2].number, 3)
        self.assertIn("contract_error", result.phases[2].evidence)

    def test_wrong_phase_name_is_a_contract_violation(self):
        records = []

        def bad_name(ctx):
            return PhaseResult(
                number=2,
                name="scan",
                passed=True,
                condition="Owner and repo verified",
                evidence={},
            )

        adapters = make_adapters(records, override={"verify": bad_name})
        result = Pipeline(adapters).run(make_candidate(), workdir=self.workdir)
        self.assertFalse(result.passed)
        self.assertEqual(records, ["search", "verify"])
        self.assertIn("contract_error", result.phases[1].evidence)

    def test_wrong_condition_is_a_contract_violation(self):
        records = []

        def bad_condition(ctx):
            return PhaseResult(
                number=3,
                name="download",
                passed=True,
                condition="All clear",
                evidence={},
            )

        adapters = make_adapters(records, override={"download": bad_condition})
        result = Pipeline(adapters).run(make_candidate(), workdir=self.workdir)
        self.assertFalse(result.passed)
        self.assertEqual(records, ["search", "verify", "download"])
        self.assertFalse(result.phases[2].passed)
        self.assertIn("contract_error", result.phases[2].evidence)

    def test_adapter_exception_becomes_failed_phase(self):
        records = []

        def exploding_verify(ctx):
            raise RuntimeError("boom")

        adapters = make_adapters(records, override={"verify": exploding_verify})
        result = Pipeline(adapters).run(make_candidate(), workdir=self.workdir)
        self.assertFalse(result.passed)
        self.assertEqual(records, ["search", "verify"])
        self.assertFalse(result.phases[1].passed)
        self.assertIn("RuntimeError: boom", result.phases[1].evidence["error"])

    def test_report_is_json_serializable_with_expected_shape(self):
        records = []
        adapters = make_adapters(records)
        adapters.download = lambda ctx: PhaseResult(
            number=3,
            name="download",
            passed=True,
            condition="Commit pinned",
            evidence={"root": Path("/tmp/example"), "commit": "a" * 40},
        )
        result = Pipeline(adapters).run(make_candidate(), workdir=self.workdir)
        report = result.to_dict()
        text = json.dumps(report, sort_keys=True)
        decoded = json.loads(text)
        self.assertEqual(set(decoded), {"candidate", "passed", "phases", "evidence"})
        self.assertEqual(
            set(decoded["candidate"]),
            {"owner", "repo", "commit", "query", "full_name"},
        )
        self.assertTrue(decoded["passed"])
        self.assertEqual(len(decoded["phases"]), 9)
        for phase in decoded["phases"]:
            self.assertEqual(
                set(phase), {"number", "name", "passed", "condition", "evidence"}
            )
        self.assertEqual(decoded["phases"][2]["evidence"]["root"], "/tmp/example")
        self.assertIsInstance(decoded["evidence"]["workdir"], str)

    def test_default_workdir_is_a_system_temp_directory(self):
        records = []
        result = Pipeline(make_adapters(records)).run(make_candidate())
        workdir = Path(result.evidence["workdir"])
        self.addCleanup(shutil.rmtree, workdir, True)
        self.assertTrue(workdir.is_dir())
        self.assertNotIn(Path(__file__).resolve().parents[3], workdir.resolve().parents)


class TestCli(unittest.TestCase):
    def setUp(self):
        self.cli = importlib.import_module("harness.deterministic.__main__")

    def test_rejects_non_hex_commit_without_network(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                ["--owner", "octocat", "--repo", "Hello-World", "--commit", "main"]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("40-hex", stderr.getvalue())

    def test_successful_run_prints_and_writes_report(self):
        phases = [
            PhaseResult(
                number=number,
                name=name,
                passed=True,
                condition=condition,
                evidence={"marker": number},
            )
            for number, name, _action, condition in EXPECTED_PHASES
        ]

        class FakePipeline:
            def __init__(self, adapters):
                self.adapters = adapters

            def run(self, candidate, workdir=None, capability_policy=None,
                    capability_request=None):
                self.workdir = Path(workdir)
                return PipelineResult(
                    candidate=candidate,
                    phases=phases,
                    passed=True,
                    evidence={"workdir": str(workdir), "build_sandbox": {}},
                )

        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "nested" / "report.json"
            stdout = io.StringIO()
            with mock.patch.object(self.cli, "default_adapters", return_value=None), mock.patch.object(
                self.cli, "Pipeline", FakePipeline
            ):
                with contextlib.redirect_stdout(stdout):
                    code = self.cli.main(
                        [
                            "--owner",
                            "octocat",
                            "--repo",
                            "Hello-World",
                            "--commit",
                            "A" * 40,
                            "--query",
                            "small repo",
                            "--report",
                            str(report_path),
                        ]
                    )
            self.assertEqual(code, 0)
            printed = json.loads(stdout.getvalue())
            written = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(printed["passed"], True)
            self.assertEqual(printed["candidate"]["commit"], "a" * 40)
            self.assertEqual(printed["candidate"]["query"], "small repo")
            self.assertEqual(written["phases"][-1]["condition"], "Evidence verified")

    # -- S4: operator-selectable gate profile at the CLI ---------------------

    def _run_cli_capturing_profile(self, argv):
        calls = {}

        class FakePipeline:
            def __init__(self, adapters):
                calls["adapters"] = adapters

            def run(self, candidate, workdir=None, capability_policy=None,
                    capability_request=None):
                return PipelineResult(
                    candidate=candidate,
                    phases=[],
                    passed=True,
                    evidence={},
                )

        def fake_default_adapters(gate_profile="strict"):
            calls["gate_profile"] = gate_profile
            return None

        with mock.patch.object(
            self.cli, "default_adapters", side_effect=fake_default_adapters
        ), mock.patch.object(self.cli, "Pipeline", FakePipeline), contextlib.redirect_stdout(
            io.StringIO()
        ):
            code = self.cli.main(argv)
        self.assertEqual(code, 0)
        return calls

    def test_gate_profile_defaults_to_strict(self):
        calls = self._run_cli_capturing_profile(
            ["--owner", "octocat", "--repo", "Hello-World", "--commit", "A" * 40]
        )
        self.assertEqual(calls["gate_profile"], "strict")

    def test_gate_profile_option_is_threaded_to_default_adapters(self):
        calls = self._run_cli_capturing_profile(
            [
                "--owner",
                "octocat",
                "--repo",
                "Hello-World",
                "--commit",
                "A" * 40,
                "--gate-profile",
                "normal",
            ]
        )
        self.assertEqual(calls["gate_profile"], "normal")

    def test_rejects_invalid_gate_profile(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
            self.cli.main(
                [
                    "--owner",
                    "octocat",
                    "--repo",
                    "Hello-World",
                    "--commit",
                    "A" * 40,
                    "--gate-profile",
                    "permissive",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("gate-profile", stderr.getvalue())


class TestCapabilityGovernance(unittest.TestCase):
    """S1: capability governance at the pipeline entry point (``Pipeline.run``).

    The policy stays optional at the API level, but its presence or absence
    must be recorded in the run evidence. A supplied policy is evaluated
    deny-only and fail closed through the same helper the Gandalf adapter
    uses; a denial, a raising policy or a missing request blocks the run
    before any phase executes, and the run never crashes.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.workdir = Path(self._tmp.name)

    def test_no_policy_records_governance_inactive_and_run_proceeds(self):
        records = []
        result = Pipeline(make_adapters(records)).run(
            make_candidate(), workdir=self.workdir
        )
        self.assertTrue(result.passed)
        self.assertEqual(records, list(EXPECTED_ADAPTERS))
        self.assertEqual(
            result.evidence["capability_governance"], {"active": False}
        )
        json.dumps(result.to_dict())

    def test_policy_and_request_are_injected_into_the_pipeline_context(self):
        records = []
        seen = {}

        def verify_outputs(ctx):
            seen["policy"] = ctx.capability_policy
            seen["request"] = ctx.capability_request
            return PhaseResult(
                number=9,
                name="verify results",
                passed=True,
                condition="Evidence verified",
                evidence={"marker_9": 9},
            )

        policy = _RecordingPolicy(_allow_decision())
        request = CapabilityRequest(
            wizard="gandalf",
            tool="static_scan",
            resource="octocat/Hello-World",
            approval_token="token-1",
        )
        adapters = make_adapters(
            records, override={"verify_outputs": verify_outputs}
        )
        result = Pipeline(adapters).run(
            make_candidate(),
            workdir=self.workdir,
            capability_policy=policy,
            capability_request=request,
        )
        self.assertTrue(result.passed)
        self.assertEqual(records, list(EXPECTED_ADAPTERS))
        # The existing injection path: adapters read the context fields.
        self.assertIs(seen["policy"], policy)
        self.assertIs(seen["request"], request)
        self.assertEqual(
            policy.calls,
            [
                {
                    "wizard": "gandalf",
                    "tool": "static_scan",
                    "approval_token": "token-1",
                    "resource": "octocat/Hello-World",
                }
            ],
        )
        self.assertEqual(
            result.evidence["capability_governance"],
            {"active": True, "allow": True, "reasons": []},
        )

    def test_denied_policy_fails_closed_before_any_phase(self):
        records = []
        policy = _RecordingPolicy(_deny_decision("unknown wizard: sauron"))
        request = CapabilityRequest(wizard="sauron", tool="static_scan")
        result = Pipeline(make_adapters(records)).run(
            make_candidate(),
            workdir=self.workdir,
            capability_policy=policy,
            capability_request=request,
        )
        self.assertFalse(result.passed)
        self.assertEqual(records, [])
        self.assertEqual(result.phases, [])
        governance = result.evidence["capability_governance"]
        self.assertTrue(governance["active"])
        self.assertFalse(governance["allow"])
        self.assertIn("unknown wizard: sauron", governance["reasons"])
        json.dumps(result.to_dict())

    def test_raising_policy_fails_closed_and_is_recorded(self):
        records = []
        request = CapabilityRequest(wizard="gandalf", tool="static_scan")
        result = Pipeline(make_adapters(records)).run(
            make_candidate(),
            workdir=self.workdir,
            capability_policy=_RaisingPolicy(),
            capability_request=request,
        )
        self.assertFalse(result.passed)
        self.assertEqual(records, [])
        governance = result.evidence["capability_governance"]
        self.assertTrue(governance["active"])
        self.assertFalse(governance["allow"])
        self.assertTrue(governance["reasons"])
        self.assertIn("RuntimeError", " ".join(governance["reasons"]))

    # -- R1: the approval token value never reaches durable evidence --------

    def test_checker_exception_embedding_token_never_leaks_into_evidence(self):
        """A governance exception whose message embeds the rejected token must
        not persist the token: evidence is serialized by ``to_dict``."""
        token = "super-secret-token-abc123"
        records = []
        policy = _RecordingPolicy(_allow_decision())
        request = CapabilityRequest(
            wizard="gandalf", tool="static_scan", approval_token=token
        )
        with mock.patch(
            "harness.gate.capability_check.check_capability",
            side_effect=RuntimeError(f"rejected approval token {token}"),
        ):
            result = Pipeline(make_adapters(records)).run(
                make_candidate(),
                workdir=self.workdir,
                capability_policy=policy,
                capability_request=request,
            )
        self.assertFalse(result.passed)
        self.assertEqual(records, [])
        self.assertEqual(result.phases, [])
        governance = result.evidence["capability_governance"]
        self.assertTrue(governance["active"])
        self.assertFalse(governance["allow"])
        self.assertTrue(governance["reasons"])
        # The exception type name is recorded; the message is not.
        self.assertIn("RuntimeError", " ".join(governance["reasons"]))
        for reason in governance["reasons"]:
            self.assertNotIn(token, reason)
        self.assertNotIn(token, json.dumps(result.to_dict()))

    # -- R4-002: the exception message stays diagnosable when secret-free ---

    def test_governance_exception_message_is_recorded_when_it_carries_no_secret(self):
        """R4-002: withholding the ENTIRE exception message is an
        over-broad observability loss. A governance failure whose message
        carries no secret (policy load error, missing module, malformed
        grant) must stay diagnosable: the message is recorded with the
        token-scrubbing pass applied, not replaced by a fixed
        ``(message withheld)`` string."""
        records = []
        request = CapabilityRequest(
            wizard="gandalf", tool="static_scan", approval_token="token-1"
        )
        message = "policy load failed: malformed grant file at /etc/istari/policy.json"
        with mock.patch(
            "harness.gate.capability_check.check_capability",
            side_effect=RuntimeError(message),
        ):
            result = Pipeline(make_adapters(records)).run(
                make_candidate(),
                workdir=self.workdir,
                capability_policy=_RecordingPolicy(_allow_decision()),
                capability_request=request,
            )
        self.assertFalse(result.passed)
        self.assertEqual(records, [])
        governance = result.evidence["capability_governance"]
        self.assertTrue(governance["active"])
        self.assertFalse(governance["allow"])
        joined = " ".join(governance["reasons"])
        # Fail-closed behavior and type-name recording are unchanged...
        self.assertIn("RuntimeError", joined)
        # ...but the secret-free message is now recorded verbatim.
        self.assertIn(message, joined)
        self.assertNotIn("(message withheld)", joined)
        json.dumps(result.to_dict())

    # -- R4-003: short tokens are only redacted as whole words --------------

    def test_short_token_substring_in_reason_is_not_mangled(self):
        """R4-003: replacing every occurrence of a short or low-entropy
        approval token mangles innocent text. Tokens shorter than the
        minimum scrub length are only redacted as whole words; substring
        occurrences inside innocent text survive untouched."""
        token = "abc"
        records = []
        policy = _RecordingPolicy(
            _deny_decision("value xabcy is not abc and abc alone")
        )
        request = CapabilityRequest(
            wizard="gandalf", tool="static_scan", approval_token=token
        )
        result = Pipeline(make_adapters(records)).run(
            make_candidate(),
            workdir=self.workdir,
            capability_policy=policy,
            capability_request=request,
        )
        self.assertFalse(result.passed)
        self.assertEqual(records, [])
        governance = result.evidence["capability_governance"]
        self.assertFalse(governance["allow"])
        self.assertEqual(
            governance["reasons"],
            ["value xabcy is not [REDACTED] and [REDACTED] alone"],
        )

    def test_token_value_in_evaluator_reason_is_redacted(self):
        """Defense in depth: any occurrence of the approval token value in a
        recorded reason is replaced with ``[REDACTED]``."""
        token = "super-secret-token-abc123"
        records = []
        policy = _RecordingPolicy(_deny_decision(f"approval token {token} rejected"))
        request = CapabilityRequest(
            wizard="gandalf", tool="static_scan", approval_token=token
        )
        result = Pipeline(make_adapters(records)).run(
            make_candidate(),
            workdir=self.workdir,
            capability_policy=policy,
            capability_request=request,
        )
        self.assertFalse(result.passed)
        self.assertEqual(records, [])
        governance = result.evidence["capability_governance"]
        self.assertFalse(governance["allow"])
        self.assertTrue(
            any("[REDACTED]" in reason for reason in governance["reasons"])
        )
        for reason in governance["reasons"]:
            self.assertNotIn(token, reason)
        self.assertNotIn(token, json.dumps(result.to_dict()))

    # -- R3: the recorded outcome matches the REAL evaluator decision shape ---

    def _write_policy(self, document):
        path = Path(self._tmp.name) / "policy.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_real_policy_allow_matches_real_evaluator_decision_shape(self):
        """Exercise the REAL ``check_capability`` with a real policy built via
        the ``istari.palantir.capabilities`` public API: the recorded
        governance outcome must match the real evaluator's decision shape."""
        # Imported lazily: harness/ must not import istari/ at module level.
        from istari.palantir.capabilities import load_policy

        policy = load_policy(
            self._write_policy(
                {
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
            )
        )
        request = CapabilityRequest(
            wizard="gandalf", tool="static_scan", resource="octocat/Hello-World"
        )
        records = []
        result = Pipeline(make_adapters(records)).run(
            make_candidate(),
            workdir=self.workdir,
            capability_policy=policy,
            capability_request=request,
        )
        self.assertTrue(result.passed)
        self.assertEqual(records, list(EXPECTED_ADAPTERS))
        decision = policy.evaluate(
            request.wizard,
            request.tool,
            approval_token=request.approval_token,
            resource=request.resource,
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(
            result.evidence["capability_governance"],
            {"active": True, "allow": decision.allowed, "reasons": []},
        )
        json.dumps(result.to_dict())

    def test_real_policy_denials_record_the_real_decision_reason(self):
        """Every real-policy denial path records the real evaluator's
        ``Decision.reason`` normalized into the ``allow``/``reasons`` shape the
        production reader consumes, and blocks the run before any phase."""
        # Imported lazily: harness/ must not import istari/ at module level.
        from istari.palantir.capabilities import load_policy

        policy = load_policy(
            self._write_policy(
                {
                    "version": 1,
                    "wizards": {
                        "gandalf": [
                            {
                                "name": "static_scan",
                                "risk": "low",
                                "read_only": True,
                                "resource_pattern": "octocat/*",
                                "needs_approval": False,
                            },
                            {
                                "name": "deploy",
                                "risk": "high",
                                "read_only": False,
                                "resource_pattern": "*",
                                "needs_approval": True,
                            },
                        ]
                    },
                }
            ),
            approval_validator=lambda token, wizard, tool: token == "good-token",
        )
        cases = [
            # unknown wizard
            CapabilityRequest(wizard="sauron", tool="static_scan"),
            # unknown tool (no grant for wizard)
            CapabilityRequest(wizard="gandalf", tool="rm-rf"),
            # resource does not match the grant pattern
            CapabilityRequest(
                wizard="gandalf", tool="static_scan", resource="evil/repo"
            ),
            # approval required, no token supplied
            CapabilityRequest(wizard="gandalf", tool="deploy"),
            # approval token rejected by the bound validator
            CapabilityRequest(
                wizard="gandalf", tool="deploy", approval_token="bad-token"
            ),
        ]
        for request in cases:
            with self.subTest(
                wizard=request.wizard,
                tool=request.tool,
                resource=request.resource,
            ):
                records = []
                result = Pipeline(make_adapters(records)).run(
                    make_candidate(),
                    workdir=self.workdir,
                    capability_policy=policy,
                    capability_request=request,
                )
                self.assertFalse(result.passed)
                self.assertEqual(records, [])
                self.assertEqual(result.phases, [])
                decision = policy.evaluate(
                    request.wizard,
                    request.tool,
                    approval_token=request.approval_token,
                    resource=request.resource,
                )
                self.assertFalse(decision.allowed)
                governance = result.evidence["capability_governance"]
                self.assertTrue(governance["active"])
                # The recorded outcome matches the real evaluator's decision
                # shape: Decision.allowed/reason normalized into allow/reasons.
                self.assertEqual(governance["allow"], decision.allowed)
                self.assertEqual(governance["reasons"], [decision.reason])
                json.dumps(result.to_dict())

    def test_real_policy_approval_grant_with_valid_token_is_allowed(self):
        """The approval path of the real policy flows through the pipeline:
        a valid token grants, an invalid one denies with the real reason."""
        # Imported lazily: harness/ must not import istari/ at module level.
        from istari.palantir.capabilities import load_policy

        policy = load_policy(
            self._write_policy(
                {
                    "version": 1,
                    "wizards": {
                        "gandalf": [
                            {
                                "name": "deploy",
                                "risk": "high",
                                "read_only": False,
                                "resource_pattern": "*",
                                "needs_approval": True,
                            }
                        ]
                    },
                }
            ),
            approval_validator=lambda token, wizard, tool: token == "good-token",
        )
        records = []
        result = Pipeline(make_adapters(records)).run(
            make_candidate(),
            workdir=self.workdir,
            capability_policy=policy,
            capability_request=CapabilityRequest(
                wizard="gandalf", tool="deploy", approval_token="good-token"
            ),
        )
        self.assertTrue(result.passed)
        self.assertEqual(records, list(EXPECTED_ADAPTERS))
        self.assertEqual(
            result.evidence["capability_governance"],
            {"active": True, "allow": True, "reasons": []},
        )

    def test_policy_without_request_denies_fail_closed(self):
        records = []
        policy = _RecordingPolicy(_allow_decision())
        result = Pipeline(make_adapters(records)).run(
            make_candidate(),
            workdir=self.workdir,
            capability_policy=policy,
        )
        self.assertFalse(result.passed)
        self.assertEqual(records, [])
        governance = result.evidence["capability_governance"]
        self.assertTrue(governance["active"])
        self.assertFalse(governance["allow"])
        self.assertTrue(governance["reasons"])
        # The evaluator is never consulted without a request to evaluate.
        self.assertEqual(policy.calls, [])


class TestFullPipelineWithFakeAdapters(unittest.TestCase):
    def test_nine_phase_flow_reaches_verified_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            records = []
            result = Pipeline(make_adapters(records)).run(make_candidate(), workdir=Path(tmp))
            self.assertTrue(result.passed)
            self.assertEqual([p.number for p in result.phases], list(range(1, 10)))
            self.assertEqual(result.phases[-1].condition, "Evidence verified")
            json.dumps(result.to_dict())


if __name__ == "__main__":
    unittest.main()
