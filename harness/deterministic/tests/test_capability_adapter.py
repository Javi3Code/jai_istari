"""Behavior tests for the deny-only capability wiring in phase 5.

The deterministic security gate remains the only allow/deny authority: a
capability check can only add blocking reasons. With no policy or no request,
phase-5 outcome and evidence stay byte-identical to the unwired adapter.
"""

import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from harness.deterministic import adapters
from harness.deterministic.models import (
    Candidate,
    CapabilityRequest,
    PipelineContext,
)
from harness.gate.capability_check import check_capability as real_check_capability

COMMIT = "b" * 40


def write_tree(root, files):
    root = Path(root)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(
            content if isinstance(content, bytes) else content.encode("utf-8")
        )
    return root


class _RecordingPolicy:
    """Duck-typed evaluator that records the forwarded request fields."""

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
    def evaluate(self, wizard, tool, approval_token=None, resource=None):
        raise RuntimeError("evaluator exploded")


class TestCapabilityAdapter(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = write_tree(
            Path(self._tmp.name) / "repo", {"app.py": "print(1)\n"}
        )
        self.inspect = {
            "root": str(self.root),
            "file_count": 1,
            "inventory": [{"path": "app.py"}],
            "flags": {
                "install_scripts": [],
                "hooks": [],
                "binaries": [],
                "config_manifests": [],
            },
            "no_execution": True,
        }

    def _ctx(self, policy=None, request=None):
        candidate = Candidate(
            owner="octocat", repo="Hello-World", commit=COMMIT, query="small repo"
        )
        return PipelineContext(
            candidate=candidate,
            workdir=Path(self._tmp.name),
            evidence={
                "download": {"root": str(self.root)},
                "inspect": self.inspect,
            },
            capability_policy=policy,
            capability_request=request,
        )

    def _fake_modules(self, decision, calls):
        scanners = types.ModuleType("harness.gate.scanners")

        def run_all_scanners(root, timeout=0):
            calls["root"] = root
            calls["timeout"] = timeout
            return [
                SimpleNamespace(
                    name="semgrep", available=True, ok=True, findings=0, summary="clean"
                )
            ]

        scanners.run_all_scanners = run_all_scanners
        gate = types.ModuleType("harness.gate.security_gate")

        def evaluate_gate(evidence):
            calls["evidence"] = evidence
            return decision

        class DeterministicSecurityGate:
            def __init__(self, profile="normal"):
                calls["profile"] = profile
                self.profile = profile

            def evaluate(self, evidence):
                calls["evidence"] = evidence
                return decision

        gate.evaluate_gate = evaluate_gate
        gate.DeterministicSecurityGate = DeterministicSecurityGate
        capability_check = types.ModuleType("harness.gate.capability_check")
        capability_check.check_capability = real_check_capability
        interfaces = types.ModuleType("harness.probabilistic.interfaces")

        def GateEvidence(*, inspection, scans, dependencies):
            return SimpleNamespace(
                kind="GateEvidence",
                inspection=inspection,
                scans=scans,
                dependencies=dependencies,
            )

        interfaces.GateEvidence = GateEvidence
        return {
            "harness.gate": types.ModuleType("harness.gate"),
            "harness.gate.scanners": scanners,
            "harness.gate.security_gate": gate,
            "harness.gate.capability_check": capability_check,
            "harness.probabilistic": types.ModuleType("harness.probabilistic"),
            "harness.probabilistic.interfaces": interfaces,
        }

    def _expected_evidence(self, allow, reasons, error):
        evidence = {
            "root": str(self.root),
            "scanners": [
                {
                    "name": "semgrep",
                    "available": True,
                    "ok": True,
                    "findings": 0,
                    "summary": "clean",
                }
            ],
            "gate": {"allow": allow, "reasons": reasons},
            "analysis_completed": True,
            # S4: the selected gate profile is durable evidence.
            "gate_profile": "strict",
        }
        if error:
            evidence["error"] = error
        return evidence

    # -- (1) no policy / no request: byte-identical baseline -----------------

    def test_capability_fields_are_additive_with_none_defaults(self):
        ctx = PipelineContext(
            candidate=Candidate(owner="o", repo="r", commit=COMMIT),
            workdir=Path(self._tmp.name),
        )
        self.assertEqual(ctx.evidence, {})
        self.assertIsNone(ctx.capability_policy)
        self.assertIsNone(ctx.capability_request)
        request = CapabilityRequest(wizard="gandalf", tool="static_scan")
        self.assertEqual(request.wizard, "gandalf")
        self.assertEqual(request.tool, "static_scan")
        self.assertIsNone(request.resource)
        self.assertIsNone(request.approval_token)

    def test_no_policy_leaves_evidence_and_outcome_identical(self):
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=("all clear",))
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(self._ctx())
        self.assertTrue(result.passed)
        self.assertEqual(
            result.evidence, self._expected_evidence(True, ["all clear"], None)
        )
        self.assertNotIn("capability", result.evidence)

    def test_no_policy_denied_gate_evidence_stays_identical(self):
        calls = {}
        decision = SimpleNamespace(allow=False, reasons=("secret detected",))
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(self._ctx())
        self.assertFalse(result.passed)
        self.assertEqual(
            result.evidence,
            self._expected_evidence(False, ["secret detected"], "security gate denied"),
        )
        self.assertNotIn("capability", result.evidence)

    def test_policy_without_request_leaves_evidence_identical(self):
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=("all clear",))
        policy = _RecordingPolicy(SimpleNamespace(allowed=False, reason="denied"))
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(self._ctx(policy=policy))
        self.assertTrue(result.passed)
        self.assertEqual(
            result.evidence, self._expected_evidence(True, ["all clear"], None)
        )
        self.assertNotIn("capability", result.evidence)
        self.assertEqual(policy.calls, [])

    def test_request_without_policy_leaves_evidence_identical(self):
        request = CapabilityRequest(wizard="gandalf", tool="static_scan")
        for allowed, reasons in ((True, ("all clear",)), (False, ("secret detected",))):
            with self.subTest(allowed=allowed):
                calls = {}
                decision = SimpleNamespace(allow=allowed, reasons=reasons)
                with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
                    result = adapters.adapter_static_scan(
                        self._ctx(request=request)
                    )
                self.assertEqual(result.passed, allowed)
                self.assertNotIn("capability", result.evidence)
                self.assertEqual(
                    result.evidence,
                    self._expected_evidence(
                        allowed,
                        list(reasons),
                        None if allowed else "security gate denied",
                    ),
                )

    # -- (2) granted policy ---------------------------------------------------

    def test_granted_policy_passes_and_records_capability_evidence(self):
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=("all clear",))
        policy = _RecordingPolicy(SimpleNamespace(allowed=True, reason="granted"))
        request = CapabilityRequest(
            wizard="gandalf",
            tool="static_scan",
            resource="octocat/Hello-World",
            approval_token="token-1",
        )
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(
                self._ctx(policy=policy, request=request)
            )
        self.assertTrue(result.passed)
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
            result.evidence["capability"], {"allow": True, "reasons": []}
        )
        self.assertTrue(result.evidence["gate"]["allow"])
        self.assertEqual(result.evidence["gate"]["reasons"], ["all clear"])
        self.assertNotIn("error", result.evidence)

    def test_granted_policy_cannot_relax_a_gate_denial(self):
        calls = {}
        decision = SimpleNamespace(allow=False, reasons=("secret detected",))
        policy = _RecordingPolicy(SimpleNamespace(allowed=True, reason="granted"))
        request = CapabilityRequest(wizard="gandalf", tool="static_scan")
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(
                self._ctx(policy=policy, request=request)
            )
        self.assertFalse(result.passed)
        self.assertEqual(
            result.evidence["capability"], {"allow": True, "reasons": []}
        )
        self.assertFalse(result.evidence["gate"]["allow"])
        self.assertEqual(result.evidence["gate"]["reasons"], ["secret detected"])
        self.assertEqual(result.evidence["error"], "security gate denied")

    # -- (3) denied policy ----------------------------------------------------

    def test_denied_policy_fails_with_blocking_reason(self):
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=("all clear",))
        policy = _RecordingPolicy(
            SimpleNamespace(allowed=False, reason="unknown wizard: sauron")
        )
        request = CapabilityRequest(wizard="sauron", tool="static_scan")
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(
                self._ctx(policy=policy, request=request)
            )
        self.assertFalse(result.passed)
        self.assertEqual(result.number, 5)
        self.assertEqual(
            result.evidence["capability"],
            {"allow": False, "reasons": ["unknown wizard: sauron"]},
        )
        self.assertFalse(result.evidence["gate"]["allow"])
        self.assertIn("unknown wizard: sauron", result.evidence["gate"]["reasons"])
        self.assertEqual(result.evidence["error"], "security gate denied")

    def test_denial_without_reason_still_blocks(self):
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=())
        policy = _RecordingPolicy(SimpleNamespace(allowed=False, reason=""))
        request = CapabilityRequest(wizard="gandalf", tool="static_scan")
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(
                self._ctx(policy=policy, request=request)
            )
        self.assertFalse(result.passed)
        self.assertFalse(result.evidence["capability"]["allow"])
        self.assertEqual(
            result.evidence["capability"]["reasons"],
            ["capability: denied for gandalf/static_scan without reason"],
        )

    # -- (4) malformed / raising evaluator: fail closed -----------------------

    def test_raising_evaluator_fails_closed(self):
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=("all clear",))
        request = CapabilityRequest(wizard="gandalf", tool="static_scan")
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(
                self._ctx(policy=_RaisingPolicy(), request=request)
            )
        self.assertFalse(result.passed)
        self.assertFalse(result.evidence["capability"]["allow"])
        self.assertEqual(
            result.evidence["capability"]["reasons"],
            ["capability: evaluator failed: RuntimeError"],
        )
        self.assertIn(
            "capability: evaluator failed: RuntimeError",
            result.evidence["gate"]["reasons"],
        )

    def test_malformed_decision_fails_closed(self):
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=("all clear",))
        policy = _RecordingPolicy(SimpleNamespace())
        request = CapabilityRequest(wizard="gandalf", tool="static_scan")
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(
                self._ctx(policy=policy, request=request)
            )
        self.assertFalse(result.passed)
        self.assertFalse(result.evidence["capability"]["allow"])
        self.assertEqual(
            result.evidence["capability"]["reasons"],
            ["capability: malformed decision (missing allowed)"],
        )

    def test_malformed_policy_object_fails_closed(self):
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=("all clear",))
        request = CapabilityRequest(wizard="gandalf", tool="static_scan")
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(
                self._ctx(policy=object(), request=request)
            )
        self.assertFalse(result.passed)
        self.assertFalse(result.evidence["capability"]["allow"])
        self.assertTrue(result.evidence["capability"]["reasons"])
        self.assertIn("capability:", result.evidence["capability"]["reasons"][0])

    # -- (5) R1: the approval token value never reaches durable evidence ----

    def test_checker_exception_embedding_token_never_leaks_into_evidence(self):
        """A capability check failure whose exception message embeds the
        rejected approval token must not persist the token: phase-5 evidence
        is serialized into the durable report."""
        token = "super-secret-token-abc123"
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=("all clear",))
        modules = self._fake_modules(decision, calls)

        def exploding_check(evaluator, wizard, tool, *, resource=None,
                            approval_token=None):
            raise RuntimeError(f"rejected approval token {token}")

        modules["harness.gate.capability_check"].check_capability = exploding_check
        policy = _RecordingPolicy(SimpleNamespace(allowed=True, reason="granted"))
        request = CapabilityRequest(
            wizard="gandalf", tool="static_scan", approval_token=token
        )
        with mock.patch.dict(sys.modules, modules):
            result = adapters.adapter_static_scan(
                self._ctx(policy=policy, request=request)
            )
        self.assertFalse(result.passed)
        capability = result.evidence["capability"]
        self.assertFalse(capability["allow"])
        self.assertTrue(capability["reasons"])
        # The exception type name is recorded; the message is not.
        self.assertIn("RuntimeError", " ".join(capability["reasons"]))
        for reason in capability["reasons"]:
            self.assertNotIn(token, reason)
        for reason in result.evidence["gate"]["reasons"]:
            self.assertNotIn(token, reason)
        self.assertNotIn(token, json.dumps(result.evidence))

    # -- R4-002: the exception message stays diagnosable when secret-free ---

    def test_capability_exception_message_is_recorded_when_it_carries_no_secret(self):
        """R4-002 (parity with the pipeline governance path): a capability
        check failure whose message carries no secret must stay
        diagnosable: the message is recorded with the token-scrubbing pass
        applied, not replaced by a fixed ``(message withheld)`` string."""
        token = "super-secret-token-abc123"
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=("all clear",))
        modules = self._fake_modules(decision, calls)
        message = "policy load failed: malformed grant file at /etc/istari/policy.json"

        def exploding_check(evaluator, wizard, tool, *, resource=None,
                            approval_token=None):
            raise RuntimeError(message)

        modules["harness.gate.capability_check"].check_capability = exploding_check
        policy = _RecordingPolicy(SimpleNamespace(allowed=True, reason="granted"))
        request = CapabilityRequest(
            wizard="gandalf", tool="static_scan", approval_token=token
        )
        with mock.patch.dict(sys.modules, modules):
            result = adapters.adapter_static_scan(
                self._ctx(policy=policy, request=request)
            )
        self.assertFalse(result.passed)
        capability = result.evidence["capability"]
        self.assertFalse(capability["allow"])
        joined = " ".join(capability["reasons"])
        # Fail-closed behavior and type-name recording are unchanged...
        self.assertIn("RuntimeError", joined)
        # ...but the secret-free message is now recorded verbatim.
        self.assertIn(message, joined)
        self.assertNotIn("(message withheld)", joined)
        self.assertNotIn(token, json.dumps(result.evidence))

    # -- R4-003: short tokens are only redacted as whole words --------------

    def test_short_token_substring_in_reason_is_not_mangled(self):
        """R4-003 (parity with the pipeline governance path): tokens shorter
        than the minimum scrub length are only redacted as whole words;
        substring occurrences inside innocent text survive untouched."""
        token = "abc"
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=("all clear",))
        policy = _RecordingPolicy(
            SimpleNamespace(
                allowed=False, reason="value xabcy is not abc and abc alone"
            )
        )
        request = CapabilityRequest(
            wizard="gandalf", tool="static_scan", approval_token=token
        )
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(
                self._ctx(policy=policy, request=request)
            )
        self.assertFalse(result.passed)
        capability = result.evidence["capability"]
        self.assertFalse(capability["allow"])
        self.assertEqual(
            capability["reasons"],
            ["value xabcy is not [REDACTED] and [REDACTED] alone"],
        )

    def test_token_value_in_evaluator_reason_is_redacted(self):
        """Defense in depth: any occurrence of the approval token value in a
        recorded reason is replaced with ``[REDACTED]`` before it reaches
        evidence."""
        token = "super-secret-token-abc123"
        calls = {}
        decision = SimpleNamespace(allow=True, reasons=("all clear",))
        policy = _RecordingPolicy(
            SimpleNamespace(allowed=False, reason=f"approval token {token} rejected")
        )
        request = CapabilityRequest(
            wizard="gandalf", tool="static_scan", approval_token=token
        )
        with mock.patch.dict(sys.modules, self._fake_modules(decision, calls)):
            result = adapters.adapter_static_scan(
                self._ctx(policy=policy, request=request)
            )
        self.assertFalse(result.passed)
        capability = result.evidence["capability"]
        self.assertFalse(capability["allow"])
        self.assertTrue(
            any("[REDACTED]" in reason for reason in capability["reasons"])
        )
        for reason in capability["reasons"]:
            self.assertNotIn(token, reason)
        for reason in result.evidence["gate"]["reasons"]:
            self.assertNotIn(token, reason)
        self.assertNotIn(token, json.dumps(result.evidence))


if __name__ == "__main__":
    unittest.main()
