"""Behaviour tests for the deny-only capability check helper."""

from __future__ import annotations

import unittest
from dataclasses import dataclass

from harness.gate.capability_check import check_capability
from harness.probabilistic.interfaces import CapabilityEvaluator, GateDecision


@dataclass(frozen=True)
class FakeDecision:
    allowed: bool = False
    reason: str = ""


class FakeEvaluator:
    """Small duck-typed evaluator used only by these tests."""

    def __init__(self, decision=None, error=None):
        self.decision = decision
        self.error = error
        self.calls = []

    def evaluate(self, wizard, tool, approval_token=None, resource=None):
        self.calls.append((wizard, tool, approval_token, resource))
        if self.error is not None:
            raise self.error
        return self.decision


class CapabilityCheckTests(unittest.TestCase):
    def test_granted_allows_with_no_reasons(self):
        evaluator = FakeEvaluator(decision=FakeDecision(True, "granted"))
        decision = check_capability(evaluator, "gandalf", "repo.scan")
        self.assertEqual(decision, GateDecision(allow=True, reasons=()))
        self.assertEqual(evaluator.calls, [("gandalf", "repo.scan", None, None)])

    def test_denied_returns_evaluator_reason(self):
        evaluator = FakeEvaluator(decision=FakeDecision(False, "unknown wizard: x"))
        decision = check_capability(evaluator, "x", "repo.scan")
        self.assertFalse(decision.allow)
        self.assertEqual(decision.reasons, ("unknown wizard: x",))

    def test_none_evaluator_denies(self):
        decision = check_capability(None, "gandalf", "repo.scan")
        self.assertFalse(decision.allow)
        self.assertTrue(decision.reasons)
        self.assertTrue(decision.reasons[0].strip())

    def test_evaluator_exception_denies(self):
        evaluator = FakeEvaluator(error=RuntimeError("boom"))
        decision = check_capability(evaluator, "gandalf", "repo.scan")
        self.assertFalse(decision.allow)
        self.assertTrue(decision.reasons)
        self.assertTrue(decision.reasons[0].strip())

    def test_decision_missing_allowed_denies(self):
        evaluator = FakeEvaluator(decision=object())
        decision = check_capability(evaluator, "gandalf", "repo.scan")
        self.assertFalse(decision.allow)
        self.assertTrue(decision.reasons)
        self.assertTrue(decision.reasons[0].strip())

    def test_denial_without_reason_still_blocks_with_reason(self):
        evaluator = FakeEvaluator(decision=FakeDecision(False, ""))
        decision = check_capability(evaluator, "gandalf", "repo.scan")
        self.assertFalse(decision.allow)
        self.assertTrue(decision.reasons)
        self.assertTrue(decision.reasons[0].strip())

    def test_none_decision_denies(self):
        evaluator = FakeEvaluator(decision=None)
        decision = check_capability(evaluator, "gandalf", "repo.scan")
        self.assertFalse(decision.allow)
        self.assertTrue(decision.reasons)
        self.assertTrue(decision.reasons[0].strip())

    def test_raising_allowed_property_denies(self):
        class RaisingAllowed:
            @property
            def allowed(self):
                raise RuntimeError("cannot read allowed")

        evaluator = FakeEvaluator(decision=RaisingAllowed())
        decision = check_capability(evaluator, "gandalf", "repo.scan")
        self.assertFalse(decision.allow)
        self.assertTrue(decision.reasons)
        self.assertTrue(decision.reasons[0].strip())

    def test_dict_decision_denies(self):
        evaluator = FakeEvaluator(decision={"allowed": True})
        decision = check_capability(evaluator, "gandalf", "repo.scan")
        self.assertFalse(decision.allow)
        self.assertTrue(decision.reasons)
        self.assertTrue(decision.reasons[0].strip())

    def test_non_string_reason_falls_back(self):
        evaluator = FakeEvaluator(decision=FakeDecision(False, 123))
        decision = check_capability(evaluator, "gandalf", "repo.scan")
        self.assertFalse(decision.allow)
        self.assertTrue(decision.reasons)
        self.assertIsInstance(decision.reasons[0], str)
        self.assertTrue(decision.reasons[0].strip())


class CapabilityEvaluatorProtocolTests(unittest.TestCase):
    def test_fake_evaluator_satisfies_protocol(self):
        self.assertIsInstance(FakeEvaluator(decision=FakeDecision(True, "ok")), CapabilityEvaluator)


if __name__ == "__main__":
    unittest.main()
