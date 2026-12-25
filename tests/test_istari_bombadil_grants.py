"""Bombadil standing-grant consumer tests.

Covers S4 of ``odd/tasks/istari-bombadil-grants-consumer.md`` at the phase-5
consumption point ``istari/palantir/capabilities.py``:

- deny-only composition: the standing-grant check can only ADD blocking
  reasons; it never relaxes an allow and never carries an allow/deny verdict
  of its own (the deterministic gate stays the only authority);
- a capability request that widens beyond the declared standing grants denies
  at the policy layer;
- an in-domain request leaves the decision unchanged;
- with no root configured, current behavior stays byte-identical
  (differential baseline);
- ``harness/`` gains no ``istari`` import.
"""

from __future__ import annotations

import ast
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from istari.bombadil.domain_root import DomainRoot, StandingGrant
from istari.palantir.capabilities import (
    Capability,
    CapabilityPolicy,
    Decision,
    RiskLevel,
    load_policy,
    narrow,
)

ROOT = Path(__file__).resolve().parents[1]


def _grant(name: str, *, risk: str = "LOW", pattern: str = "*",
           needs_approval: bool = False) -> Capability:
    return Capability(
        name=name,
        wizard="gandalf",
        risk=RiskLevel[risk],
        read_only=False,
        resource_pattern=pattern,
        needs_approval=needs_approval,
    )


def _policy() -> CapabilityPolicy:
    """The pre-existing policy shape, constructed the old way (no root)."""
    return CapabilityPolicy(
        {
            "gandalf": (
                _grant("read"),
                _grant("scoped", pattern="docs/*"),
                _grant("write"),
                _grant("publish", risk="HIGH"),
                _grant("approval", needs_approval=True),
            )
        }
    )


def _root() -> DomainRoot:
    return DomainRoot(
        name="bombadil",
        grants=(StandingGrant(domain="docs", capabilities=("read", "scoped")),),
    )


def _policy_with_root() -> CapabilityPolicy:
    return CapabilityPolicy(
        {
            "gandalf": (
                _grant("read"),
                _grant("scoped", pattern="docs/*"),
                _grant("write"),
                _grant("publish", risk="HIGH"),
                _grant("approval", needs_approval=True),
            )
        },
        domain_root=_root(),
    )


# The differential baseline: exact current decisions of the no-root policy.
# Every entry pins the observable decision (allowed, reason, needs_approval)
# of ``CapabilityPolicy.evaluate`` before the standing-grant consumer existed.
DIFFERENTIAL_BATTERY = (
    ("gandalf", "read", None, None, Decision(True, "granted")),
    ("gandalf", "read", None, "docs/a.md", Decision(True, "granted")),
    ("gandalf", "scoped", None, "docs/x", Decision(True, "granted")),
    (
        "gandalf",
        "scoped",
        None,
        "other/x",
        Decision(
            False,
            "resource 'other/x' does not match pattern 'docs/*' for "
            "gandalf/scoped",
        ),
    ),
    (
        "gandalf",
        "publish",
        None,
        None,
        Decision(
            False,
            "approval required for gandalf/publish but no approval validator "
            "is bound; denying fail closed",
            needs_approval=True,
        ),
    ),
    (
        "gandalf",
        "publish",
        "tok",
        None,
        Decision(
            False,
            "approval required for gandalf/publish but no approval validator "
            "is bound; denying fail closed",
            needs_approval=True,
        ),
    ),
    (
        "gandalf",
        "approval",
        None,
        None,
        Decision(
            False,
            "approval required for gandalf/approval but no approval validator "
            "is bound; denying fail closed",
            needs_approval=True,
        ),
    ),
    (
        "gandalf",
        "unknown",
        None,
        None,
        Decision(False, "unknown tool: unknown (no grant for wizard gandalf)"),
    ),
    ("attacker", "read", None, None, Decision(False, "unknown wizard: attacker")),
    (
        "gandalf",
        "read",
        None,
        123,
        Decision(False, "resource must be a string, got int"),
    ),
)


class NoRootDifferentialTests(unittest.TestCase):
    """With no root configured, behavior stays byte-identical (S4)."""

    def test_no_root_behaviour_is_byte_identical(self):
        policy = _policy()
        for wizard, tool, token, resource, expected in DIFFERENTIAL_BATTERY:
            with self.subTest(wizard=wizard, tool=tool, resource=resource):
                self.assertEqual(
                    expected, policy.evaluate(wizard, tool, token, resource)
                )

    def test_explicit_none_root_is_identical_to_absent_root(self):
        plain = _policy()
        explicit_none = CapabilityPolicy(plain.wizards, domain_root=None)
        for wizard, tool, token, resource, expected in DIFFERENTIAL_BATTERY:
            with self.subTest(wizard=wizard, tool=tool, resource=resource):
                self.assertEqual(
                    expected, explicit_none.evaluate(wizard, tool, token, resource)
                )
                self.assertEqual(
                    plain.evaluate(wizard, tool, token, resource),
                    explicit_none.evaluate(wizard, tool, token, resource),
                )


class WideningDeniesAtPolicyLayerTests(unittest.TestCase):
    """A request that widens beyond the standing grants denies (S3/S4)."""

    def test_unknown_capability_widens_and_denies(self):
        # "write" is granted by the policy (base allows) but is not declared
        # in the standing grant: the grant check denies at the policy layer.
        policy = _policy_with_root()
        decision = policy.evaluate("gandalf", "write", resource="docs/x")
        self.assertFalse(decision.allowed)
        self.assertIn("widens", decision.reason)
        self.assertIn("human authorization", decision.reason)
        # The same request without a root is allowed: the check added the
        # blocking, it did not merely echo a policy denial.
        self.assertTrue(_policy().evaluate("gandalf", "write", resource="docs/x").allowed)

    def test_unknown_domain_widens_and_denies(self):
        policy = _policy_with_root()
        decision = policy.evaluate("gandalf", "read", resource="secrets/x")
        self.assertFalse(decision.allowed)
        self.assertIn("widens", decision.reason)
        self.assertTrue(_policy().evaluate("gandalf", "read", resource="secrets/x").allowed)

    def test_hostile_resource_paths_fail_closed(self):
        policy = _policy_with_root()
        for hostile in ("/etc/passwd", "docs/../../etc"):
            with self.subTest(resource=hostile):
                decision = policy.evaluate("gandalf", "read", resource=hostile)
                self.assertFalse(decision.allowed)
                self.assertIn("failed closed", decision.reason)

    def test_missing_resource_fails_closed(self):
        # The grant check cannot verify a domain it does not have: fail closed.
        policy = _policy_with_root()
        decision = policy.evaluate("gandalf", "read")
        self.assertFalse(decision.allowed)
        self.assertIn("fail closed", decision.reason)

    def test_malformed_root_fails_closed_without_raising(self):
        policy = CapabilityPolicy(
            {"gandalf": (_grant("read"),)}, domain_root="not-a-root"
        )
        decision = policy.evaluate("gandalf", "read", resource="docs/x")
        self.assertFalse(decision.allowed)


class InDomainUnchangedTests(unittest.TestCase):
    """An in-domain request adds nothing (S3/S4)."""

    def test_in_domain_requests_are_unchanged(self):
        with_root = _policy_with_root()
        plain = _policy()
        for tool, resource in (("read", "docs/a.md"), ("scoped", "docs/x")):
            with self.subTest(tool=tool):
                decision = with_root.evaluate("gandalf", tool, resource=resource)
                self.assertEqual(decision, plain.evaluate("gandalf", tool, resource=resource))
                self.assertTrue(decision.allowed)
                self.assertEqual(decision.reason, "granted")
                self.assertFalse(decision.needs_approval)


class DenyOnlyCompositionTests(unittest.TestCase):
    """The check can only add blocking; it never relaxes an allow (S4)."""

    def test_never_relaxes_a_denied_decision(self):
        with_root = _policy_with_root()
        plain = _policy()
        for wizard, tool, token, resource, _expected in DIFFERENTIAL_BATTERY:
            with self.subTest(wizard=wizard, tool=tool, resource=resource):
                without = plain.evaluate(wizard, tool, token, resource)
                with_check = with_root.evaluate(wizard, tool, token, resource)
                # Deny-only: a decision that was not allowed stays not allowed.
                if not without.allowed:
                    self.assertFalse(with_check.allowed)
                # And the check never turns a denial into an allow.
                self.assertFalse(with_check.allowed and not without.allowed)

    def test_grant_check_never_carries_an_allow_verdict(self):
        # An allowed decision with a root configured is allowed by the policy
        # AND in-domain: the grant check contributed no allow of its own.
        policy = _policy_with_root()
        decision = policy.evaluate("gandalf", "read", resource="docs/a.md")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision, _policy().evaluate("gandalf", "read", resource="docs/a.md"))


class NarrowPreservesGrantCheckTests(unittest.TestCase):
    """Narrowing never drops the deny-only standing-grant check (S2)."""

    def test_narrow_keeps_the_standing_grant_check(self):
        policy = _policy_with_root()
        narrowed = narrow(policy, {"gandalf": ["read", "write"]})
        self.assertIs(narrowed.domain_root, policy.domain_root)
        # The widening request is still denied after narrowing.
        self.assertFalse(
            narrowed.evaluate("gandalf", "write", resource="docs/x").allowed
        )
        # The in-domain request is still allowed.
        self.assertTrue(
            narrowed.evaluate("gandalf", "read", resource="docs/a.md").allowed
        )


class RootInertnessTests(unittest.TestCase):
    """DomainRoot stays inert and pure: never mutated by the consumer (S3)."""

    def test_root_is_never_mutated_by_evaluation(self):
        root = _root()
        grants_before = root.grants
        policy = CapabilityPolicy(
            {"gandalf": (_grant("read"), _grant("write"))}, domain_root=root
        )
        for tool, resource in (
            ("read", "docs/a.md"),
            ("write", "docs/x"),
            ("read", "secrets/x"),
            ("read", None),
        ):
            policy.evaluate("gandalf", tool, resource=resource)
        self.assertIs(root.grants, grants_before)
        self.assertEqual(
            grants_before,
            (StandingGrant(domain="docs", capabilities=("read", "scoped")),),
        )


class HarnessBoundaryTests(unittest.TestCase):
    """harness/ never imports istari/ at module level (S2/S4)."""

    def test_harness_runtime_modules_have_no_top_level_istari_import(self):
        harness_dir = ROOT / "harness"
        offenders: list[str] = []
        for path in sorted(harness_dir.rglob("*.py")):
            rel = path.relative_to(harness_dir)
            # Harness test modules are not runtime harness code; the
            # runtime boundary is what the invariant governs.
            if "tests" in rel.parts:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in tree.body:  # top-level statements only
                modules: list[str] = []
                if isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    modules = [node.module]
                for module in modules:
                    if module == "istari" or module.startswith("istari."):
                        offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual(offenders, [], f"top-level istari imports in harness/: {offenders}")


class ArbitraryExceptionFailClosedTests(unittest.TestCase):
    """The deny-only check may raise arbitrary exceptions; the consumer
    fails closed instead of letting them escape ``evaluate`` (S4 advisory:
    the ``except DomainRootError`` was narrower than the exceptions the
    deny-only check can raise).
    """

    def test_root_raising_arbitrary_exception_fails_closed(self):
        class HostileRoot(DomainRoot):
            # Skip construction-time validation; the hostility is in
            # ``validate``, which the grant check calls on every request.
            def __post_init__(self) -> None:
                pass

            def validate(self):
                raise RuntimeError("hostile root")

        policy = CapabilityPolicy(
            {"gandalf": (_grant("read"),)}, domain_root=HostileRoot()
        )
        decision = policy.evaluate("gandalf", "read", resource="docs/x")
        self.assertFalse(decision.allowed)
        self.assertIn("failed closed", decision.reason)

    def test_hostile_grant_shape_fails_closed(self):
        class HostileGrant(StandingGrant):
            # A grant shape that passes construction but carries a
            # non-string domain: the deny-only check raises AttributeError
            # while matching the domain.
            def __post_init__(self) -> None:
                pass

            def validate(self):
                return self

        hostile = HostileGrant(domain=123, capabilities=())
        root = DomainRoot(name="bombadil", grants=(hostile,))
        policy = CapabilityPolicy(
            {"gandalf": (_grant("read"),)}, domain_root=root
        )
        decision = policy.evaluate("gandalf", "read", resource="docs/x")
        self.assertFalse(decision.allowed)
        self.assertIn("failed closed", decision.reason)


class KeyboardInterruptPropagationTests(unittest.TestCase):
    """The grants-consumer must not swallow a ``KeyboardInterrupt``
    (S4 follow-up, ``odd/tasks/istari-followup-wave.md``).

    ``KeyboardInterrupt`` is a ``BaseException``, not an ``Exception``, so
    the deny-only fail-closed handler in ``_apply_standing_grant_check``
    (``except Exception``) must never catch it: it propagates out of
    ``evaluate`` like any other non-Exception base exception, instead of
    being converted into a fail-closed ``Decision``.
    """

    def test_keyboard_interrupt_from_grant_check_propagates(self):
        class InterruptingRoot(DomainRoot):
            # Skip construction-time validation; the interruption happens
            # inside the deny-only grant check the consumer calls.
            def __post_init__(self) -> None:
                pass

            def validate(self):
                raise KeyboardInterrupt

        policy = CapabilityPolicy(
            {"gandalf": (_grant("read"),)}, domain_root=InterruptingRoot()
        )
        with self.assertRaises(KeyboardInterrupt):
            policy.evaluate("gandalf", "read", resource="docs/x")

    def test_keyboard_interrupt_from_approval_validator_propagates(self):
        def interrupting_validator(token: str, wizard: str, tool: str) -> bool:
            raise KeyboardInterrupt

        policy = CapabilityPolicy(
            {"gandalf": (_grant("publish", risk="HIGH"),)},
            approval_validator=interrupting_validator,
        )
        with self.assertRaises(KeyboardInterrupt):
            policy.evaluate("gandalf", "publish", approval_token="tok")

    def test_regular_exceptions_still_fail_closed(self):
        # PRESERVE: the fail-closed handler still converts ordinary
        # exceptions into a denial; only non-Exception base exceptions
        # propagate.
        class RaisingRoot(DomainRoot):
            def __post_init__(self) -> None:
                pass

            def validate(self):
                raise RuntimeError("hostile root")

        policy = CapabilityPolicy(
            {"gandalf": (_grant("read"),)}, domain_root=RaisingRoot()
        )
        decision = policy.evaluate("gandalf", "read", resource="docs/x")
        self.assertFalse(decision.allowed)
        self.assertIn("failed closed", decision.reason)


class PolicyLoadedDomainRootTests(unittest.TestCase):
    """W2/T2.1: a ``DomainRoot`` loaded from the JSON capability policy
    composes deny-only in ``evaluate()``: it never relaxes a denial, never
    widens, denies non-string/blank resources, fails closed on exceptions
    from the grant check, and never swallows a ``KeyboardInterrupt``.

    The policy file lives in a fresh system temp directory outside the
    repository working tree, removed in teardown.
    """

    POLICY_WITH_ROOT = {
        "version": 1,
        "wizards": {
            "gandalf": [
                {
                    "name": "read",
                    "risk": "low",
                    "read_only": True,
                    "resource_pattern": "*",
                    "needs_approval": False,
                },
                {
                    "name": "write",
                    "risk": "medium",
                    "read_only": False,
                    "resource_pattern": "*",
                    "needs_approval": False,
                },
                {
                    "name": "publish",
                    "risk": "high",
                    "read_only": False,
                    "resource_pattern": "*",
                    "needs_approval": False,
                },
            ]
        },
        "domain_root": {
            "name": "bombadil",
            "grants": [{"domain": "docs", "capabilities": ["read"]}],
        },
    }

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-bombadil-policy-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        path = self.tmp / "policy.json"
        path.write_text(json.dumps(self.POLICY_WITH_ROOT), encoding="utf-8")
        self.policy = load_policy(path)

    def test_in_domain_request_is_allowed_unchanged(self):
        decision = self.policy.evaluate("gandalf", "read", resource="docs/a.md")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.reason, "granted")
        self.assertFalse(decision.needs_approval)

    def test_widening_capability_denies_at_policy_layer(self):
        # "write" is granted by the policy but not declared in the
        # standing grant: the deny-only check denies at the policy layer.
        decision = self.policy.evaluate("gandalf", "write", resource="docs/x")
        self.assertFalse(decision.allowed)
        self.assertIn("widens", decision.reason)
        self.assertIn("human authorization", decision.reason)

    def test_unknown_domain_denies(self):
        decision = self.policy.evaluate("gandalf", "read", resource="secrets/x")
        self.assertFalse(decision.allowed)
        self.assertIn("widens", decision.reason)

    def test_never_relaxes_a_denied_decision(self):
        # "publish" is HIGH risk with no bound validator: denied by the
        # policy layer; the standing-grant check must not relax it.
        decision = self.policy.evaluate("gandalf", "publish")
        self.assertFalse(decision.allowed)
        self.assertTrue(decision.needs_approval)
        # And the check never turns any denial into an allow.
        for wizard, tool, resource in (
            ("gandalf", "publish", None),
            ("gandalf", "write", "docs/x"),
            ("gandalf", "read", "secrets/x"),
            ("attacker", "read", "docs/a.md"),
        ):
            with self.subTest(wizard=wizard, tool=tool, resource=resource):
                self.assertFalse(
                    self.policy.evaluate(wizard, tool, resource=resource).allowed
                )

    def test_non_string_resource_denied(self):
        decision = self.policy.evaluate("gandalf", "read", resource=123)
        self.assertFalse(decision.allowed)

    def test_blank_resource_fails_closed(self):
        for resource in ("", "   "):
            with self.subTest(resource=resource):
                decision = self.policy.evaluate(
                    "gandalf", "read", resource=resource
                )
                self.assertFalse(decision.allowed)
                self.assertIn("fail closed", decision.reason)

    def test_missing_resource_fails_closed(self):
        decision = self.policy.evaluate("gandalf", "read")
        self.assertFalse(decision.allowed)
        self.assertIn("fail closed", decision.reason)

    def test_grant_check_exception_fails_closed(self):
        # Any exception from the deny-only grant check becomes a denial;
        # it never escapes as a crash and never relaxes an allow.
        with mock.patch(
            "istari.palantir.capabilities.evaluate_grant_request",
            side_effect=RuntimeError("hostile root"),
        ):
            decision = self.policy.evaluate(
                "gandalf", "read", resource="docs/a.md"
            )
        self.assertFalse(decision.allowed)
        self.assertIn("failed closed", decision.reason)

    def test_keyboard_interrupt_from_grant_check_propagates(self):
        # PRESERVE: the fail-closed handler catches Exception only; a
        # KeyboardInterrupt must propagate out of evaluate().
        with mock.patch(
            "istari.palantir.capabilities.evaluate_grant_request",
            side_effect=KeyboardInterrupt,
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.policy.evaluate("gandalf", "read", resource="docs/a.md")

    def test_policy_loaded_root_is_never_widened_by_evaluation(self):
        root = self.policy.domain_root
        grants_before = root.grants
        for tool, resource in (
            ("read", "docs/a.md"),
            ("write", "docs/x"),
            ("read", "secrets/x"),
            ("read", None),
        ):
            self.policy.evaluate("gandalf", tool, resource=resource)
        self.assertIs(root.grants, grants_before)
        self.assertEqual(
            grants_before,
            (StandingGrant(domain="docs", capabilities=("read",)),),
        )


class TrailingNewlineTests(unittest.TestCase):
    """Files touched by the grants-consumer work end with a trailing
    newline (S4 advisory)."""

    def test_touched_files_end_with_trailing_newline(self):
        for rel in (
            "istari/palantir/capabilities.py",
            "tests/test_istari_bombadil_grants.py",
        ):
            with self.subTest(path=rel):
                text = (ROOT / rel).read_text(encoding="utf-8")
                self.assertTrue(
                    text.endswith("\n"),
                    f"{rel} lacks a trailing newline",
                )


class VerifierProbesTests(unittest.TestCase):
    """Regression pins for the fail-closed behaviors the independent verifier
    probed manually (post-implementation pins; they pass against the current
    implementation and keep the pinned behavior covered by the suite).
    """

    def test_empty_and_whitespace_resource_fail_closed(self):
        policy = _policy_with_root()
        for r in ("", "   "):
            d = policy.evaluate("gandalf", "read", resource=r)
            self.assertFalse(d.allowed)
            self.assertIn("fail closed", d.reason)

    def test_hostile_root_shapes_fail_closed(self):
        class Duck:
            grants = ()
            validate = lambda self: self

        for bad in ("not-a-root", 42, Duck(), {"grants": ()}):
            p = CapabilityPolicy(
                {"gandalf": (_grant("read"),)}, domain_root=bad
            )
            d = p.evaluate("gandalf", "read", resource="docs/x")
            self.assertFalse(d.allowed)
            self.assertIn("failed closed", d.reason)

    def test_empty_root_denies_everything(self):
        p = CapabilityPolicy(
            {"gandalf": (_grant("read"),)}, domain_root=DomainRoot(name="b")
        )
        d = p.evaluate("gandalf", "read", resource="docs/x")
        self.assertFalse(d.allowed)
        self.assertIn("widens", d.reason)


if __name__ == "__main__":
    unittest.main()
