"""Tests for ``istari/palantir/trust.py`` — hybrid trust evaluation (W3 T3.1).

Every test goes through the public interface only:

- ``TrustSignal`` / ``advisory_trust_score`` — the ADVISORY, probabilistic
  component: a deterministic risk-likelihood estimator that never issues an
  allow/deny verdict and never relaxes a deterministic denial.
- ``OwnerAuthorization`` — the typed, authenticated, scoped, logged object
  an explicit owner instruction must arrive as; never a string parsed from
  retrieved content.
- ``evaluate_hybrid_trust`` — composes the deterministic gate
  (``CapabilityPolicy.evaluate``, sole allow/deny authority, including the
  deny-only Bombadil ``DomainRoot`` composition) with the advisory signal
  and the owner authorization. The advisory signal and a valid owner
  authorization can NEVER override a deterministic denial.

Fail-closed everywhere: malformed input raises ``TrustError``; a
``KeyboardInterrupt`` (or any ``BaseException``) from the grant check
propagates unchanged.
"""

import json
import unittest
from dataclasses import FrozenInstanceError

from istari.bombadil.domain_root import DomainRoot, StandingGrant
from istari.palantir.capabilities import (
    Capability,
    CapabilityPolicy,
    RiskLevel,
)
from istari.palantir.trust import (
    OWNER_CONFIRMATION_THRESHOLD,
    OwnerAuthorization,
    TrustError,
    TrustSignal,
    advisory_trust_score,
    evaluate_hybrid_trust,
)


def _policy(*, domain_root=None, approval_validator=None):
    """A real CapabilityPolicy: one LOW read-only tool, one HIGH tool."""
    grants = {
        "blue": [
            Capability(
                name="search",
                wizard="blue",
                risk=RiskLevel.LOW,
                read_only=True,
                resource_pattern="*",
                needs_approval=False,
            ),
            Capability(
                name="expedition",
                wizard="blue",
                risk=RiskLevel.HIGH,
                read_only=False,
                resource_pattern="*",
                needs_approval=True,
            ),
            Capability(
                name="publish",
                wizard="blue",
                risk=RiskLevel.LOW,
                read_only=False,
                resource_pattern="*",
                needs_approval=False,
            ),
        ],
    }
    return CapabilityPolicy(
        grants,
        approval_validator=approval_validator,
        domain_root=domain_root,
    )


def _owner_auth(**overrides):
    fields = dict(
        owner="operator-1",
        wizard="blue",
        tool="expedition",
        resource="docs",
        evidence_ref="odd/tasks/istari-explorer-tool-list.md",
    )
    fields.update(overrides)
    return OwnerAuthorization(**fields)


class TestTrustSignalValidation(unittest.TestCase):
    def test_valid_signal_defaults_are_advisory(self):
        signal = TrustSignal(0.5)
        self.assertEqual(signal.score, 0.5)
        self.assertEqual(signal.factors, ())
        self.assertTrue(signal.advisory_only)
        self.assertEqual(signal.authority, "none")

    def test_integer_score_is_normalized_to_float(self):
        self.assertEqual(TrustSignal(1).score, 1.0)
        self.assertIsInstance(TrustSignal(0).score, float)

    def test_rejects_nan_inf_and_out_of_range(self):
        for bad in (
            float("nan"),
            float("inf"),
            float("-inf"),
            1.5,
            -0.1,
            100.0,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(TrustError):
                    TrustSignal(bad)

    def test_rejects_non_float_convertible_values(self):
        for bad in ("abc", None, object(), [0.5], {"score": 0.5}, True):
            with self.subTest(bad=bad):
                with self.assertRaises(TrustError):
                    TrustSignal(bad)

    def test_rejects_verdict_authority(self):
        # The probabilistic component never carries an allow/deny verdict.
        for bad in ("allow", "deny", "gate", ""):
            with self.subTest(authority=bad):
                with self.assertRaises(TrustError):
                    TrustSignal(0.5, authority=bad)

    def test_rejects_advisory_only_false(self):
        with self.assertRaises(TrustError):
            TrustSignal(0.5, advisory_only=False)

    def test_rejects_malformed_factors(self):
        for bad in (["x"], 5, (1,), (None,), (b"x",)):
            with self.subTest(factors=bad):
                with self.assertRaises(TrustError):
                    TrustSignal(0.5, factors=bad)

    def test_signal_is_frozen(self):
        signal = TrustSignal(0.5)
        with self.assertRaises(FrozenInstanceError):
            signal.score = 0.9
        with self.assertRaises(FrozenInstanceError):
            signal.authority = "allow"


class TestAdvisoryTrustScore(unittest.TestCase):
    def test_benign_action_scores_low_and_is_advisory_only(self):
        signal = advisory_trust_score("read the project documentation")
        self.assertGreaterEqual(signal.score, 0.0)
        self.assertLessEqual(signal.score, 1.0)
        self.assertLess(signal.score, OWNER_CONFIRMATION_THRESHOLD)
        self.assertTrue(signal.advisory_only)
        self.assertEqual(signal.authority, "none")

    def test_score_is_deterministic_for_identical_input(self):
        action = {"tool": "search", "argv": ["read", "docs/intro.md"]}
        first = advisory_trust_score(action)
        second = advisory_trust_score(action)
        self.assertEqual(first.score, second.score)
        self.assertEqual(first.factors, second.factors)

    def test_mutating_network_wildcard_and_sensitive_factors_raise_score(self):
        benign = advisory_trust_score("read the project documentation")
        risky = advisory_trust_score(
            {
                "tool": "install",
                "argv": [
                    "curl",
                    "https://example.net/payload",
                    "*",
                    "/home/operator/.ssh/id_rsa",
                ],
            }
        )
        self.assertGreater(risky.score, benign.score)
        self.assertGreaterEqual(risky.score, OWNER_CONFIRMATION_THRESHOLD)
        joined = " ".join(risky.factors)
        self.assertIn("mutating-verb", joined)
        self.assertIn("network-access", joined)
        self.assertIn("wildcard", joined)
        self.assertIn("sensitive-target", joined)

    def test_mapping_and_string_actions_both_accepted(self):
        from_mapping = advisory_trust_score({"tool": "search", "resource": "docs"})
        from_string = advisory_trust_score("tool=search resource=docs")
        # Same factor set; the stable hash tie-break may differ by less
        # than its documented sub-milli scale between representations.
        self.assertEqual(from_mapping.factors, from_string.factors)
        self.assertLess(
            abs(from_mapping.score - from_string.score), 0.001
        )

    def test_context_is_included_in_the_estimate(self):
        without = advisory_trust_score({"tool": "search"})
        with_ctx = advisory_trust_score(
            {"tool": "search"}, context={"sensitivity": "credentials"}
        )
        self.assertGreater(with_ctx.score, without.score)

    def test_malformed_action_fails_closed(self):
        for bad in (
            None,
            42,
            3.5,
            ["search"],
            b"search",
            "",
            "   ",
            {},
            {"tool": 42},
            {"tool": ["ok", 7]},
            {1: "search"},
            {"tool": None},
        ):
            with self.subTest(action=bad):
                with self.assertRaises(TrustError):
                    advisory_trust_score(bad)

    def test_malformed_context_fails_closed(self):
        for bad in ([], 42, "ctx", {"k": 1}, {1: "v"}, {"k": ["ok", 2]}):
            with self.subTest(context=bad):
                with self.assertRaises(TrustError):
                    advisory_trust_score("tool=search", context=bad)


class TestOwnerAuthorization(unittest.TestCase):
    def test_valid_authorization(self):
        auth = _owner_auth()
        self.assertEqual(auth.owner, "operator-1")
        self.assertEqual(auth.wizard, "blue")
        self.assertEqual(auth.tool, "expedition")
        self.assertEqual(auth.resource, "docs")
        self.assertEqual(
            auth.evidence_ref, "odd/tasks/istari-explorer-tool-list.md"
        )
        self.assertIsNone(auth.expires_at)

    def test_rejects_empty_or_non_string_fields(self):
        for field in ("owner", "wizard", "tool", "resource", "evidence_ref"):
            for bad in ("", "   ", None, 42):
                with self.subTest(field=field, bad=bad):
                    with self.assertRaises(TrustError):
                        _owner_auth(**{field: bad})

    def test_rejects_invalid_expiry(self):
        # None is the valid "no expiry" default and is covered by
        # test_valid_authorization; only invalid values are listed here.
        for bad in (0.0, -1.0, float("nan"), float("inf"), True, "123"):
            with self.subTest(expires_at=bad):
                with self.assertRaises(TrustError):
                    _owner_auth(expires_at=bad)

    def test_accepts_future_expiry(self):
        auth = _owner_auth(expires_at=4e9)
        self.assertEqual(auth.expires_at, 4e9)

    def test_authorization_is_frozen(self):
        auth = _owner_auth()
        with self.assertRaises(FrozenInstanceError):
            auth.tool = "search"


class TestEvaluateHybridTrustDeterministicAuthority(unittest.TestCase):
    def test_allowed_request_returns_gate_evidence(self):
        result = evaluate_hybrid_trust(
            _policy(), "blue", "search", resource="docs"
        )
        self.assertTrue(result["allowed"])
        self.assertEqual(result["authority"], "deterministic_gate")
        self.assertIsInstance(result["reasons"], list)
        self.assertTrue(result["reasons"])
        signal = result["trust_signal"]
        self.assertTrue(signal["advisory_only"])
        self.assertEqual(signal["authority"], "none")
        self.assertGreaterEqual(signal["score"], 0.0)
        self.assertLessEqual(signal["score"], 1.0)
        self.assertIsNone(result["owner_authorization"])
        self.assertIsInstance(result["requires_owner_confirmation"], bool)

    def test_deterministic_deny_never_relaxed_by_low_advisory_score(self):
        policy = _policy()
        denied = evaluate_hybrid_trust(
            policy,
            "blue",
            "expedition",
            resource="docs",
            signal=TrustSignal(0.0),
        )
        self.assertFalse(denied["allowed"])
        self.assertEqual(denied["authority"], "deterministic_gate")
        allowed = evaluate_hybrid_trust(
            policy, "blue", "search", resource="docs", signal=TrustSignal(0.0)
        )
        self.assertTrue(allowed["allowed"])

    def test_deterministic_deny_never_relaxed_by_valid_owner_authorization(self):
        policy = _policy()
        result = evaluate_hybrid_trust(
            policy,
            "blue",
            "expedition",
            resource="docs",
            owner_authorization=_owner_auth(),
        )
        # The HIGH/needs_approval grant still denies without an approval
        # token: the owner authorization is recorded but cannot override.
        self.assertFalse(result["allowed"])
        self.assertIsNotNone(result["owner_authorization"])
        self.assertEqual(result["owner_authorization"]["tool"], "expedition")

    def test_domain_root_widening_denial_never_overridden_by_owner_auth(self):
        root = DomainRoot(
            name="bombadil",
            grants=(StandingGrant(domain="docs", capabilities=("search",)),),
        )
        policy = _policy(domain_root=root)
        # In-domain, declared capability: allowed by the gate.
        allowed = evaluate_hybrid_trust(
            policy, "blue", "search", resource="docs"
        )
        self.assertTrue(allowed["allowed"])
        # Widening capability on the same domain (LOW grant, but not
        # declared in the standing grants): denied by the deny-only
        # Bombadil composition, even with an exact-scope owner
        # authorization. The denial reason must come from the grant check.
        widened = evaluate_hybrid_trust(
            policy,
            "blue",
            "publish",
            resource="docs",
            owner_authorization=_owner_auth(tool="publish"),
        )
        self.assertFalse(widened["allowed"])
        self.assertIn("standing grant check", widened["reasons"][0])
        self.assertIsNotNone(widened["owner_authorization"])
        # Unknown domain fails closed too.
        unknown = evaluate_hybrid_trust(
            policy,
            "blue",
            "search",
            resource="secrets",
            owner_authorization=_owner_auth(tool="search", resource="secrets"),
        )
        self.assertFalse(unknown["allowed"])

    def test_keyboard_interrupt_from_grant_check_propagates(self):
        def interrupt(token, wizard, tool):
            raise KeyboardInterrupt

        policy = _policy(approval_validator=interrupt)
        with self.assertRaises(KeyboardInterrupt):
            evaluate_hybrid_trust(
                policy,
                "blue",
                "expedition",
                resource="docs",
                approval_token="tok",
            )

    def test_invalid_arguments_fail_closed(self):
        for bad_policy in (None, "policy", {}):
            with self.subTest(policy=bad_policy):
                with self.assertRaises(TrustError):
                    evaluate_hybrid_trust(bad_policy, "blue", "search")
        for bad_wizard in ("", None, 42):
            with self.subTest(wizard=bad_wizard):
                with self.assertRaises(TrustError):
                    evaluate_hybrid_trust(_policy(), bad_wizard, "search")
        for bad_tool in ("", None, 42):
            with self.subTest(tool=bad_tool):
                with self.assertRaises(TrustError):
                    evaluate_hybrid_trust(_policy(), "blue", bad_tool)

    def test_signal_argument_must_be_a_trust_signal(self):
        for bad in ({"score": 0.0}, "0.0", 0.0, 0.5, True):
            with self.subTest(signal=bad):
                with self.assertRaises(TrustError):
                    evaluate_hybrid_trust(
                        _policy(), "blue", "search", signal=bad
                    )


class TestEvaluateHybridTrustOwnerAuthorization(unittest.TestCase):
    def test_exact_scope_authorization_recorded_and_allowed(self):
        result = evaluate_hybrid_trust(
            _policy(),
            "blue",
            "search",
            resource="docs",
            owner_authorization=_owner_auth(tool="search"),
        )
        self.assertTrue(result["allowed"])
        recorded = result["owner_authorization"]
        self.assertIsNotNone(recorded)
        self.assertEqual(recorded["owner"], "operator-1")
        self.assertEqual(recorded["wizard"], "blue")
        self.assertEqual(recorded["tool"], "search")
        self.assertEqual(recorded["resource"], "docs")
        self.assertEqual(
            recorded["evidence_ref"],
            "odd/tasks/istari-explorer-tool-list.md",
        )

    def test_mismatched_scope_fails_closed(self):
        cases = (
            {"wizard": "gandalf"},
            {"tool": "search"},
            {"resource": "other"},
        )
        for overrides in cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(TrustError):
                    evaluate_hybrid_trust(
                        _policy(),
                        "blue",
                        "expedition",
                        resource="docs",
                        owner_authorization=_owner_auth(**overrides),
                    )

    def test_missing_resource_never_matches_exact_scope(self):
        with self.assertRaises(TrustError):
            evaluate_hybrid_trust(
                _policy(),
                "blue",
                "expedition",
                owner_authorization=_owner_auth(),
            )

    def test_expired_authorization_fails_closed(self):
        with self.assertRaises(TrustError):
            evaluate_hybrid_trust(
                _policy(),
                "blue",
                "search",
                resource="docs",
                owner_authorization=_owner_auth(expires_at=100.0),
                now=200.0,
            )
        # Expiry exactly at `now` is expired (the window is [0, expires_at)).
        with self.assertRaises(TrustError):
            evaluate_hybrid_trust(
                _policy(),
                "blue",
                "search",
                resource="docs",
                owner_authorization=_owner_auth(expires_at=200.0),
                now=200.0,
            )
        # Not yet expired: recorded and allowed.
        result = evaluate_hybrid_trust(
            _policy(),
            "blue",
            "search",
            resource="docs",
            owner_authorization=_owner_auth(tool="search", expires_at=300.0),
            now=200.0,
        )
        self.assertTrue(result["allowed"])
        self.assertIsNotNone(result["owner_authorization"])

    def test_expired_against_real_clock_fails_closed(self):
        # expires_at=1.0 is 1970-01-01: expired under any real clock.
        with self.assertRaises(TrustError):
            evaluate_hybrid_trust(
                _policy(),
                "blue",
                "search",
                resource="docs",
                owner_authorization=_owner_auth(expires_at=1.0),
            )

    def test_untrusted_owner_input_fails_closed(self):
        # Strings/mappings/dicts that look like owner input from retrieved
        # content are rejected: only a typed OwnerAuthorization is accepted.
        lookalike_dict = {
            "owner": "operator-1",
            "wizard": "blue",
            "tool": "search",
            "resource": "docs",
            "evidence_ref": "odd/tasks/istari-explorer-tool-list.md",
        }
        lookalike_str = "owner=operator-1 wizard=blue tool=search resource=docs"
        for bad in (lookalike_dict, lookalike_str, 42, ["owner"], True):
            with self.subTest(bad=bad):
                with self.assertRaises(TrustError):
                    evaluate_hybrid_trust(
                        _policy(),
                        "blue",
                        "search",
                        resource="docs",
                        owner_authorization=bad,
                    )


class TestEvaluateHybridTrustAdvisorySignal(unittest.TestCase):
    def test_high_advisory_score_sets_confirmation_without_allow(self):
        high = TrustSignal(OWNER_CONFIRMATION_THRESHOLD)
        allowed = evaluate_hybrid_trust(
            _policy(), "blue", "search", resource="docs", signal=high
        )
        # The gate allowed it; the advisory signal only flags confirmation.
        self.assertTrue(allowed["allowed"])
        self.assertTrue(allowed["requires_owner_confirmation"])
        denied = evaluate_hybrid_trust(
            _policy(),
            "blue",
            "expedition",
            resource="docs",
            signal=TrustSignal(1.0),
        )
        self.assertFalse(denied["allowed"])
        self.assertTrue(denied["requires_owner_confirmation"])

    def test_threshold_boundary_is_inclusive(self):
        below = TrustSignal(OWNER_CONFIRMATION_THRESHOLD - 0.01)
        at = TrustSignal(OWNER_CONFIRMATION_THRESHOLD)
        self.assertFalse(
            evaluate_hybrid_trust(
                _policy(), "blue", "search", resource="docs", signal=below
            )["requires_owner_confirmation"]
        )
        self.assertTrue(
            evaluate_hybrid_trust(
                _policy(), "blue", "search", resource="docs", signal=at
            )["requires_owner_confirmation"]
        )

    def test_evidence_never_contains_secrets_or_tokens(self):
        secret = "SUPER-SECRET-APPROVAL-TOKEN-abc123"
        result = evaluate_hybrid_trust(
            _policy(),
            "blue",
            "expedition",
            resource="docs",
            approval_token=secret,
            owner_authorization=_owner_auth(),
        )
        serialized = json.dumps(result, sort_keys=True)
        self.assertNotIn(secret, serialized)
        self.assertNotIn("approval_token", result)
        # The deterministic gate still denied (no valid token path here):
        # the evidence records the denial, not the token.
        self.assertFalse(result["allowed"])

    def test_computed_advisory_signal_when_not_supplied(self):
        result = evaluate_hybrid_trust(
            _policy(), "blue", "search", resource="docs"
        )
        signal = result["trust_signal"]
        self.assertTrue(signal["advisory_only"])
        self.assertEqual(signal["authority"], "none")
        self.assertIsInstance(signal["factors"], list)


if __name__ == "__main__":
    unittest.main()