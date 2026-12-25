"""Behavior tests for the shared capability-grant policy (T1 of the
istari-capability-manifests iteration).

Grounded in the OWASP AI Agent Security guidance recorded in the iteration
log: minimum tools, per-tool permission scoping, explicit authorization for
sensitive operations, fail-closed on unknown tools, and project/workspace
config that may narrow but never widen permissions.

These tests exercise only the public interface of ``istari.palantir.capabilities``
(``load_policy``, ``narrow``, ``CapabilityPolicy.evaluate``) and never write
inside the repository working tree: every policy file lives in a fresh system
temp directory removed in teardown.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from istari.bombadil.domain_root import DomainRoot, StandingGrant
from istari.palantir import capabilities
from istari.palantir.capabilities import (
    Capability,
    CapabilityPolicy,
    CapabilityPolicyError,
    Decision,
    RiskLevel,
    load_policy,
    narrow,
)

VALID_POLICY = {
    "version": 1,
    "wizards": {
        "gandalf": [
            {
                "name": "web_search",
                "risk": "low",
                "read_only": True,
                "resource_pattern": "https://example.com/*",
                "needs_approval": False,
            },
            {
                "name": "download_repo",
                "risk": "medium",
                "read_only": False,
                "resource_pattern": "https://github.com/*",
                "needs_approval": False,
            },
            {
                "name": "run_scanner",
                "risk": "high",
                "read_only": False,
                "resource_pattern": "sandbox://*",
                "needs_approval": True,
            },
            {
                "name": "delete_evidence",
                "risk": "critical",
                "read_only": False,
                "resource_pattern": "evidence://*",
                "needs_approval": True,
            },
        ],
        "blue": [
            {
                "name": "read_docs",
                "risk": "low",
                "read_only": True,
                "resource_pattern": "docs://*",
                "needs_approval": False,
            },
        ],
    },
}


class _PolicyFileTestCase(unittest.TestCase):
    """Base class providing a temp directory outside the repository."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-capabilities-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write_policy(self, data: object, name: str = "policy.json") -> Path:
        path = self.tmp / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def load(self, data: object, name: str = "policy.json") -> CapabilityPolicy:
        return load_policy(self.write_policy(data, name))

    @staticmethod
    def approval_validator(token: str, wizard: str, tool: str) -> bool:
        """Operator validator binding tokens to the exact action."""
        return token == f"exact:{wizard}/{tool}"

    def load_validated(
        self, data: object, name: str = "policy.json"
    ) -> CapabilityPolicy:
        return load_policy(
            self.write_policy(data, name),
            approval_validator=self.approval_validator,
        )


class TestRiskLevel(unittest.TestCase):
    def test_risk_levels_exist_and_are_ordered(self):
        self.assertEqual(
            [level.name for level in RiskLevel],
            ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        )
        self.assertLess(RiskLevel.LOW, RiskLevel.MEDIUM)
        self.assertLess(RiskLevel.MEDIUM, RiskLevel.HIGH)
        self.assertLess(RiskLevel.HIGH, RiskLevel.CRITICAL)


class TestLoadPolicy(_PolicyFileTestCase):
    def test_load_policy_accepts_valid_policy_file(self):
        policy = self.load(VALID_POLICY)
        grants = policy.grants("gandalf")
        self.assertEqual(
            [grant.name for grant in grants],
            ["web_search", "download_repo", "run_scanner", "delete_evidence"],
        )
        web = grants[0]
        self.assertIsInstance(web, Capability)
        self.assertIs(web.risk, RiskLevel.LOW)
        self.assertTrue(web.read_only)
        self.assertEqual(web.resource_pattern, "https://example.com/*")
        self.assertFalse(web.needs_approval)
        self.assertEqual(web.wizard, "gandalf")

    def test_load_policy_rejects_invalid_schema(self):
        cases: dict[str, object] = {
            "unknown_top_level_key": {**VALID_POLICY, "extra": True},
            "missing_wizards_key": {"version": 1},
            "wrong_version_type": {**VALID_POLICY, "version": "1"},
            "unsupported_version": {**VALID_POLICY, "version": 2},
            "wizards_not_mapping": {**VALID_POLICY, "wizards": []},
            "wizard_entry_not_list": {
                "version": 1,
                "wizards": {"gandalf": {"name": "web_search"}},
            },
            "grant_missing_key": {
                "version": 1,
                "wizards": {
                    "gandalf": [
                        {
                            "name": "web_search",
                            "risk": "low",
                            "read_only": True,
                            "resource_pattern": "https://example.com/*",
                        },
                    ],
                },
            },
            "grant_unknown_key": {
                "version": 1,
                "wizards": {
                    "gandalf": [
                        {
                            "name": "web_search",
                            "risk": "low",
                            "read_only": True,
                            "resource_pattern": "https://example.com/*",
                            "needs_approval": False,
                            "sudo": True,
                        },
                    ],
                },
            },
            "risk_not_a_known_level": {
                "version": 1,
                "wizards": {
                    "gandalf": [
                        {
                            "name": "web_search",
                            "risk": "extreme",
                            "read_only": True,
                            "resource_pattern": "https://example.com/*",
                            "needs_approval": False,
                        },
                    ],
                },
            },
            "read_only_not_bool": {
                "version": 1,
                "wizards": {
                    "gandalf": [
                        {
                            "name": "web_search",
                            "risk": "low",
                            "read_only": "yes",
                            "resource_pattern": "https://example.com/*",
                            "needs_approval": False,
                        },
                    ],
                },
            },
            "duplicate_grant": {
                "version": 1,
                "wizards": {
                    "gandalf": [
                        {
                            "name": "web_search",
                            "risk": "low",
                            "read_only": True,
                            "resource_pattern": "https://example.com/*",
                            "needs_approval": False,
                        },
                        {
                            "name": "web_search",
                            "risk": "low",
                            "read_only": True,
                            "resource_pattern": "https://example.com/*",
                            "needs_approval": False,
                        },
                    ],
                },
            },
            "empty_tool_name": {
                "version": 1,
                "wizards": {
                    "gandalf": [
                        {
                            "name": "",
                            "risk": "low",
                            "read_only": True,
                            "resource_pattern": "https://example.com/*",
                            "needs_approval": False,
                        },
                    ],
                },
            },
        }
        for label, data in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(CapabilityPolicyError):
                    self.load(data)

    def test_load_policy_rejects_malformed_json(self):
        path = self.tmp / "broken.json"
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(CapabilityPolicyError):
            load_policy(path)

    def test_load_policy_rejects_missing_file(self):
        with self.assertRaises(CapabilityPolicyError):
            load_policy(self.tmp / "absent.json")

    def test_load_policy_rejects_policy_inside_repository_working_tree(self):
        # The real repository root is discovered from the module location;
        # a policy path inside it must be rejected even when the file does
        # not exist, because the agent can write there.
        root = capabilities._repository_root()
        self.assertIsNotNone(root)
        self.assertTrue((Path(root) / ".git").exists())
        inside = Path(root) / "operator-policy.json"
        with self.assertRaises(CapabilityPolicyError):
            load_policy(inside)

    def test_load_policy_allows_in_repo_policy_when_explicitly_flagged(self):
        # With the operator flag, the working-tree restriction is lifted and
        # the normal file/schema rules apply. Point the root at the temp dir
        # so the "inside" file is a real, valid policy outside the repo.
        original_root = capabilities._repository_root
        capabilities._repository_root = lambda: self.tmp
        try:
            policy = load_policy(
                self.write_policy(VALID_POLICY), allow_in_repo=True
            )
            self.assertIn("gandalf", policy.wizards)
            # Without the flag the same location is still rejected.
            with self.assertRaises(CapabilityPolicyError):
                load_policy(self.tmp / "policy.json")
        finally:
            capabilities._repository_root = original_root


    def test_load_policy_rejects_non_path_argument(self):
        for bad in (123, None, object(), True):
            with self.subTest(argument=repr(bad)):
                with self.assertRaises(CapabilityPolicyError):
                    load_policy(bad)

    def test_load_policy_fails_closed_when_repository_root_undiscoverable(self):
        # When the working-tree root cannot be discovered, the in-repo
        # guarantee cannot be checked: loading must fail closed unless the
        # operator explicitly overrides with allow_in_repo=True.
        original_root = capabilities._repository_root
        capabilities._repository_root = lambda: None
        try:
            with self.assertRaises(CapabilityPolicyError):
                load_policy(self.write_policy(VALID_POLICY))
            policy = load_policy(
                self.write_policy(VALID_POLICY), allow_in_repo=True
            )
            self.assertIn("gandalf", policy.wizards)
        finally:
            capabilities._repository_root = original_root

    def test_load_policy_binds_validator_declared_by_schema(self):
        data = {**VALID_POLICY, "approval_validator": True}
        policy = load_policy(
            self.write_policy(data),
            approval_validator=self.approval_validator,
        )
        decision = policy.evaluate(
            "gandalf", "run_scanner", approval_token="exact:gandalf/run_scanner"
        )
        self.assertTrue(decision.allowed)

    def test_load_policy_rejects_schema_requiring_validator_when_unbound(self):
        data = {**VALID_POLICY, "approval_validator": True}
        with self.assertRaises(CapabilityPolicyError):
            self.load(data)

    def test_load_policy_rejects_non_boolean_validator_flag(self):
        data = {**VALID_POLICY, "approval_validator": "yes"}
        with self.assertRaises(CapabilityPolicyError):
            load_policy(
                self.write_policy(data),
                approval_validator=self.approval_validator,
            )

    def test_load_policy_rejects_empty_resource_pattern(self):
        data = json.loads(json.dumps(VALID_POLICY))
        data["wizards"]["blue"][0]["resource_pattern"] = ""
        with self.assertRaises(CapabilityPolicyError):
            self.load(data)


class TestEvaluateFailsClosed(_PolicyFileTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.policy = self.load(VALID_POLICY)
        self.validated = self.load_validated(VALID_POLICY)

    def test_evaluate_unknown_wizard_fails_closed(self):
        decision = self.policy.evaluate("radagast", "web_search")
        self.assertIsInstance(decision, Decision)
        self.assertFalse(decision.allowed)
        self.assertIn("unknown wizard", decision.reason)
        self.assertFalse(decision.needs_approval)

    def test_evaluate_unknown_tool_fails_closed(self):
        decision = self.policy.evaluate("gandalf", "rm_rf_everything")
        self.assertFalse(decision.allowed)
        self.assertIn("unknown tool", decision.reason)

    def test_evaluate_tool_granted_to_other_wizard_fails_closed(self):
        # read_docs exists only for blue; gandalf must not inherit it.
        decision = self.policy.evaluate("gandalf", "read_docs")
        self.assertFalse(decision.allowed)
        self.assertIn("unknown tool", decision.reason)

    def test_evaluate_read_only_low_risk_grant_allowed_without_token(self):
        decision = self.policy.evaluate("gandalf", "web_search")
        self.assertTrue(decision.allowed)
        self.assertFalse(decision.needs_approval)

    def test_evaluate_medium_risk_grant_allowed_without_token(self):
        decision = self.policy.evaluate("gandalf", "download_repo")
        self.assertTrue(decision.allowed)
        self.assertFalse(decision.needs_approval)

    def test_evaluate_high_risk_requires_approval_token(self):
        denied = self.policy.evaluate("gandalf", "run_scanner")
        self.assertFalse(denied.allowed)
        self.assertTrue(denied.needs_approval)
        self.assertIn("approval required", denied.reason)
        granted = self.validated.evaluate(
            "gandalf", "run_scanner", approval_token="exact:gandalf/run_scanner"
        )
        self.assertTrue(granted.allowed)
        self.assertFalse(granted.needs_approval)

    def test_evaluate_critical_risk_requires_approval_token(self):
        denied = self.policy.evaluate("gandalf", "delete_evidence")
        self.assertFalse(denied.allowed)
        self.assertTrue(denied.needs_approval)
        granted = self.validated.evaluate(
            "gandalf", "delete_evidence", approval_token="exact:gandalf/delete_evidence"
        )
        self.assertTrue(granted.allowed)

    def test_evaluate_needs_approval_grant_requires_token_even_when_low_risk(self):
        data = json.loads(json.dumps(VALID_POLICY))
        data["wizards"]["blue"][0]["risk"] = "low"
        data["wizards"]["blue"][0]["needs_approval"] = True
        policy = self.load_validated(data)
        denied = policy.evaluate("blue", "read_docs")
        self.assertFalse(denied.allowed)
        self.assertTrue(denied.needs_approval)
        granted = policy.evaluate(
            "blue", "read_docs", approval_token="exact:blue/read_docs"
        )
        self.assertTrue(granted.allowed)

    def test_evaluate_empty_token_is_not_an_approval(self):
        decision = self.policy.evaluate("gandalf", "run_scanner", approval_token="")
        self.assertFalse(decision.allowed)
        self.assertTrue(decision.needs_approval)

    def test_evaluate_approval_token_bound_to_exact_action(self):
        # An operator-supplied validator binds tokens to the exact action;
        # a token issued for one tool must not unlock another.
        def validator(token: str, wizard: str, tool: str) -> bool:
            return token == f"exact:{wizard}/{tool}"

        policy = CapabilityPolicy(
            self.policy.wizards, approval_validator=validator
        )
        wrong = policy.evaluate(
            "gandalf", "run_scanner", approval_token="exact:gandalf/web_search"
        )
        self.assertFalse(wrong.allowed)
        self.assertIn("rejected", wrong.reason)
        right = policy.evaluate(
            "gandalf", "run_scanner", approval_token="exact:gandalf/run_scanner"
        )
        self.assertTrue(right.allowed)

    def test_evaluate_high_risk_denied_when_no_validator_bound(self):
        # Fail closed: a HIGH grant with a token but no bound approval
        # validator must still be denied.
        decision = self.policy.evaluate(
            "gandalf", "run_scanner", approval_token="tok-123"
        )
        self.assertFalse(decision.allowed)
        self.assertTrue(decision.needs_approval)
        self.assertIn("validator", decision.reason)

    def test_evaluate_needs_approval_denied_when_no_validator_bound(self):
        data = json.loads(json.dumps(VALID_POLICY))
        data["wizards"]["blue"][0]["risk"] = "low"
        data["wizards"]["blue"][0]["needs_approval"] = True
        policy = self.load(data)
        decision = policy.evaluate("blue", "read_docs", approval_token="tok-1")
        self.assertFalse(decision.allowed)
        self.assertTrue(decision.needs_approval)
        self.assertIn("validator", decision.reason)

    def test_evaluate_resource_matching_grant_pattern_allowed(self):
        decision = self.policy.evaluate(
            "gandalf",
            "web_search",
            resource="https://example.com/anything",
        )
        self.assertTrue(decision.allowed)

    def test_evaluate_resource_outside_grant_pattern_denied(self):
        decision = self.policy.evaluate(
            "gandalf",
            "web_search",
            resource="https://evil.example.org/x",
        )
        self.assertFalse(decision.allowed)
        self.assertIn("resource", decision.reason)

    def test_evaluate_resource_enforced_on_high_risk_grant(self):
        denied = self.validated.evaluate(
            "gandalf",
            "run_scanner",
            approval_token="exact:gandalf/run_scanner",
            resource="outside://sandbox",
        )
        self.assertFalse(denied.allowed)
        self.assertIn("resource", denied.reason)

    def test_evaluate_empty_pattern_grant_denies_resource_fail_closed(self):
        policy = CapabilityPolicy(
            {
                "gandalf": [
                    Capability(
                        name="web_search",
                        wizard="gandalf",
                        risk=RiskLevel.LOW,
                        read_only=True,
                        resource_pattern="",
                        needs_approval=False,
                    )
                ]
            }
        )
        self.assertTrue(policy.evaluate("gandalf", "web_search").allowed)
        denied = policy.evaluate("gandalf", "web_search", resource="x")
        self.assertFalse(denied.allowed)
        self.assertIn("resource_pattern", denied.reason)

    def test_evaluate_non_string_resource_denied(self):
        decision = self.policy.evaluate("gandalf", "web_search", resource=123)
        self.assertFalse(decision.allowed)

    def test_evaluate_has_no_side_effects_on_policy_state(self):
        before = {
            wizard: [grant.name for grant in grants]
            for wizard, grants in self.policy.wizards.items()
        }
        self.policy.evaluate("gandalf", "delete_evidence")  # denied
        self.policy.evaluate("gandalf", "web_search")  # allowed
        self.policy.evaluate("gandalf", "nope")  # unknown
        after = {
            wizard: [grant.name for grant in grants]
            for wizard, grants in self.policy.wizards.items()
        }
        self.assertEqual(before, after)


class TestNarrow(_PolicyFileTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.policy = self.load_validated(VALID_POLICY)

    def test_narrow_returns_intersection_and_cannot_widen(self):
        config = {
            # Only a subset of gandalf's grants survives.
            "gandalf": ["web_search", "download_repo"],
            # A tool this policy never granted must not appear.
            "blue": ["read_docs", "run_scanner", "brand_new_tool"],
        }
        narrowed = narrow(self.policy, config)
        self.assertEqual(
            [grant.name for grant in narrowed.grants("gandalf")],
            ["web_search", "download_repo"],
        )
        self.assertEqual(
            [grant.name for grant in narrowed.grants("blue")], ["read_docs"]
        )
        # Widening attempts are denied, not granted.
        for tool in ("run_scanner", "brand_new_tool"):
            decision = narrowed.evaluate("blue", tool)
            self.assertFalse(decision.allowed)
            self.assertIn("unknown tool", decision.reason)
        # The original policy is untouched.
        self.assertEqual(
            [grant.name for grant in self.policy.grants("gandalf")],
            ["web_search", "download_repo", "run_scanner", "delete_evidence"],
        )

    def test_narrow_drops_wizards_absent_from_config(self):
        narrowed = narrow(self.policy, {"blue": ["read_docs"]})
        self.assertFalse(narrowed.evaluate("gandalf", "web_search").allowed)
        self.assertTrue(narrowed.evaluate("blue", "read_docs").allowed)

    def test_narrow_empty_config_denies_everything(self):
        narrowed = narrow(self.policy, {})
        for wizard in ("gandalf", "blue"):
            for tool in ("web_search", "read_docs"):
                self.assertFalse(narrowed.evaluate(wizard, tool).allowed)

    def test_narrow_preserves_approval_requirements(self):
        narrowed = narrow(
            self.policy, {"gandalf": ["run_scanner", "delete_evidence"]}
        )
        denied = narrowed.evaluate("gandalf", "run_scanner")
        self.assertFalse(denied.allowed)
        self.assertTrue(denied.needs_approval)
        granted = narrowed.evaluate(
            "gandalf", "run_scanner", approval_token="exact:gandalf/run_scanner"
        )
        self.assertTrue(granted.allowed)

    def test_narrow_rejects_wizard_absent_from_policy(self):
        # A config naming a wizard the policy never granted must be
        # diagnosed, not silently narrowed to empty grants.
        with self.assertRaises(CapabilityPolicyError):
            narrow(self.policy, {"gandalf": ["web_search"], "radagast": []})

    def test_narrow_rejects_malformed_config(self):
        cases = {
            "config_not_mapping": ["gandalf"],
            "wizard_key_not_string": {1: ["web_search"]},
            "wizard_value_not_list": {"gandalf": "web_search"},
            "tool_name_not_string": {"gandalf": [1]},
            "empty_tool_name": {"gandalf": [""]},
        }
        for label, config in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(CapabilityPolicyError):
                    narrow(self.policy, config)


class TestDomainRootPolicySchema(_PolicyFileTestCase):
    """W2/T2.1: the optional ``domain_root`` standing-grant block of the
    JSON capability policy activates the deny-only Bombadil check.

    The block declares operator-set standing grants OUTSIDE the work tree;
    loading is strict and fail closed: unknown keys, wrong types, blank or
    non-string capabilities, duplicate domains and invalid/absolute/``..``
    domains all raise :class:`CapabilityPolicyError`. A policy without the
    block leaves ``domain_root`` None (byte-identical existing behavior).
    """

    def _with_root(self, root_block: object) -> dict:
        data = json.loads(json.dumps(VALID_POLICY))
        data["domain_root"] = root_block
        return data

    def test_valid_domain_root_loaded_from_json(self):
        policy = self.load(
            self._with_root(
                {
                    "name": "bombadil",
                    "grants": [
                        {"domain": "docs", "capabilities": ["read", "scoped"]},
                        {"domain": "sandbox", "capabilities": []},
                    ],
                }
            )
        )
        self.assertIsInstance(policy.domain_root, DomainRoot)
        self.assertEqual(policy.domain_root.name, "bombadil")
        self.assertEqual(
            policy.domain_root.grants,
            (
                StandingGrant(domain="docs", capabilities=("read", "scoped")),
                StandingGrant(domain="sandbox", capabilities=()),
            ),
        )

    def test_domain_root_name_defaults_to_bombadil(self):
        policy = self.load(self._with_root({"grants": []}))
        self.assertEqual(policy.domain_root.name, "bombadil")
        self.assertEqual(policy.domain_root.grants, ())

    def test_domain_root_block_may_be_omitted(self):
        # Byte-identical existing behavior: no block, no root.
        policy = self.load(VALID_POLICY)
        self.assertIsNone(policy.domain_root)

    def test_empty_grants_list_denies_everything(self):
        # An empty standing-grant list is valid and denies everything:
        # every request widens beyond the (empty) declared grants.
        policy = self.load(self._with_root({"grants": []}))
        decision = policy.evaluate(
            "gandalf", "web_search", resource="https://example.com/x"
        )
        self.assertFalse(decision.allowed)
        self.assertIn("widens", decision.reason)

    def test_invalid_domain_root_schema_fails_closed(self):
        cases: dict[str, object] = {
            "block_not_object": [],
            "block_null": None,
            "block_string": "bombadil",
            "unknown_key_in_block": {"name": "bombadil", "sudo": True},
            "name_not_string": {"name": 1, "grants": []},
            "name_blank": {"name": "   ", "grants": []},
            "grants_not_list": {"grants": {"domain": "docs"}},
            "grant_entry_not_object": {"grants": ["docs"]},
            "grant_unknown_key": {
                "grants": [{"domain": "docs", "capabilities": [], "sudo": True}]
            },
            "grant_missing_capabilities": {"grants": [{"domain": "docs"}]},
            "grant_missing_domain": {"grants": [{"capabilities": ["read"]}]},
            "domain_not_string": {"grants": [{"domain": 123, "capabilities": []}]},
            "domain_blank": {"grants": [{"domain": "   ", "capabilities": []}]},
            "domain_absolute": {
                "grants": [{"domain": "/etc", "capabilities": []}]
            },
            "domain_parent_traversal": {
                "grants": [{"domain": "docs/../../etc", "capabilities": []}]
            },
            "domain_dotdot_only": {"grants": [{"domain": "..", "capabilities": []}]},
            "capabilities_not_list": {"grants": [{"domain": "docs", "capabilities": "read"}]},
            "capability_not_string": {"grants": [{"domain": "docs", "capabilities": [1]}]},
            "capability_blank": {"grants": [{"domain": "docs", "capabilities": ["  "]}]},
            "duplicate_capabilities": {
                "grants": [{"domain": "docs", "capabilities": ["read", "read"]}]
            },
            "duplicate_domains": {
                "grants": [
                    {"domain": "docs", "capabilities": ["read"]},
                    {"domain": "docs", "capabilities": ["write"]},
                ]
            },
        }
        for label, block in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(CapabilityPolicyError):
                    self.load(self._with_root(block))

    def test_narrow_preserves_loaded_domain_root(self):
        policy = self.load(
            self._with_root(
                {"grants": [{"domain": "docs", "capabilities": ["read"]}]}
            )
        )
        narrowed = narrow(policy, {"gandalf": ["web_search"]})
        self.assertIs(narrowed.domain_root, policy.domain_root)
        # The deny-only check still composes after narrowing.
        decision = narrowed.evaluate(
            "gandalf", "web_search", resource="https://example.com/x"
        )
        self.assertFalse(decision.allowed)
        self.assertIn("widens", decision.reason)


class TestPublicSurface(unittest.TestCase):
    def test_package_reexports_capability_names(self):
        from istari import palantir

        for name in (
            "RiskLevel",
            "Capability",
            "Decision",
            "CapabilityPolicy",
            "CapabilityPolicyError",
            "load_policy",
            "narrow",
        ):
            with self.subTest(name=name):
                self.assertTrue(hasattr(palantir, name))
                self.assertIn(name, palantir.__all__)
        # Existing exports are preserved.
        from istari.palantir import magic

        self.assertIn("provenance", palantir.__all__)
        self.assertIs(palantir.TrustLevel, magic.TrustLevel)

    def test_module_has_no_execution_side_effects(self):
        # The policy module only decides: it must not shell out or open
        # network connections. Guard the process boundary while evaluating.
        import subprocess

        original_popen = subprocess.Popen

        def guard(*args, **kwargs):
            raise AssertionError("subprocess invoked by capability policy")

        policy = CapabilityPolicy(
            {
                "gandalf": [
                    Capability(
                        name="web_search",
                        wizard="gandalf",
                        risk=RiskLevel.LOW,
                        read_only=True,
                        resource_pattern="https://example.com/*",
                        needs_approval=False,
                    )
                ]
            }
        )
        subprocess.Popen = guard
        try:
            self.assertTrue(policy.evaluate("gandalf", "web_search").allowed)
            self.assertFalse(policy.evaluate("gandalf", "x").allowed)
        finally:
            subprocess.Popen = original_popen


if __name__ == "__main__":
    unittest.main()