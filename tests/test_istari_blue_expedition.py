"""Tests for the Blue Wizards expedition policy (Loop 2, T2).

The expedition module must be designed and inert: zero egress, no
execution, fail-closed evaluation, deterministic plans, and no import
side effects.
"""

import ast
import inspect
import unittest

from istari.blue import expedition


class ExpeditionScopeValidationTests(unittest.TestCase):
    def test_valid_scope_is_accepted(self):
        scope = expedition.ExpeditionScope(
            goal="collect evidence for candidate X",
            allowed_roots=("repos/candidate-x",),
            max_findings=10,
        )
        self.assertEqual(scope.goal, "collect evidence for candidate X")
        self.assertEqual(scope.allowed_roots, ("repos/candidate-x",))
        self.assertEqual(scope.max_findings, 10)
        self.assertEqual(scope.egress, "none")
        self.assertTrue(scope.hitl)

    def test_empty_goal_is_rejected(self):
        with self.assertRaises(ValueError):
            expedition.ExpeditionScope(
                goal="", allowed_roots=("repos/x",), max_findings=5
            )

    def test_absolute_root_is_rejected(self):
        with self.assertRaises(ValueError):
            expedition.ExpeditionScope(
                goal="g", allowed_roots=("/etc",), max_findings=5
            )

    def test_root_with_dotdot_is_rejected(self):
        with self.assertRaises(ValueError):
            expedition.ExpeditionScope(
                goal="g", allowed_roots=("repos/../secrets",), max_findings=5
            )

    def test_empty_allowed_roots_is_rejected(self):
        with self.assertRaises(ValueError):
            expedition.ExpeditionScope(goal="g", allowed_roots=(), max_findings=5)

    def test_max_findings_out_of_range_is_rejected(self):
        for bad in (0, -1, 201):
            with self.assertRaises(ValueError):
                expedition.ExpeditionScope(
                    goal="g", allowed_roots=("repos/x",), max_findings=bad
                )

    def test_egress_other_than_none_is_rejected(self):
        for bad in ("http", "local", "network", ""):
            with self.assertRaises(ValueError):
                expedition.ExpeditionScope(
                    goal="g",
                    allowed_roots=("repos/x",),
                    max_findings=5,
                    egress=bad,
                )


class ExpeditionPlanTests(unittest.TestCase):
    def _scope(self):
        return expedition.ExpeditionScope(
            goal="collect evidence for candidate X",
            allowed_roots=("repos/candidate-x", "docs/refs"),
            max_findings=7,
        )

    def test_plan_is_designed_and_inert(self):
        plan = expedition.build_expedition_plan(self._scope())
        self.assertEqual(plan["status"], "designed")
        self.assertFalse(plan["executed"])
        self.assertEqual(plan["egress"], "none")
        self.assertTrue(plan["read_only"])
        self.assertEqual(plan["approval"], "human")
        self.assertFalse(plan["remediation"])
        self.assertEqual(plan["findings_budget"], 7)
        self.assertEqual(plan["allowed_roots"], ("repos/candidate-x", "docs/refs"))

    def test_plan_output_is_deterministic(self):
        first = expedition.build_expedition_plan(self._scope())
        second = expedition.build_expedition_plan(self._scope())
        self.assertEqual(first, second)


class EvaluateRequestTests(unittest.TestCase):
    def _plan(self):
        return expedition.build_expedition_plan(
            expedition.ExpeditionScope(
                goal="collect evidence for candidate X",
                allowed_roots=("repos/candidate-x",),
                max_findings=7,
            )
        )

    def test_declared_read_inside_allowed_root_is_representable(self):
        for action in expedition.READ_ACTIONS:
            result = expedition.evaluate_request(
                self._plan(), action, "repos/candidate-x/README.md"
            )
            self.assertTrue(result["allowed"])
            self.assertFalse(result["executed"])
            self.assertIsNone(result["reason"])

    def test_write_or_non_read_actions_are_denied(self):
        for action in ("write", "delete", "execute", "install", "run"):
            result = expedition.evaluate_request(
                self._plan(), action, "repos/candidate-x/README.md"
            )
            self.assertFalse(result["allowed"])
            self.assertFalse(result["executed"])
            self.assertIsNotNone(result["reason"])

    def test_resource_outside_allowed_roots_is_denied(self):
        result = expedition.evaluate_request(
            self._plan(), "read", "secrets/credentials.txt"
        )
        self.assertFalse(result["allowed"])
        self.assertFalse(result["executed"])
        self.assertIsNotNone(result["reason"])

    def test_resource_with_dotdot_is_denied(self):
        result = expedition.evaluate_request(
            self._plan(), "read", "repos/candidate-x/../secrets/x"
        )
        self.assertFalse(result["allowed"])
        self.assertFalse(result["executed"])
        self.assertIsNotNone(result["reason"])

    def test_denials_never_execute(self):
        result = expedition.evaluate_request(self._plan(), "write", "repos/x")
        self.assertFalse(result.get("executed", False))


class NoImportSideEffectsTests(unittest.TestCase):
    def test_module_does_not_import_execution_or_network_libraries(self):
        tree = ast.parse(inspect.getsource(expedition))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        forbidden = {
            "subprocess",
            "socket",
            "urllib",
            "requests",
            "http",
            "http.client",
            "sched",
            "threading",
            "os",
            "pathlib",
            "shutil",
        }
        self.assertEqual(imported & forbidden, set())

    def test_describe_is_truthful(self):
        description = expedition.describe()
        text = description["summary"] if isinstance(description, dict) else description
        lowered = text.lower()
        self.assertIn("no python entry point", lowered)
        self.assertIn("no live expedition", lowered)
        self.assertIn("outside agent-writable config", lowered)
        self.assertFalse(description.get("executed", False))


if __name__ == "__main__":
    unittest.main()