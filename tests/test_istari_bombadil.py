"""Tests for the Bombadil sovereign-root anchor (istari-pantheon T1, S3/S4).

The Bombadil module must be designed and inert: pure (no I/O, no network,
no execution), deny-only and fail-closed on grant requests, never an
allow/deny security verdict, and never a widening of standing grants.
Every rule is asserted through the public interface only.
"""

import ast
import dataclasses
import inspect
import unittest

import istari
from istari.bombadil import domain_root


class DomainRootErrorTests(unittest.TestCase):
    def test_domain_root_error_is_a_value_error(self):
        self.assertTrue(issubclass(domain_root.DomainRootError, ValueError))


class StandingGrantValidationTests(unittest.TestCase):
    def test_valid_grant_is_accepted(self):
        grant = domain_root.StandingGrant(
            domain="land/rofin", capabilities=("read", "walk")
        )
        self.assertEqual(grant.domain, "land/rofin")
        self.assertEqual(grant.capabilities, ("read", "walk"))

    def test_empty_grant_is_accepted_and_declares_no_capabilities(self):
        grant = domain_root.StandingGrant(domain="land/rofin")
        self.assertEqual(grant.capabilities, ())

    def test_empty_domain_is_rejected(self):
        for bad in ("", "   "):
            with self.assertRaises(domain_root.DomainRootError):
                domain_root.StandingGrant(domain=bad)

    def test_absolute_domain_is_rejected(self):
        with self.assertRaises(domain_root.DomainRootError):
            domain_root.StandingGrant(domain="/etc")

    def test_domain_with_dotdot_is_rejected(self):
        with self.assertRaises(domain_root.DomainRootError):
            domain_root.StandingGrant(domain="land/../secrets")

    def test_non_string_domain_is_rejected(self):
        for bad in (None, 5, ("land",)):
            with self.assertRaises(domain_root.DomainRootError):
                domain_root.StandingGrant(domain=bad)

    def test_capabilities_must_be_a_tuple(self):
        with self.assertRaises(domain_root.DomainRootError):
            domain_root.StandingGrant(domain="land/rofin", capabilities=["read"])

    def test_empty_capability_string_is_rejected(self):
        with self.assertRaises(domain_root.DomainRootError):
            domain_root.StandingGrant(
                domain="land/rofin", capabilities=("read", "")
            )

    def test_duplicate_capabilities_are_rejected(self):
        with self.assertRaises(domain_root.DomainRootError):
            domain_root.StandingGrant(
                domain="land/rofin", capabilities=("read", "read")
            )


class DomainRootValidationTests(unittest.TestCase):
    def test_default_root_is_named_bombadil_and_holds_no_grants(self):
        root = domain_root.DomainRoot()
        self.assertEqual(root.name, "bombadil")
        self.assertEqual(root.grants, ())

    def test_root_with_valid_grants_is_accepted(self):
        root = domain_root.DomainRoot(
            grants=(
                domain_root.StandingGrant(domain="land/rofin"),
                domain_root.StandingGrant(domain="land/wood"),
            )
        )
        self.assertEqual(len(root.grants), 2)

    def test_empty_name_is_rejected(self):
        with self.assertRaises(domain_root.DomainRootError):
            domain_root.DomainRoot(name="")

    def test_grants_must_be_a_tuple(self):
        with self.assertRaises(domain_root.DomainRootError):
            domain_root.DomainRoot(
                grants=[domain_root.StandingGrant(domain="land/rofin")]
            )

    def test_non_grant_entries_are_rejected(self):
        with self.assertRaises(domain_root.DomainRootError):
            domain_root.DomainRoot(grants=("land/rofin",))

    def test_duplicate_grant_domains_are_rejected(self):
        with self.assertRaises(domain_root.DomainRootError):
            domain_root.DomainRoot(
                grants=(
                    domain_root.StandingGrant(domain="land/rofin"),
                    domain_root.StandingGrant(domain="land/rofin"),
                )
            )

    def test_root_is_frozen_and_never_widens_itself(self):
        root = domain_root.DomainRoot(
            grants=(domain_root.StandingGrant(domain="land/rofin"),)
        )
        with self.assertRaises(dataclasses.FrozenInstanceError):
            root.grants = ()  # type: ignore[misc]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            root.name = "gandalf"  # type: ignore[misc]


class EvaluateGrantRequestTests(unittest.TestCase):
    def _root(self):
        return domain_root.DomainRoot(
            grants=(
                domain_root.StandingGrant(
                    domain="land/rofin", capabilities=("read", "walk")
                ),
            )
        )

    def test_declared_capability_in_declared_domain_is_in_domain(self):
        result = domain_root.evaluate_grant_request(
            self._root(), "land/rofin", "read"
        )
        self.assertTrue(result["in_domain"])
        self.assertFalse(result["widens"])
        self.assertFalse(result["human_authorization_required"])

    def test_request_inside_declared_domain_is_in_domain(self):
        result = domain_root.evaluate_grant_request(
            self._root(), "land/rofin/old-forest", "walk"
        )
        self.assertTrue(result["in_domain"])
        self.assertFalse(result["widens"])
        self.assertFalse(result["human_authorization_required"])

    def test_unknown_capability_fails_closed_as_widening(self):
        result = domain_root.evaluate_grant_request(
            self._root(), "land/rofin", "execute"
        )
        self.assertTrue(result["widens"])
        self.assertTrue(result["human_authorization_required"])

    def test_unknown_domain_fails_closed_as_widening(self):
        result = domain_root.evaluate_grant_request(
            self._root(), "land/mirkwood", "read"
        )
        self.assertFalse(result["in_domain"])
        self.assertTrue(result["widens"])
        self.assertTrue(result["human_authorization_required"])

    def test_empty_root_denies_everything_fail_closed(self):
        result = domain_root.evaluate_grant_request(
            domain_root.DomainRoot(), "land/rofin", "read"
        )
        self.assertFalse(result["in_domain"])
        self.assertTrue(result["widens"])
        self.assertTrue(result["human_authorization_required"])

    def test_root_not_a_domain_root_is_rejected(self):
        for bad in (None, "bombadil", {"name": "bombadil"}):
            with self.assertRaises(domain_root.DomainRootError):
                domain_root.evaluate_grant_request(bad, "land/rofin", "read")

    def test_empty_domain_is_rejected(self):
        for bad in ("", "   "):
            with self.assertRaises(domain_root.DomainRootError):
                domain_root.evaluate_grant_request(self._root(), bad, "read")

    def test_absolute_domain_is_rejected(self):
        with self.assertRaises(domain_root.DomainRootError):
            domain_root.evaluate_grant_request(self._root(), "/etc", "read")

    def test_domain_with_dotdot_is_rejected(self):
        with self.assertRaises(domain_root.DomainRootError):
            domain_root.evaluate_grant_request(
                self._root(), "land/../secrets", "read"
            )

    def test_non_string_domain_or_capability_is_rejected(self):
        for bad_domain, bad_capability in (
            (None, "read"),
            ("land/rofin", None),
            (5, "read"),
            ("land/rofin", 5),
        ):
            with self.assertRaises(domain_root.DomainRootError):
                domain_root.evaluate_grant_request(
                    self._root(), bad_domain, bad_capability
                )

    def test_result_never_carries_an_allow_or_deny_security_verdict(self):
        for args in (
            ("land/rofin", "read"),
            ("land/rofin", "execute"),
            ("land/mirkwood", "read"),
        ):
            result = domain_root.evaluate_grant_request(self._root(), *args)
            for forbidden in ("allowed", "denied", "verdict", "decision"):
                self.assertNotIn(forbidden, result)
            self.assertEqual(result["role"], "bombadil")
            self.assertEqual(result["trust_level"], "research")
            self.assertEqual(result["status"], "designed")
            self.assertEqual(result["authority"], "none")

    def test_evaluation_never_mutates_the_root(self):
        root = self._root()
        grants_before = root.grants
        domain_root.evaluate_grant_request(root, "land/rofin", "read")
        domain_root.evaluate_grant_request(root, "land/mirkwood", "execute")
        self.assertEqual(root.grants, grants_before)

    def test_no_public_function_widens_grants(self):
        # The module's only public functions are the grant check and the
        # description; grants enter only through the frozen constructors.
        functions = {
            name
            for name, obj in inspect.getmembers(
                domain_root, inspect.isfunction
            )
            if not name.startswith("_")
            and obj.__module__ == domain_root.__name__
        }
        self.assertEqual(functions, {"evaluate_grant_request", "describe"})


class DescribeTests(unittest.TestCase):
    def test_describe_reports_the_canon_fields(self):
        description = domain_root.describe()
        self.assertEqual(description["role"], "bombadil")
        self.assertEqual(description["trust_level"], "research")
        self.assertEqual(description["status"], "designed")
        self.assertEqual(description["authority"], "none")
        lowered = description["summary"].lower()
        self.assertIn("standing grants", lowered)
        self.assertIn("agent cannot write", lowered)


class PurityTests(unittest.TestCase):
    def test_module_does_not_import_execution_network_or_io_libraries(self):
        tree = ast.parse(inspect.getsource(domain_root))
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
            "io",
        }
        self.assertEqual(imported & forbidden, set())


class PackageExportTests(unittest.TestCase):
    def test_istari_package_exports_the_sovereign_root(self):
        self.assertEqual(istari.ROOT, "bombadil")
        self.assertIn("ROOT", istari.__all__)
        # The wizard tuple is unchanged: Bombadil is the root, not a voice.
        self.assertEqual(
            istari.WIZARDS, ("gandalf", "radagast", "saruman", "blue")
        )


if __name__ == "__main__":
    unittest.main()