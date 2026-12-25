"""Tests for the Blue Wizards operator CLI (W4 T4.1-T4.4).

Every assertion goes through the public interface: ``main(argv)`` in
process and ``python3 -m istari.blue`` as a subprocess. The new
``advisories`` / ``exposure`` / ``digest`` subcommands are covered
alongside the preserved ``plan`` subcommand.

No test performs a real network call: every granted-fetcher transport is
monkeypatched and any real network attempt fails the test. No test
installs, updates or remediates anything; the CLI contract under test is
advisory-only, zero egress by default, skip-is-never-clean and
human-only escalation.
"""

from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from istari.blue import __main__ as blue_cli
from istari.blue.fetcher import FetcherError, OperatorGrant

REPO_ROOT = Path(__file__).resolve().parent.parent

SOURCES = [
    {
        "name": "kev-feed",
        "domain": "www.cve.org",
        "kind": "kev",
        "path": "advisories.json",
        "enabled": True,
    },
    {
        "name": "vendor-feed",
        "domain": "vendor.example.com",
        "kind": "vendor",
        "path": "api/v1/advisories",
        "enabled": True,
    },
]

ADVISORY_PAYLOAD = json.dumps(
    [
        {
            "id": "KEV-2024-0001",
            "title": "Test vulnerability in flask",
            "summary": "A test advisory used by the CLI tests.",
            "severity": "high",
            "affected": ["flask"],
            "fixed_version": "2.3.2",
        }
    ]
)

REQUIREMENTS = "Flask==2.3.1\nrequests>=2.0\n"

EXPOSURE_DB = [
    {
        "id": "ADV-0001",
        "component": "Flask",
        "affected_versions": "2.3.1",
        "fixed_version": "2.3.2",
        "severity": "high",
        "summary": "Test advisory for the exposure checker.",
    }
]

ADVISORIES_RECORD = {
    "executed": False,
    "read_only": True,
    "egress": "none",
    "sources": [],
    "items": [
        {
            "id": "KEV-2024-0001",
            "source": "kev-feed",
            "title": "Test vulnerability in flask",
            "summary": "A test advisory used by the CLI tests.",
            "severity": "high",
            "affected": ["flask"],
            "fixed_version": "2.3.2",
            "published": None,
            "references": [],
            "evidence": "quoted evidence",
            "trust_level": "research",
            "authority": "none",
        }
    ],
    "not_fetched": [],
    "open_questions": [],
    "advisory_only": True,
    "escalation": "human",
    "auto_remediation": False,
}

EXPOSURE_RECORD = {
    "checked": True,
    "status": "completed",
    "ok": True,
    "advisory_only": True,
    "escalation": "human",
    "auto_remediation": False,
    "no_auto_install": True,
    "no_auto_update": True,
    "exposures": [
        {
            "id": "ADV-0001",
            "component": "flask",
            "installed_version": "2.3.1",
            "version_match": "exact",
            "severity": "high",
            "fixed_version": "2.3.2",
            "present_in_tree": True,
            "occurrences": [],
            "evidence_ref": "advisory:ADV-0001",
            "advisory_only": True,
            "escalation": "human",
        }
    ],
    "not_checked": [],
    "truncated": False,
    "database": {"advisory_count": 1, "sources": []},
}

RISK_LINE_PATTERN = re.compile(r"^Risk: item [1-6] \(.+\)$")


def _run_main(argv):
    """Run ``main(argv)`` in process, capturing stdout and stderr."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = blue_cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="istari-blue-cli-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def write_json(self, name, payload):
        path = self.root / name
        path.write_text(
            payload if isinstance(payload, str) else json.dumps(payload),
            encoding="utf-8",
        )
        return path

    def write_tree(self):
        tree = self.root / "tree"
        tree.mkdir()
        (tree / "requirements.txt").write_text(REQUIREMENTS, encoding="utf-8")
        return tree

    def run_cli(self, *args):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        return subprocess.run(
            [sys.executable, "-m", "istari.blue", *args],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )


class PlanPreservedTests(CliTestCase):
    """The ``plan`` subcommand keeps its exact previous behaviour."""

    def _scope_file(self):
        return self.write_json(
            "scope.json",
            {
                "goal": "collect evidence for candidate X",
                "allowed_roots": ["repos/candidate-x"],
                "max_findings": 3,
            },
        )

    def test_plan_subprocess_prints_inert_deterministic_plan(self):
        scope = self._scope_file()
        proc = self.run_cli("plan", "--scope", str(scope))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        plan = json.loads(proc.stdout)
        self.assertEqual(plan["status"], "designed")
        self.assertFalse(plan["executed"])
        self.assertEqual(plan["goal"], "collect evidence for candidate X")
        self.assertEqual(plan["allowed_roots"], ["repos/candidate-x"])
        self.assertEqual(plan["findings_budget"], 3)
        self.assertEqual(plan["approval"], "human")
        proc2 = self.run_cli("plan", "--scope", str(scope))
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        self.assertEqual(proc2.stdout, proc.stdout)

    def test_plan_malformed_or_missing_scope_is_refused_with_5(self):
        bad = self.write_json("bad.json", "{not json")
        proc = self.run_cli("plan", "--scope", str(bad))
        self.assertEqual(proc.returncode, 5)
        self.assertIn("plan refused", proc.stderr)
        proc = self.run_cli("plan", "--scope", str(self.root / "missing.json"))
        self.assertEqual(proc.returncode, 5)
        self.assertIn("plan refused", proc.stderr)

    def test_plan_missing_arguments_use_argparse_exit_2(self):
        proc = self.run_cli("plan")
        self.assertEqual(proc.returncode, 2)

    def test_plan_in_process_matches_previous_contract(self):
        scope = self._scope_file()
        code, out, err = _run_main(["plan", "--scope", str(scope)])
        self.assertEqual(code, 0, err)
        plan = json.loads(out)
        self.assertEqual(plan["status"], "designed")
        self.assertFalse(plan["executed"])


class AdvisoriesSubcommandTests(CliTestCase):
    def test_zero_egress_without_grant_domains(self):
        sources = self.write_json("sources.json", SOURCES)
        code, out, err = _run_main(["advisories", "--sources", str(sources)])
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertEqual(result["egress"], "none")
        self.assertFalse(result["executed"])
        self.assertTrue(result["read_only"])
        self.assertTrue(result["advisory_only"])
        self.assertEqual(result["escalation"], "human")
        self.assertFalse(result["auto_remediation"])
        self.assertEqual(result["items"], [])
        reasons = {
            entry["name"]: entry["reason"] for entry in result["not_fetched"]
        }
        self.assertEqual(
            reasons,
            {"kev-feed": "fetcher_unavailable", "vendor-feed": "fetcher_unavailable"},
        )

    def test_zero_egress_output_is_deterministic(self):
        sources = self.write_json("sources.json", SOURCES)
        first = _run_main(["advisories", "--sources", str(sources)])
        second = _run_main(["advisories", "--sources", str(sources)])
        self.assertEqual(first[0], 0)
        self.assertEqual(first[1], second[1])
        self.assertEqual(first[2], second[2])

    def test_malformed_sources_file_exits_2(self):
        sources = self.write_json("sources.json", "{not json")
        code, out, err = _run_main(["advisories", "--sources", str(sources)])
        self.assertEqual(code, 2)
        self.assertIn("advisories refused", err)

    def test_sources_file_must_be_a_list(self):
        sources = self.write_json("sources.json", {"name": "kev"})
        code, out, err = _run_main(["advisories", "--sources", str(sources)])
        self.assertEqual(code, 2)
        self.assertIn("advisories refused", err)

    def test_invalid_source_definition_exits_2(self):
        for entry in (
            "not-an-object",
            {"name": "x", "domain": "https://x", "kind": "kev", "path": "a"},
            {"name": "x", "domain": "x.example.com", "kind": "bogus", "path": "a"},
            {"name": "x", "domain": "x.example.com", "kind": "kev", "path": "../a"},
            {"name": "", "domain": "x.example.com", "kind": "kev", "path": "a"},
            {"name": "x", "domain": "x.example.com", "kind": "kev", "path": "a",
             "unknown_field": 1},
        ):
            with self.subTest(entry=entry):
                sources = self.write_json("sources.json", [entry])
                code, out, err = _run_main(
                    ["advisories", "--sources", str(sources)]
                )
                self.assertEqual(code, 2)
                self.assertIn("advisories refused", err)

    def test_grant_domains_constructs_granted_fetcher(self):
        sources = self.write_json("sources.json", SOURCES)
        calls = []

        def fake_build_fetcher(grant, *, timeout, max_bytes):
            calls.append((grant, timeout, max_bytes))
            self.assertIsInstance(grant, OperatorGrant)

            def fake_fetch(url):
                calls.append(url)
                return ADVISORY_PAYLOAD

            return fake_fetch

        with mock.patch.object(blue_cli, "build_fetcher", fake_build_fetcher):
            code, out, err = _run_main(
                [
                    "advisories",
                    "--sources",
                    str(sources),
                    "--grant-domains",
                    "www.cve.org,vendor.example.com",
                ]
            )
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertEqual(result["egress"], "operator_granted")
        # The mock fetcher serves the same payload to both granted
        # sources: one item per source, each labelled with its source.
        self.assertEqual(len(result["items"]), 2)
        self.assertEqual(
            sorted(item["source"] for item in result["items"]),
            ["kev-feed", "vendor-feed"],
        )
        self.assertFalse(result["auto_remediation"])
        # The grant was built from the explicit operator list, and the
        # fetcher was called once per source — never more, never elsewhere.
        grant, timeout, max_bytes = calls[0]
        self.assertEqual(grant.domains, ("www.cve.org", "vendor.example.com"))
        self.assertGreater(timeout, 0)
        self.assertGreater(max_bytes, 0)
        fetched_urls = [entry for entry in calls if isinstance(entry, str)]
        self.assertEqual(
            sorted(fetched_urls),
            [
                "https://vendor.example.com/api/v1/advisories",
                "https://www.cve.org/advisories.json",
            ],
        )

    def test_out_of_grant_domain_is_refused_with_5_before_any_fetch(self):
        sources = self.write_json("sources.json", SOURCES)
        build_calls = []

        def fake_build_fetcher(*args, **kwargs):
            build_calls.append((args, kwargs))
            raise AssertionError("fetcher must not be built for an out-of-grant source")

        with mock.patch.object(blue_cli, "build_fetcher", fake_build_fetcher):
            code, out, err = _run_main(
                [
                    "advisories",
                    "--sources",
                    str(sources),
                    "--grant-domains",
                    "www.cve.org",
                ]
            )
        self.assertEqual(code, 5)
        self.assertIn("outside the operator grant", err)
        self.assertEqual(build_calls, [])

    def test_fetcher_error_is_refused_with_5(self):
        sources = self.write_json("sources.json", SOURCES)

        def fake_build_fetcher(grant, *, timeout, max_bytes):
            def failing_fetch(url):
                raise FetcherError("transport refused")

            return failing_fetch

        with mock.patch.object(blue_cli, "build_fetcher", fake_build_fetcher):
            code, out, err = _run_main(
                [
                    "advisories",
                    "--sources",
                    str(sources),
                    "--grant-domains",
                    "www.cve.org,vendor.example.com",
                ]
            )
        self.assertEqual(code, 5)
        self.assertIn("advisories refused", err)

    def test_invalid_grant_domains_exits_2(self):
        sources = self.write_json("sources.json", SOURCES)
        for value in ("", "https://x", "a b"):
            with self.subTest(value=value):
                code, out, err = _run_main(
                    [
                        "advisories",
                        "--sources",
                        str(sources),
                        "--grant-domains",
                        value,
                    ]
                )
                self.assertEqual(code, 2)
                self.assertIn("advisories refused", err)

    def test_out_file_receives_the_record_and_stdout_stays_clean(self):
        sources = self.write_json("sources.json", SOURCES)
        out_path = self.root / "record.json"
        code, out, err = _run_main(
            ["advisories", "--sources", str(sources), "--out", str(out_path)]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "")
        result = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(result["egress"], "none")

    def test_subprocess_zero_egress_never_touches_the_network(self):
        sources = self.write_json("sources.json", SOURCES)
        proc = self.run_cli("advisories", "--sources", str(sources))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(result["egress"], "none")


class ExposureSubcommandTests(CliTestCase):
    def test_completed_check_exits_0(self):
        tree = self.write_tree()
        db = self.write_json("db.json", EXPOSURE_DB)
        code, out, err = _run_main(
            ["exposure", "--target", str(tree), "--db", str(db)]
        )
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["exposures"]), 1)
        self.assertEqual(result["exposures"][0]["id"], "ADV-0001")
        # No auto-install, no auto-update, no auto-remediation.
        self.assertTrue(result["no_auto_install"])
        self.assertTrue(result["no_auto_update"])
        self.assertFalse(result["auto_remediation"])

    def test_missing_database_is_refused_with_5_never_a_clean_0(self):
        tree = self.write_tree()
        code, out, err = _run_main(
            [
                "exposure",
                "--target",
                str(tree),
                "--db",
                str(self.root / "absent.json"),
            ]
        )
        self.assertEqual(code, 5)
        self.assertIn("exposure refused", err)

    def test_empty_database_is_skipped_never_clean_exit_5(self):
        tree = self.write_tree()
        db = self.write_json("empty.json", [])
        code, out, err = _run_main(
            ["exposure", "--target", str(tree), "--db", str(db)]
        )
        self.assertEqual(code, 5)
        # Skip is never clean: the emitted record says so explicitly.
        result = json.loads(out)
        self.assertFalse(result["checked"])
        self.assertEqual(result["status"], "skipped")
        self.assertFalse(result["ok"])
        self.assertTrue(result["skip_is_not_clean"])

    def test_malformed_database_exits_5(self):
        tree = self.write_tree()
        db = self.write_json("bad.json", "{not json")
        code, out, err = _run_main(
            ["exposure", "--target", str(tree), "--db", str(db)]
        )
        self.assertEqual(code, 5)
        self.assertIn("exposure refused", err)

    def test_missing_target_exits_5(self):
        db = self.write_json("db.json", EXPOSURE_DB)
        code, out, err = _run_main(
            ["exposure", "--target", str(self.root / "nope"), "--db", str(db)]
        )
        self.assertEqual(code, 5)
        self.assertIn("exposure refused", err)

    def test_output_is_deterministic(self):
        tree = self.write_tree()
        db = self.write_json("db.json", EXPOSURE_DB)
        first = _run_main(["exposure", "--target", str(tree), "--db", str(db)])
        second = _run_main(["exposure", "--target", str(tree), "--db", str(db)])
        self.assertEqual(first[0], 0)
        self.assertEqual(first[1], second[1])

    def test_out_file_variant(self):
        tree = self.write_tree()
        db = self.write_json("db.json", EXPOSURE_DB)
        out_path = self.root / "exposure.json"
        code, out, err = _run_main(
            [
                "exposure",
                "--target",
                str(tree),
                "--db",
                str(db),
                "--out",
                str(out_path),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "")
        result = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertTrue(result["ok"])

    def test_subprocess_completed_and_missing_db(self):
        tree = self.write_tree()
        db = self.write_json("db.json", EXPOSURE_DB)
        proc = self.run_cli("exposure", "--target", str(tree), "--db", str(db))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["ok"])
        proc = self.run_cli(
            "exposure", "--target", str(tree), "--db", str(self.root / "absent.json")
        )
        self.assertEqual(proc.returncode, 5)


class DigestSubcommandTests(CliTestCase):
    def setUp(self):
        super().setUp()
        self.advisories_file = self.write_json("collect.json", ADVISORIES_RECORD)
        self.exposure_file = self.write_json("exposure.json", EXPOSURE_RECORD)

    def test_renders_deterministic_markdown(self):
        code, out, err = _run_main(
            [
                "digest",
                "--advisories",
                str(self.advisories_file),
                "--exposure",
                str(self.exposure_file),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("# Istari Blue Alert Digest", out)
        self.assertIn("advisory_only: true", out)
        self.assertIn("escalation: human", out)
        self.assertIn("auto_remediation: false", out)
        # The digest shows sanitized evidence ids and titles, never raw
        # unsanitized content; both the advisory and the exposure alert
        # must be present.
        self.assertIn("Test vulnerability in flask", out)
        self.assertIn("Dependency exposure: flask", out)
        self.assertTrue(re.search(r"adv-[0-9a-f]{16}", out))
        second = _run_main(
            [
                "digest",
                "--advisories",
                str(self.advisories_file),
                "--exposure",
                str(self.exposure_file),
            ]
        )
        self.assertEqual(second[1], out)

    def test_proposals_carry_valid_risk_lines_and_owner_approval(self):
        proposals_path = self.root / "proposals.json"
        code, out, err = _run_main(
            [
                "digest",
                "--advisories",
                str(self.advisories_file),
                "--exposure",
                str(self.exposure_file),
                "--proposals",
                str(proposals_path),
            ]
        )
        self.assertEqual(code, 0, err)
        proposals = json.loads(proposals_path.read_text(encoding="utf-8"))
        self.assertIsInstance(proposals, list)
        self.assertGreaterEqual(len(proposals), 2)
        risk_lines = set()
        for proposal in proposals:
            self.assertRegex(proposal["risk_line"], RISK_LINE_PATTERN)
            self.assertTrue(proposal["requires_owner_approval"])
            self.assertFalse(proposal["auto_remediation"])
            self.assertEqual(
                proposal["verdict_authority"], "gandalf_deterministic_gate"
            )
            risk_lines.add(proposal["risk_line"])
        # The dependency exposure maps to item 5; the advisory item has no
        # declared category and fails closed to item 2 (security).
        self.assertIn("Risk: item 5 (delivery/environment/dependencies)", risk_lines)
        self.assertIn("Risk: item 2 (security)", risk_lines)

    def test_no_signal_digest_still_exits_0(self):
        advisories = self.write_json(
            "empty-collect.json", {**ADVISORIES_RECORD, "items": []}
        )
        exposure = self.write_json(
            "empty-exposure.json", {**EXPOSURE_RECORD, "exposures": []}
        )
        code, out, err = _run_main(
            ["digest", "--advisories", str(advisories), "--exposure", str(exposure)]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("No alerts in this digest", out)

    def test_malformed_json_inputs_exit_2(self):
        bad = self.write_json("bad.json", "{not json")
        for args in (
            ["digest", "--advisories", str(bad), "--exposure", str(self.exposure_file)],
            ["digest", "--advisories", str(self.advisories_file), "--exposure", str(bad)],
        ):
            with self.subTest(args=args[1]):
                code, out, err = _run_main(args)
                self.assertEqual(code, 2)
                self.assertIn("digest refused", err)

    def test_non_object_records_exit_2(self):
        listing = self.write_json("list.json", [1, 2, 3])
        code, out, err = _run_main(
            [
                "digest",
                "--advisories",
                str(listing),
                "--exposure",
                str(self.exposure_file),
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("digest refused", err)

    def test_out_file_variant(self):
        out_path = self.root / "digest.md"
        code, out, err = _run_main(
            [
                "digest",
                "--advisories",
                str(self.advisories_file),
                "--exposure",
                str(self.exposure_file),
                "--out",
                str(out_path),
            ]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(out, "")
        self.assertIn("# Istari Blue Alert Digest", out_path.read_text(encoding="utf-8"))

    def test_subprocess_renders_markdown(self):
        proc = self.run_cli(
            "digest",
            "--advisories",
            str(self.advisories_file),
            "--exposure",
            str(self.exposure_file),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("# Istari Blue Alert Digest", proc.stdout)


class HelpAndHygieneTests(CliTestCase):
    def test_help_lists_all_subcommands_honestly(self):
        proc = self.run_cli("--help")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for word in ("plan", "advisories", "exposure", "digest"):
            self.assertIn(word, proc.stdout)
        self.assertIn("zero egress", proc.stdout.lower())
        self.assertIn("auto-install", proc.stdout.lower())
        self.assertIn("remediation", proc.stdout.lower())

    def test_unknown_subcommand_exits_2(self):
        proc = self.run_cli("bogus")
        self.assertEqual(proc.returncode, 2)

    def test_main_module_never_imports_execution_or_transport_modules(self):
        source = Path(blue_cli.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        allowed = {
            "__future__",
            "argparse",
            "json",
            "sys",
            "istari.blue.advisory",
            "istari.blue.alert",
            "istari.blue.exposure",
            "istari.blue.expedition",
            "istari.blue.fetcher",
            "istari.saruman.cyclonedx",
        }
        self.assertTrue(
            imported <= allowed,
            f"unexpected imports: {sorted(imported - allowed)}",
        )
        # No module-level call expression: nothing runs at import time.
        for node in tree.body:
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                self.fail("module-level call found at import time")


if __name__ == "__main__":
    unittest.main()