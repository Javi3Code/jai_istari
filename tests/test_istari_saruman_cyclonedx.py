"""Tests for the Saruman CycloneDX component/dependency SBOM (audit A8, T8/S8).

Every test runs either the public API in-process or the operator CLI as a
subprocess over isolated temporary directories outside the repository, and
asserts the exact observable contract: component extraction from
requirements.txt (comments, ``-r`` includes, extras, environment markers)
and pyproject.toml (``[project] dependencies`` and
``[project.optional-dependencies]``), PEP 508 name/version extraction with
the standard library only, purl format, deterministic bytes for identical
input, UTC timestamp and tool metadata, verification reporting
missing/extra/changed components, and CLI roundtrip.

Nothing here may touch the network or spawn anything from the module under
test: the CycloneDX SBOM is offline, stdlib-only, and never executes
manifest content.
"""

import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_cli(*args):
    """Run the Saruman operator CLI in the repo root with an isolated env."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    return subprocess.run(
        [sys.executable, "-m", "istari.saruman", *args],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(ROOT),
        env=env,
    )


class CycloneDxTestCase(unittest.TestCase):
    """Base case with an isolated temporary target directory."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.target = self.tmp / "target"
        self.target.mkdir()
        self.out = self.tmp / "sbom.json"

    def write(self, rel: str, content: str) -> Path:
        path = self.target / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def build(self, **kwargs):
        from istari.saruman.cyclonedx import build_cyclonedx

        return build_cyclonedx(self.target, **kwargs)

    def components_by_purl(self, sbom):
        return {entry["purl"]: entry for entry in sbom["components"]}


class RequirementsParsingTests(CycloneDxTestCase):
    FIXED_TS = "2026-01-01T00:00:00Z"

    def test_comments_blank_lines_and_inline_comments_ignored(self):
        self.write(
            "requirements.txt",
            "# leading comment\n"
            "\n"
            "requests==2.31.0  # inline comment\n"
            "   \n"
            "# another comment\n"
            "click>=8.1\n",
        )
        sbom = self.build(timestamp=self.FIXED_TS)
        purls = [entry["purl"] for entry in sbom["components"]]
        self.assertEqual(purls, ["pkg:pypi/click", "pkg:pypi/requests@2.31.0"])

    def test_r_include_is_recursive_relative_to_including_file(self):
        self.write(
            "requirements.txt",
            "-r base.txt\n"
            "extra-pkg==1.2.3\n",
        )
        self.write(
            "base.txt",
            "--requirement deeper.txt\n"
            "flask==3.0.0\n",
        )
        self.write("deeper.txt", "urllib3==2.2.1\n")
        sbom = self.build(timestamp=self.FIXED_TS)
        purls = [entry["purl"] for entry in sbom["components"]]
        self.assertEqual(
            purls,
            [
                "pkg:pypi/extra-pkg@1.2.3",
                "pkg:pypi/flask@3.0.0",
                "pkg:pypi/urllib3@2.2.1",
            ],
        )

    def test_r_include_cycle_is_rejected(self):
        self.write("requirements.txt", "-r requirements.txt\n")
        from istari.saruman.cyclonedx import CycloneDxError

        with self.assertRaises(CycloneDxError):
            self.build(timestamp=self.FIXED_TS)

    def test_diamond_r_include_is_not_a_cycle(self):
        # A -> B, A -> C, B -> D, C -> D: two branches reach d.txt.
        # Per-branch tracking must not misreport this as circular.
        self.write("requirements.txt", "-r b.txt\n-r c.txt\n")
        self.write("b.txt", "-r d.txt\nb-pkg==1.0\n")
        self.write("c.txt", "-r d.txt\nc-pkg==2.0\n")
        self.write("d.txt", "d-pkg==3.0\n")
        sbom = self.build(timestamp=self.FIXED_TS)
        purls = [entry["purl"] for entry in sbom["components"]]
        self.assertEqual(
            purls,
            [
                "pkg:pypi/b-pkg@1.0",
                "pkg:pypi/c-pkg@2.0",
                "pkg:pypi/d-pkg@3.0",
            ],
        )

    def test_cycle_error_message_names_the_reincluded_path(self):
        self.write("requirements.txt", "-r loop.txt\n")
        self.write("loop.txt", "-r requirements.txt\n")
        from istari.saruman.cyclonedx import CycloneDxError

        with self.assertRaises(CycloneDxError) as ctx:
            self.build(timestamp=self.FIXED_TS)
        self.assertIn("circular -r include detected", str(ctx.exception))

    def test_missing_r_include_target_is_rejected(self):
        self.write("requirements.txt", "-r absent.txt\n")
        from istari.saruman.cyclonedx import CycloneDxError

        with self.assertRaises(CycloneDxError):
            self.build(timestamp=self.FIXED_TS)

    def test_extras_and_environment_markers_do_not_leak_into_name(self):
        self.write(
            "requirements.txt",
            'django[bcrypt]>=4.2,<5 ; python_version >= "3.10"\n'
            "uvicorn[standard]==0.29.0\n",
        )
        sbom = self.build(timestamp=self.FIXED_TS)
        purls = [entry["purl"] for entry in sbom["components"]]
        self.assertEqual(
            purls,
            ["pkg:pypi/django", "pkg:pypi/uvicorn@0.29.0"],
        )
        by_purl = self.components_by_purl(sbom)
        self.assertEqual(by_purl["pkg:pypi/django"]["name"], "django")

    def test_unpinned_requirement_has_no_version_in_purl(self):
        self.write("requirements.txt", "requests>=2.0\n")
        sbom = self.build(timestamp=self.FIXED_TS)
        entry = sbom["components"][0]
        self.assertEqual(entry["purl"], "pkg:pypi/requests")
        self.assertNotIn("version", entry)

    def test_other_option_lines_are_skipped(self):
        self.write(
            "requirements.txt",
            "--index-url https://example.invalid/simple\n"
            "-e .\n"
            "six==1.16.0\n",
        )
        sbom = self.build(timestamp=self.FIXED_TS)
        self.assertEqual(
            [entry["purl"] for entry in sbom["components"]],
            ["pkg:pypi/six@1.16.0"],
        )

    def test_no_manifests_yields_empty_component_list(self):
        sbom = self.build(timestamp=self.FIXED_TS)
        self.assertEqual(sbom["components"], [])


class PyprojectParsingTests(CycloneDxTestCase):
    FIXED_TS = "2026-01-01T00:00:00Z"

    def test_dependencies_and_optional_dependencies(self):
        self.write(
            "pyproject.toml",
            """
[project]
name = "demo"
version = "0.1.0"
dependencies = [
    "requests==2.31.0",
    "click>=8.1 ; python_version >= '3.9'",
]

[project.optional-dependencies]
dev = [
    "pytest==8.1.1",
]
docs = [
    "sphinx>=7.0",
]
""",
        )
        sbom = self.build(timestamp=self.FIXED_TS)
        purls = [entry["purl"] for entry in sbom["components"]]
        self.assertEqual(
            purls,
            [
                "pkg:pypi/click",
                "pkg:pypi/pytest@8.1.1",
                "pkg:pypi/requests@2.31.0",
                "pkg:pypi/sphinx",
            ],
        )

    def test_duplicate_requirements_are_deduplicated(self):
        self.write(
            "pyproject.toml",
            """
[project]
dependencies = ["requests==2.31.0"]

[project.optional-dependencies]
dev = ["requests==2.31.0"]
""",
        )
        sbom = self.build(timestamp=self.FIXED_TS)
        self.assertEqual(len(sbom["components"]), 1)

    def test_pyproject_without_project_table_yields_nothing(self):
        self.write(
            "pyproject.toml",
            """
[build-system]
requires = ["setuptools"]
""",
        )
        sbom = self.build(timestamp=self.FIXED_TS)
        self.assertEqual(sbom["components"], [])

    def test_both_manifests_merge_sorted(self):
        self.write("requirements.txt", "zope==1.0\n")
        self.write(
            "pyproject.toml",
            '[project]\ndependencies = ["alpha==0.1"]\n',
        )
        sbom = self.build(timestamp=self.FIXED_TS)
        self.assertEqual(
            [entry["purl"] for entry in sbom["components"]],
            ["pkg:pypi/alpha@0.1", "pkg:pypi/zope@1.0"],
        )


class ComponentShapeTests(CycloneDxTestCase):
    FIXED_TS = "2026-01-01T00:00:00Z"

    def test_component_shape_purl_type_and_bom_ref(self):
        self.write("requirements.txt", "Requests[security]==2.31.0\n")
        sbom = self.build(timestamp=self.FIXED_TS)
        entry = sbom["components"][0]
        self.assertEqual(entry["type"], "library")
        self.assertEqual(entry["name"], "requests")
        self.assertEqual(entry["version"], "2.31.0")
        self.assertEqual(entry["purl"], "pkg:pypi/requests@2.31.0")
        self.assertEqual(entry["bom-ref"], "pkg:pypi/requests@2.31.0")

    def test_name_normalization_follows_pypi_convention(self):
        self.write("requirements.txt", "Zope.Interface==5.0\n")
        sbom = self.build(timestamp=self.FIXED_TS)
        entry = sbom["components"][0]
        self.assertEqual(entry["name"], "zope-interface")
        self.assertEqual(entry["purl"], "pkg:pypi/zope-interface@5.0")

    def test_pinned_and_unpinned_merge_into_one_component(self):
        # One component per normalized name: the pinned version wins
        # and the unpinned declaration is recorded in properties.
        self.write("requirements.txt", "requests>=2.0\nrequests==2.31.0\n")
        sbom = self.build(timestamp=self.FIXED_TS)
        self.assertEqual(len(sbom["components"]), 1)
        entry = sbom["components"][0]
        self.assertEqual(entry["purl"], "pkg:pypi/requests@2.31.0")
        self.assertEqual(entry["version"], "2.31.0")
        self.assertEqual(
            entry["properties"],
            [
                {
                    "name": "istari:saruman:also-declared-unpinned",
                    "value": "true",
                }
            ],
        )

    def test_distinct_pinned_versions_keep_one_component_each(self):
        # Two distinct pinned versions are not a pinned/unpinned
        # conflict: each keeps its own component (previous behavior).
        self.write(
            "requirements.txt", "requests==2.31.0\nrequests==2.32.0\n"
        )
        sbom = self.build(timestamp=self.FIXED_TS)
        self.assertEqual(
            [entry["purl"] for entry in sbom["components"]],
            ["pkg:pypi/requests@2.31.0", "pkg:pypi/requests@2.32.0"],
        )

    def test_dead_versions_display_helper_is_removed(self):
        from istari.saruman import cyclonedx

        self.assertFalse(hasattr(cyclonedx, "_versions_display"))


class DeterminismTests(CycloneDxTestCase):
    FIXED_TS = "2026-01-01T00:00:00Z"

    def _populate(self):
        self.write(
            "requirements.txt",
            "zeppelin==1.0\n"
            "-r more.txt\n",
        )
        self.write("more.txt", "alpha==0.2\nalpha==0.2\n")
        self.write(
            "pyproject.toml",
            '[project]\ndependencies = ["middle==3.0", "alpha==0.2"]\n',
        )

    def test_identical_input_produces_identical_bytes(self):
        from istari.saruman.cyclonedx import write_cyclonedx

        self._populate()
        first = self.tmp / "first.json"
        second = self.tmp / "second.json"
        write_cyclonedx(self.target, first, timestamp=self.FIXED_TS)
        write_cyclonedx(self.target, second, timestamp=self.FIXED_TS)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        # stable JSON: keys are sorted in the serialized document
        text = first.read_text(encoding="utf-8")
        self.assertLess(text.index('"bomFormat"'), text.index('"components"'))
        self.assertLess(
            text.index('"components"'), text.index('"metadata"')
        )

    def test_components_are_sorted(self):
        self._populate()
        sbom = self.build(timestamp=self.FIXED_TS)
        keys = [
            (entry["name"], entry.get("version", ""))
            for entry in sbom["components"]
        ]
        self.assertEqual(keys, sorted(keys))

    def test_default_timestamp_is_utc_iso8601(self):
        self.write("requirements.txt", "six==1.16.0\n")
        sbom = self.build()
        stamp = sbom["metadata"]["timestamp"]
        self.assertRegex(stamp, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_spec_version_and_tool_metadata(self):
        self.write("requirements.txt", "six==1.16.0\n")
        sbom = self.build(timestamp=self.FIXED_TS)
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["specVersion"], "1.5")
        tools = sbom["metadata"]["tools"]["components"]
        self.assertEqual(len(tools), 1)
        self.assertEqual(tools[0]["type"], "application")
        self.assertEqual(tools[0]["name"], "istari.saruman.cyclonedx")
        self.assertIsInstance(tools[0]["version"], str)
        self.assertTrue(tools[0]["version"])


class VerifyTests(CycloneDxTestCase):
    FIXED_TS = "2026-01-01T00:00:00Z"

    def setUp(self):
        super().setUp()
        from istari.saruman.cyclonedx import write_cyclonedx

        self.write(
            "requirements.txt",
            "requests==2.31.0\n"
            "click>=8.1\n",
        )
        self.write(
            "pyproject.toml",
            '[project]\ndependencies = ["pytest==8.1.1"]\n',
        )
        write_cyclonedx(self.target, self.out, timestamp=self.FIXED_TS)

    def load_sbom(self):
        from istari.saruman.cyclonedx import load_cyclonedx

        return load_cyclonedx(self.out)

    def verify(self):
        from istari.saruman.cyclonedx import verify_cyclonedx

        return verify_cyclonedx(self.target, self.load_sbom())

    def test_verify_ok_when_unchanged(self):
        report = self.verify()
        self.assertTrue(report["ok"])
        self.assertEqual(report["missing"], [])
        self.assertEqual(report["extra"], [])
        self.assertEqual(report["changed"], [])

    def test_verify_detects_missing_component(self):
        (self.target / "requirements.txt").write_text(
            "click>=8.1\n", encoding="utf-8"
        )
        report = self.verify()
        self.assertFalse(report["ok"])
        self.assertEqual(report["missing"], ["pkg:pypi/requests@2.31.0"])
        self.assertEqual(report["extra"], [])
        self.assertEqual(report["changed"], [])

    def test_verify_detects_extra_component(self):
        (self.target / "requirements.txt").write_text(
            "requests==2.31.0\n"
            "click>=8.1\n"
            "newpkg==9.9.9\n",
            encoding="utf-8",
        )
        report = self.verify()
        self.assertFalse(report["ok"])
        self.assertEqual(report["extra"], ["pkg:pypi/newpkg@9.9.9"])
        self.assertEqual(report["missing"], [])
        self.assertEqual(report["changed"], [])

    def test_verify_detects_changed_component_version(self):
        (self.target / "requirements.txt").write_text(
            "requests==2.32.0\n"
            "click>=8.1\n",
            encoding="utf-8",
        )
        report = self.verify()
        self.assertFalse(report["ok"])
        self.assertEqual(report["missing"], [])
        self.assertEqual(report["extra"], [])
        self.assertEqual(
            report["changed"],
            [
                {
                    "name": "requests",
                    "sbom_versions": ["2.31.0"],
                    "actual_versions": ["2.32.0"],
                }
            ],
        )

    def test_verify_reports_are_sorted(self):
        (self.target / "requirements.txt").write_text(
            "aaa==1.0\nzzz==2.0\nrequests==2.31.0\n",
            encoding="utf-8",
        )
        report = self.verify()
        self.assertFalse(report["ok"])
        self.assertEqual(report["missing"], ["pkg:pypi/click"])
        self.assertEqual(
            report["extra"], ["pkg:pypi/aaa@1.0", "pkg:pypi/zzz@2.0"]
        )
        self.assertEqual(report["changed"], [])

    def test_verify_rejects_malformed_declared_components(self):
        from istari.saruman.cyclonedx import CycloneDxError, verify_cyclonedx

        self.write("requirements.txt", "six==1.16.0\n")
        malformed = (
            # missing name/purl entirely
            {
                "bomFormat": "CycloneDX",
                "components": [{"type": "library"}],
            },
            # wrong types
            {
                "bomFormat": "CycloneDX",
                "components": [
                    {"name": 5, "purl": "pkg:pypi/six"}
                ],
            },
            # component not an object
            {
                "bomFormat": "CycloneDX",
                "components": ["not-an-object"],
            },
        )
        for sbom in malformed:
            with self.assertRaises(CycloneDxError):
                verify_cyclonedx(self.target, sbom)

    def test_verify_never_modifies_the_target(self):
        from istari.saruman.cyclonedx import verify_cyclonedx

        before = {
            path.relative_to(self.target).as_posix(): path.read_bytes()
            for path in sorted(self.target.rglob("*"))
            if path.is_file()
        }
        verify_cyclonedx(self.target, self.load_sbom())
        after = {
            path.relative_to(self.target).as_posix(): path.read_bytes()
            for path in sorted(self.target.rglob("*"))
            if path.is_file()
        }
        self.assertEqual(before, after)


class LoadValidationTests(CycloneDxTestCase):
    def test_load_rejects_non_cyclonedx_document(self):
        from istari.saruman.cyclonedx import CycloneDxError, load_cyclonedx

        bad = self.tmp / "bad.json"
        bad.write_text(json.dumps({"schema": "other"}), encoding="utf-8")
        with self.assertRaises(CycloneDxError):
            load_cyclonedx(bad)

    def test_load_rejects_bad_component_shape(self):
        from istari.saruman.cyclonedx import CycloneDxError, load_cyclonedx

        bad = self.tmp / "bad.json"
        bad.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "components": [{"type": "library"}],
                }
            ),
            encoding="utf-8",
        )
        with self.assertRaises(CycloneDxError):
            load_cyclonedx(bad)

    def test_load_rejects_missing_file(self):
        from istari.saruman.cyclonedx import CycloneDxError, load_cyclonedx

        with self.assertRaises(CycloneDxError):
            load_cyclonedx(self.tmp / "absent.json")

    def test_write_refuses_output_inside_target(self):
        from istari.saruman.cyclonedx import CycloneDxError, write_cyclonedx

        self.write("requirements.txt", "six==1.16.0\n")
        with self.assertRaises(CycloneDxError):
            write_cyclonedx(self.target, self.target / "sbom.json")
        self.assertFalse((self.target / "sbom.json").exists())


class CliTests(CycloneDxTestCase):
    def test_cli_cyclonedx_roundtrip_with_output_file(self):
        self.write("requirements.txt", "requests==2.31.0\n")
        result = run_cli("cyclonedx", str(self.target), "-o", str(self.out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "cyclonedx ok: 1 components\n")
        self.assertEqual(result.stderr, "")
        data = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(data["bomFormat"], "CycloneDX")
        self.assertEqual(data["specVersion"], "1.5")
        self.assertEqual(
            data["components"][0]["purl"], "pkg:pypi/requests@2.31.0"
        )
        verified = run_cli(
            "cyclonedx-verify", str(self.target), str(self.out)
        )
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(verified.stdout, "cyclonedx-verify ok: 1 components\n")
        self.assertEqual(verified.stderr, "")

    def test_cli_cyclonedx_without_o_prints_json_to_stdout(self):
        self.write("requirements.txt", "six==1.16.0\n")
        result = run_cli("cyclonedx", str(self.target))
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["bomFormat"], "CycloneDX")
        self.assertEqual(
            data["components"][0]["purl"], "pkg:pypi/six@1.16.0"
        )

    def test_cli_cyclonedx_verify_reports_mismatches(self):
        self.write("requirements.txt", "requests==2.31.0\n")
        result = run_cli("cyclonedx", str(self.target), "-o", str(self.out))
        self.assertEqual(result.returncode, 0, result.stderr)
        (self.target / "requirements.txt").write_text(
            "requests==2.32.0\n", encoding="utf-8"
        )
        verified = run_cli(
            "cyclonedx-verify", str(self.target), str(self.out)
        )
        self.assertEqual(verified.returncode, 5)
        self.assertEqual(verified.stdout, "")
        self.assertIn("cyclonedx-verify failed", verified.stderr)
        self.assertIn("changed: requests 2.31.0 -> 2.32.0", verified.stderr)

    def test_cli_cyclonedx_timestamp_option_is_byte_identical(self):
        self.write("requirements.txt", "six==1.16.0\n")
        first = self.tmp / "first.json"
        second = self.tmp / "second.json"
        for out in (first, second):
            result = run_cli(
                "cyclonedx",
                str(self.target),
                "-o",
                str(out),
                "--timestamp",
                "2026-01-01T00:00:00Z",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        data = json.loads(first.read_text(encoding="utf-8"))
        self.assertEqual(
            data["metadata"]["timestamp"], "2026-01-01T00:00:00Z"
        )

    def test_cli_missing_target_is_rejected(self):
        result = run_cli(
            "cyclonedx", str(self.tmp / "nope"), "-o", str(self.out)
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("nope", result.stderr)
        self.assertFalse(self.out.exists())

    def test_cli_verify_missing_sbom_is_rejected(self):
        self.write("requirements.txt", "six==1.16.0\n")
        result = run_cli(
            "cyclonedx-verify", str(self.target), str(self.tmp / "absent.json")
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("absent.json", result.stderr)


class NoExternalProcessTests(unittest.TestCase):
    FORBIDDEN_IMPORTS = {
        "subprocess",
        "socket",
        "urllib",
        "http",
        "requests",
        "ftplib",
        "telnetlib",
    }

    def test_cyclonedx_module_imports_no_process_or_network_modules(self):
        source = (ROOT / "istari/saruman/cyclonedx.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(
                    alias.name.split(".")[0] for alias in node.names
                )
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(
            imported & self.FORBIDDEN_IMPORTS,
            f"istari/saruman/cyclonedx.py must not import "
            f"process/network modules: {imported}",
        )

    def test_describe_reports_offline_stdlib_only(self):
        from istari.saruman.cyclonedx import describe_cyclonedx

        info = describe_cyclonedx()
        self.assertEqual(info["status"], "implemented")
        self.assertEqual(info["wired_tools"], [])
        joined = " ".join(info["notes"]).lower()
        self.assertIn("cyclonedx", joined)
        self.assertIn("offline", joined)


class Pep508BranchTests(unittest.TestCase):
    """Documented parse_pep508 branches (audit finding
    R3-pep508-branches-untested)."""

    def test_direct_url_reference_yields_no_version(self):
        from istari.saruman.cyclonedx import parse_pep508

        name, extras, version = parse_pep508(
            "foo @ https://example.invalid/foo-1.0.tar.gz"
        )
        self.assertEqual((name, extras, version), ("foo", (), None))

    def test_unterminated_extras_raise(self):
        from istari.saruman.cyclonedx import CycloneDxError, parse_pep508

        with self.assertRaises(CycloneDxError) as ctx:
            parse_pep508("foo[bar")
        self.assertIn("unterminated extras", str(ctx.exception))

    def test_unparseable_specifier_raises(self):
        from istari.saruman.cyclonedx import CycloneDxError, parse_pep508

        with self.assertRaises(CycloneDxError) as ctx:
            parse_pep508("foo bogus")
        self.assertIn(
            "cannot parse version specifier", str(ctx.exception)
        )

    def test_triple_equals_is_an_exact_pin(self):
        from istari.saruman.cyclonedx import parse_pep508

        self.assertEqual(parse_pep508("foo===1.0")[2], "1.0")

    def test_not_equal_operator_is_not_an_exact_pin(self):
        from istari.saruman.cyclonedx import parse_pep508

        self.assertIsNone(parse_pep508("foo!=2.0")[2])
        self.assertEqual(parse_pep508("foo==1.0,!=1.1")[2], "1.0")


class TomllibImportFloorTests(unittest.TestCase):
    """The cyclonedx module must import on interpreters without
    tomllib (Python < 3.11); pyproject parsing then fails with a
    clear CycloneDxError (audit finding R3-tomllib-import-floor).

    The module is loaded standalone from its file so the pin targets
    this module's own import floor: the package ``__init__`` chain also
    pulls in ``harness.deterministic.adapters``, which carries a
    pre-existing module-scope tomllib import (predates the CycloneDX
    unit) outside this work unit's edit surface.
    """

    SCRIPT = "\n".join(
        (
            "import sys, tempfile, pathlib, importlib.util",
            "class Blocker:",
            "    def find_spec(self, name, path=None, target=None):",
            "        if name == 'tomllib':",
            "            raise ImportError('tomllib blocked by test')",
            "        return None",
            "sys.meta_path.insert(0, Blocker())",
            "root = pathlib.Path(sys.argv[1])",
            "spec = importlib.util.spec_from_file_location(",
            "    'cyclonedx_probe',",
            "    str(root / 'istari' / 'saruman' / 'cyclonedx.py'),",
            ")",
            "mod = importlib.util.module_from_spec(spec)",
            "spec.loader.exec_module(mod)",
            "build = mod.build_cyclonedx",
            "CycloneDxError = mod.CycloneDxError",
            "req_dir = pathlib.Path(tempfile.mkdtemp())",
            "(req_dir / 'requirements.txt').write_text('six==1.16.0\\n')",
            "sbom = build(req_dir, timestamp='2026-01-01T00:00:00Z')",
            "assert [c['purl'] for c in sbom['components']] == ['pkg:pypi/six@1.16.0']",
            "print('REQ-OK')",
            "py_dir = pathlib.Path(tempfile.mkdtemp())",
            "(py_dir / 'pyproject.toml').write_text(\"[project]\\ndependencies = ['x==1.0']\\n\")",
            "try:",
            "    build(py_dir)",
            "except CycloneDxError as exc:",
            "    assert 'tomllib' in str(exc), exc",
            "    print('PYPROJECT-ERROR-OK')",
            "else:",
            "    print('PYPROJECT-NO-ERROR')",
            "import shutil",
            "shutil.rmtree(req_dir, ignore_errors=True)",
            "shutil.rmtree(py_dir, ignore_errors=True)",
        )
    )

    def test_module_imports_and_pyproject_fails_clearly_without_tomllib(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT)
        result = subprocess.run(
            [sys.executable, "-c", self.SCRIPT, str(ROOT)],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(ROOT),
            env=env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("REQ-OK", result.stdout)
        self.assertIn("PYPROJECT-ERROR-OK", result.stdout)

    PACKAGE_SCRIPT = "\n".join(
        (
            "import sys, tempfile, pathlib",
            "class Blocker:",
            "    def find_spec(self, name, path=None, target=None):",
            "        if name == 'tomllib':",
            "            raise ImportError('tomllib blocked by test')",
            "        return None",
            "sys.meta_path.insert(0, Blocker())",
            "import istari.saruman",
            "from istari.saruman.cyclonedx import (",
            "    CycloneDxError, build_cyclonedx,",
            ")",
            "req_dir = pathlib.Path(tempfile.mkdtemp())",
            "(req_dir / 'requirements.txt').write_text('six==1.16.0\\n')",
            "sbom = build_cyclonedx(req_dir, timestamp='2026-01-01T00:00:00Z')",
            "assert [c['purl'] for c in sbom['components']] == ['pkg:pypi/six@1.16.0']",
            "print('REQ-OK')",
            "py_dir = pathlib.Path(tempfile.mkdtemp())",
            "(py_dir / 'pyproject.toml').write_text(\"[project]\\ndependencies = ['x==1.0']\\n\")",
            "try:",
            "    build_cyclonedx(py_dir)",
            "except CycloneDxError as exc:",
            "    assert 'tomllib' in str(exc), exc",
            "    print('PYPROJECT-ERROR-OK')",
            "else:",
            "    print('PYPROJECT-NO-ERROR')",
            "from harness.deterministic.adapters import review_dependencies",
            "dep_dir = pathlib.Path(tempfile.mkdtemp())",
            "(dep_dir / 'pyproject.toml').write_text(\"[project]\\ndependencies = ['x==1.0']\\n\")",
            "result = review_dependencies(dep_dir, [{'path': 'pyproject.toml'}], {})",
            "assert any(",
            "    r['kind'] == 'unparsed_manifest' and 'tomllib' in r['detail']",
            "    for r in result['risks']), result['risks']",
            "print('ADAPTERS-DEGRADE-OK')",
            "import shutil",
            "shutil.rmtree(req_dir, ignore_errors=True)",
            "shutil.rmtree(py_dir, ignore_errors=True)",
            "shutil.rmtree(dep_dir, ignore_errors=True)",
        )
    )

    def test_package_imports_and_pyproject_fails_clearly_without_tomllib(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT)
        result = subprocess.run(
            [sys.executable, "-c", self.PACKAGE_SCRIPT],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=str(ROOT),
            env=env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("REQ-OK", result.stdout)
        self.assertIn("PYPROJECT-ERROR-OK", result.stdout)
        self.assertIn("ADAPTERS-DEGRADE-OK", result.stdout)


class TrailingNewlineTests(unittest.TestCase):
    """Audit findings R2-NO-TRAILING-NEWLINE / R3-missing-trailing-newline."""

    def test_source_and_test_files_end_with_newline(self):
        for rel in (
            "istari/saruman/cyclonedx.py",
            "tests/test_istari_saruman_cyclonedx.py",
        ):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertTrue(
                text.endswith("\n"), f"{rel} lacks a trailing newline"
            )


class PublicApiTests(unittest.TestCase):
    def test_package_exports_cyclonedx_names(self):
        from istari import saruman

        for name in (
            "CycloneDxError",
            "build_cyclonedx",
            "describe_cyclonedx",
            "load_cyclonedx",
            "verify_cyclonedx",
            "write_cyclonedx",
        ):
            self.assertIn(name, saruman.__all__, f"missing export {name}")
            self.assertTrue(hasattr(saruman, name))


if __name__ == "__main__":
    unittest.main()
