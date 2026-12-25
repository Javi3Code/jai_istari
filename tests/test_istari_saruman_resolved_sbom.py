"""Tests for the Saruman resolved-dependency SBOM (W5 T5.2).

Every test asserts observable behaviour of the public interface only:

- operator grants are parsed strictly from JSON into real
  :class:`~istari.saruman.provenance.VerifierGrant` objects (argv lists,
  never shell strings, no auto-install, no implicit PATH fallback);
- :func:`build_resolved_sbom` runs ONLY operator-granted verifiers through
  the existing fail-closed ``run_verifier`` path (injectable for tests);
  a missing/empty grant set is ``unavailable`` and NEVER a clean pass
  (skip != clean);
- syft JSON output is parsed into deterministic PEP 503-normalized
  components; malformed/timeout/failed/unavailable verifier output fails
  closed;
- :func:`compare_with_declared` diffs declared (CycloneDX manifest) vs
  resolved components deterministically and skips — never passes — when
  the resolved SBOM is not verified;
- the ``resolved-sbom`` CLI subcommand exits 0 only when the resolved SBOM
  is verified, 5 on skipped/failed/unavailable, 2 on usage/parse errors.

Tests use fake verifier scripts in temp directories: no real syft, no
network, nothing is installed or downloaded.
"""

import ast
import json
import os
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


# A deterministic syft-style JSON payload (stdout form).
SYFT_PAYLOAD = {
    "source": {"name": "fake-syft", "version": "0.0.0"},
    "artifacts": [
        {
            "id": "1",
            "name": "Flask",
            "version": "2.3.1",
            "type": "python",
            "purl": "pkg:pypi/Flask@2.3.1",
        },
        {
            "id": "2",
            "name": "zope.interface",
            "version": "6.0",
            "type": "python",
            "purl": "pkg:pypi/zope-interface@6.0",
        },
    ],
}


def verifier_ok(payload=None, text=None):
    """Fake verifier returning a successful run_verifier-shaped result."""
    if text is None:
        text = json.dumps(payload if payload is not None else SYFT_PAYLOAD)
    return {
        "tool": "syft",
        "status": "ok",
        "returncode": 0,
        "stdout": text,
        "stderr": "",
        "stdout_truncated": False,
        "stderr_truncated": False,
        "reasons": [],
    }


def verifier_status(status, tool="syft"):
    return {
        "tool": tool,
        "status": status,
        "returncode": None if status != "failed" else 1,
        "stdout": "",
        "stderr": "",
        "stdout_truncated": False,
        "stderr_truncated": False,
        "reasons": [f"verifier_{status}:{tool}"],
    }


class ResolvedSbomTestCase(unittest.TestCase):
    """Base case with an isolated temporary directory."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.target = self.tmp / "target"
        self.target.mkdir()

    def write(self, rel: str, content: str) -> Path:
        path = self.target / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def write_grants(self, entries, name="grants.json"):
        path = self.tmp / name
        path.write_text(json.dumps(entries), encoding="utf-8")
        return path

    def write_fake_verifier(self, name, body):
        script = self.tmp / name
        script.write_text(body, encoding="utf-8")
        script.chmod(0o755)
        return script

    def syft_grant(self, command=None):
        from istari.saruman.provenance import VerifierGrant

        if command is None:
            command = (str(self.tmp / "fake-syft"), "dir", str(self.target))
        return VerifierGrant(tool="syft", command=tuple(command))


# ---------------------------------------------------------------------------
# load_grants: strict JSON parsing into real VerifierGrant objects.
# ---------------------------------------------------------------------------


class LoadGrantsTests(ResolvedSbomTestCase):
    def test_valid_grant_file_parses_into_verifier_grants(self):
        from istari.saruman.provenance import VerifierGrant
        from istari.saruman.resolved_sbom import load_grants

        path = self.write_grants(
            [
                {
                    "tool": "syft",
                    "command": ["/opt/fake-syft", "dir", "."],
                    "timeout_seconds": 30,
                }
            ]
        )
        grants = load_grants(path)
        self.assertEqual(len(grants), 1)
        self.assertIsInstance(grants[0], VerifierGrant)
        self.assertEqual(grants[0].tool, "syft")
        self.assertEqual(grants[0].command, ("/opt/fake-syft", "dir", "."))
        self.assertEqual(grants[0].timeout_seconds, 30)

    def test_timeout_seconds_defaults_when_absent(self):
        from istari.saruman.resolved_sbom import load_grants

        path = self.write_grants(
            [{"tool": "syft", "command": ["/opt/fake-syft"]}]
        )
        grants = load_grants(path)
        self.assertEqual(grants[0].timeout_seconds, 60.0)

    def test_missing_file_rejected(self):
        from istari.saruman.resolved_sbom import (
            ResolvedSbomError,
            load_grants,
        )

        with self.assertRaises(ResolvedSbomError):
            load_grants(self.tmp / "no-such-grants.json")

    def test_malformed_json_rejected(self):
        from istari.saruman.resolved_sbom import (
            ResolvedSbomError,
            load_grants,
        )

        path = self.tmp / "broken.json"
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(ResolvedSbomError):
            load_grants(path)

    def test_non_list_document_rejected(self):
        from istari.saruman.resolved_sbom import (
            ResolvedSbomError,
            load_grants,
        )

        path = self.tmp / "obj.json"
        path.write_text(json.dumps({"tool": "syft"}), encoding="utf-8")
        with self.assertRaises(ResolvedSbomError):
            load_grants(path)

    def test_shell_string_command_rejected(self):
        # never a shell string: command must be an argv list
        from istari.saruman.resolved_sbom import (
            ResolvedSbomError,
            load_grants,
        )

        path = self.write_grants(
            [{"tool": "syft", "command": "syft dir ."}]
        )
        with self.assertRaises(ResolvedSbomError):
            load_grants(path)

    def test_unknown_tool_rejected(self):
        from istari.saruman.resolved_sbom import (
            ResolvedSbomError,
            load_grants,
        )

        path = self.write_grants(
            [{"tool": "curl", "command": ["curl", "http://x"]}]
        )
        with self.assertRaises(ResolvedSbomError):
            load_grants(path)

    def test_invalid_timeout_rejected(self):
        from istari.saruman.resolved_sbom import (
            ResolvedSbomError,
            load_grants,
        )

        path = self.write_grants(
            [
                {
                    "tool": "syft",
                    "command": ["x"],
                    "timeout_seconds": -5,
                }
            ]
        )
        with self.assertRaises(ResolvedSbomError):
            load_grants(path)

    def test_missing_required_field_rejected(self):
        from istari.saruman.resolved_sbom import (
            ResolvedSbomError,
            load_grants,
        )

        path = self.write_grants([{"tool": "syft"}])
        with self.assertRaises(ResolvedSbomError):
            load_grants(path)

    def test_empty_list_is_valid_parse(self):
        from istari.saruman.resolved_sbom import load_grants

        path = self.write_grants([])
        self.assertEqual(load_grants(path), [])


# ---------------------------------------------------------------------------
# build_resolved_sbom: operator-granted syft, fail-closed, skip != clean.
# ---------------------------------------------------------------------------


class BuildResolvedSbomTests(ResolvedSbomTestCase):
    def test_no_grants_is_unavailable_never_clean(self):
        from istari.saruman.resolved_sbom import build_resolved_sbom

        calls = []

        def verifier(grant):
            calls.append(grant)
            return verifier_ok()

        result = build_resolved_sbom(
            self.target, grants=[], verifier=verifier
        )
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["ok"])
        self.assertTrue(result["skip_is_not_clean"])
        self.assertEqual(
            result["reason"], "no operator-verified SBOM grant supplied"
        )
        self.assertEqual(result["components"], [])
        self.assertEqual(calls, [], "no verifier may run without a grant")

    def test_no_syft_grant_is_unavailable_never_clean(self):
        from istari.saruman.provenance import VerifierGrant
        from istari.saruman.resolved_sbom import build_resolved_sbom

        grant = VerifierGrant(tool="cosign", command=("cosign", "verify"))
        result = build_resolved_sbom(
            self.target, grants=[grant], verifier=lambda g: verifier_ok()
        )
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["ok"])
        self.assertTrue(result["skip_is_not_clean"])

    def test_valid_syft_json_yields_normalized_components(self):
        from istari.saruman.resolved_sbom import build_resolved_sbom

        result = build_resolved_sbom(
            self.target,
            grants=[self.syft_grant()],
            verifier=lambda g: verifier_ok(),
        )
        self.assertEqual(result["status"], "verified")
        self.assertTrue(result["ok"])
        self.assertFalse(result["skip_is_not_clean"])
        self.assertEqual(result["components"], [
            {
                "name": "flask",
                "version": "2.3.1",
                "purl": "pkg:pypi/Flask@2.3.1",
                "type": "python",
            },
            {
                "name": "zope-interface",
                "version": "6.0",
                "purl": "pkg:pypi/zope-interface@6.0",
                "type": "python",
            },
        ])
        self.assertEqual(result["tools"], ["syft"])
        self.assertTrue(result["advisory_only"])
        self.assertEqual(result["escalation"], "human")
        self.assertFalse(result["auto_remediation"])

    def test_components_are_deterministic(self):
        from istari.saruman.resolved_sbom import build_resolved_sbom

        first = build_resolved_sbom(
            self.target,
            grants=[self.syft_grant()],
            verifier=lambda g: verifier_ok(),
        )
        second = build_resolved_sbom(
            self.target,
            grants=[self.syft_grant()],
            verifier=lambda g: verifier_ok(),
        )
        self.assertEqual(first, second)

    def test_output_file_via_o_flag(self):
        from istari.saruman.resolved_sbom import build_resolved_sbom

        out = self.tmp / "syft-out.json"
        out.write_text(json.dumps(SYFT_PAYLOAD), encoding="utf-8")
        grant = self.syft_grant(
            command=(str(self.tmp / "fake-syft"), "-o", str(out))
        )
        result = build_resolved_sbom(
            self.target, grants=[grant], verifier=lambda g: verifier_ok()
        )
        self.assertEqual(result["status"], "verified")
        self.assertEqual(len(result["components"]), 2)

    def test_relative_output_file_resolves_against_root(self):
        from istari.saruman.resolved_sbom import build_resolved_sbom

        out = self.tmp / "rooted" / "syft.json"
        out.parent.mkdir()
        out.write_text(json.dumps(SYFT_PAYLOAD), encoding="utf-8")
        grant = self.syft_grant(
            command=(str(self.tmp / "fake-syft"), "-o", "syft.json")
        )
        result = build_resolved_sbom(
            self.target,
            grants=[grant],
            root=self.tmp / "rooted",
            verifier=lambda g: verifier_ok(),
        )
        self.assertEqual(result["status"], "verified")
        self.assertEqual(len(result["components"]), 2)

    def test_missing_output_file_fails_closed(self):
        from istari.saruman.resolved_sbom import build_resolved_sbom

        grant = self.syft_grant(
            command=(
                str(self.tmp / "fake-syft"),
                "-o",
                str(self.tmp / "absent.json"),
            )
        )
        result = build_resolved_sbom(
            self.target, grants=[grant], verifier=lambda g: verifier_ok()
        )
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["ok"])
        self.assertTrue(result["skip_is_not_clean"])

    def test_unavailable_verifier_fails_closed(self):
        from istari.saruman.resolved_sbom import build_resolved_sbom

        result = build_resolved_sbom(
            self.target,
            grants=[self.syft_grant()],
            verifier=lambda g: verifier_status("unavailable"),
        )
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["ok"])
        self.assertTrue(result["skip_is_not_clean"])
        self.assertEqual(result["components"], [])

    def test_failed_verifier_fails_closed(self):
        from istari.saruman.resolved_sbom import build_resolved_sbom

        result = build_resolved_sbom(
            self.target,
            grants=[self.syft_grant()],
            verifier=lambda g: verifier_status("failed"),
        )
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["ok"])
        self.assertTrue(result["skip_is_not_clean"])

    def test_timeout_verifier_fails_closed(self):
        from istari.saruman.resolved_sbom import build_resolved_sbom

        result = build_resolved_sbom(
            self.target,
            grants=[self.syft_grant()],
            verifier=lambda g: verifier_status("timeout"),
        )
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["ok"])
        self.assertTrue(result["skip_is_not_clean"])

    def test_malformed_json_fails_closed(self):
        from istari.saruman.resolved_sbom import build_resolved_sbom

        result = build_resolved_sbom(
            self.target,
            grants=[self.syft_grant()],
            verifier=lambda g: verifier_ok(text="{not json"),
        )
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["ok"])
        self.assertTrue(result["skip_is_not_clean"])

    def test_artifact_missing_required_field_fails_closed(self):
        from istari.saruman.resolved_sbom import build_resolved_sbom

        payload = {"artifacts": [{"name": "flask", "version": "2.3.1"}]}
        result = build_resolved_sbom(
            self.target,
            grants=[self.syft_grant()],
            verifier=lambda g: verifier_ok(payload=payload),
        )
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["ok"])
        self.assertTrue(result["skip_is_not_clean"])

    def test_component_cap_fails_closed(self):
        from istari.saruman import resolved_sbom
        from istari.saruman.resolved_sbom import build_resolved_sbom

        cap = resolved_sbom.MAX_RESOLVED_COMPONENTS
        payload = {
            "artifacts": [
                {
                    "name": f"pkg{i:06d}",
                    "version": "1.0.0",
                    "type": "python",
                    "purl": f"pkg:pypi/pkg{i:06d}@1.0.0",
                }
                for i in range(cap + 1)
            ]
        }
        result = build_resolved_sbom(
            self.target,
            grants=[self.syft_grant()],
            verifier=lambda g: verifier_ok(payload=payload),
        )
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["ok"])
        self.assertTrue(result["skip_is_not_clean"])

    def test_non_syft_grant_failure_fails_closed(self):
        from istari.saruman.provenance import VerifierGrant
        from istari.saruman.resolved_sbom import build_resolved_sbom

        syft = self.syft_grant()
        cosign = VerifierGrant(tool="cosign", command=("cosign", "verify"))
        results = {"syft": verifier_ok(), "cosign": verifier_status("failed", "cosign")}

        def verifier(grant):
            return results[grant.tool]

        result = build_resolved_sbom(
            self.target, grants=[syft, cosign], verifier=verifier
        )
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["ok"])
        self.assertTrue(result["skip_is_not_clean"])

    def test_invalid_grants_type_rejected(self):
        from istari.saruman.resolved_sbom import (
            ResolvedSbomError,
            build_resolved_sbom,
        )

        with self.assertRaises(ResolvedSbomError):
            build_resolved_sbom(self.target, grants="syft dir .")
        with self.assertRaises(ResolvedSbomError):
            build_resolved_sbom(self.target, grants=["not-a-grant"])

    def test_default_verifier_is_run_verifier(self):
        # The injectable verifier defaults to the real fail-closed path:
        # with a grant pointing at a nonexistent executable it must report
        # unavailable (never clean) and never install anything.
        from istari.saruman import resolved_sbom
        from istari.saruman.provenance import run_verifier

        self.assertIs(resolved_sbom.DEFAULT_VERIFIER, run_verifier)
        grant = self.syft_grant(
            command=(str(self.tmp / "definitely-not-installed"), "dir")
        )
        result = resolved_sbom.build_resolved_sbom(
            self.target, grants=[grant]
        )
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["ok"])
        self.assertTrue(result["skip_is_not_clean"])


# ---------------------------------------------------------------------------
# compare_with_declared: declared vs resolved diff, skip != clean.
# ---------------------------------------------------------------------------


class CompareWithDeclaredTests(ResolvedSbomTestCase):
    def verified_result(self):
        from istari.saruman.resolved_sbom import build_resolved_sbom

        return build_resolved_sbom(
            self.target,
            grants=[self.syft_grant()],
            verifier=lambda g: verifier_ok(),
        )

    def test_unverified_resolved_is_skipped_never_clean(self):
        from istari.saruman.resolved_sbom import compare_with_declared

        for resolved in (
            {"status": "unavailable", "ok": False, "components": []},
            {"status": "failed", "ok": False, "components": []},
        ):
            report = compare_with_declared(self.target, resolved)
            self.assertFalse(report["checked"])
            self.assertEqual(report["status"], "skipped")
            self.assertTrue(report["skip_is_not_clean"])
            self.assertFalse(report["ok"])
            self.assertTrue(report["advisory_only"])
            self.assertEqual(report["escalation"], "human")
            self.assertFalse(report["auto_remediation"])

    def test_exact_match_is_clean(self):
        from istari.saruman.resolved_sbom import compare_with_declared

        self.write("requirements.txt", "flask==2.3.1\nzope.interface==6.0\n")
        report = compare_with_declared(self.target, self.verified_result())
        self.assertTrue(report["checked"])
        self.assertEqual(report["status"], "compared")
        self.assertTrue(report["ok"])
        self.assertEqual(report["missing_declared"], [])
        self.assertEqual(report["undeclared_resolved"], [])
        self.assertEqual(report["version_mismatches"], [])

    def test_pep503_normalization_matches_across_sides(self):
        from istari.saruman.resolved_sbom import compare_with_declared

        # declared with raw casing/underscores, resolved normalized
        self.write(
            "requirements.txt", "Flask==2.3.1\nzope_interface==6.0\n"
        )
        report = compare_with_declared(self.target, self.verified_result())
        self.assertTrue(report["ok"])
        self.assertEqual(report["missing_declared"], [])
        self.assertEqual(report["undeclared_resolved"], [])

    def test_missing_and_undeclared_and_mismatch_reported(self):
        from istari.saruman.resolved_sbom import compare_with_declared

        # declared: requests==2.31.0 (missing from resolved),
        #           flask==2.3.0 (version mismatch vs resolved 2.3.1)
        # resolved also carries zope.interface (undeclared).
        self.write("requirements.txt", "requests==2.31.0\nflask==2.3.0\n")
        report = compare_with_declared(self.target, self.verified_result())
        self.assertFalse(report["ok"])
        self.assertEqual(report["missing_declared"], ["requests"])
        self.assertEqual(report["undeclared_resolved"], ["zope-interface"])
        self.assertEqual(
            report["version_mismatches"],
            [
                {
                    "name": "flask",
                    "declared_versions": ["2.3.0"],
                    "resolved_versions": ["2.3.1"],
                }
            ],
        )

    def test_report_is_deterministic(self):
        from istari.saruman.resolved_sbom import compare_with_declared

        self.write("requirements.txt", "requests==2.31.0\n")
        resolved = self.verified_result()
        first = compare_with_declared(self.target, resolved)
        second = compare_with_declared(self.target, resolved)
        self.assertEqual(first, second)

    def test_explicit_sbom_argument_is_used(self):
        from istari.saruman.cyclonedx import build_cyclonedx
        from istari.saruman.resolved_sbom import compare_with_declared

        self.write("requirements.txt", "six==1.16.0\n")
        sbom = build_cyclonedx(self.target, timestamp="2026-01-01T00:00:00Z")
        report = compare_with_declared(
            self.target, self.verified_result(), sbom=sbom
        )
        # six is declared but not resolved; flask/zope-interface undeclared
        self.assertFalse(report["ok"])
        self.assertEqual(report["missing_declared"], ["six"])
        self.assertEqual(
            report["undeclared_resolved"], ["flask", "zope-interface"]
        )


# ---------------------------------------------------------------------------
# CLI: resolved-sbom subcommand exit codes and deterministic JSON.
# ---------------------------------------------------------------------------


class CliResolvedSbomTests(ResolvedSbomTestCase):
    def setUp(self):
        super().setUp()
        self.grants_path = self.tmp / "grants.json"

    def write_syft_script(self, body):
        script = self.tmp / "fake-syft"
        script.write_text(body, encoding="utf-8")
        script.chmod(0o755)
        return script

    def write_grants_for(self, script, extra=()):
        entry = {
            "tool": "syft",
            "command": [str(script), "dir", str(self.target), *extra],
        }
        self.grants_path.write_text(json.dumps([entry]), encoding="utf-8")

    def test_cli_exit_0_on_verified_matching_sbom(self):
        self.write("requirements.txt", "flask==2.3.1\nzope.interface==6.0\n")
        script = self.write_syft_script(
            "#!/bin/sh\ncat <<'EOF'\n"
            + json.dumps(SYFT_PAYLOAD)
            + "\nEOF\n"
        )
        self.write_grants_for(script)
        result = run_cli(
            "resolved-sbom",
            "--target",
            str(self.target),
            "--grant-json",
            str(self.grants_path),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["resolved"]["status"], "verified")
        self.assertTrue(report["resolved"]["ok"])
        self.assertEqual(report["comparison"]["status"], "compared")
        self.assertTrue(report["comparison"]["ok"])

    def test_cli_exit_0_with_out_file_writes_deterministic_json(self):
        self.write("requirements.txt", "flask==2.3.1\nzope.interface==6.0\n")
        script = self.write_syft_script(
            "#!/bin/sh\ncat <<'EOF'\n"
            + json.dumps(SYFT_PAYLOAD)
            + "\nEOF\n"
        )
        self.write_grants_for(script)
        out = self.tmp / "report.json"
        result = run_cli(
            "resolved-sbom",
            "--target",
            str(self.target),
            "--grant-json",
            str(self.grants_path),
            "--out",
            str(out),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(out.is_file())
        report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["resolved"]["status"], "verified")

    def test_cli_exit_5_when_verifier_unavailable(self):
        # skip != clean: a grant pointing at a missing executable must
        # never exit 0 and never install anything.
        self.write("requirements.txt", "flask==2.3.1\n")
        self.write_grants_for(self.tmp / "definitely-not-installed")
        result = run_cli(
            "resolved-sbom",
            "--target",
            str(self.target),
            "--grant-json",
            str(self.grants_path),
        )
        self.assertEqual(result.returncode, 5)
        report = json.loads(result.stdout)
        self.assertEqual(report["resolved"]["status"], "unavailable")
        self.assertFalse(report["resolved"]["ok"])
        self.assertTrue(report["resolved"]["skip_is_not_clean"])
        self.assertFalse(report["comparison"]["checked"])
        self.assertTrue(report["comparison"]["skip_is_not_clean"])
        self.assertFalse(
            (self.tmp / "definitely-not-installed").exists(),
            "the tool must never be installed or created",
        )

    def test_cli_exit_5_when_verifier_fails(self):
        self.write("requirements.txt", "flask==2.3.1\n")
        script = self.write_syft_script("#!/bin/sh\nexit 3\n")
        self.write_grants_for(script)
        result = run_cli(
            "resolved-sbom",
            "--target",
            str(self.target),
            "--grant-json",
            str(self.grants_path),
        )
        self.assertEqual(result.returncode, 5)
        report = json.loads(result.stdout)
        self.assertEqual(report["resolved"]["status"], "failed")
        self.assertFalse(report["resolved"]["ok"])

    def test_cli_exit_5_on_empty_grant_list(self):
        self.write("requirements.txt", "flask==2.3.1\n")
        self.grants_path.write_text("[]", encoding="utf-8")
        result = run_cli(
            "resolved-sbom",
            "--target",
            str(self.target),
            "--grant-json",
            str(self.grants_path),
        )
        self.assertEqual(result.returncode, 5)
        report = json.loads(result.stdout)
        self.assertEqual(report["resolved"]["status"], "unavailable")
        self.assertEqual(
            report["resolved"]["reason"],
            "no operator-verified SBOM grant supplied",
        )

    def test_cli_exit_2_on_missing_grant_file(self):
        self.write("requirements.txt", "flask==2.3.1\n")
        result = run_cli(
            "resolved-sbom",
            "--target",
            str(self.target),
            "--grant-json",
            str(self.tmp / "absent.json"),
        )
        self.assertEqual(result.returncode, 2)

    def test_cli_exit_2_on_malformed_grant_file(self):
        self.write("requirements.txt", "flask==2.3.1\n")
        self.grants_path.write_text("{not json", encoding="utf-8")
        result = run_cli(
            "resolved-sbom",
            "--target",
            str(self.target),
            "--grant-json",
            str(self.grants_path),
        )
        self.assertEqual(result.returncode, 2)

    def test_cli_exit_2_on_shell_string_command(self):
        self.write("requirements.txt", "flask==2.3.1\n")
        self.grants_path.write_text(
            json.dumps([{"tool": "syft", "command": "syft dir ."}]),
            encoding="utf-8",
        )
        result = run_cli(
            "resolved-sbom",
            "--target",
            str(self.target),
            "--grant-json",
            str(self.grants_path),
        )
        self.assertEqual(result.returncode, 2)

    def test_cli_exit_2_on_missing_target(self):
        # A working verifier but an invalid target directory is a usage
        # error: the declared-manifest comparison cannot run.
        script = self.write_syft_script(
            "#!/bin/sh\ncat <<'EOF'\n"
            + json.dumps(SYFT_PAYLOAD)
            + "\nEOF\n"
        )
        self.write_grants_for(script)
        result = run_cli(
            "resolved-sbom",
            "--target",
            str(self.tmp / "no-such-dir"),
            "--grant-json",
            str(self.grants_path),
        )
        self.assertEqual(result.returncode, 2)

    def test_cli_existing_subcommands_unchanged(self):
        # PRESERVE: the cyclonedx subcommand still behaves as before.
        self.write("requirements.txt", "six==1.16.0\n")
        out = self.tmp / "sbom.json"
        result = run_cli("cyclonedx", str(self.target), "-o", str(out))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "cyclonedx ok: 1 components\n")
        verified = run_cli(
            "cyclonedx-verify", str(self.target), str(out)
        )
        self.assertEqual(verified.returncode, 0, verified.stderr)


# ---------------------------------------------------------------------------
# Import hygiene: no network, no shell, no auto-install.
# ---------------------------------------------------------------------------


class ImportHygieneTests(unittest.TestCase):
    def test_module_imports_no_network_or_install_modules(self):
        source = (ROOT / "istari/saruman/resolved_sbom.py").read_text(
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
            imported & {"socket", "urllib", "http", "requests"},
            f"resolved_sbom must not import network modules: {imported}",
        )
        self.assertNotIn("shell=True", source)
        lowered = source.lower()
        for forbidden in ("pip install", "pip3 install", "wget ", "curl "):
            self.assertNotIn(forbidden, lowered)

    def test_import_has_no_side_effects(self):
        result = subprocess.run(
            [sys.executable, "-c", "import istari.saruman.resolved_sbom"],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=str(ROOT),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()