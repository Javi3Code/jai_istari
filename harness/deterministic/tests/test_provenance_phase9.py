"""Behavior tests for phase-9 provenance verification (W2/T2.2).

Provenance verification is opt-in per evaluation: the phase-9 adapter
bundle may carry a provenance configuration (``manifest_path`` plus
optional ``root``, ``attestation_path``, ``expected_sha256``, ``grants``,
``verifier_deadline_seconds``). When configured, phase 9 verifies the
acquired tree against the Saruman SBOM manifest through
``istari.saruman.provenance`` and fails closed: a denied or unavailable
provenance check never passes phase 9 (skip is never clean).

These tests exercise the public 9-phase ``Pipeline.run`` /
``adapter_verify_outputs`` interface. The ``istari`` imports below are
function-local on purpose: the repository invariant
(``tests/test_governance_import_invariant.py``) forbids module-level
``istari`` imports anywhere under ``harness/`` — test files included.
"""

import builtins
import dataclasses
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness.deterministic import adapters
from harness.deterministic.models import Candidate, PhaseResult, PipelineContext
from harness.deterministic.phases import PHASES
from harness.deterministic.pipeline import ADAPTER_NAMES, Pipeline

COMMIT = "b" * 40


def make_candidate():
    return Candidate(
        owner="octocat", repo="Hello-World", commit=COMMIT, query="small repo"
    )


def stub_adapter(number, evidence):
    """A deterministic passing stub for one of phases 1-8."""
    spec = PHASES[number - 1]

    def adapter(ctx):
        return PhaseResult(
            number=spec.number,
            name=spec.name,
            passed=True,
            condition=spec.condition_to_advance,
            evidence=dict(evidence),
        )

    return adapter


class TestProvenancePhase9(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        (self.repo / "README.md").write_bytes(b"# demo\n")
        src = self.repo / "src"
        src.mkdir()
        (src / "app.py").write_bytes(b"print('hello')\n")
        # Function-local import: the harness import invariant forbids
        # module-level istari imports under harness/ (tests included).
        from istari.saruman import sbom as _sbom

        self.manifest_path = self.base / "sbom.json"
        _sbom.write_manifest(self.repo, self.manifest_path)

        self.tarball = self.base / "tarball.tar.gz"
        self.tarball.write_bytes(b"tarball-bytes")
        self.tarball_sha = hashlib.sha256(b"tarball-bytes").hexdigest()
        self.workdir = self.base / "work"

    def _download_evidence(self):
        return {
            "commit": COMMIT,
            "tarball_sha256": self.tarball_sha,
            "tarball_path": str(self.tarball),
            "root": str(self.repo),
        }

    def _stub_evidence(self):
        """Evidence the real phase-9 adapter accepts for phases 1-8."""
        return {
            1: {"results": 1},
            2: {"owner_verified": True},
            3: self._download_evidence(),
            4: {"no_execution": True, "file_count": 2, "inventory": []},
            5: {
                "analysis_completed": True,
                "scanners": [
                    {
                        "name": "semgrep",
                        "available": True,
                        "ok": True,
                        "findings": 0,
                        "summary": "clean",
                    }
                ],
                "gate": {"allow": True, "reasons": ["clean"]},
            },
            6: {
                "manifests": [],
                "declared": [],
                "risks": [],
                "blocking": [],
                "assessed": True,
            },
            7: {"unprivileged": True, "network": "denied"},
            8: {
                "commands": [{"argv": [sys.executable, "-m", "unittest"]}],
                "results": [
                    {
                        "argv": [sys.executable, "-m", "unittest"],
                        "exit_code": 0,
                        "timed_out": False,
                    }
                ],
                "no_secrets": True,
                "passed_tests": True,
                "test_outcome": "passed",
            },
        }

    def _full_evidence(self):
        """Complete phase-9 evidence for direct adapter_verify_outputs calls."""
        evidence = {
            "phase_conditions": [
                {
                    "number": spec.number,
                    "name": spec.name,
                    "condition": spec.condition_to_advance,
                    "passed": True,
                }
                for spec in PHASES[:8]
            ],
        }
        key_by_number = {
            3: "download",
            4: "inspect",
            5: "scan",
            6: "dependency_review",
            7: "build_sandbox",
            8: "run_tests",
        }
        stubs = self._stub_evidence()
        for number, key in key_by_number.items():
            evidence[key] = stubs[number]
        return evidence

    def _make_ctx(self):
        return PipelineContext(
            candidate=make_candidate(),
            workdir=self.workdir,
            evidence=self._full_evidence(),
        )

    def _run(self, provenance):
        """Run the full 9-phase pipeline with stubbed phases 1-8.

        Phase 9 stays the real adapter; the provenance config is threaded
        exactly the way ``default_adapters`` threads it, and
        ``dataclasses.replace`` (the flow layer's own composition tool)
        keeps working on the provenance-aware bundle.
        """
        overrides = {
            ADAPTER_NAMES[number - 1]: stub_adapter(number, evidence)
            for number, evidence in self._stub_evidence().items()
        }
        bundle = dataclasses.replace(
            adapters.default_adapters(provenance=provenance), **overrides
        )
        return Pipeline(bundle).run(make_candidate(), workdir=self.workdir)

    # -- verified path ----------------------------------------------------

    def test_valid_manifest_with_matching_digests_passes_phase9(self):
        result = self._run({"manifest_path": str(self.manifest_path)})
        self.assertTrue(result.passed)
        phase9 = result.phases[8]
        self.assertTrue(phase9.passed)
        prov = phase9.evidence["provenance"]
        self.assertEqual(prov["status"], "verified")
        self.assertEqual(prov["reasons"], [])
        provenance_check = next(
            check
            for check in phase9.evidence["checks"]
            if check["name"] == "provenance"
        )
        self.assertTrue(provenance_check["ok"])
        self.assertEqual(phase9.evidence["verdict"], "Evidence verified")
        # The structured record is durable pipeline evidence too.
        self.assertEqual(
            result.evidence["verify_results"]["provenance"]["status"],
            "verified",
        )
        json.dumps(result.evidence)

    def test_default_adapters_threads_provenance_config(self):
        config = {"manifest_path": str(self.manifest_path)}
        bundle = adapters.default_adapters(provenance=config)
        self.assertEqual(bundle.provenance, config)
        result = bundle.verify_outputs(self._make_ctx())
        self.assertTrue(result.passed)
        self.assertEqual(result.evidence["provenance"]["status"], "verified")
        # No config: the field stays None and phase 9 is untouched.
        plain = adapters.default_adapters()
        self.assertIsNone(plain.provenance)
        direct = plain.verify_outputs(self._make_ctx())
        self.assertTrue(direct.passed)
        self.assertNotIn("provenance", direct.evidence)

    def test_attestation_with_operator_claims_composes_through_verify_provenance(
        self,
    ):
        attestation = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {"name": "Hello-World", "digest": {"sha256": self.tarball_sha}}
            ],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {},
        }
        att_path = self.base / "attestation.json"
        att_path.write_text(json.dumps(attestation))
        config = {
            "manifest_path": str(self.manifest_path),
            "attestation_path": str(att_path),
            "signature_verified": True,
            "slsa_level": 2,
        }
        result = self._run(config)
        self.assertTrue(result.passed)
        prov = result.phases[8].evidence["provenance"]
        self.assertEqual(prov["status"], "verified")
        self.assertIn("attestation", prov["checks"])

    # -- fail-closed paths -------------------------------------------------

    def test_tampered_file_fails_phase9_closed(self):
        (self.repo / "src" / "app.py").write_bytes(b"print('tampered')\n")
        result = self._run({"manifest_path": str(self.manifest_path)})
        self.assertFalse(result.passed)
        phase9 = result.phases[8]
        prov = phase9.evidence["provenance"]
        self.assertEqual(prov["status"], "denied")
        self.assertTrue(
            any("digest_mismatch" in reason for reason in prov["reasons"])
        )
        self.assertIn("provenance", phase9.evidence["checks_failed"])
        self.assertEqual(phase9.evidence["verdict"], "Evidence not verified")
        self.assertIs(phase9.evidence["ok"], False)

    def test_mismatched_manifest_fails_phase9_closed(self):
        manifest = json.loads(self.manifest_path.read_text())
        manifest["files"][0]["sha256"] = "0" * 64
        self.manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n"
        )
        result = self._run({"manifest_path": str(self.manifest_path)})
        self.assertFalse(result.passed)
        prov = result.phases[8].evidence["provenance"]
        self.assertEqual(prov["status"], "denied")
        self.assertTrue(
            any("digest_mismatch" in reason for reason in prov["reasons"])
        )
        self.assertIn("provenance", result.phases[8].evidence["checks_failed"])

    def test_missing_manifest_denies_phase9(self):
        result = self._run({"manifest_path": str(self.base / "absent.json")})
        self.assertFalse(result.passed)
        prov = result.phases[8].evidence["provenance"]
        self.assertEqual(prov["status"], "denied")
        self.assertIn("sbom_manifest_invalid", prov["reasons"])

    def test_config_without_manifest_path_denies_phase9(self):
        result = self._run({})
        self.assertFalse(result.passed)
        prov = result.phases[8].evidence["provenance"]
        self.assertEqual(prov["status"], "denied")
        self.assertIn("manifest_path", prov["reason"])

    def test_missing_istari_import_is_unavailable_never_ok(self):
        real_import = builtins.__import__

        def blocking_import(name, *args, **kwargs):
            if name == "istari" or name.startswith("istari."):
                raise ModuleNotFoundError(f"No module named {name!r}", name=name)
            return real_import(name, *args, **kwargs)

        with mock.patch.object(
            builtins, "__import__", side_effect=blocking_import
        ):
            result = self._run({"manifest_path": str(self.manifest_path)})
        self.assertFalse(result.passed)
        phase9 = result.phases[8]
        prov = phase9.evidence["provenance"]
        self.assertEqual(prov["status"], "unavailable")
        self.assertIn("provenance", phase9.evidence["checks_failed"])
        self.assertEqual(phase9.evidence["verdict"], "Evidence not verified")

    def test_attestation_digest_mismatch_denies(self):
        attestation = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {"name": "Hello-World", "digest": {"sha256": "f" * 64}}
            ],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {},
        }
        att_path = self.base / "attestation.json"
        att_path.write_text(json.dumps(attestation))
        config = {
            "manifest_path": str(self.manifest_path),
            "attestation_path": str(att_path),
            "signature_verified": True,
            "slsa_level": 1,
        }
        result = self._run(config)
        self.assertFalse(result.passed)
        prov = result.phases[8].evidence["provenance"]
        self.assertEqual(prov["status"], "denied")
        self.assertIn("attestation_digest_mismatch", prov["reasons"])

    def test_unclaimed_signature_denies_even_with_valid_attestation(self):
        # Deny-side defaults: without the operator's explicit
        # signature_verified claim the record check denies even when the
        # attestation is structurally valid — fail closed, never a silent
        # pass.
        attestation = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                {"name": "Hello-World", "digest": {"sha256": self.tarball_sha}}
            ],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {},
        }
        att_path = self.base / "attestation.json"
        att_path.write_text(json.dumps(attestation))
        config = {
            "manifest_path": str(self.manifest_path),
            "attestation_path": str(att_path),
        }
        result = self._run(config)
        self.assertFalse(result.passed)
        prov = result.phases[8].evidence["provenance"]
        self.assertEqual(prov["status"], "denied")
        self.assertIn("signature_not_verified", prov["reasons"])

    def test_grants_are_never_run_without_verifier_grant_objects(self):
        # A raw string is not an operator-granted VerifierGrant: the
        # composition denies and no external process is ever spawned.
        config = {"manifest_path": str(self.manifest_path), "grants": ["cosign"]}
        with mock.patch.object(subprocess, "Popen") as popen:
            result = self._run(config)
        self.assertFalse(result.passed)
        prov = result.phases[8].evidence["provenance"]
        self.assertEqual(prov["status"], "denied")
        popen.assert_not_called()

    # -- unchanged behavior ------------------------------------------------

    def test_no_provenance_config_keeps_phase9_unchanged(self):
        result = self._run(None)
        self.assertTrue(result.passed)
        phase9 = result.phases[8]
        self.assertNotIn("provenance", phase9.evidence)
        self.assertNotIn("provenance", phase9.evidence["verdict"])
        self.assertNotIn(
            "provenance", [check["name"] for check in phase9.evidence["checks"]]
        )
        self.assertEqual(phase9.evidence["checks_failed"], [])
        # The public adapter signature stays callable with ctx only.
        direct = adapters.adapter_verify_outputs(self._make_ctx())
        self.assertTrue(direct.passed)
        self.assertNotIn("provenance", direct.evidence)


if __name__ == "__main__":
    unittest.main()