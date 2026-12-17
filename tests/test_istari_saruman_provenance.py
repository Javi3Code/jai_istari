"""Tests for the designed-but-inert Saruman provenance/SBOM gate (Loop 3 / T3).

Every test here asserts observable behaviour of the public interface only:
the gate is a design contract, it never signs, verifies with external tools,
spawns processes, touches the network or writes files. Nothing in this module
may wire cosign, Syft, SLSA verifiers or any other provenance tool.
"""

import ast
import subprocess
import sys
import unittest
from pathlib import Path

from istari.saruman.provenance import (
    Artifact,
    ProvenanceError,
    ProvenanceRecord,
    describe,
    evaluate_provenance,
)

VALID_SHA = "a" * 64


def make_artifact(**overrides):
    fields = {"name": "example-app", "sha256": VALID_SHA, "source": "local-build"}
    fields.update(overrides)
    return Artifact(**fields)


def make_record(**overrides):
    fields = {
        "artifact": make_artifact(),
        "sbom_present": True,
        "signature_verified": True,
        "slsa_level": 2,
    }
    fields.update(overrides)
    return ProvenanceRecord(**fields)


class ArtifactValidationTests(unittest.TestCase):
    def test_invalid_artifact_hash_rejected(self):
        # uppercase hex is not accepted: exactly 64 lowercase hex chars
        with self.assertRaises(ProvenanceError):
            make_artifact(sha256="A" * 64)
        # wrong length
        with self.assertRaises(ProvenanceError):
            make_artifact(sha256="a" * 63)
        with self.assertRaises(ProvenanceError):
            make_artifact(sha256="a" * 65)
        # non-hex characters
        with self.assertRaises(ProvenanceError):
            make_artifact(sha256="g" * 64)
        # non-string
        with self.assertRaises(ProvenanceError):
            make_artifact(sha256=12345)

    def test_invalid_artifact_name_or_source_rejected(self):
        with self.assertRaises(ProvenanceError):
            make_artifact(name="")
        with self.assertRaises(ProvenanceError):
            make_artifact(name="   ")
        with self.assertRaises(ProvenanceError):
            make_artifact(name=42)
        with self.assertRaises(ProvenanceError):
            make_artifact(source="")
        with self.assertRaises(ProvenanceError):
            make_artifact(source=None)

    def test_valid_artifact_accepted(self):
        artifact = make_artifact()
        artifact.validate()
        self.assertEqual(artifact.name, "example-app")


class RecordValidationTests(unittest.TestCase):
    def test_invalid_slsa_level_rejected(self):
        with self.assertRaises(ProvenanceError):
            make_record(slsa_level=-1)
        with self.assertRaises(ProvenanceError):
            make_record(slsa_level=5)
        with self.assertRaises(ProvenanceError):
            make_record(slsa_level="2")
        with self.assertRaises(ProvenanceError):
            make_record(slsa_level=True)
        # boundaries 0 and 4 are valid
        make_record(slsa_level=0).validate()
        make_record(slsa_level=4).validate()

    def test_signature_without_sbom_rejected(self):
        # signature_verified=True requires sbom_present=True
        with self.assertRaises(ProvenanceError):
            make_record(sbom_present=False, signature_verified=True)

    def test_invalid_flags_rejected(self):
        with self.assertRaises(ProvenanceError):
            make_record(sbom_present="yes")
        with self.assertRaises(ProvenanceError):
            make_record(signature_verified=1)


class EvaluateProvenanceTests(unittest.TestCase):
    def test_valid_record_allowed(self):
        decision = evaluate_provenance(make_record())
        self.assertTrue(decision["allowed"])
        self.assertEqual(decision["reasons"], [])

    def test_missing_signature_denied(self):
        decision = evaluate_provenance(
            make_record(signature_verified=False)
        )
        self.assertFalse(decision["allowed"])
        self.assertIn("signature_not_verified", decision["reasons"])

    def test_missing_sbom_denied(self):
        decision = evaluate_provenance(
            make_record(sbom_present=False, signature_verified=False)
        )
        self.assertFalse(decision["allowed"])
        self.assertIn("sbom_missing", decision["reasons"])

    def test_low_slsa_level_denied(self):
        decision = evaluate_provenance(make_record(slsa_level=0))
        self.assertFalse(decision["allowed"])
        self.assertIn("slsa_level_below_1", decision["reasons"])

    def test_deterministic_output(self):
        record = make_record(signature_verified=False, slsa_level=0)
        first = evaluate_provenance(record)
        second = evaluate_provenance(record)
        self.assertEqual(first, second)
        self.assertEqual(list(first.keys()), list(second.keys()))
        # same key order for equal decisions, stable across calls
        self.assertEqual(
            list(first.keys()), ["allowed", "reasons", "slsa_level"]
        )

    def test_evaluate_does_not_execute(self):
        # evaluation is pure data inspection: no subprocess, no network,
        # no file access. The decision carries no executable payload.
        decision = evaluate_provenance(make_record())
        self.assertIsInstance(decision, dict)
        self.assertNotIn("command", decision)
        self.assertNotIn("action", decision)


class InertnessTests(unittest.TestCase):
    def test_describe_states_no_tools_wired(self):
        info = describe()
        self.assertEqual(info["status"], "designed-inert")
        self.assertEqual(info["wired_tools"], [])
        joined = " ".join(info["notes"]).lower()
        self.assertIn("cosign", joined)
        self.assertIn("syft", joined)
        self.assertIn("slsa", joined)
        self.assertIn("not installed", joined)
        self.assertIn("designed contract", joined)
        self.assertIn("offline verification", joined)

    def test_module_import_has_no_side_effects(self):
        # importing the module in a fresh interpreter must succeed, print
        # nothing, and must not import subprocess/socket/urllib at all.
        module_path = (
            Path(__file__).resolve().parent.parent
            / "istari"
            / "saruman"
            / "provenance.py"
        )
        source = module_path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertFalse(
            imported & {"subprocess", "socket", "urllib", "http", "requests"},
            f"provenance module must not import network/exec modules: {imported}",
        )

        result = subprocess.run(
            [sys.executable, "-c", "import istari.saruman.provenance"],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=str(module_path.resolve().parent.parent.parent),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()