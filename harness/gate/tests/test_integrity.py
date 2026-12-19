"""Behaviour tests for SHA-256 integrity verification."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from harness.gate.integrity import (
    sha256_bytes,
    sha256_file,
    sha256_tree,
    verify_manifest,
)
from harness.gate.security_gate import evaluate_gate
from harness.probabilistic.interfaces import GateEvidence

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


class Sha256Tests(unittest.TestCase):
    def test_sha256_bytes_known_vectors(self):
        self.assertEqual(sha256_bytes(b""), EMPTY_SHA256)
        self.assertEqual(sha256_bytes(b"abc"), ABC_SHA256)

    def test_sha256_file_matches_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data.bin"
            path.write_bytes(b"abc")
            self.assertEqual(sha256_file(path), ABC_SHA256)

    def test_sha256_tree_returns_sorted_relative_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "b.txt").write_bytes(b"abc")
            (root / "nested").mkdir()
            (root / "nested" / "a.txt").write_bytes(b"")
            tree = sha256_tree(root)
            self.assertEqual(list(tree), ["b.txt", "nested/a.txt"])
            self.assertEqual(tree["b.txt"], ABC_SHA256)
            self.assertEqual(tree["nested/a.txt"], EMPTY_SHA256)
            self.assertEqual(tree["b.txt"], hashlib.sha256(b"abc").hexdigest())


class VerifyManifestTests(unittest.TestCase):
    def test_clean_tree_has_no_mismatches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_bytes(b"abc")
            (root / "nested").mkdir()
            (root / "nested" / "b.txt").write_bytes(b"")
            manifest = {"a.txt": ABC_SHA256, "nested/b.txt": EMPTY_SHA256}
            self.assertEqual(verify_manifest(root, manifest), [])

    def test_modified_file_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_bytes(b"tampered")
            tampered_hash = hashlib.sha256(b"tampered").hexdigest()
            mismatches = verify_manifest(root, {"a.txt": ABC_SHA256})
            self.assertEqual(
                mismatches,
                [f"a.txt: hash mismatch (expected {ABC_SHA256}, got {tampered_hash})"],
            )

    def test_missing_and_unexpected_files_are_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_bytes(b"abc")
            (root / "extra.txt").write_bytes(b"x")
            mismatches = verify_manifest(
                root, {"a.txt": ABC_SHA256, "missing.txt": EMPTY_SHA256}
            )
            self.assertEqual(
                mismatches,
                [
                    f"missing.txt: missing (expected {EMPTY_SHA256})",
                    "extra.txt: unexpected file not in manifest",
                ],
            )


def _write_chain_tree(root: Path) -> None:
    """Write a small evidence -> report artifact tree to hash and verify."""
    (root / "evidence").mkdir(parents=True)
    (root / "report").mkdir()
    (root / "evidence" / "phase4.json").write_bytes(
        b'{"phase": 4, "executed": false}\n'
    )
    (root / "evidence" / "raw_scan.json").write_bytes(
        b'{"scanner": "semgrep", "findings": []}\n'
    )
    (root / "report" / "summary.md").write_bytes(
        b"# Inspection report\n\nverdict: clean\n"
    )


def _gate_decision(manifest, mismatches):
    """Feed manifest and mismatches into the gate as inspection evidence."""
    inspection = {
        "sha256_manifest": dict(manifest),
        "install_scripts": [],
        "hooks": [],
        "binaries": [],
        "symlinks": [],
        "path_traversal": [],
        "integrity_mismatches": list(mismatches),
    }
    return evaluate_gate(
        GateEvidence(inspection=inspection, scans=(), dependencies={})
    )


class EvidenceReportManifestChainTests(unittest.TestCase):
    """Evidence -> report -> manifest chain detects a tampered intermediate artifact."""

    def test_clean_chain_produces_no_mismatches_and_allows_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_chain_tree(root)
            manifest = sha256_tree(root)
            self.assertEqual(
                list(manifest),
                [
                    "evidence/phase4.json",
                    "evidence/raw_scan.json",
                    "report/summary.md",
                ],
            )
            mismatches = verify_manifest(root, manifest)
            self.assertEqual(mismatches, [])
            decision = _gate_decision(manifest, mismatches)
            self.assertTrue(decision.allow, decision.reasons)
            self.assertEqual(decision.reasons, ())

    def test_changed_artifact_reports_hash_mismatch_and_denies_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_chain_tree(root)
            manifest = sha256_tree(root)
            target = root / "report" / "summary.md"
            original = target.read_bytes()
            # Change exactly one byte of the intermediate artifact.
            target.write_bytes(original[:-1] + bytes([original[-1] ^ 0x01]))
            expected_mismatch = (
                "report/summary.md: hash mismatch "
                f"(expected {manifest['report/summary.md']}, "
                f"got {sha256_file(target)})"
            )
            mismatches = verify_manifest(root, manifest)
            self.assertEqual(mismatches, [expected_mismatch])
            decision = _gate_decision(manifest, mismatches)
            self.assertFalse(decision.allow)
            self.assertEqual(len(decision.reasons), 1)
            self.assertIn("integrity mismatches", decision.reasons[0])
            self.assertIn(
                "report/summary.md: hash mismatch", decision.reasons[0]
            )

    def test_added_artifact_reports_unexpected_file_and_denies_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_chain_tree(root)
            manifest = sha256_tree(root)
            (root / "evidence" / "injected.json").write_bytes(
                b'{"injected": true}\n'
            )
            expected_mismatch = (
                "evidence/injected.json: unexpected file not in manifest"
            )
            mismatches = verify_manifest(root, manifest)
            self.assertEqual(mismatches, [expected_mismatch])
            decision = _gate_decision(manifest, mismatches)
            self.assertFalse(decision.allow)
            self.assertEqual(len(decision.reasons), 1)
            self.assertIn(
                "integrity mismatches", decision.reasons[0]
            )
            self.assertIn(expected_mismatch, decision.reasons[0])

    def test_deleted_artifact_reports_missing_file_and_denies_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_chain_tree(root)
            manifest = sha256_tree(root)
            (root / "evidence" / "raw_scan.json").unlink()
            expected_mismatch = (
                "evidence/raw_scan.json: missing "
                f"(expected {manifest['evidence/raw_scan.json']})"
            )
            mismatches = verify_manifest(root, manifest)
            self.assertEqual(mismatches, [expected_mismatch])
            decision = _gate_decision(manifest, mismatches)
            self.assertFalse(decision.allow)
            self.assertEqual(len(decision.reasons), 1)
            self.assertIn("integrity mismatches", decision.reasons[0])
            self.assertIn(
                "evidence/raw_scan.json: missing", decision.reasons[0]
            )


if __name__ == "__main__":
    unittest.main()
