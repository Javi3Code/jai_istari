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


if __name__ == "__main__":
    unittest.main()
