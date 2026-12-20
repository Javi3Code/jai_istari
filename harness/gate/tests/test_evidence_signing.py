"""Behaviour tests for hash-chained, signed evidence manifests (audit A6 / S6)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness.gate.evidence_signing import (
    EvidenceKeyError,
    build_manifest,
    chain_records,
    load_signing_key,
    sign_manifest,
    verify_manifest,
)

REPO_ROOT = Path(__file__).resolve().parents[3]

CANDIDATE = {"owner": "acme", "repo": "widgets", "commit": "abc123"}
RECORDS = [
    {"phase": "search", "passed": True, "detail": "found upstream"},
    {"phase": "download", "passed": True, "detail": "pinned commit"},
    {"phase": "scan", "passed": False, "detail": "semgrep: 1 finding"},
]


def _make_key_file(tmp: str, name: str = "key.bin", content: bytes = b"s3cret-key") -> str:
    path = Path(tmp) / name
    path.write_bytes(content)
    return str(path)


class ChainTests(unittest.TestCase):
    def test_chain_is_deterministic_and_order_sensitive(self):
        first = chain_records(RECORDS)
        second = chain_records(RECORDS)
        self.assertEqual(first, second)
        self.assertEqual(len(first), len(RECORDS))
        reordered = chain_records([RECORDS[1], RECORDS[0], RECORDS[2]])
        self.assertNotEqual(first, reordered)

    def test_chain_verifies_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_file = _make_key_file(tmp)
            manifest = sign_manifest(
                build_manifest(CANDIDATE, RECORDS), key_file=key_file
            )
            result = verify_manifest(manifest, key_file=key_file)
            self.assertTrue(result["ok"])
            self.assertTrue(result["chain_ok"])
            self.assertTrue(result["signature_ok"])
            self.assertEqual(len(result["records"]), len(RECORDS))
            self.assertTrue(all(r["chain_ok"] for r in result["records"]))


class TamperTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.key_file = _make_key_file(self._tmp.name)
        self.manifest = sign_manifest(
            build_manifest(CANDIDATE, RECORDS), key_file=self.key_file
        )

    def test_single_record_tamper_detected(self):
        tampered = json.loads(json.dumps(self.manifest))
        tampered["records"][1]["detail"] = "pinned commit (evil)"
        result = verify_manifest(tampered, key_file=self.key_file)
        self.assertFalse(result["ok"])
        self.assertFalse(result["chain_ok"])
        self.assertFalse(result["records"][1]["chain_ok"])

    def test_reorder_detected(self):
        reordered = json.loads(json.dumps(self.manifest))
        reordered["records"][0], reordered["records"][1] = (
            reordered["records"][1],
            reordered["records"][0],
        )
        result = verify_manifest(reordered, key_file=self.key_file)
        self.assertFalse(result["ok"])
        self.assertFalse(result["chain_ok"])

    def test_wrong_key_rejected(self):
        other_key = _make_key_file(self._tmp.name, name="other.bin", content=b"wrong")
        result = verify_manifest(self.manifest, key_file=other_key)
        self.assertFalse(result["ok"])
        self.assertFalse(result["signature_ok"])
        self.assertTrue(result["chain_ok"])

    def test_unsigned_manifest_fails_verification(self):
        unsigned = build_manifest(CANDIDATE, RECORDS)
        result = verify_manifest(unsigned, key_file=self.key_file)
        self.assertFalse(result["ok"])
        self.assertFalse(result["signature_ok"])
        self.assertTrue(any("unsigned" in error.lower() for error in result["errors"]))


class KeyLoadingTests(unittest.TestCase):
    def test_missing_key_refused_fail_closed(self):
        env = {k: v for k, v in os.environ.items() if k != "ISTARI_EVIDENCE_KEY_FILE"}
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(EvidenceKeyError):
                load_signing_key()
            with self.assertRaises(EvidenceKeyError):
                sign_manifest(build_manifest(CANDIDATE, RECORDS))

    def test_missing_key_file_path_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "nope.bin")
            with self.assertRaises(EvidenceKeyError):
                load_signing_key(missing)

    def test_empty_key_file_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.bin"
            empty.write_bytes(b"")
            with self.assertRaises(EvidenceKeyError):
                load_signing_key(str(empty))

    def test_key_inside_repository_refused(self):
        inside = str(REPO_ROOT / "harness" / "gate" / "integrity.py")
        with self.assertRaises(EvidenceKeyError):
            load_signing_key(inside)

    def test_env_var_used_when_no_parameter(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_file = _make_key_file(tmp)
            env = dict(os.environ)
            env["ISTARI_EVIDENCE_KEY_FILE"] = key_file
            with mock.patch.dict(os.environ, env, clear=True):
                key = load_signing_key()
            self.assertEqual(key, b"s3cret-key")


class CliTests(unittest.TestCase):
    def _run(self, args: list[str], cwd: str, env_extra: dict | None = None):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        env.pop("ISTARI_EVIDENCE_KEY_FILE", None)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, "-m", "harness.gate.evidence_signing", *args],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
        )

    def test_cli_sign_verify_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_file = _make_key_file(tmp)
            evidence = {
                "candidate": CANDIDATE,
                "records": RECORDS,
                "tool_versions": {"semgrep": "1.0.0"},
            }
            evidence_path = Path(tmp) / "evidence.json"
            evidence_path.write_text(json.dumps(evidence))
            manifest_path = Path(tmp) / "manifest.json"

            sign = self._run(
                ["sign", str(evidence_path), "-o", str(manifest_path),
                 "--key-file", key_file],
                cwd=tmp,
            )
            self.assertEqual(sign.returncode, 0, sign.stderr)
            self.assertTrue(manifest_path.exists())
            manifest = json.loads(manifest_path.read_text())
            self.assertEqual(manifest["candidate"], CANDIDATE)
            self.assertEqual(manifest["records"], RECORDS)
            self.assertEqual(manifest["tool_versions"]["semgrep"], "1.0.0")
            self.assertIsNotNone(manifest["signature"])

            verify = self._run(
                ["verify", str(manifest_path), "--key-file", key_file], cwd=tmp
            )
            self.assertEqual(verify.returncode, 0, verify.stderr)
            self.assertIn("OK", verify.stdout)

    def test_cli_sign_refuses_without_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence_path = Path(tmp) / "evidence.json"
            evidence_path.write_text(json.dumps({"candidate": CANDIDATE, "records": RECORDS}))
            manifest_path = Path(tmp) / "manifest.json"
            result = self._run(
                ["sign", str(evidence_path), "-o", str(manifest_path)], cwd=tmp
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("refused", (result.stdout + result.stderr).lower())
            self.assertFalse(manifest_path.exists())

    def test_cli_verify_detects_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_file = _make_key_file(tmp)
            evidence_path = Path(tmp) / "evidence.json"
            evidence_path.write_text(json.dumps({"candidate": CANDIDATE, "records": RECORDS}))
            manifest_path = Path(tmp) / "manifest.json"
            sign = self._run(
                ["sign", str(evidence_path), "-o", str(manifest_path),
                 "--key-file", key_file],
                cwd=tmp,
            )
            self.assertEqual(sign.returncode, 0, sign.stderr)

            manifest = json.loads(manifest_path.read_text())
            manifest["records"][0]["detail"] = "tampered"
            manifest_path.write_text(json.dumps(manifest))

            verify = self._run(
                ["verify", str(manifest_path), "--key-file", key_file], cwd=tmp
            )
            self.assertNotEqual(verify.returncode, 0)
            self.assertIn("FAIL", verify.stdout)


if __name__ == "__main__":
    unittest.main()