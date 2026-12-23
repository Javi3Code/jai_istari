"""Tests for the Saruman provenance verification flow (backlog B4 / T1).

Every test here asserts observable behaviour of the public interface only:

- the pure record contract (:class:`Artifact`, :class:`ProvenanceRecord`,
  :func:`evaluate_provenance`) is preserved exactly as designed;
- offline verification (:func:`verify_digests`, :func:`verify_attestation`)
  uses the Python standard library only and never spawns a process;
- external verifiers (cosign, syft, slsa-verifier, guac) run ONLY via an
  explicit operator-granted :class:`VerifierGrant`; tests use fake verifier
  commands in a temp directory — no real tools, no network, nothing is
  installed or downloaded;
- fail-closed: a missing/unavailable verifier is reported as unavailable and
  never silently passes;
- deny-only composition: verification can only add blocking reasons, never
  relax one.

Nothing in this module may auto-install, auto-download or auto-run any
provenance tool.
"""

import ast
import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from istari.saruman import sbom as sbom_module
from istari.saruman.provenance import (
    MAX_VERIFIER_OUTPUT_CHARS,
    VERIFIER_TOOLS,
    Artifact,
    ProvenanceError,
    ProvenanceRecord,
    VerifierGrant,
    describe,
    evaluate_provenance,
    run_verifier,
    verify_attestation,
    verify_digests,
    verify_provenance,
)

VALID_SHA = "a" * 64
OTHER_SHA = "b" * 64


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


def slsa_statement(sha256=VALID_SHA, predicate_type="https://slsa.dev/provenance/v1"):
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "example-app", "digest": {"sha256": sha256}}],
        "predicateType": predicate_type,
        "predicate": {"buildType": "https://example.com/builder"},
    }


def cosign_bundle():
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "tlogEntries": [],
            "x509CertificateChain": {"certificates": []},
        },
    }


class TempDirTestCase(unittest.TestCase):
    """Base class providing a per-test temp directory removed in teardown."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def write_fake_verifier(self, name, body):
        script = self.tmp / name
        script.write_text(body, encoding="utf-8")
        script.chmod(0o755)
        return script

    def write_json(self, name, data):
        path = self.tmp / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path


# ---------------------------------------------------------------------------
# Preserved pure record contract (unchanged design).
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# Operator-granted verifier invocation (S2, S4, S5).
# ---------------------------------------------------------------------------


class VerifierGrantValidationTests(unittest.TestCase):
    def test_unknown_tool_rejected(self):
        # only the four named verifier tools may be granted
        with self.assertRaises(ProvenanceError):
            VerifierGrant(tool="curl", command=("curl", "http://example.com"))
        with self.assertRaises(ProvenanceError):
            VerifierGrant(tool="", command=("x",))
        with self.assertRaises(ProvenanceError):
            VerifierGrant(tool=None, command=("x",))

    def test_all_known_tools_accepted(self):
        for tool in VERIFIER_TOOLS:
            grant = VerifierGrant(tool=tool, command=("/usr/bin/true",))
            self.assertEqual(grant.tool, tool)

    def test_invalid_command_rejected(self):
        # a plain string is not a command: no shell parsing, ever
        with self.assertRaises(ProvenanceError):
            VerifierGrant(tool="cosign", command="cosign verify")
        with self.assertRaises(ProvenanceError):
            VerifierGrant(tool="cosign", command=())
        with self.assertRaises(ProvenanceError):
            VerifierGrant(tool="cosign", command=("",))
        with self.assertRaises(ProvenanceError):
            VerifierGrant(tool="cosign", command=(42,))

    def test_invalid_timeout_rejected(self):
        with self.assertRaises(ProvenanceError):
            VerifierGrant(tool="cosign", command=("x",), timeout_seconds=0)
        with self.assertRaises(ProvenanceError):
            VerifierGrant(tool="cosign", command=("x",), timeout_seconds=-1)
        with self.assertRaises(ProvenanceError):
            VerifierGrant(tool="cosign", command=("x",), timeout_seconds=True)
        with self.assertRaises(ProvenanceError):
            VerifierGrant(tool="cosign", command=("x",), timeout_seconds="5")

    def test_nonfinite_timeout_seconds_rejected(self):
        # F1: float('inf') makes the per-grant timeout effectively
        # unbounded and float('nan') disables the <=0 guard; 10**400 makes
        # math.isfinite raise OverflowError (R3-MATH-ISFINITE-OVERFLOW).
        # All must be rejected with ProvenanceError; OverflowError must
        # never leak.
        for bad in (
            float("nan"),
            float("inf"),
            float("-inf"),
            10**400,
        ):
            with self.subTest(timeout_seconds=bad):
                with self.assertRaises(ProvenanceError):
                    VerifierGrant(
                        tool="cosign", command=("x",), timeout_seconds=bad
                    )

    def test_list_command_normalized_to_tuple(self):
        grant = VerifierGrant(tool="cosign", command=["cosign", "verify"])
        self.assertEqual(grant.command, ("cosign", "verify"))


class RunVerifierTests(TempDirTestCase):
    def test_fake_verifier_success(self):
        script = self.write_fake_verifier(
            "fake-cosign",
            '#!/bin/sh\necho "fake cosign stdout"\nexit 0\n',
        )
        grant = VerifierGrant(
            tool="cosign", command=(str(script), "verify", "artifact.tar")
        )
        result = run_verifier(grant)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["returncode"], 0)
        self.assertEqual(result["reasons"], [])
        self.assertIn("fake cosign stdout", result["stdout"])

    def test_fake_verifier_failure_denies(self):
        script = self.write_fake_verifier(
            "fake-syft", '#!/bin/sh\necho "boom" >&2\nexit 3\n'
        )
        grant = VerifierGrant(tool="syft", command=(str(script), "scan"))
        result = run_verifier(grant)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["returncode"], 3)
        self.assertEqual(result["reasons"], ["verifier_failed:syft"])

    def test_missing_tool_reports_unavailable_never_passes(self):
        # fail-closed: an unavailable tool is reported, never silently passed
        grant = VerifierGrant(
            tool="slsa-verifier",
            command=(str(self.tmp / "definitely-not-installed"), "verify"),
        )
        result = run_verifier(grant)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reasons"], ["verifier_unavailable:slsa-verifier"])
        self.assertIsNone(result["returncode"])

        # also when the executable name simply is not on PATH
        grant = VerifierGrant(
            tool="guac", command=("istari-no-such-verifier-tool-xyz",)
        )
        result = run_verifier(grant)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reasons"], ["verifier_unavailable:guac"])

    def test_timeout_reports_timeout_denies(self):
        script = self.write_fake_verifier(
            "fake-slow", "#!/bin/sh\nsleep 5\n"
        )
        grant = VerifierGrant(
            tool="cosign", command=(str(script),), timeout_seconds=0.3
        )
        result = run_verifier(grant)
        self.assertEqual(result["status"], "timeout")
        self.assertEqual(result["reasons"], ["verifier_timeout:cosign"])

    def test_arguments_pass_through_without_shell_splitting(self):
        # shell=False contract: an argument containing spaces arrives as one
        # argv element; a shell would have split it.
        script = self.write_fake_verifier(
            "fake-argv",
            '#!/bin/sh\nfor arg in "$@"; do printf "%s\\n" "$arg"; done\n',
        )
        grant = VerifierGrant(
            tool="cosign",
            command=(str(script), "verify", "arg with spaces"),
        )
        result = run_verifier(grant)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["stdout"].splitlines(), ["verify", "arg with spaces"])

    def test_run_verifier_requires_grant(self):
        with self.assertRaises(ProvenanceError):
            run_verifier("cosign verify")
        with self.assertRaises(ProvenanceError):
            run_verifier(None)

    def test_timeout_keeps_partial_output(self):
        # Advisory (B4): timeout partial output must not be discarded.
        script = self.write_fake_verifier(
            "fake-slow-partial",
            '#!/bin/sh\necho "partial-output"\nsleep 30\n',
        )
        grant = VerifierGrant(
            tool="cosign", command=(str(script),), timeout_seconds=0.5
        )
        result = run_verifier(grant)
        self.assertEqual(result["status"], "timeout")
        self.assertEqual(result["reasons"], ["verifier_timeout:cosign"])
        self.assertIn("partial-output", result["stdout"])

    def _process_gone(self, pid):
        # True when the process no longer runs: gone, or a zombie awaiting
        # reaping (a killed process is never running).
        out = subprocess.run(
            ["ps", "-p", str(pid), "-o", "state="],
            capture_output=True,
            text=True,
        )
        state = out.stdout.strip()
        return out.returncode != 0 or state.startswith("Z")

    def test_timeout_kills_whole_process_group(self):
        # Advisory (B4): timeout must kill the process group, not only the
        # direct child. The fake verifier backgrounds a long-lived grandchild
        # and records its pid; after the timeout the grandchild must be dead.
        pidfile = self.tmp / "grandchild.pid"
        script = self.write_fake_verifier(
            "fake-grouper",
            '#!/bin/sh\n' + f'echo "partial-output"\n'
            f"sleep 30 &\n"
            f'echo $! > "{pidfile}"\n'
            "sleep 30\n",
        )
        grant = VerifierGrant(
            tool="cosign", command=(str(script),), timeout_seconds=0.5
        )
        result = run_verifier(grant)
        self.assertEqual(result["status"], "timeout")
        self.assertTrue(pidfile.is_file(), "verifier never recorded its child")
        grandchild_pid = int(pidfile.read_text().strip())
        deadline = time.monotonic() + 10.0
        gone = False
        while time.monotonic() < deadline:
            if self._process_gone(grandchild_pid):
                gone = True
                break
            time.sleep(0.1)
        self.assertTrue(
            gone,
            f"grandchild pid {grandchild_pid} still running after timeout: "
            "the process group was not killed",
        )

    def test_output_capture_is_bounded(self):
        # Advisory (B4): verifier output capture must be bounded.
        script = self.write_fake_verifier(
            "fake-chatty",
            "#!/bin/sh\nhead -c 2097152 /dev/zero | tr '\\\\0' 'x'\n",
        )
        grant = VerifierGrant(tool="cosign", command=(str(script),))
        result = run_verifier(grant)
        self.assertEqual(result["status"], "ok")
        self.assertLessEqual(
            len(result["stdout"]), MAX_VERIFIER_OUTPUT_CHARS
        )
        self.assertTrue(result["stdout_truncated"])
        self.assertFalse(result["stderr_truncated"])


# ---------------------------------------------------------------------------
# Offline digest verification against the Saruman SBOM manifest (S3, S5).
# ---------------------------------------------------------------------------


class VerifyDigestsTests(TempDirTestCase):
    def build_tree(self):
        root = self.tmp / "tree"
        root.mkdir()
        (root / "app.bin").write_bytes(b"artifact content")
        (root / "sub").mkdir()
        (root / "sub" / "lib.bin").write_bytes(b"library content")
        return root

    def test_matching_tree_allowed(self):
        root = self.build_tree()
        manifest_path = self.tmp / "manifest.json"
        sbom_module.write_manifest(root, manifest_path)
        result = verify_digests(root, manifest_path)
        self.assertTrue(result["allowed"])
        self.assertEqual(result["reasons"], [])
        self.assertEqual(result["mismatches"], [])

    def test_tampered_file_denied(self):
        root = self.build_tree()
        manifest_path = self.tmp / "manifest.json"
        sbom_module.write_manifest(root, manifest_path)
        (root / "app.bin").write_bytes(b"tampered content")
        result = verify_digests(root, manifest_path)
        self.assertFalse(result["allowed"])
        self.assertIn("digest_mismatch:app.bin", result["reasons"])
        self.assertEqual(result["mismatches"], ["app.bin"])

    def test_missing_and_extra_files_denied(self):
        root = self.build_tree()
        manifest_path = self.tmp / "manifest.json"
        sbom_module.write_manifest(root, manifest_path)
        (root / "sub" / "lib.bin").unlink()
        (root / "extra.bin").write_bytes(b"not in manifest")
        result = verify_digests(root, manifest_path)
        self.assertFalse(result["allowed"])
        self.assertIn("digest_mismatch:sub/lib.bin", result["reasons"])
        self.assertIn("digest_mismatch:extra.bin", result["reasons"])

    def test_missing_manifest_fails_closed(self):
        root = self.build_tree()
        result = verify_digests(root, self.tmp / "no-such-manifest.json")
        self.assertFalse(result["allowed"])
        self.assertEqual(result["reasons"], ["sbom_manifest_invalid"])

    def test_invalid_manifest_schema_fails_closed(self):
        root = self.build_tree()
        bad = self.tmp / "bad.json"
        bad.write_text(json.dumps({"schema": "other/v9", "files": []}), encoding="utf-8")
        result = verify_digests(root, bad)
        self.assertFalse(result["allowed"])
        self.assertEqual(result["reasons"], ["sbom_manifest_invalid"])

    def test_nonexistent_root_fails_closed(self):
        root = self.build_tree()
        manifest_path = self.tmp / "manifest.json"
        sbom_module.write_manifest(root, manifest_path)
        result = verify_digests(self.tmp / "gone", manifest_path)
        self.assertFalse(result["allowed"])
        self.assertEqual(result["reasons"], ["sbom_root_invalid"])

    def test_verified_tree_is_never_modified(self):
        # read-only invariant: verify_digests never writes into the tree
        root = self.build_tree()
        manifest_path = self.tmp / "manifest.json"
        sbom_module.write_manifest(root, manifest_path)

        def snapshot():
            return {
                path.relative_to(root).as_posix(): sbom_module._hash_file(
                    path
                )[1]
                for path in sorted(root.rglob("*"))
                if path.is_file()
            }

        before = snapshot()
        result = verify_digests(root, manifest_path)
        after = snapshot()
        self.assertTrue(result["allowed"])
        self.assertEqual(before, after)


# ---------------------------------------------------------------------------
# Offline bundle / attestation parsing (S3, S5).
# ---------------------------------------------------------------------------


class VerifyAttestationTests(TempDirTestCase):
    def test_slsa_attestation_matching_digest_allowed(self):
        path = self.write_json("attestation.json", slsa_statement())
        result = verify_attestation(path, expected_sha256=VALID_SHA)
        self.assertTrue(result["allowed"])
        self.assertEqual(result["reasons"], [])
        self.assertEqual(result["kind"], "slsa-attestation")

    def test_slsa_attestation_digest_mismatch_denied(self):
        path = self.write_json("attestation.json", slsa_statement())
        result = verify_attestation(path, expected_sha256=OTHER_SHA)
        self.assertFalse(result["allowed"])
        self.assertIn("attestation_digest_mismatch", result["reasons"])

    def test_non_slsa_predicate_denied(self):
        path = self.write_json(
            "attestation.json",
            slsa_statement(predicate_type="https://example.com/provenance/v1"),
        )
        result = verify_attestation(path, expected_sha256=VALID_SHA)
        self.assertFalse(result["allowed"])
        self.assertIn("attestation_predicate_not_slsa", result["reasons"])

    def test_slsa_predicate_detection_is_segment_aware(self):
        # "notslsa" is not an "slsa" path segment or host label: denied,
        # even though it contains the substring "slsa"
        path = self.write_json(
            "attestation.json",
            slsa_statement(predicate_type="https://example.com/notslsa"),
        )
        result = verify_attestation(path, expected_sha256=VALID_SHA)
        self.assertFalse(result["allowed"])
        self.assertIn("attestation_predicate_not_slsa", result["reasons"])
        # real SLSA predicateTypes are accepted
        for predicate_type in (
            "https://slsa.dev/provenance/v1",
            "https://slsa.dev/attestation/v1",
            "https://example.com/slsa/provenance/v1",
        ):
            path = self.write_json(
                "attestation.json",
                slsa_statement(predicate_type=predicate_type),
            )
            result = verify_attestation(path, expected_sha256=VALID_SHA)
            self.assertTrue(result["allowed"], predicate_type)
            self.assertEqual(result["reasons"], [])

    def test_statement_without_subjects_denied(self):
        data = slsa_statement()
        del data["subject"]
        path = self.write_json("attestation.json", data)
        result = verify_attestation(path, expected_sha256=VALID_SHA)
        self.assertFalse(result["allowed"])
        self.assertIn("attestation_invalid", result["reasons"])

    def test_malformed_json_denied(self):
        path = self.tmp / "broken.json"
        path.write_text("{not json", encoding="utf-8")
        result = verify_attestation(path)
        self.assertFalse(result["allowed"])
        self.assertEqual(result["reasons"], ["attestation_invalid"])

    def test_unrecognized_document_denied(self):
        path = self.write_json("attestation.json", {"hello": "world"})
        result = verify_attestation(path)
        self.assertFalse(result["allowed"])
        self.assertEqual(result["reasons"], ["attestation_unrecognized"])

    def test_missing_file_fails_closed(self):
        result = verify_attestation(self.tmp / "no-such-attestation.json")
        self.assertFalse(result["allowed"])
        self.assertEqual(result["reasons"], ["attestation_missing"])

    def test_cosign_bundle_structurally_checked(self):
        path = self.write_json("bundle.json", cosign_bundle())
        result = verify_attestation(path, expected_sha256=VALID_SHA)
        self.assertTrue(result["allowed"])
        self.assertEqual(result["kind"], "cosign-bundle")

    def test_cosign_bundle_without_verification_material_denied(self):
        path = self.write_json(
            "bundle.json",
            {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json"},
        )
        result = verify_attestation(path)
        self.assertFalse(result["allowed"])
        self.assertIn("attestation_invalid", result["reasons"])

    def test_invalid_expected_sha256_rejected(self):
        path = self.write_json("attestation.json", slsa_statement())
        with self.assertRaises(ProvenanceError):
            verify_attestation(path, expected_sha256="A" * 64)
        with self.assertRaises(ProvenanceError):
            verify_attestation(path, expected_sha256="short")


# ---------------------------------------------------------------------------
# Deny-only composition (S4, S5).
# ---------------------------------------------------------------------------


class VerifyProvenanceTests(TempDirTestCase):
    def setUp(self):
        super().setUp()
        self.root = self.tmp / "tree"
        self.root.mkdir()
        (self.root / "app.bin").write_bytes(b"artifact content")
        self.manifest_path = self.tmp / "manifest.json"
        sbom_module.write_manifest(self.root, self.manifest_path)
        self.attestation_path = self.write_json(
            "attestation.json", slsa_statement()
        )
        self.fake_verifier = self.write_fake_verifier(
            "fake-cosign", '#!/bin/sh\necho "ok"\nexit 0\n'
        )

    def good_grant(self):
        return VerifierGrant(
            tool="cosign", command=(str(self.fake_verifier), "verify")
        )

    def test_all_evidence_passing_allowed(self):
        decision = verify_provenance(
            make_record(),
            root=self.root,
            manifest_path=self.manifest_path,
            attestation_path=self.attestation_path,
            grants=[self.good_grant()],
        )
        self.assertTrue(decision["allowed"])
        self.assertEqual(decision["reasons"], [])
        self.assertEqual(decision["slsa_level"], 2)

    def test_record_claim_never_relaxed_by_passing_evidence(self):
        # deny-only: a failing recorded claim keeps its blocking reason even
        # when every offline check and the granted verifier pass.
        decision = verify_provenance(
            make_record(signature_verified=False),
            root=self.root,
            manifest_path=self.manifest_path,
            attestation_path=self.attestation_path,
            grants=[self.good_grant()],
        )
        self.assertFalse(decision["allowed"])
        self.assertIn("signature_not_verified", decision["reasons"])

    def test_unavailable_verifier_denies(self):
        grant = VerifierGrant(
            tool="guac", command=(str(self.tmp / "no-such-tool"),)
        )
        decision = verify_provenance(
            make_record(),
            root=self.root,
            manifest_path=self.manifest_path,
            grants=[grant],
        )
        self.assertFalse(decision["allowed"])
        self.assertIn("verifier_unavailable:guac", decision["reasons"])

    def test_reasons_accumulate_across_checks(self):
        # tampered tree + failing verifier + bad claim: every blocking
        # reason is present; verification only ever adds reasons.
        (self.root / "app.bin").write_bytes(b"tampered")
        failing = self.write_fake_verifier(
            "fake-fail", "#!/bin/sh\nexit 1\n"
        )
        decision = verify_provenance(
            make_record(signature_verified=False, slsa_level=0),
            root=self.root,
            manifest_path=self.manifest_path,
            grants=[
                VerifierGrant(tool="cosign", command=(str(failing),)),
            ],
        )
        self.assertFalse(decision["allowed"])
        for reason in (
            "signature_not_verified",
            "slsa_level_below_1",
            "digest_mismatch:app.bin",
            "verifier_failed:cosign",
        ):
            self.assertIn(reason, decision["reasons"])

    def test_record_only_decision_matches_evaluate(self):
        decision = verify_provenance(make_record())
        expected = evaluate_provenance(make_record())
        self.assertEqual(decision["allowed"], expected["allowed"])
        self.assertEqual(decision["reasons"], expected["reasons"])
        self.assertEqual(decision["slsa_level"], expected["slsa_level"])

    def test_manifest_without_root_rejected(self):
        with self.assertRaises(ProvenanceError):
            verify_provenance(make_record(), manifest_path=self.manifest_path)

    def test_invalid_record_rejected(self):
        with self.assertRaises(ProvenanceError):
            verify_provenance("not-a-record")

    def test_deterministic_output(self):
        first = verify_provenance(
            make_record(),
            root=self.root,
            manifest_path=self.manifest_path,
            attestation_path=self.attestation_path,
        )
        second = verify_provenance(
            make_record(),
            root=self.root,
            manifest_path=self.manifest_path,
            attestation_path=self.attestation_path,
        )
        self.assertEqual(first, second)

    def test_aggregate_deadline_bounds_sequential_grants(self):
        # Advisory (B4): sequential grants have no aggregate deadline. With
        # a tight aggregate deadline the first grant is capped and the
        # second must never run: it is reported deadline_exceeded, never
        # silently passed.
        marker = self.tmp / "second-ran"
        slow = self.write_fake_verifier(
            "fake-slow", "#!/bin/sh\nsleep 30\n"
        )
        second = self.write_fake_verifier(
            "fake-second",
            '#!/bin/sh\necho ran > "' + str(marker) + '"\n',
        )
        grants = [
            VerifierGrant(tool="cosign", command=(str(slow),), timeout_seconds=30),
            VerifierGrant(tool="syft", command=(str(second),), timeout_seconds=30),
        ]
        started = time.monotonic()
        decision = verify_provenance(
            make_record(), grants=grants, verifier_deadline_seconds=0.5
        )
        elapsed = time.monotonic() - started
        self.assertFalse(decision["allowed"])
        self.assertLess(
            elapsed, 5.0,
            f"aggregate deadline not enforced: elapsed {elapsed:.1f}s",
        )
        results = decision["checks"]["verifiers"]
        self.assertEqual(results[0]["status"], "timeout")
        self.assertEqual(results[1]["status"], "deadline_exceeded")
        self.assertEqual(
            results[1]["reasons"], ["verifier_deadline_exceeded:syft"]
        )
        self.assertFalse(marker.exists(), "second grant ran past the deadline")

    def test_invalid_verifier_deadline_rejected(self):
        with self.assertRaises(ProvenanceError):
            verify_provenance(
                make_record(), verifier_deadline_seconds=0
            )
        with self.assertRaises(ProvenanceError):
            verify_provenance(
                make_record(), verifier_deadline_seconds=-1
            )
        with self.assertRaises(ProvenanceError):
            verify_provenance(
                make_record(), verifier_deadline_seconds="fast"
            )
        with self.assertRaises(ProvenanceError):
            verify_provenance(
                make_record(), verifier_deadline_seconds=True
            )

    def test_nonfinite_verifier_deadline_rejected(self):
        # Advisory R3-VERIFIER-DEADLINE-NONFINITE: float('inf') makes the
        # aggregate deadline effectively unbounded and float('nan')
        # disables the remaining <=0 guard; both must be rejected like
        # non-numeric and <=0 values.
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(verifier_deadline_seconds=bad):
                with self.assertRaises(ProvenanceError):
                    verify_provenance(
                        make_record(), verifier_deadline_seconds=bad
                    )

    def test_huge_int_verifier_deadline_rejected(self):
        # R3-MATH-ISFINITE-OVERFLOW: math.isfinite(10**400) raises
        # OverflowError instead of returning False; the guard must fail
        # closed with ProvenanceError and never leak OverflowError.
        with self.assertRaises(ProvenanceError):
            verify_provenance(
                make_record(), verifier_deadline_seconds=10**400
            )

    def test_verifier_deadline_rejection_message_pinned(self):
        # F2/T3 probe: the user-visible evidence text must not drift
        # silently.
        with self.assertRaises(ProvenanceError) as ctx:
            verify_provenance(
                make_record(), verifier_deadline_seconds=-1
            )
        self.assertEqual(
            str(ctx.exception),
            "verifier_deadline_seconds must be a positive finite number",
        )


# ---------------------------------------------------------------------------
# Truthful description and import hygiene (S2, S4).
# ---------------------------------------------------------------------------


class DescribeTests(unittest.TestCase):
    def test_describe_reports_implemented_and_operator_granted(self):
        info = describe()
        self.assertEqual(info["status"], "implemented")
        self.assertEqual(info["wired_tools"], [])
        self.assertEqual(
            sorted(info["operator_granted_tools"]), sorted(VERIFIER_TOOLS)
        )
        joined = " ".join(info["notes"]).lower()
        self.assertIn("never installed", joined)
        self.assertIn("operator", joined)
        self.assertIn("unavailable", joined)
        self.assertIn("deny-only", joined)


class ImportHygieneTests(unittest.TestCase):
    def test_no_network_modules_and_no_shell_execution(self):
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
            imported & {"socket", "urllib", "http", "requests"},
            f"provenance module must not import network modules: {imported}",
        )
        # subprocess is allowed (operator-granted invocation only) but the
        # module must never enable shell execution or install/download.
        self.assertNotIn("shell=True", source)
        lowered = source.lower()
        for forbidden in ("pip install", "pip3 install", "wget ", "curl "):
            self.assertNotIn(forbidden, lowered)

    def test_import_has_no_side_effects(self):
        # importing the module in a fresh interpreter must succeed, print
        # nothing, and spawn nothing.
        repo_root = Path(__file__).resolve().parent.parent
        result = subprocess.run(
            [sys.executable, "-c", "import istari.saruman.provenance"],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=str(repo_root),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")

    def test_package_facade_reexports_still_resolve(self):
        from istari import saruman

        self.assertIs(saruman.evaluate_provenance, evaluate_provenance)
        self.assertIs(saruman.describe_provenance, describe)
        self.assertIs(saruman.ProvenanceRecord, ProvenanceRecord)


# ---------------------------------------------------------------------------
# Guard message pins and deny-only / no-loosening probes (S1, verifier).
# ---------------------------------------------------------------------------


class ProvenanceGuardMessageAndNoLooseningTests(unittest.TestCase):
    """S1 probes: exact guard messages and deny-only/no-loosening invariants."""

    def _grant(self, **kw):
        return VerifierGrant(tool="cosign", command=("x",), **kw)

    def test_timeout_nonfinite_message_exact(self):  # S1 F1
        for bad in (float("inf"), float("nan"), float("-inf")):
            with self.subTest(bad=bad):
                with self.assertRaises(ProvenanceError) as ctx:
                    self._grant(timeout_seconds=bad)
                self.assertEqual(
                    str(ctx.exception),
                    "timeout_seconds must be a positive finite number",
                )

    def test_timeout_type_and_sign_messages_unchanged(self):  # S1 F1
        for bad, msg in (
            (True, "timeout_seconds must be a positive number"),
            ("5", "timeout_seconds must be a positive number"),
            (None, "timeout_seconds must be a positive number"),
            (0, "timeout_seconds must be positive"),
            (-1, "timeout_seconds must be positive"),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ProvenanceError) as ctx:
                    self._grant(timeout_seconds=bad)
                self.assertEqual(str(ctx.exception), msg)

    def test_huge_int_timeout_rejected_without_overflow(self):  # S1 A1
        with self.assertRaises(ProvenanceError):
            self._grant(timeout_seconds=10**400)

    def test_valid_timeouts_still_accepted(self):  # S1 no-loosening
        for good in (1, 30, 0.5):
            self.assertEqual(self._grant(timeout_seconds=good).timeout_seconds, good)


if __name__ == "__main__":
    unittest.main()