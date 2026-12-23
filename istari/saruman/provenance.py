"""Saruman provenance gate: offline verification plus operator-granted
external verifiers (backlog B4).

This module is the consumption point for provenance verification. It
implements two verification layers and composes them deny-only:

- **Offline verification (standard library only, no external tools):**
  :func:`verify_digests` verifies recorded SHA-256 digests against the
  Saruman SBOM manifest produced by :mod:`istari.saruman.sbom`, and
  :func:`verify_attestation` parses and structurally checks Sigstore/
  cosign-style bundles or SLSA (in-toto) attestations when present as
  local files.
- **Controlled execution (operator-granted only):** external verifiers
  (cosign, syft, slsa-verifier, guac) are invoked ONLY through an explicit
  :class:`VerifierGrant` supplied by the operator, carrying the tool path
  and full command. This module never installs, downloads or auto-runs
  anything; a missing or unavailable tool is reported as unavailable and
  never silently passes (fail-closed). Granted commands run in their own
  process group, so a timeout kills the whole group and not only the
  direct child; partial output produced before a timeout is preserved;
  captured output is bounded per stream; and sequential grants share one
  aggregate deadline (:func:`verify_provenance`).

Composition is deny-only: :func:`verify_provenance` only ever adds
blocking reasons — no check can relax another check's reasons, and
``allowed`` is true only when no reason was produced.

The pure record contract (:class:`Artifact`, :class:`ProvenanceRecord`,
:func:`evaluate_provenance`) is preserved unchanged: it inspects recorded
claims and returns a deterministic decision without executing anything.

Boundaries, stated honestly:

- no network access of any kind is performed by this module; a granted
  verifier command runs with the operator's own privileges and the module
  adds no network access to it;
- cosign bundle checks are structural only: cryptographic signature
  verification requires an operator-granted verifier invocation;
- no file is read or written at import time, and no process is spawned at
  import time.
"""

from __future__ import annotations

import dataclasses
import json
import math
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from istari.saruman import sbom as _sbom

__all__ = [
    "ProvenanceError",
    "Artifact",
    "ProvenanceRecord",
    "VerifierGrant",
    "VERIFIER_TOOLS",
    "MAX_VERIFIER_OUTPUT_CHARS",
    "DEFAULT_VERIFIER_DEADLINE_SECONDS",
    "evaluate_provenance",
    "verify_digests",
    "verify_attestation",
    "run_verifier",
    "verify_provenance",
    "describe",
]

# SHA-256 digests are exactly 64 lowercase hex characters.
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")

MIN_SLSA_LEVEL = 0
MAX_SLSA_LEVEL = 4
# A record is allowed only at SLSA level 1 or above.
MIN_ALLOWED_SLSA_LEVEL = 1

#: External verifier tools that may be run, and only when the operator
#: explicitly grants an invocation via :class:`VerifierGrant`. Nothing in
#: this module installs, downloads or auto-runs any of them.
VERIFIER_TOOLS = ("cosign", "syft", "slsa-verifier", "guac")

#: Upper bound on the characters captured per verifier output stream
#: (stdout and stderr separately). Output beyond the bound is discarded
#: and the result reports the stream as truncated; capture is never
#: unbounded.
MAX_VERIFIER_OUTPUT_CHARS = 1 << 20

#: Default aggregate deadline (seconds) for the whole sequential verifier
#: phase of :func:`verify_provenance`. Each granted command is additionally
#: capped by its own :attr:`VerifierGrant.timeout_seconds`; when the
#: aggregate deadline is exhausted, remaining grants are reported as
#: ``deadline_exceeded`` with blocking reasons and never run.
DEFAULT_VERIFIER_DEADLINE_SECONDS = 600.0

# Grace period (seconds) allowed for reader threads to drain after the
# verifier process group has been terminated on timeout.
_TERMINATE_GRACE_SECONDS = 5.0

# in-toto statement types accepted for offline attestation parsing.
_IN_TOTO_STATEMENT_TYPES = frozenset(
    {
        "https://in-toto.io/Statement/v0.1",
        "https://in-toto.io/Statement/v1",
    }
)

# A predicate type is treated as SLSA provenance when its host has an
# "slsa" label (e.g. slsa.dev) or its path contains an "slsa" segment.
# Substring matching is deliberately not used: "notslsa" must be denied.
_SLSA_PREDICATE_SEGMENT = "slsa"


def _is_slsa_predicate_type(predicate_type: str) -> bool:
    """Segment-aware SLSA predicateType detection (no URL library needed)."""
    lowered = predicate_type.lower()
    rest = lowered.split("://", 1)[-1]
    authority, _, path = rest.partition("/")
    host = authority.rpartition("@")[2].partition(":")[0]
    if _SLSA_PREDICATE_SEGMENT in host.split("."):
        return True
    return _SLSA_PREDICATE_SEGMENT in path.split("/")


class ProvenanceError(ValueError):
    """Raised when a provenance input violates the design contract."""


def _is_finite_number(value: Any) -> bool:
    """True only for finite, representable numeric values.

    ``math.isfinite`` raises ``OverflowError`` for very large integers
    (e.g. ``10**400``) instead of returning ``False``; the numeric guards
    must fail closed, so any non-representable value is reported as
    non-finite rather than leaking ``OverflowError``
    (R3-MATH-ISFINITE-OVERFLOW).
    """
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


@dataclass(frozen=True)
class Artifact:
    """Identity of one artifact under provenance review. Inert: nothing is
    hashed, fetched or verified by this class; it only records the identity.
    """

    name: str
    sha256: str
    source: str

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> "Artifact":
        if not isinstance(self.name, str) or not self.name.strip():
            raise ProvenanceError("name must be a non-empty string")
        if not isinstance(self.source, str) or not self.source.strip():
            raise ProvenanceError("source must be a non-empty string")
        if not isinstance(self.sha256, str) or not _SHA256_PATTERN.match(
            self.sha256
        ):
            raise ProvenanceError(
                "sha256 must be exactly 64 lowercase hex characters"
            )
        return self


@dataclass(frozen=True)
class ProvenanceRecord:
    """One provenance record: an artifact plus its SBOM, signature and SLSA
    evidence. Inert: the flags are recorded claims, not results of any
    verification performed here.
    """

    artifact: Artifact
    sbom_present: bool
    signature_verified: bool
    slsa_level: int

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> "ProvenanceRecord":
        if not isinstance(self.artifact, Artifact):
            raise ProvenanceError("artifact must be an Artifact")
        self.artifact.validate()
        if not isinstance(self.sbom_present, bool):
            raise ProvenanceError("sbom_present must be a bool")
        if not isinstance(self.signature_verified, bool):
            raise ProvenanceError("signature_verified must be a bool")
        if not isinstance(self.slsa_level, int) or isinstance(
            self.slsa_level, bool
        ):
            raise ProvenanceError("slsa_level must be an int")
        if not MIN_SLSA_LEVEL <= self.slsa_level <= MAX_SLSA_LEVEL:
            raise ProvenanceError(
                f"slsa_level must be between {MIN_SLSA_LEVEL} "
                f"and {MAX_SLSA_LEVEL}"
            )
        if self.signature_verified and not self.sbom_present:
            raise ProvenanceError(
                "signature_verified=True requires sbom_present=True"
            )
        return self


@dataclass(frozen=True)
class VerifierGrant:
    """One explicit, operator-granted invocation of an external verifier.

    The operator supplies the tool name (one of :data:`VERIFIER_TOOLS`) and
    the full command as a sequence of argv elements — never a shell string.
    The module executes the command with ``shell=False`` and the given
    timeout; it never installs, downloads or auto-runs the tool.
    """

    tool: str
    command: tuple[str, ...]
    timeout_seconds: float = 60.0

    def __post_init__(self) -> None:
        if not isinstance(self.tool, str) or self.tool not in VERIFIER_TOOLS:
            raise ProvenanceError(
                f"tool must be one of {VERIFIER_TOOLS}"
            )
        if not isinstance(self.command, (tuple, list)) or not self.command:
            raise ProvenanceError(
                "command must be a non-empty sequence of strings"
            )
        object.__setattr__(self, "command", tuple(self.command))
        for index, part in enumerate(self.command):
            if not isinstance(part, str) or not part:
                raise ProvenanceError(
                    f"command[{index}] must be a non-empty string"
                )
        if isinstance(self.timeout_seconds, bool) or not isinstance(
            self.timeout_seconds, (int, float)
        ):
            raise ProvenanceError("timeout_seconds must be a positive number")
        if not _is_finite_number(self.timeout_seconds):
            raise ProvenanceError(
                "timeout_seconds must be a positive finite number"
            )
        if self.timeout_seconds <= 0:
            raise ProvenanceError("timeout_seconds must be positive")


def evaluate_provenance(record: ProvenanceRecord) -> dict[str, Any]:
    """Return a deterministic decision for one provenance record.

    The record is allowed only when the signature is verified, an SBOM is
    present and the SLSA level is at least 1; otherwise the decision is a
    deny carrying the reasons. Pure inspection: nothing is executed, no tool
    is invoked and no state is changed.
    """
    record.validate()
    reasons: list[str] = []
    if not record.signature_verified:
        reasons.append("signature_not_verified")
    if not record.sbom_present:
        reasons.append("sbom_missing")
    if record.slsa_level < MIN_ALLOWED_SLSA_LEVEL:
        reasons.append("slsa_level_below_1")
    return {
        "allowed": not reasons,
        "reasons": reasons,
        "slsa_level": record.slsa_level,
    }


def _read_bounded(stream, cap: int) -> tuple[str, bool]:
    """Read a text pipe up to ``cap`` characters.

    Returns ``(text, truncated)``. Once the bound is reached the stream is
    still drained to EOF (discarding the excess) so the child process is
    never blocked on a full pipe; only the captured text is bounded.
    """
    chunks: list[str] = []
    total = 0
    truncated = False
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        if total >= cap:
            truncated = True
            continue
        if total + len(chunk) > cap:
            chunks.append(chunk[: cap - total])
            total = cap
            truncated = True
        else:
            chunks.append(chunk)
            total += len(chunk)
    return "".join(chunks), truncated


def _terminate_process_group(proc: "subprocess.Popen") -> None:
    """Kill the whole process group of ``proc``, never only the child.

    Granted commands are started in their own session (POSIX), so the
    group id equals the child pid and one signal reaches every descendant.
    """
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _close_streams(proc: "subprocess.Popen") -> None:
    """Close the pipe streams of a finished verifier process."""
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def run_verifier(grant: VerifierGrant) -> dict[str, Any]:
    """Run one operator-granted verifier command and report the outcome.

    Fail-closed: a missing or unavailable executable is reported as
    ``unavailable`` with a blocking reason and never silently passes; a
    non-zero exit is ``failed``; a timeout is ``timeout``. The command runs
    with ``shell=False`` exactly as granted — argv elements are never
    shell-split. Nothing is installed or downloaded.

    Hardening (B4 advisories): the command runs in its own process group
    (POSIX), so a timeout kills the whole group and not only the direct
    child; partial output produced before a timeout is preserved in the
    result; and captured stdout/stderr are bounded per stream by
    :data:`MAX_VERIFIER_OUTPUT_CHARS` (the result reports which streams
    were truncated).
    """
    if not isinstance(grant, VerifierGrant):
        raise ProvenanceError("grant must be a VerifierGrant")
    result: dict[str, Any] = {
        "tool": grant.tool,
        "status": "unavailable",
        "returncode": None,
        "stdout": "",
        "stderr": "",
        "stdout_truncated": False,
        "stderr_truncated": False,
        "reasons": [f"verifier_unavailable:{grant.tool}"],
    }
    if shutil.which(grant.command[0]) is None:
        return result
    popen_kwargs: dict[str, Any] = {}
    if os.name == "posix":
        # Own session/process group: a timeout can kill every descendant.
        popen_kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(
            list(grant.command),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            shell=False,
            **popen_kwargs,
        )
    except OSError:
        # The executable vanished or cannot be executed: unavailable,
        # fail-closed, never a silent pass.
        return result
    captured: dict[str, tuple[str, bool]] = {}

    def _reader(name: str, stream) -> None:
        captured[name] = _read_bounded(stream, MAX_VERIFIER_OUTPUT_CHARS)

    readers = [
        threading.Thread(
            target=_reader, args=("stdout", proc.stdout), daemon=True
        ),
        threading.Thread(
            target=_reader, args=("stderr", proc.stderr), daemon=True
        ),
    ]
    for reader in readers:
        reader.start()
    deadline = time.monotonic() + grant.timeout_seconds
    timed_out = False
    for reader in readers:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        reader.join(remaining)
        if reader.is_alive():
            timed_out = True
            break
    if timed_out:
        # Kill the whole process group, then let the readers drain whatever
        # partial output was produced before the kill.
        _terminate_process_group(proc)
        for reader in readers:
            reader.join(timeout=_TERMINATE_GRACE_SECONDS)
        try:
            proc.wait(timeout=_TERMINATE_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass
        result["status"] = "timeout"
        result["stdout"], result["stdout_truncated"] = captured.get(
            "stdout", ("", False)
        )
        result["stderr"], result["stderr_truncated"] = captured.get(
            "stderr", ("", False)
        )
        result["reasons"] = [f"verifier_timeout:{grant.tool}"]
        _close_streams(proc)
        return result
    returncode = proc.wait()
    result["returncode"] = returncode
    result["stdout"], result["stdout_truncated"] = captured.get(
        "stdout", ("", False)
    )
    result["stderr"], result["stderr_truncated"] = captured.get(
        "stderr", ("", False)
    )
    if returncode == 0:
        result["status"] = "ok"
        result["reasons"] = []
    else:
        result["status"] = "failed"
        result["reasons"] = [f"verifier_failed:{grant.tool}"]
    _close_streams(proc)
    return result


def verify_digests(
    root: str | Path, manifest_path: str | Path
) -> dict[str, Any]:
    """Verify recorded SHA-256 digests against the Saruman SBOM manifest.

    Reuses :func:`istari.saruman.sbom.load_manifest` and
    :func:`istari.saruman.sbom.verify_root`: the tree is compared against
    the loaded manifest and every mismatched relative path becomes a
    blocking ``digest_mismatch:<path>`` reason. A missing or invalid
    manifest, or an unreadable root, fails closed. Read-only: the verified
    tree is never modified and no process is spawned.
    """
    try:
        manifest = _sbom.load_manifest(manifest_path)
    except _sbom.SbomError:
        return {
            "allowed": False,
            "reasons": ["sbom_manifest_invalid"],
            "mismatches": [],
        }
    try:
        mismatches = _sbom.verify_root(root, manifest)
    except _sbom.SbomError:
        return {
            "allowed": False,
            "reasons": ["sbom_root_invalid"],
            "mismatches": [],
        }
    reasons = [f"digest_mismatch:{path}" for path in mismatches]
    return {
        "allowed": not reasons,
        "reasons": reasons,
        "mismatches": mismatches,
    }


def _dedupe(reasons: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for reason in reasons:
        if reason not in seen:
            seen.add(reason)
            ordered.append(reason)
    return ordered


def _check_slsa_statement(
    data: dict[str, Any], expected_sha256: str | None
) -> dict[str, Any]:
    reasons: list[str] = []
    subjects = data.get("subjects")
    if subjects is None:
        subjects = data.get("subject")
    if not isinstance(subjects, list) or not subjects:
        reasons.append("attestation_invalid")
        subjects = []
    digests: list[str] = []
    for subject in subjects:
        if not isinstance(subject, dict):
            continue
        digest = subject.get("digest")
        if isinstance(digest, dict):
            for key, value in digest.items():
                if key.lower() == "sha256" and isinstance(value, str):
                    digests.append(value.lower())
    if not digests:
        reasons.append("attestation_invalid")
    predicate_type = data.get("predicateType")
    if not isinstance(predicate_type, str) or not predicate_type:
        reasons.append("attestation_invalid")
    elif not _is_slsa_predicate_type(predicate_type):
        reasons.append("attestation_predicate_not_slsa")
    if expected_sha256 is not None and digests:
        if expected_sha256.lower() not in digests:
            reasons.append("attestation_digest_mismatch")
    return {
        "allowed": not reasons,
        "reasons": _dedupe(reasons),
        "kind": "slsa-attestation",
    }


def _check_cosign_bundle(data: dict[str, Any]) -> dict[str, Any]:
    reasons: list[str] = []
    if not isinstance(data.get("verificationMaterial"), dict):
        reasons.append("attestation_invalid")
    return {
        "allowed": not reasons,
        "reasons": _dedupe(reasons),
        "kind": "cosign-bundle",
    }


def verify_attestation(
    path: str | Path, expected_sha256: str | None = None
) -> dict[str, Any]:
    """Parse and check a Sigstore/cosign-style bundle or SLSA attestation
    offline, when present as a local file.

    Recognises in-toto statements (``_type`` in
    ``https://in-toto.io/Statement/v0.1`` / ``.../v1``) with an SLSA
    ``predicateType``, and cosign/Sigstore bundles (``mediaType``
    mentioning ``sigstore`` or ``cosign``). When ``expected_sha256`` is
    given, the attestation's subject digest must match it.

    Fail-closed: a missing file, malformed JSON, an unrecognized document,
    a non-SLSA predicate or a digest mismatch each produce blocking
    reasons. Bundle checks are structural only: cryptographic signature
    verification requires an operator-granted verifier invocation. No
    process is spawned and no network access occurs.
    """
    if expected_sha256 is not None and (
        not isinstance(expected_sha256, str)
        or not _SHA256_PATTERN.match(expected_sha256)
    ):
        raise ProvenanceError(
            "expected_sha256 must be exactly 64 lowercase hex characters"
        )
    file_path = Path(path)
    if not file_path.is_file():
        return {
            "allowed": False,
            "reasons": ["attestation_missing"],
            "kind": None,
        }
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {
            "allowed": False,
            "reasons": ["attestation_invalid"],
            "kind": None,
        }
    if not isinstance(data, dict):
        return {
            "allowed": False,
            "reasons": ["attestation_invalid"],
            "kind": None,
        }
    if data.get("_type") in _IN_TOTO_STATEMENT_TYPES:
        return _check_slsa_statement(data, expected_sha256)
    media_type = data.get("mediaType")
    if isinstance(media_type, str) and (
        "sigstore" in media_type.lower() or "cosign" in media_type.lower()
    ):
        return _check_cosign_bundle(data)
    return {
        "allowed": False,
        "reasons": ["attestation_unrecognized"],
        "kind": None,
    }


def verify_provenance(
    record: ProvenanceRecord,
    root: str | Path | None = None,
    manifest_path: str | Path | None = None,
    attestation_path: str | Path | None = None,
    grants: Any = (),
    verifier_deadline_seconds: float | None = None,
) -> dict[str, Any]:
    """Compose the full provenance verification for one record.

    Runs, in order: the pure record decision (:func:`evaluate_provenance`),
    the offline digest verification against the Saruman SBOM manifest (when
    ``root`` and ``manifest_path`` are given), the offline attestation/bundle
    check (when ``attestation_path`` is given, with the record's artifact
    digest as expected value), and every operator-granted verifier
    (:class:`VerifierGrant`).

    The sequential verifier phase is bounded by one aggregate deadline:
    ``verifier_deadline_seconds`` (default
    :data:`DEFAULT_VERIFIER_DEADLINE_SECONDS`). Each granted command is
    additionally capped by its own :attr:`VerifierGrant.timeout_seconds`;
    when the aggregate deadline is exhausted, remaining grants are reported
    as ``deadline_exceeded`` with blocking reasons and never run — a grant
    is never silently skipped or passed.

    Deny-only composition: reasons only ever accumulate across checks — no
    check can relax or remove another check's reasons — and ``allowed`` is
    true only when no reason was produced. A missing or unavailable verifier
    tool is reported as unavailable and never silently passes.
    """
    if not isinstance(record, ProvenanceRecord):
        raise ProvenanceError("record must be a ProvenanceRecord")
    record.validate()
    if manifest_path is not None and root is None:
        raise ProvenanceError("root is required when manifest_path is given")
    if grants is None:
        grants = ()
    if isinstance(grants, (str, bytes)) or not hasattr(grants, "__iter__"):
        raise ProvenanceError("grants must be an iterable of VerifierGrant")
    if verifier_deadline_seconds is None:
        verifier_deadline_seconds = DEFAULT_VERIFIER_DEADLINE_SECONDS
    if (
        isinstance(verifier_deadline_seconds, bool)
        or not isinstance(verifier_deadline_seconds, (int, float))
        or not _is_finite_number(verifier_deadline_seconds)
        or verifier_deadline_seconds <= 0
    ):
        raise ProvenanceError(
            "verifier_deadline_seconds must be a positive finite number"
        )

    checks: dict[str, Any] = {}
    record_decision = evaluate_provenance(record)
    checks["record"] = record_decision
    reasons: list[str] = list(record_decision["reasons"])

    if manifest_path is not None:
        digest_result = verify_digests(root, manifest_path)
        checks["digests"] = digest_result
        reasons.extend(digest_result["reasons"])

    if attestation_path is not None:
        attestation_result = verify_attestation(
            attestation_path, expected_sha256=record.artifact.sha256
        )
        checks["attestation"] = attestation_result
        reasons.extend(attestation_result["reasons"])

    verifier_results: list[dict[str, Any]] = []
    verifier_deadline = time.monotonic() + verifier_deadline_seconds
    for grant in grants:
        remaining = verifier_deadline - time.monotonic()
        if remaining <= 0:
            # Aggregate deadline exhausted: fail closed with a blocking
            # reason; the grant never runs and never silently passes.
            verifier_results.append(
                {
                    "tool": grant.tool,
                    "status": "deadline_exceeded",
                    "returncode": None,
                    "stdout": "",
                    "stderr": "",
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                    "reasons": [f"verifier_deadline_exceeded:{grant.tool}"],
                }
            )
            continue
        effective_timeout = min(grant.timeout_seconds, remaining)
        verifier_results.append(
            run_verifier(
                dataclasses.replace(grant, timeout_seconds=effective_timeout)
            )
        )
    if verifier_results:
        checks["verifiers"] = verifier_results
        for verifier_result in verifier_results:
            reasons.extend(verifier_result["reasons"])

    return {
        "allowed": not reasons,
        "reasons": reasons,
        "slsa_level": record.slsa_level,
        "checks": checks,
    }


def describe() -> dict[str, Any]:
    """Truthfully describe what this module is and is not."""
    return {
        "module": "istari.saruman.provenance",
        "status": "implemented",
        "wired_tools": [],
        "operator_granted_tools": list(VERIFIER_TOOLS),
        "notes": [
            "Offline verification is implemented with the Python standard "
            "library only: recorded SHA-256 digests are verified against "
            "the Saruman SBOM manifest (istari/saruman/sbom.py), and "
            "Sigstore/cosign-style bundles and SLSA attestations are "
            "parsed and structurally checked offline when present as local "
            "files.",
            "External verifiers (cosign, syft, slsa-verifier, guac) are "
            "never installed, downloaded or auto-run: they execute only via "
            "an explicit operator-granted VerifierGrant carrying the tool "
            "path and command, and a missing or unavailable tool is "
            "reported as unavailable, never silently passed. Granted "
            "commands run in their own process group so a timeout kills "
            "the whole group and keeps partial output; captured output is "
            "bounded per stream; sequential grants share one aggregate "
            "deadline and grants past it are reported as deadline_exceeded, "
            "never silently passed.",
            "Verification is fail-closed and deny-only: every failed check "
            "adds blocking reasons, no check can relax another, and "
            "allowed is true only when no reason was produced.",
            "Cosign bundle checks are structural only: cryptographic "
            "signature verification requires an operator-granted verifier "
            "invocation.",
        ],
    }