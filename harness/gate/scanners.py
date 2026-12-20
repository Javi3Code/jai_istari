"""Scanner wrappers for the first priority suite: Semgrep, Gitleaks and Trivy.

Each wrapper invokes its scanner as a list-argument subprocess with ``shell=False``
and a scrubbed minimal environment. Missing binaries and a missing offline Trivy
database are graceful skips (``available=False, ok=True`` with a reason in
``summary``), never crashes. Scanner output is untrusted data: it is parsed into
bounded finding dictionaries and never interpreted as instructions.

All three scanners are offline in this configuration: Semgrep uses the local ruleset
in ``harness/gate/rules/semgrep-local.yaml`` (never ``p/ci`` or ``--config auto``),
Gitleaks uses the vetted local ruleset in ``harness/gate/rules/gitleaks.toml`` — which
extends (``[extend] useDefault = true``) rather than replaces gitleaks' embedded default
rules — and scans the directory without git, and Trivy runs with ``--skip-db-update``
and ``--offline-scan``.

Threading boundary (F3/R4-A3, replaced by A3/S5): the scanner bridges used to
apply resource limits through a ``preexec_fn`` hook, which per the Python
subprocess documentation is not safe in multithreaded contexts — the fork can
deadlock in the child between fork and exec. They now launch through
``harness/deterministic/rlaunch.py``: the parent uses a plain
``subprocess.Popen`` (no ``preexec_fn`` anywhere) and the launcher applies the
limits in the child's own single-threaded process before ``os.execv`` of the
scanner. The launch is spawn-safe on that guarantee; the single-thread
restriction may be lifted only while it holds.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

# S3/R3-S2: the root identity-gate degradation contract is user-visible
# evidence text shared with harness/deterministic/adapters.py (the
# govulncheck bridge). It lives in the neutral harness.evidence_contract
# module — which imports neither harness layer, so there is no layering
# cycle — and both modules consume it, so the mirrored strings cannot drift.
from harness.evidence_contract import (
    ROOT_IDENTITY_GATE_DEGRADATION,
    identity_gate_degradations as _identity_gate_degradations,
)

try:  # F4/R3-resource-import-portability: the Unix-only resource module is
    # optional; without it this module stays importable and the scanner
    # limits degrade to a recorded NOT applied (see _apply_scanner_limits).
    import resource
except ImportError:  # pragma: no cover - platform-dependent
    resource = None  # type: ignore[assignment]

MAX_FINDINGS_PER_SCANNER = 200
MAX_MESSAGE_CHARS = 200
MAX_PREVIEW_ITEMS = 5

# ---------------------------------------------------------------------------
# Analyzer-process hardening (A3/S3): scanner processes are attack surface.
#
# Every scanner subprocess gets, on top of the wall-clock timeout: resource
# limits (CPU, address space, file size) applied by the rlaunch launcher in
# the child's own process before exec (A3/S5 — no preexec hook, spawn-safe),
# a dedicated process session so a timeout can kill the whole process group,
# and result provenance (which exact binary produced which result). A hung,
# killed, crashed or malformed scanner is always recorded as a failure or
# absence, never as a clean result. The available/ok/summary contract (and
# therefore the gate's not-scanned/failed semantics) is unchanged: these are
# additive provenance/failure fields on ScanResult.
#
# Values mirror harness/deterministic/adapters.py SCANNER_* constants (the
# govulncheck bridge); the two modules cannot import each other without a
# layering cycle, so the bounds are duplicated deliberately.
# ---------------------------------------------------------------------------

SCANNER_CPU_SECONDS = 120
SCANNER_ADDRESS_SPACE_BYTES = 4 * 1024 * 1024 * 1024
SCANNER_FILE_SIZE_BYTES = 64 * 1024 * 1024

# S3 (audit H3) mandatory/optional limit policy, mirrored from
# harness/deterministic/sandbox.py (LimitPolicy): a mandatory limit the host
# kernel refuses must prevent the scanner child from starting (fail closed);
# an optional refusal (macOS rejects a finite RLIMIT_AS) is recorded as NOT
# applied in the scan evidence and never blocks. Scanners never lower
# RLIMIT_NPROC, so only cpu and file size are mandatory here. The mirror is
# deliberate: gate must not import deterministic (layering cycle, the same
# reason the SCANNER_* bounds are duplicated).
SCANNER_MANDATORY_LIMITS = frozenset({"cpu", "file_size"})
SCANNER_OPTIONAL_LIMITS = frozenset({"address_space"})

# A3/S5: the rlaunch launcher protocol. The canonical definition lives in
# harness/deterministic/rlaunch.py; gate must not import deterministic
# (layering cycle, the same reason the SCANNER_* bounds and the S3 limit
# policy are mirrored), so the launcher status states are mirrored here
# deliberately and cannot drift silently: the launcher is the single source
# of truth for the protocol.
_RLAUNCH_STATE_STARTUP = "startup"
_RLAUNCH_STATE_REFUSED = "refused"
_RLAUNCH_STATE_USAGE_ERROR = "usage_error"
_RLAUNCH_STATE_EXEC_FAILED = "exec_failed"
_RLAUNCH_STATE_LAUNCHED = "launched"

# R4-STATUS-WRITE-BEST-EFFORT: the launcher's distinct reserved exit code
# for a mandatory-limit refusal whose status write could not land; the
# parents classify it as launch-refusal-unverifiable and fail closed.
_RLAUNCH_REFUSAL_UNVERIFIABLE_EXIT_CODE = 78

# The repository root, so the launcher module resolves as
# ``python3 -m harness.deterministic.rlaunch`` regardless of the caller's cwd.
_REPO_ROOT = str(Path(__file__).resolve().parents[2])

# The only keys a finding may ever carry into serialized gate evidence.
FINDING_KEYS = ("severity", "category", "where", "message")
# Raw scanner report fields that must never survive into findings.
RAW_SECRET_FIELDS = ("Secret", "Match")
REDACTED_PLACEHOLDER = "[REDACTED]"

RULES_PATH = Path(__file__).resolve().parent / "rules" / "semgrep-local.yaml"
GITLEAKS_RULES_PATH = Path(__file__).resolve().parent / "rules" / "gitleaks.toml"
DEFAULT_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

_TRIVY_MISSING_DB_MARKERS = (
    "skip-db-update cannot be specified on the first run",
    "db error",
    "vulnerability db",
    "trivy.db",
)


@dataclass(frozen=True)
class ScanResult:
    """Outcome of one scanner invocation.

    ``provenance`` records which exact scanner binary produced the result
    (resolved path + harness-computed SHA-256, plus the scanner's own
    self-reported version where its output carries one); ``failure``
    classifies a non-clean outcome (timeout / killed / crash /
    malformed_output / runner_error); ``limit_outcomes`` records the
    per-limit application map of the analyzer child (S3: an optional limit
    the host kernel refuses appears here as NOT applied, never silently);
    ``degradations`` records deployment-shape degradation signals (F9: a
    root run records the identity-gate degradation, empty in a normal
    deployment).
    All are additive evidence: the available/ok/summary fields keep the
    gate's skip/failure semantics.
    """

    name: str
    available: bool
    ok: bool
    findings: list[dict]
    summary: str
    provenance: dict = field(default_factory=dict)
    failure: dict | None = None
    limit_outcomes: dict = field(default_factory=dict)
    # F9/R4-A5: deployment-shape degradation signals (empty in a normal
    # deployment). A root run records the identity-gate degradation here so
    # the root CI shape keeps it visible in the scan evidence.
    degradations: dict = field(default_factory=dict)


def _write_limit_outcomes(
    outcomes_path: str | os.PathLike | None, outcomes: dict
) -> None:
    """Best-effort write of the preexec outcome map to a parent-owned file."""
    if outcomes_path is None:
        return
    try:
        Path(outcomes_path).write_text(json.dumps(outcomes), encoding="utf-8")
    except OSError:
        pass


def _read_limit_outcomes(outcomes_path: Path) -> dict:
    """Validated read of a preexec-written outcomes file; {} when absent."""
    try:
        data = json.loads(outcomes_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    validated: dict[str, dict] = {}
    for name, outcome in data.items():
        if not isinstance(name, str) or not isinstance(outcome, dict):
            continue
        applied = outcome.get("applied") is True
        entry = dict(outcome)
        entry["applied"] = applied
        entry["status"] = "applied" if applied else "NOT applied"
        validated[name] = entry
    return validated


def _refused_mandatory_limit(outcomes: dict) -> bool:
    """True when a mandatory limit is recorded as not applied (S3)."""
    return any(
        name in SCANNER_MANDATORY_LIMITS
        and outcome.get("applied") is not True
        for name, outcome in outcomes.items()
        if isinstance(outcome, dict)
    )


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def _apply_scanner_limits(
    outcomes_path: str | os.PathLike | None = None,
) -> dict:
    """Apply the scanner limits in-process; record the per-limit outcome map.

    A3/S5: the normal launch path applies these limits in the rlaunch
    launcher's own process (spawn-safe, no ``preexec_fn``); this in-process
    applier remains for the platform-degradation path — when the ``resource``
    module is unavailable there is no limit mechanism to delegate, so the
    degradation is recorded here and the scanner launches directly.

    S3 policy: ``cpu`` and ``file_size`` are mandatory — a refusal raises
    (the child never execs; the parent recognises the refusal through the
    outcomes file and records a launch failure, never a clean result).
    ``address_space`` is optional — macOS rejects a finite RLIMIT_AS, so the
    refusal is recorded as NOT applied and never blocks; the wall-clock
    timeout and the process-group kill still bound the run. RLIMIT_NPROC is
    deliberately NOT lowered: scanners legitimately fork worker processes,
    and a per-user process cap below the host's current process count would
    make every scanner crash instead of run. Runaway behavior stays bounded
    by the CPU limit, the wall-clock timeout and the process-group SIGKILL.

    When ``outcomes_path`` is supplied, the outcome map is written there (a
    parent-owned file outside the child's write scope) so the parent can
    surface it after the child is gone.
    """
    if resource is None:
        outcomes = {
            name: {
                "applied": False,
                "status": "NOT applied",
                "error": "resource module unavailable on this platform",
                "mandatory": name in SCANNER_MANDATORY_LIMITS,
            }
            for name in ("cpu", "address_space", "file_size")
        }
        _write_limit_outcomes(outcomes_path, outcomes)
        return outcomes
    outcomes: dict = {}
    refused_mandatory: list[str] = []
    for name, limit, value in (
        ("cpu", resource.RLIMIT_CPU, SCANNER_CPU_SECONDS),
        ("address_space", resource.RLIMIT_AS, SCANNER_ADDRESS_SPACE_BYTES),
        ("file_size", resource.RLIMIT_FSIZE, SCANNER_FILE_SIZE_BYTES),
    ):
        mandatory = name in SCANNER_MANDATORY_LIMITS
        try:
            _soft, hard = resource.getrlimit(limit)
            target = value if hard == resource.RLIM_INFINITY else min(value, hard)
            resource.setrlimit(limit, (target, target))
        except (OSError, ValueError) as exc:
            outcomes[name] = {
                "applied": False,
                "status": "NOT applied",
                "value": value,
                "error": f"{type(exc).__name__}: {exc}",
                "mandatory": mandatory,
            }
            if mandatory:
                refused_mandatory.append(name)
            continue
        outcomes[name] = {
            "applied": True,
            "status": "applied",
            "value": target,
            "mandatory": mandatory,
        }
    _write_limit_outcomes(outcomes_path, outcomes)
    if refused_mandatory:
        # Fail closed (S3): the child must not start without its mandatory
        # limits. The exception type does not survive the subprocess error
        # pipe; the parent recognises the refusal via the outcomes file.
        raise OSError(
            "mandatory scanner resource limit(s) refused: "
            + ", ".join(refused_mandatory)
        )
    return outcomes


def _kill_process_group(process: subprocess.Popen) -> None:
    """Kill the scanner's whole process group; fall back to the direct child.

    The scanner runs in its own session (``start_new_session=True``), so a
    hung scanner that spawned children cannot outlive the timeout: the group
    takes SIGKILL together with the direct child.
    """
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        return
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        process.kill()
    except OSError:
        pass


def _bounded_reap(process: subprocess.Popen, timeout: float = 2.0) -> bool:
    """Bounded wait/reap of a killed scanner child; True when reaped.

    F2/R4-A1: after the process-group SIGKILL and the grace-period
    communicate, a scanner stuck in uninterruptible sleep can remain
    unreaped (zombie). Polls the child with a bounded deadline instead of
    blocking forever; the caller records the outcome honestly in the
    failure evidence, never silently.
    """
    deadline = time.monotonic() + timeout
    while process.poll() is None:
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)
    return True


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _binary_provenance(name: str, executable: str) -> dict | None:
    """Provenance identity of a scanner binary; ``None`` when unestablishable.

    A binary whose identity (resolved path + SHA-256 of the executable file)
    cannot be established is never executed: callers turn ``None`` into a
    recorded skip, never a clean result.
    """
    try:
        path = Path(executable).resolve()
        digest = _sha256_file(path)
    except OSError:
        return None
    return {"tool": name, "binary": str(path), "binary_sha256": digest}


# F9/R4-A5: the root identity-gate degradation contract (the evidence string
# and the root-deployment signal) is defined once in the neutral
# harness.evidence_contract module and imported above (S3/R3-S2): the two
# consumer modules cannot import each other at module level, but both can
# import the neutral contract, so the user-visible evidence string cannot
# drift between the gate scanners and the deterministic adapters.


def _scan_result(
    name: str,
    available: bool,
    ok: bool,
    findings: list[dict],
    summary: str,
    provenance: dict | None = None,
    failure: dict | None = None,
    limit_outcomes: dict | None = None,
) -> ScanResult:
    """Build a ScanResult carrying the deployment-shape degradation signal.

    F9: every scan result records the root identity-gate degradation (empty
    in a normal deployment) so a root CI deployment keeps it visible; the
    available/ok/summary gate contract is unchanged.
    """
    return ScanResult(
        name,
        available,
        ok,
        findings,
        summary,
        provenance=provenance if provenance is not None else {},
        failure=failure,
        limit_outcomes=limit_outcomes if limit_outcomes is not None else {},
        degradations=_identity_gate_degradations(),
    )


def _scanner_reported_version(payload: Mapping, key: str) -> str | None:
    """Bounded self-reported version from a scanner's own output, if present."""
    value = payload.get(key)
    if isinstance(value, str) and value.strip():
        return _clip(value.strip())
    return None


def _failure_for_exit(returncode: int | None) -> dict:
    """Classify a non-OK scanner exit as killed (signal) or crash (exit code)."""
    if isinstance(returncode, int) and returncode < 0:
        return {"kind": "killed", "signal": -returncode}
    return {"kind": "crash", "exit_code": returncode}


def _build_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return the minimal scrubbed environment for scanner subprocesses.

    An explicit ``env`` override is used verbatim (tests). Otherwise only PATH,
    HOME, locale, TMPDIR and local cache pointers are kept; tokens, proxy settings
    and any other ambient variables are dropped.
    """
    if env is not None:
        return dict(env)
    source = os.environ
    scrubbed = {
        "PATH": source.get("PATH") or DEFAULT_PATH,
        "HOME": source.get("HOME") or tempfile.gettempdir(),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }
    for key in ("TMPDIR", "XDG_CACHE_HOME", "TRIVY_CACHE_DIR"):
        value = source.get(key)
        if value:
            scrubbed[key] = value
    return scrubbed


def _which(name: str, env: Mapping[str, str]) -> str | None:
    return shutil.which(name, path=env.get("PATH", ""))


def _tail(text: str, limit: int = 200) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) <= limit:
        return collapsed
    return "..." + collapsed[-limit:]


def _relative(path: str, root: str | os.PathLike[str]) -> str:
    if not path:
        return "?"
    try:
        candidate = Path(path)
        if candidate.is_absolute():
            try:
                return candidate.resolve().relative_to(Path(root).resolve()).as_posix()
            except (ValueError, OSError):
                return candidate.as_posix()
        return candidate.as_posix()
    except OSError:
        return str(path)


def _clip(text: object, limit: int = MAX_MESSAGE_CHARS) -> str:
    value = " ".join(str(text).split())
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."


def _cap(findings: list[dict]) -> list[dict]:
    return findings[:MAX_FINDINGS_PER_SCANNER]


def redact_finding(finding: Mapping) -> dict:
    """Structurally drop every raw scanner field from a finding.

    Only the bounded keys in :data:`FINDING_KEYS` survive, so raw report
    fields such as ``Secret`` or ``Match`` can never reach serialized gate
    evidence — independent of any scanner binary being installed.
    """
    return {key: finding[key] for key in FINDING_KEYS if key in finding}


def _scrub_raw_secret_values(finding: dict, raw: Mapping) -> dict:
    """Ensure raw ``Secret``/``Match`` values never appear in a bounded finding.

    A crafted report can echo a secret value inside ``Description`` or
    ``Title``; any occurrence is replaced with a redaction placeholder.
    """
    message = finding.get("message", "")
    for field in RAW_SECRET_FIELDS:
        value = raw.get(field)
        if isinstance(value, str) and value and value in message:
            message = message.replace(value, REDACTED_PLACEHOLDER)
    finding["message"] = message
    return finding


def _scanner_limits_spec(
    outcomes_path: str, status_path: str, pop_env: list[str]
) -> dict:
    """The rlaunch limits spec for one scanner child (S3 policy mirror).

    Each target is capped at the kernel hard limit exactly as the old preexec
    hook capped it; the launcher applies the pair in the child's own process
    before exec. ``mandatory`` mirrors SCANNER_MANDATORY_LIMITS.
    """
    limits: dict = {}
    for name, limit, value in (
        ("cpu", resource.RLIMIT_CPU, SCANNER_CPU_SECONDS),
        ("address_space", resource.RLIMIT_AS, SCANNER_ADDRESS_SPACE_BYTES),
        ("file_size", resource.RLIMIT_FSIZE, SCANNER_FILE_SIZE_BYTES),
    ):
        _soft, hard = resource.getrlimit(limit)
        target = value if hard == resource.RLIM_INFINITY else min(value, hard)
        limits[name] = {"soft": target, "hard": target}
    return {
        "limits": limits,
        "mandatory": sorted(SCANNER_MANDATORY_LIMITS),
        "outcomes_path": outcomes_path,
        "status_path": status_path,
        "pop_env": pop_env,
    }


def _launcher_env(env: Mapping[str, str]) -> tuple[dict[str, str], list[str]]:
    """Environment for the rlaunch launcher: the scrubbed scanner env plus the
    variables the launcher needs for its own import.

    ``PYTHONPATH`` points at the repository root so ``python3 -m
    harness.deterministic.rlaunch`` resolves the harness package, and the
    spec's ``pop_env`` lists it (plus ``PYTHONDONTWRITEBYTECODE`` when this
    function had to add it) so the launcher removes them before exec: the
    scanner sees exactly ``env``.

    R4-SCRUBBED-ENV-PYTHONPATH-DROPPED, corrected by
    R4-PYTHONPATH-FIRST-ENTRY: a caller-supplied ``PYTHONPATH`` that reached
    the scanner at baseline is preserved — passed through in the launch env
    and NOT popped — but only when it is safe for the launcher's own import:
    the repository root must be its FIRST entry. A root merely present
    somewhere in the list is not safe: PYTHONPATH is searched in order, so
    any entry preceding the repository root (including an empty leading
    entry, which means the cwd) shadows the launcher module — and every
    other PYTHONPATH import the launcher and the scanner make — and could
    resolve ``harness.deterministic.rlaunch`` to caller-controlled code.
    When the caller did not set one, or the repository root is not the first
    entry, the repo-root default + pop is kept. The runtime-injected scrub
    (``__CF_USER_TEXT_ENCODING``) is unaffected: the launcher removes it
    before exec in every case.
    """
    launcher_env = dict(env)
    pop_env: list[str] = []
    caller_pythonpath = launcher_env.get("PYTHONPATH")
    if caller_pythonpath is None:
        # The caller did not supply one: point it at the repository root so
        # the launcher module resolves, and list it in pop_env so the
        # launcher removes it before exec (the scanner sees exactly env).
        pop_env.append("PYTHONPATH")
        launcher_env["PYTHONPATH"] = _REPO_ROOT
    elif caller_pythonpath.split(os.pathsep)[0] != _REPO_ROOT:
        # A caller PYTHONPATH whose first entry is not the repository root
        # cannot resolve the launcher module safely: every entry before the
        # repository root (including an empty leading entry, which means the
        # cwd) shadows the launcher import and the scanner's own imports.
        # Keep the fail-safe repo-root default + pop.
        pop_env.append("PYTHONPATH")
        launcher_env["PYTHONPATH"] = _REPO_ROOT
    # else: the repository root is the caller's first PYTHONPATH entry —
    # nothing precedes it to shadow the launcher import: pass the list
    # through unchanged (not popped); the launcher resolves via it and the
    # scanner sees the caller-supplied value, as at baseline.
    if "PYTHONDONTWRITEBYTECODE" not in launcher_env:
        launcher_env["PYTHONDONTWRITEBYTECODE"] = "1"
        pop_env.append("PYTHONDONTWRITEBYTECODE")
    return launcher_env, pop_env


def _read_launcher_status(status_path: Path) -> dict | None:
    """Validated read of the launcher protocol status file; None when absent.

    The status file is the launcher's own report (``launched`` / ``refused`` /
    ``exec_failed`` / ``usage_error``); it lets the parent tell "the scanner
    ran and exited with code N" from "the launcher itself failed before the
    scanner started" — a scanner's own exit code is never confused with a
    launcher failure.
    """
    try:
        data = json.loads(status_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("state"), str):
        return None
    return data


def _launcher_wrote_outcomes(outcomes_path: Path) -> bool:
    """True when the outcomes file holds a launcher-written protocol map.

    The launcher writes the outcomes file after applying the limits and
    before exec'ing the target — the one protocol write that proves the
    launcher reached the launch stage. The parent pre-creates an empty file
    for it, so the evidence is a valid JSON document: the empty pre-created
    file, or a write truncated by a launcher death mid-write, does not
    parse. A valid map (even an empty one) means the limits were applied
    and the launch proceeded: a later best-effort protocol write (the final
    status) may have failed without the launcher dying, and a non-zero exit
    code is then the target's own, never a launcher failure.
    """
    try:
        data = json.loads(outcomes_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict)


def _raise_launcher_failure(
    outcomes: dict, outcomes_path: Path, status_path: Path,
    returncode: int | None,
) -> None:
    """Fail closed on positive evidence that the launcher did not reach the scanner.

    A refused MANDATORY limit (recognised through the outcomes file, the same
    contract the preexec hook had, with the launcher status as a
    belt-and-braces check), a launch-refusal-unverifiable outcome (R4-STATUS-
    WRITE-BEST-EFFORT: the reserved exit code or the outcomes marker), or a
    positive launcher-side failure state (usage error, exec failure) is
    raised as an OSError carrying the limit evidence, which callers record as
    a failure, never as a clean result.

    R3-launcher-death-surfaced-as-child-exit, corrected by
    R4-LAUNCHED-STATUS-BEST-EFFORT: a launcher that died before reporting a
    final protocol state — no status file, or a non-final state such as the
    startup marker — AND exited non-zero is launcher death only when the
    protocol shows it never reached the launch stage. The launcher writes
    the outcomes file after applying the limits and before exec, so
    launcher-written outcomes evidence (a valid JSON map; the empty
    pre-created file does not parse) proves the scanner ran and a non-zero
    exit is the scanner's own result — it flows through even when the
    best-effort "launched" status write failed. Without that evidence the
    launcher died before the launch stage: its exit code is never trusted
    as the scanner's — fail closed with a clear message. Exit code 0 is the
    one unconditional exception: the launcher has no path that exits 0
    except ``os.execv`` (the process image becomes the target), so exit
    code 0 is positive evidence the scanner ran — a missing or non-final
    protocol state at exit code 0 is a best-effort protocol-write gap, not
    launcher death, and the scanner result flows through. A ``launched``
    status means the scanner ran and its exit code, stdout and stderr flow
    through unchanged.
    """
    status = _read_launcher_status(status_path)
    state = status.get("state") if status is not None else None
    if state != _RLAUNCH_STATE_LAUNCHED and (
        returncode == _RLAUNCH_REFUSAL_UNVERIFIABLE_EXIT_CODE
        or any(
            isinstance(outcome, dict)
            and outcome.get("refusal_unverifiable")
            for outcome in outcomes.values()
        )
    ):
        # R4-STATUS-WRITE-BEST-EFFORT: the launcher refused a mandatory limit
        # but the refusal status could not be written: fail closed as
        # launch-refusal-unverifiable, never a bare non-zero exit. Checked
        # BEFORE the generic refusal so the classification stays observable.
        refusal = OSError(
            "mandatory scanner resource limit refused before launch and the "
            "refusal could not be verified "
            f"(launcher exit code {returncode})"
        )
        refusal.limit_outcomes = outcomes
        raise refusal
    if _refused_mandatory_limit(outcomes) or state == _RLAUNCH_STATE_REFUSED:
        refusal = OSError(
            "mandatory scanner resource limit refused before launch"
        )
        refusal.limit_outcomes = outcomes
        raise refusal
    if state in (_RLAUNCH_STATE_USAGE_ERROR, _RLAUNCH_STATE_EXEC_FAILED):
        # Launcher-side failure before the scanner started: raised WITHOUT
        # the limit outcomes attached, exactly as the preexec-era launch
        # failure was (the caller's getattr sees {}); the failure detail
        # carries the launcher's own error.
        detail = (status or {}).get("error") or state
        raise OSError(f"scanner launcher failed before launch: {detail}")
    if state != _RLAUNCH_STATE_LAUNCHED and returncode != 0:
        # R3-launcher-death-surfaced-as-child-exit, corrected by
        # R4-LAUNCHED-STATUS-BEST-EFFORT: protocol writes are best effort,
        # so a missing or non-final state alone does not prove the scanner
        # never ran — the launcher has no path that exits 0 except
        # ``os.execv`` (the process image becomes the target), so every
        # launcher-side outcome is non-zero, but so is the scanner's own
        # exit. The outcomes file is the discriminator: the launcher writes
        # it after applying the limits and before exec, so launcher-written
        # outcomes evidence proves the launcher reached the launch stage and
        # the scanner ran — a non-zero exit is then the scanner's own result
        # and flows through even when the best-effort "launched" status
        # write failed. Without that evidence (the empty pre-created file,
        # or a write truncated by a death mid-protocol) the launcher died
        # before the launch stage: the exit code is the launcher's own,
        # never the scanner's — fail closed. Exit code 0 is the one code
        # that can only be the scanner's own, so a missing or non-final
        # protocol state at exit code 0 is a best-effort protocol-write
        # gap, not launcher death: the scanner result flows through.
        if not _launcher_wrote_outcomes(outcomes_path):
            raise OSError(
                "scanner launcher died before reporting a launch state "
                f"(exit code {returncode}); the scanner's exit code cannot be "
                "trusted"
            )


def _run(
    argv: list[str], env: Mapping[str, str], timeout: int
) -> subprocess.CompletedProcess[str]:
    """Run one scanner subprocess under the analyzer-process hardening policy.

    shell=False, scrubbed env and the wall-clock timeout are preserved; on top
    of them the child gets resource limits and runs in its own process
    session, so a timeout kills the whole process group. The
    ``subprocess.TimeoutExpired`` contract for callers is unchanged.

    A3/S5 (spawn-safe launch): the resource limits are applied by the
    ``harness.deterministic.rlaunch`` launcher in the child's own process
    before it execs the scanner — no ``preexec_fn`` is used anywhere, so the
    launch is safe from threads. The launcher writes its per-limit outcome map
    to a parent-owned temp file and a protocol status to a second one; the map
    is attached to the returned CompletedProcess — or to the raised error — as
    ``limit_outcomes``. A refused MANDATORY limit means the scanner never
    started: the refusal is re-raised as an OSError carrying the evidence,
    which callers record as a failure, never a clean result.
    """
    outcomes_fd, outcomes_name = tempfile.mkstemp(
        prefix="gandalf-scanner-limit-outcomes-", suffix=".json"
    )
    os.close(outcomes_fd)
    os.chmod(outcomes_name, 0o600)
    outcomes_path = Path(outcomes_name)
    status_fd, status_name = tempfile.mkstemp(
        prefix="gandalf-scanner-launcher-status-", suffix=".json"
    )
    os.close(status_fd)
    os.chmod(status_name, 0o600)
    status_path = Path(status_name)
    try:
        if resource is None:
            # Platform without the resource module (F4): record the
            # degradation exactly as the preexec hook did (every limit NOT
            # applied, never a refusal) and launch the scanner directly —
            # there are no limits to delegate.
            #
            # R1-resource-none-failclosed: the post-launch launcher-failure
            # classification is skipped on this path — there is no launcher
            # and no launcher protocol; the all-NOT-applied outcomes are the
            # recorded degradation, not a refusal (the unconditional
            # classification would regress the baseline graceful degradation
            # into a runner_error).
            _apply_scanner_limits(outcomes_path=str(outcomes_path))
            launch_argv = list(argv)
            launch_env = dict(env)
            launcher_used = False
        else:
            launcher_env, pop_env = _launcher_env(env)
            spec = _scanner_limits_spec(
                outcomes_path=str(outcomes_path),
                status_path=str(status_path),
                pop_env=pop_env,
            )
            launch_argv = [
                sys.executable,
                "-m",
                "harness.deterministic.rlaunch",
                json.dumps(spec),
                "--",
                *argv,
            ]
            launch_env = launcher_env
            launcher_used = True
        # A launch failure (OSError from Popen) means the child never
        # started; callers record it as a runner_error, never a clean result.
        process = subprocess.Popen(  # noqa: S603 - list args, shell=False, no untrusted shell
            launch_argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            env=launch_env,
            shell=False,
            start_new_session=True,
        )
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_process_group(process)
            reaped = False
            try:
                process.communicate(timeout=5)
                reaped = True
            except subprocess.TimeoutExpired:
                # F2/R4-A1: the grace period expired — bounded reap instead of
                # leaving a zombie silently behind.
                reaped = _bounded_reap(process)
            error = subprocess.TimeoutExpired(cmd=argv, timeout=timeout)
            # Carry the reap outcome and the limit evidence to the caller's
            # failure dict.
            error.reaped = reaped
            error.limit_outcomes = _read_limit_outcomes(outcomes_path)
            raise error
        outcomes = _read_limit_outcomes(outcomes_path)
        if launcher_used:
            # R1-resource-none-failclosed: only the launcher path carries a
            # launcher protocol to classify; the resource-None degradation
            # path launches directly and its recorded outcomes are the
            # degradation, never a refusal.
            _raise_launcher_failure(
                outcomes, outcomes_path, status_path, process.returncode
            )
        completed = subprocess.CompletedProcess(
            argv, process.returncode, stdout, stderr
        )
        completed.limit_outcomes = outcomes
        return completed
    finally:
        _unlink_quietly(outcomes_path)
        _unlink_quietly(status_path)


def _summary_for(findings: list[dict]) -> str:
    count = len(findings)
    if count == 0:
        return "no findings"
    if count >= MAX_FINDINGS_PER_SCANNER:
        return f"{count} finding(s) (list capped at {MAX_FINDINGS_PER_SCANNER})"
    return f"{count} finding(s)"


def parse_semgrep_output(payload: Mapping, root: str | os.PathLike[str]) -> list[dict]:
    """Parse Semgrep JSON output into bounded finding dictionaries."""
    findings: list[dict] = []
    results = payload.get("results") or []
    if not isinstance(results, list):
        return findings
    for entry in results:
        if not isinstance(entry, Mapping):
            continue
        extra = entry.get("extra") or {}
        start = entry.get("start") or {}
        check_id = str(entry.get("check_id") or "unknown")
        message = _clip(extra.get("message") or "")
        findings.append(
            _scrub_raw_secret_values(
                {
                    "severity": str(extra.get("severity") or "INFO").strip().lower(),
                    "category": "sast",
                    "where": f"{_relative(str(entry.get('path') or ''), root)}"
                    f":{start.get('line', 0) if isinstance(start, Mapping) else 0}",
                    "message": f"{check_id}: {message}" if message else check_id,
                },
                entry,
            )
        )
    return _cap([redact_finding(finding) for finding in findings])


def parse_gitleaks_report(payload: object, root: str | os.PathLike[str]) -> list[dict]:
    """Parse a Gitleaks JSON report into bounded finding dictionaries.

    Secret values and raw matches are deliberately discarded, never returned.
    """
    findings: list[dict] = []
    if not isinstance(payload, list):
        return findings
    for entry in payload:
        if not isinstance(entry, Mapping):
            continue
        rule_id = str(entry.get("RuleID") or "unknown")
        description = _clip(entry.get("Description") or rule_id)
        line = entry.get("StartLine") or 0
        findings.append(
            _scrub_raw_secret_values(
                {
                    "severity": "high",
                    "category": "secret",
                    "where": f"{_relative(str(entry.get('File') or ''), root)}:{line}",
                    "message": f"{rule_id}: {description}",
                },
                entry,
            )
        )
    return _cap([redact_finding(finding) for finding in findings])


def parse_trivy_output(payload: Mapping, root: str | os.PathLike[str]) -> list[dict]:
    """Parse Trivy JSON output into bounded finding dictionaries.

    Secret matches are discarded, never returned.
    """
    findings: list[dict] = []
    results = payload.get("Results") or []
    if not isinstance(results, list):
        return findings
    for result in results:
        if not isinstance(result, Mapping):
            continue
        target = _relative(str(result.get("Target") or ""), root)
        for vulnerability in result.get("Vulnerabilities") or []:
            if not isinstance(vulnerability, Mapping):
                continue
            findings.append(
                {
                    "severity": str(vulnerability.get("Severity") or "UNKNOWN")
                    .strip()
                    .lower(),
                    "category": "vuln",
                    "where": target,
                    "message": (
                        f"{vulnerability.get('VulnerabilityID', 'unknown')} "
                        f"({vulnerability.get('PkgName', 'unknown')}): "
                        f"{_clip(vulnerability.get('Title') or '')}"
                    ),
                }
            )
        for secret in result.get("Secrets") or []:
            if not isinstance(secret, Mapping):
                continue
            findings.append(
                _scrub_raw_secret_values(
                    {
                        "severity": str(secret.get("Severity") or "HIGH").strip().lower(),
                        "category": "secret",
                        "where": f"{target}:{secret.get('StartLine', 0)}",
                        "message": (
                            f"{secret.get('RuleID', 'unknown')}: "
                            f"{_clip(secret.get('Title') or '')}"
                        ),
                    },
                    secret,
                )
            )
        for misconfiguration in result.get("Misconfigurations") or []:
            if not isinstance(misconfiguration, Mapping):
                continue
            findings.append(
                {
                    "severity": str(misconfiguration.get("Severity") or "UNKNOWN")
                    .strip()
                    .lower(),
                    "category": "misconfig",
                    "where": target,
                    "message": (
                        f"{misconfiguration.get('ID', 'unknown')}: "
                        f"{_clip(misconfiguration.get('Title') or '')}"
                    ),
                }
            )
    return _cap([redact_finding(finding) for finding in findings])


def run_semgrep(
    root: str | os.PathLike[str],
    timeout: int = 120,
    env: Mapping[str, str] | None = None,
) -> ScanResult:
    """Run Semgrep offline with the local ruleset."""
    base_env = _build_env(env)
    executable = _which("semgrep", base_env)
    if executable is None:
        return _scan_result(
            "semgrep", False, True, [], "skipped: semgrep binary not found on PATH"
        )
    provenance = _binary_provenance("semgrep", executable)
    if provenance is None:
        # No provenance, no execution: an unidentifiable binary is a recorded
        # absence, never a clean result.
        return _scan_result(
            "semgrep",
            False,
            True,
            [],
            "skipped: semgrep binary identity could not be established",
        )
    with tempfile.TemporaryDirectory() as scratch:
        harness_env = dict(base_env)
        harness_env["HOME"] = scratch
        harness_env["TMPDIR"] = scratch
        argv = [
            executable,
            "scan",
            "--config",
            str(RULES_PATH),
            "--metrics=off",
            "--disable-version-check",
            "--json",
            "--quiet",
            str(root),
        ]
        try:
            completed = _run(argv, harness_env, timeout)
        except subprocess.TimeoutExpired as error:
            return _scan_result(
                "semgrep",
                True,
                False,
                [],
                f"timed out after {timeout}s",
                provenance=provenance,
                failure={
                    "kind": "timeout",
                    "timeout_seconds": timeout,
                    "reaped": bool(getattr(error, "reaped", False)),
                },
                limit_outcomes=getattr(error, "limit_outcomes", {}),
            )
        except OSError as error:
            return _scan_result(
                "semgrep",
                True,
                False,
                [],
                f"failed to launch: {_tail(str(error))}",
                provenance=provenance,
                failure={"kind": "runner_error", "detail": _tail(str(error))},
                limit_outcomes=getattr(error, "limit_outcomes", {}),
            )
    if completed.returncode not in (0, 1):
        return _scan_result(
            "semgrep",
            True,
            False,
            [],
            f"semgrep exited {completed.returncode}: {_tail(completed.stderr)}",
            provenance=provenance,
            failure=_failure_for_exit(completed.returncode),
        )
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return _scan_result(
            "semgrep",
            True,
            False,
            [],
            f"unparseable semgrep JSON output (exit {completed.returncode})",
            provenance=provenance,
            failure={"kind": "malformed_output"},
        )
    if not isinstance(payload, Mapping):
        return _scan_result(
            "semgrep",
            True,
            False,
            [],
            "unexpected semgrep JSON shape",
            provenance=provenance,
            failure={"kind": "malformed_output"},
        )
    findings = parse_semgrep_output(payload, root)
    provenance["scanner_reported"] = _scanner_reported_version(payload, "version")
    return _scan_result(
        "semgrep",
        True,
        True,
        findings,
        _summary_for(findings),
        provenance=provenance,
        limit_outcomes=getattr(completed, "limit_outcomes", {}),
    )


def run_gitleaks(
    root: str | os.PathLike[str],
    timeout: int = 120,
    env: Mapping[str, str] | None = None,
) -> ScanResult:
    """Run Gitleaks on a plain directory (no git history) with the local ruleset."""
    base_env = _build_env(env)
    executable = _which("gitleaks", base_env)
    if executable is None:
        return _scan_result(
            "gitleaks", False, True, [], "skipped: gitleaks binary not found on PATH"
        )
    provenance = _binary_provenance("gitleaks", executable)
    if provenance is None:
        # No provenance, no execution: an unidentifiable binary is a recorded
        # absence, never a clean result.
        return _scan_result(
            "gitleaks",
            False,
            True,
            [],
            "skipped: gitleaks binary identity could not be established",
        )
    with tempfile.TemporaryDirectory() as scratch:
        harness_env = dict(base_env)
        harness_env["HOME"] = scratch
        harness_env["TMPDIR"] = scratch
        report_path = Path(scratch) / "gitleaks-report.json"
        argv = [
            executable,
            "detect",
            "--no-git",
            "--source",
            str(root),
            "--no-banner",
            "--config",
            str(GITLEAKS_RULES_PATH),
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "--exit-code",
            "0",
        ]
        try:
            completed = _run(argv, harness_env, timeout)
        except subprocess.TimeoutExpired as error:
            return _scan_result(
                "gitleaks",
                True,
                False,
                [],
                f"timed out after {timeout}s",
                provenance=provenance,
                failure={
                    "kind": "timeout",
                    "timeout_seconds": timeout,
                    "reaped": bool(getattr(error, "reaped", False)),
                },
                limit_outcomes=getattr(error, "limit_outcomes", {}),
            )
        except OSError as error:
            return _scan_result(
                "gitleaks",
                True,
                False,
                [],
                f"failed to launch: {_tail(str(error))}",
                provenance=provenance,
                failure={"kind": "runner_error", "detail": _tail(str(error))},
                limit_outcomes=getattr(error, "limit_outcomes", {}),
            )
        if completed.returncode != 0:
            return _scan_result(
                "gitleaks",
                True,
                False,
                [],
                f"gitleaks exited {completed.returncode}: {_tail(completed.stderr)}",
                provenance=provenance,
                failure=_failure_for_exit(completed.returncode),
            )
        if not report_path.is_file():
            return _scan_result(
                "gitleaks",
                True,
                False,
                [],
                "gitleaks produced no report file",
                provenance=provenance,
                failure={"kind": "malformed_output"},
            )
        try:
            raw_report = report_path.read_text(encoding="utf-8", errors="replace")
            payload = json.loads(raw_report) if raw_report.strip() else []
        except (OSError, json.JSONDecodeError):
            return _scan_result(
                "gitleaks",
                True,
                False,
                [],
                "unparseable gitleaks JSON report",
                provenance=provenance,
                failure={"kind": "malformed_output"},
            )
    findings = parse_gitleaks_report(payload, root)
    # Gitleaks reports carry no version field: no self-reported identity.
    provenance["scanner_reported"] = None
    return _scan_result(
        "gitleaks",
        True,
        True,
        findings,
        _summary_for(findings),
        provenance=provenance,
        limit_outcomes=getattr(completed, "limit_outcomes", {}),
    )


def _looks_like_missing_database(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in _TRIVY_MISSING_DB_MARKERS)


def run_trivy(
    root: str | os.PathLike[str],
    timeout: int = 120,
    env: Mapping[str, str] | None = None,
) -> ScanResult:
    """Run Trivy filesystem scan offline; a missing local DB is a graceful skip."""
    base_env = _build_env(env)
    executable = _which("trivy", base_env)
    if executable is None:
        return _scan_result(
            "trivy", False, True, [], "skipped: trivy binary not found on PATH"
        )
    provenance = _binary_provenance("trivy", executable)
    if provenance is None:
        # No provenance, no execution: an unidentifiable binary is a recorded
        # absence, never a clean result.
        return _scan_result(
            "trivy",
            False,
            True,
            [],
            "skipped: trivy binary identity could not be established",
        )
    argv = [
        executable,
        "fs",
        "--scanners",
        "vuln,secret,misconfig",
        "--skip-db-update",
        "--offline-scan",
        "--format",
        "json",
        "--quiet",
        str(root),
    ]
    try:
        completed = _run(argv, base_env, timeout)
    except subprocess.TimeoutExpired as error:
        return _scan_result(
            "trivy",
            True,
            False,
            [],
            f"timed out after {timeout}s",
            provenance=provenance,
            failure={
                "kind": "timeout",
                "timeout_seconds": timeout,
                "reaped": bool(getattr(error, "reaped", False)),
            },
            limit_outcomes=getattr(error, "limit_outcomes", {}),
        )
    except OSError as error:
        return _scan_result(
            "trivy",
            True,
            False,
            [],
            f"failed to launch: {_tail(str(error))}",
            provenance=provenance,
            failure={"kind": "runner_error", "detail": _tail(str(error))},
            limit_outcomes=getattr(error, "limit_outcomes", {}),
        )
    if completed.returncode != 0:
        combined = f"{completed.stdout}\n{completed.stderr}"
        if _looks_like_missing_database(combined):
            # A missing offline database is a recorded absence (graceful skip),
            # not a failure and never a clean result.
            return _scan_result(
                "trivy",
                False,
                True,
                [],
                "skipped: trivy vulnerability database not available offline",
            )
        return _scan_result(
            "trivy",
            True,
            False,
            [],
            f"trivy exited {completed.returncode}: {_tail(completed.stderr)}",
            provenance=provenance,
            failure=_failure_for_exit(completed.returncode),
        )
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return _scan_result(
            "trivy",
            True,
            False,
            [],
            "unparseable trivy JSON output",
            provenance=provenance,
            failure={"kind": "malformed_output"},
        )
    if not isinstance(payload, Mapping):
        return _scan_result(
            "trivy",
            True,
            False,
            [],
            "unexpected trivy JSON shape",
            provenance=provenance,
            failure={"kind": "malformed_output"},
        )
    findings = parse_trivy_output(payload, root)
    provenance["scanner_reported"] = _scanner_reported_version(payload, "Version")
    return _scan_result(
        "trivy",
        True,
        True,
        findings,
        _summary_for(findings),
        provenance=provenance,
        limit_outcomes=getattr(completed, "limit_outcomes", {}),
    )


def run_all_scanners(
    root: str | os.PathLike[str],
    timeout: int = 120,
    env: Mapping[str, str] | None = None,
) -> list[ScanResult]:
    """Run the first priority suite in fixed order: Semgrep, Gitleaks, Trivy."""
    base_env = _build_env(env)
    return [
        run_semgrep(root, timeout=timeout, env=base_env),
        run_gitleaks(root, timeout=timeout, env=base_env),
        run_trivy(root, timeout=timeout, env=base_env),
    ]
