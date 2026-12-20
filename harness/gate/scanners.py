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

Threading boundary (F3/R4-A3): the scanner bridges apply resource limits through a
``preexec_fn`` hook, which per the Python subprocess documentation is not safe in
multithreaded contexts — the fork can deadlock in the child between fork and exec.
These bridges must therefore be called from the single-threaded pipeline; if scanners
are ever invoked from threads, a spawn-safe mechanism must replace ``preexec_fn``
before threading arrives.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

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
# limits (CPU, address space, file size) via a preexec hook, a dedicated
# process session so a timeout can kill the whole process group, and result
# provenance (which exact binary produced which result). A hung, killed,
# crashed or malformed scanner is always recorded as a failure or absence,
# never as a clean result. The available/ok/summary contract (and therefore
# the gate's not-scanned/failed semantics) is unchanged: these are additive
# provenance/failure fields on ScanResult.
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
    """preexec hook: bound a scanner child's CPU, address space and file size.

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
    surface it after the preexec child is gone — subprocess discards the
    hook's return value. When the platform has no ``resource`` module (F4),
    every limit is recorded as NOT applied and the run degrades gracefully
    (no refusal: the platform has no limit mechanism at all).

    Threading boundary (F3/R4-A3): ``preexec_fn`` is not safe in
    multithreaded contexts — the fork can deadlock in the child between
    fork and exec. This bridge must be called from the single-threaded
    pipeline; if scanners are ever invoked from threads, a spawn-safe
    mechanism must replace ``preexec_fn`` first.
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


# F9/R4-A5: the "no provenance, no execution" identity gate relies on file
# permissions: a binary that cannot be read cannot be hashed, so it is never
# executed. As root every file is readable, so the gate silently degrades — a
# binary unhashable to other users is still hashed and executed — and the unit
# test proving the non-root behaviour is skipped under root. The root
# deployment shape would keep that degradation invisible, so every scan result
# carries a ``degradations`` map (empty in a normal deployment) and root runs
# record this signal in the scan evidence.
ROOT_IDENTITY_GATE_DEGRADATION = (
    "running as root: the binary-identity gate is degraded — root can read "
    "execute-only files, so a binary unhashable to other users would still "
    "be executed"
)


def _identity_gate_degradations() -> dict:
    """F9: root-deployment degradation signal; empty in a normal deployment."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return {"binary_identity_gate": ROOT_IDENTITY_GATE_DEGRADATION}
    return {}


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


def _run(
    argv: list[str], env: Mapping[str, str], timeout: int
) -> subprocess.CompletedProcess[str]:
    """Run one scanner subprocess under the analyzer-process hardening policy.

    shell=False, scrubbed env and the wall-clock timeout are preserved; on top
    of them the child gets resource limits via a preexec hook and runs in its
    own process session, so a timeout kills the whole process group. The
    ``subprocess.TimeoutExpired`` contract for callers is unchanged.

    S3: the preexec hook writes its per-limit outcome map to a parent-owned
    temp file (subprocess discards the hook's return value), and the map is
    attached to the returned CompletedProcess — or to the raised error — as
    ``limit_outcomes``. A refused MANDATORY limit means the child never
    started: the refusal is re-raised as an OSError carrying the evidence,
    which callers record as a failure, never a clean result.
    """
    outcomes_fd, outcomes_name = tempfile.mkstemp(
        prefix="gandalf-scanner-limit-outcomes-", suffix=".json"
    )
    os.close(outcomes_fd)
    os.chmod(outcomes_name, 0o600)
    outcomes_path = Path(outcomes_name)
    try:
        try:
            process = subprocess.Popen(  # noqa: S603 - list args, shell=False, no untrusted shell
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                env=dict(env),
                shell=False,
                preexec_fn=functools.partial(
                    _apply_scanner_limits, outcomes_path=str(outcomes_path)
                ),
                start_new_session=True,
            )
        except Exception as error:
            # A preexec failure means the child never exec'd. When the
            # outcomes file records a refused mandatory limit, surface the
            # S3 fail-closed refusal as an OSError with the evidence attached
            # (the exception type itself does not survive the subprocess
            # error pipe).
            outcomes = _read_limit_outcomes(outcomes_path)
            if _refused_mandatory_limit(outcomes):
                refusal = OSError(
                    "mandatory scanner resource limit refused before launch"
                )
                refusal.limit_outcomes = outcomes
                raise refusal from error
            raise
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
        completed = subprocess.CompletedProcess(
            argv, process.returncode, stdout, stderr
        )
        completed.limit_outcomes = _read_limit_outcomes(outcomes_path)
        return completed
    finally:
        _unlink_quietly(outcomes_path)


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
