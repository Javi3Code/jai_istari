"""Disposable macOS Seatbelt sandbox for untrusted test execution.

Scratch lives in the system temp directory, outside the worktree and outside the
inspected root. The inspected tree is copied read-only; the Seatbelt profile
denies everything by default, denies network entirely, grants reads only through
an explicit allowlist computed from the active Python runtime (the interpreter,
its standard library and site-packages, the disposable scratch working tree and
the strictly necessary system resources), denies writes except under the
disposable scratch, restricts execution to the concrete Python executables the
pipeline runs, and the child gets CPU/RAM/file-size/process limits and a
scrubbed environment with no credentials.

Package-prefix read roots (S2, audit A1): the pre-S2 policy granted read over
the whole Homebrew formula tree, exposing far more than the Python runtime
needs (IDLE.app, launcher apps, headers, libexec, share, ...). The resolver
derives the concrete roots from the runtime itself: the interpreter and the
framework binaries plus their real linked dependency closure, inspected
parent-side with ``otool -L``. When concrete resolution fails for any reason
(otool missing, unreadable binary, ``@rpath``/``@loader_path`` dependency, ...),
the conservative whole-formula-tree grant is kept as a fail-closed fallback and
the reason is recorded both in the profile (a ``;`` comment, which
``sandbox-exec`` accepts) and in the evidence (``Sandbox.to_dict``). A base
prefix outside a Homebrew Cellar layout has no package-prefix grant to narrow
and is reported ``not-applicable``, exactly as before.

Residual of concrete resolution (T11/R3-concrete-roots-are-files-not-
directories): the ``otool -L`` closure covers LINKED dependencies only.
Libraries loaded at runtime via ``dlopen`` and non-linked data files outside
the granted roots are not covered, and because concrete resolution succeeds
the fail-closed fallback is not triggered for them. The allow surface is
deliberately NOT widened: the residual is recorded as a named note in the
``read_root_resolution`` evidence (the ``residual`` key, concrete mode only)
so it stays visible and auditable.

Profile-integrity invariant (F1 + S3, tightened by audit A4): every launch
uses a fresh, unique profile file created exclusively (O_EXCL) at mode 0444
in a parent-owned directory outside the child-writable scratch. The sandboxed
child's own profile denies it write access to that directory, so the
creation-window race the earlier design documented is closed, not merely
detected. Verification is now anchored on the execution window itself: the
profile is hashed before launch, hashed again immediately before exec (same
critical section as the spawn, no intervening work between the hash and the
child launch), hashed again immediately after the child exits, before any
cleanup or result handling, and re-read once more at the decision point (a
fresh final read, ``final_check`` — T11/R3-final-check-snapshot: the
fail-closed check does not trust the post-execution snapshot, so a poison
that lands after the anchor and persists is caught; the post-execution
anchor stays in the evidence). Every hash is recorded in the launch evidence
(``CommandResult.integrity``) with the wall-clock timestamp at which it was
taken, together with the watcher cadence used, so the residual window is
auditable rather than assumed. Any observed mismatch fails closed with
SandboxError and is never a silent allow; the failure message distinguishes
a profile that is deleted/unreadable at the decision point from one that was
modified during execution (T11/R4-001, observability — still fail closed).

The integrity watcher remains as defense in depth during execution, with an
adaptive cadence (F6 + A4): it holds the tight launch-window interval
(``WATCH_POLL_INTERVAL_START``, 10 ms) for the first ``WATCH_TIGHT_WINDOW_POLLS``
polls (~1 s at the tight interval), then doubles each poll up to a cap of
``WATCH_POLL_INTERVAL_MAX`` (250 ms) instead of re-hashing every 10 ms for the
whole child lifetime. Real invariant under that cadence: a poison that
persists is caught — by the pre-exec hash, the watcher on the next poll it
observes, or the post-execution hash. The residual risk the audit names — an
external same-privilege process swapping the profile and restoring it between
two polls — is bounded, not eliminated: a poison that lands and is fully
reverted between two watcher polls, outside the pre-exec and post-exec hash
points, can go unobserved; the bound of that undetected window is one poll
interval, at most ``WATCH_POLL_INTERVAL_MAX`` (250 ms) once the backoff has
grown and one tight interval (10 ms) during the tight window, because the
endpoint hashes only see the file at the two anchor points. The recorded
timestamps and watcher schedule make that window auditable after the fact.
The fail-closed invariant is unchanged for any mismatch the hashes, the
watcher or the final-state check observe.

Resource hygiene (F5): the per-launch profile file is removed once the launch
is verified — on success, timeout, launch failure and integrity violation
alike — so profile files never accumulate across launches. The canonical
``sandbox.sb`` written by the constructor is an unused template: no launch
reads it (``run`` always creates and verifies a fresh per-launch file first);
it exists only so ``build_command`` called directly, outside ``run``, still
has a profile path to point at. After ``run`` completes, ``profile_path`` is
restored to that canonical template (S5), so a direct ``build_command`` call
after a run still yields an argv whose ``-f`` target exists; the launch's own
evidence (the argv recorded in the ``CommandResult``) still names the
per-launch file the launch actually used.

Residual capability (documented): ``(allow process-fork)`` is retained. Fork
alone cannot execute a binary that is not already in the process image, and the
process-exec allowlist above is the enforcement boundary for untrusted code;
removing the fork grant would break legitimate tests that spawn helper
processes through ``subprocess`` (observed: subprocess execution fails with
EPERM without it).

Spawn-safe launch (A3/S5, audit A3): the child launch applies the resource
limits through ``harness/deterministic/rlaunch.py`` — the parent launches the
launcher with a plain ``subprocess.run`` (no ``preexec_fn`` anywhere) and the
launcher applies the limits in its own single-threaded process before
``os.execv`` of the ``sandbox-exec`` wrapper, so the limits are inherited by
the sandboxed child and the launch is safe from threads. The pre-exec
integrity hash stays in the same critical section as the spawn (the spawn is
now the launcher launch), and the launcher's protocol status file keeps the
child's own exit code distinct from a launcher-side failure. ``apply_limits``
remains as the in-process applier (public API); the launch path no longer
uses it as a ``preexec_fn``. On a platform without the ``resource`` module
(R3-missing-resource-degradation-in-launcher-spec) the native path records
every limit as NOT applied with the platform reason and launches directly —
no launcher, no refusal — exactly as the gate scanners path degrades. A
launcher that dies before reporting a final protocol state fails closed
(R3-launcher-death-surfaced-as-child-exit): its exit code is never trusted as
the child's.

Isolation tiers (S4, audit A5): the launch path accepts an optional isolation
tier (``run(..., isolation_tier=...)``). The default — no tier requested —
stays exactly the current Seatbelt path. A requested stronger tier is used
only when its detection probe succeeds AND its launch adapter is wired; the
child launch is then delegated to the tier adapter, which receives the same
profile/limits contract (argv, scrubbed env, cwd, timeout, resource limits,
canonical profile text, per-launch profile path, outcomes path), so the
Seatbelt guarantees remain the floor. A requested tier that is unknown,
unavailable or unwired fails closed BEFORE any child starts, with the probe
evidence recorded — never a silent downgrade. The requested tier, the probe
outcome and the effective tier are recorded in ``Sandbox.to_dict()`` and in
the ``CommandResult`` (``isolation``). The registry lives in
``harness/deterministic/isolation.py`` (detection only; no new hard
dependency, no auto-install).

The delegated path is verified parent-side (T11 hardening): the per-launch
profile must be 0444 at launch time (the adapter contract); the adapter's
returned object is validated against the LaunchResult contract (type and
shape); the adapter call is bounded by the request timeout plus a documented
grace (``ADAPTER_LAUNCH_GRACE_SECONDS``); and the limit-outcomes file must
exist and cover the requested limits spec. Any verification failure fails
closed with recorded evidence, and the isolation evidence never records
status "ok" for a failed launch. The delegated ``CommandResult.argv``
carries the RAW CHILD argv (the sandbox-exec wrapper belongs to the Seatbelt
native path only — a deliberate decision, not a regression). Availability
probes are memoized per Sandbox instance (bounded cache,
``PROBE_CACHE_MAX_ENTRIES``); the probes themselves stay pure detection.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path

try:  # R3-missing-resource-degradation-in-launcher-spec: the Unix-only
    # resource module is optional; without it this module stays importable
    # and the native launch path records every limit as NOT applied and
    # launches directly (no launcher), exactly as the gate scanners path
    # degrades — never a refusal, never a crash.
    import resource
except ImportError:  # pragma: no cover - platform-dependent
    resource = None  # type: ignore[assignment]

from harness.deterministic import isolation

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
DEFAULT_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
NPROC_LIMIT = 256

# S2 (audit A1): concrete runtime read-root resolution. ``otool -L`` inspects
# the trusted runtime parent-side (outside the sandbox); the dependency walk
# is bounded and cycle-safe so a pathological link graph cannot hang the
# parent.
OTool = "/usr/bin/otool"
DEPENDENCY_WALK_MAX_DEPTH = 8

# F6 watcher cadence: the integrity watcher starts at the launch-window
# interval and doubles each poll up to a cap, instead of re-reading and
# re-hashing the whole profile every 10 ms for the entire child lifetime.
# The fail-closed invariant is unchanged: the watcher still fails closed on
# any mismatch it observes, and the post-execution check still verifies the
# final state regardless of the polling cadence.
WATCH_POLL_INTERVAL_START = 0.01
WATCH_POLL_INTERVAL_MAX = 0.25
# S3 (audit A4): adaptive cadence — the watcher holds the tight start
# interval for the first WATCH_TIGHT_WINDOW_POLLS polls (~1 s of tight
# coverage at 10 ms), which is when a swap-and-restore attack is most likely
# to target, then backs off up to WATCH_POLL_INTERVAL_MAX. The residual
# undetected window stays bounded by one poll interval (see the module
# docstring); the tight window only shrinks it during the launch window.
WATCH_TIGHT_WINDOW_POLLS = 100

# T11/R4-probe-not-cached: the per-instance tier-probe cache is bounded —
# the oldest entry is evicted first, so a pathological caller cannot grow
# the cache without limit. The probes themselves stay pure detection.
PROBE_CACHE_MAX_ENTRIES = 16

# T11/R4-delegated-launch-timeout: the parent bounds the delegated adapter
# call with the request timeout plus this documented grace. A synchronous
# adapter cannot be interrupted mid-call; the parent joins a daemon worker
# with this deadline and fails closed on expiry (the abandoned worker is a
# daemon thread and cannot outlive the process).
ADAPTER_LAUNCH_GRACE_SECONDS = 5.0

# T11/R3-concrete-roots-are-files-not-directories: the named residual note
# recorded in the read_root_resolution evidence (concrete mode only). The
# otool -L closure covers linked dependencies only; dlopen'd libraries and
# non-linked data files outside the granted roots are not covered, and the
# allow surface is deliberately not widened to chase them.
CONCRETE_ROOTS_RESIDUAL_NOTE = (
    "R3-concrete-roots-are-files-not-directories: the otool -L closure "
    "covers linked dependencies only; libraries loaded at runtime via "
    "dlopen and non-linked data files outside the granted roots are not "
    "covered, and because concrete resolution succeeds the fail-closed "
    "fallback is not triggered for them. The allow surface is deliberately "
    "not widened; the residual is recorded here so it stays auditable."
)


class SandboxError(RuntimeError):
    """Raised when a sandbox cannot be built or a command cannot be launched."""


def _require_darwin() -> None:
    """Seatbelt (sandbox-exec) exists only on macOS; fail closed elsewhere."""
    if sys.platform != "darwin":
        raise SandboxError(
            "Seatbelt sandbox requires macOS (darwin); "
            f"unsupported platform: {sys.platform}"
        )


@dataclass(frozen=True)
class SandboxLimits:
    cpu_seconds: int = 30
    address_space_bytes: int = 4 * 1024 * 1024 * 1024
    file_size_bytes: int = 64 * 1024 * 1024
    wall_seconds: int = 30

    def to_dict(self) -> dict:
        return {
            "cpu_seconds": self.cpu_seconds,
            "address_space_bytes": self.address_space_bytes,
            "file_size_bytes": self.file_size_bytes,
            "wall_seconds": self.wall_seconds,
        }


@dataclass(frozen=True)
class LimitPolicy:
    """S3 (audit H3): classifies each sandbox resource limit.

    A mandatory limit the host kernel refuses must prevent the child from
    ever starting (fail closed). An optional limit that is refused (macOS
    rejects a finite RLIMIT_AS) is recorded as NOT applied in the evidence
    and never blocks execution. The default classification is conservative
    for this platform: cpu, file size and the process cap apply on macOS,
    while address space is the limit the audit names as rejectable.
    """

    mandatory: frozenset = frozenset({"cpu", "file_size", "nproc"})
    optional: frozenset = frozenset({"address_space"})

    def is_mandatory(self, name: str) -> bool:
        return name in self.mandatory


DEFAULT_LIMIT_POLICY = LimitPolicy()

# A3/S5: the rlaunch launcher protocol. The canonical definition lives in
# harness/deterministic/rlaunch.py (the module this launch path uses); the
# status states are module constants here so the launch path and its tests
# read the same strings.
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


def _refused_mandatory_limit(outcomes: dict, policy: LimitPolicy) -> bool:
    """True when a mandatory limit is recorded as not applied (S3)."""
    return any(
        policy.is_mandatory(name)
        and outcome.get("applied") is not True
        for name, outcome in outcomes.items()
        if isinstance(outcome, dict)
    )


def _resource_degradation_outcomes(policy: LimitPolicy) -> dict:
    """The per-limit outcome map recorded when the platform has no resource
    module (R3-missing-resource-degradation-in-launcher-spec): every limit
    NOT applied with the platform reason, never a refusal — the same
    degradation the gate scanners path records (``_apply_scanner_limits``).
    """
    return {
        name: {
            "applied": False,
            "status": "NOT applied",
            "error": "resource module unavailable on this platform",
            "mandatory": policy.is_mandatory(name),
        }
        for name in ("cpu", "address_space", "file_size", "nproc")
    }


def _launcher_limits_spec(
    limits: SandboxLimits,
    policy: LimitPolicy,
    *,
    outcomes_path: str,
    status_path: str,
    pop_env: list[str],
) -> dict:
    """The rlaunch limits spec for one sandbox child (S3 policy mirror).

    Each target is capped at the kernel hard limit exactly as ``apply_limits``
    caps it in-process; the launcher applies the pair in the child's own
    process before exec. ``mandatory`` mirrors the policy classification.

    R3-missing-resource-degradation-in-launcher-spec: the resource module is
    not dereferenced unconditionally — on a platform without it the desired
    values pass through uncapped (there is no hard limit to read), and the
    launcher records every limit as NOT applied with the platform reason.
    (The native launch path does not reach the launcher at all in that case;
    this keeps the spec builder safe for any caller.)
    """
    constant_names = {
        "cpu": "RLIMIT_CPU",
        "address_space": "RLIMIT_AS",
        "file_size": "RLIMIT_FSIZE",
        "nproc": "RLIMIT_NPROC",
    }
    targets = (
        ("cpu", int(limits.cpu_seconds)),
        ("address_space", int(limits.address_space_bytes)),
        ("file_size", int(limits.file_size_bytes)),
        ("nproc", int(NPROC_LIMIT)),
    )
    spec_limits: dict = {}
    for name, value in targets:
        if resource is None:
            # No resource module: no hard limit to read, so the desired value
            # passes through uncapped; the launcher records NOT applied.
            spec_limits[name] = {"soft": value, "hard": value}
            continue
        constant = getattr(resource, constant_names[name])
        _soft, hard = resource.getrlimit(constant)
        target = value if hard == resource.RLIM_INFINITY else min(value, hard)
        spec_limits[name] = {"soft": target, "hard": target}
    return {
        "limits": spec_limits,
        "mandatory": sorted(
            name for name in spec_limits if policy.is_mandatory(name)
        ),
        "outcomes_path": outcomes_path,
        "status_path": status_path,
        "pop_env": pop_env,
    }


def _read_launcher_status(status_path: Path) -> dict | None:
    """Validated read of the launcher protocol status file; None when absent.

    The status file is the launcher's own report (``launched`` / ``refused`` /
    ``exec_failed`` / ``usage_error``); it lets the launch path tell "the child
    ran and exited with code N" from "the launcher itself failed before the
    child started" — a child's own exit code is never confused with a launcher
    failure.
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


@dataclass
class CommandResult:
    """The outcome of one sandboxed launch.

    ``argv`` records the launch argv. The Seatbelt native path records the
    sandbox-exec wrapper argv (``sandbox-exec -f <profile> <child...>``);
    the delegated isolation-tier path records the RAW CHILD argv — the
    wrapper belongs to the Seatbelt path only (T11/R3-delegated-path-result-
    argv: a deliberate decision, not a regression).
    """

    argv: list
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    limit_outcomes: dict = field(default_factory=dict)
    # S3 (audit A4): the launch's profile-integrity evidence — the timestamp
    # of every hash taken around execution and the watcher cadence used, so
    # the residual undetected window is auditable.
    integrity: dict = field(default_factory=dict)
    # S4 (audit A5): the launch's isolation evidence — the requested tier,
    # the probe outcome and the effective tier used.
    isolation: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "argv": [str(part) for part in self.argv],
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "limit_outcomes": self.limit_outcomes,
            "integrity": self.integrity,
            "isolation": self.isolation,
        }


def minimal_env(writable_scratch: Path) -> dict[str, str]:
    """A scrubbed environment: no host, credential or token variables."""
    scratch = str(writable_scratch)
    return {
        "PATH": DEFAULT_PATH,
        "HOME": scratch,
        "LANG": "C.UTF-8",
        "TMPDIR": scratch,
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def apply_limits(
    limits: SandboxLimits,
    *,
    strict: bool = False,
    outcomes_path: str | os.PathLike | None = None,
    policy: LimitPolicy | None = None,
) -> dict:
    """Apply resource limits in-process (public API).

    A3/S5: the spawn-safe launch path delegates the limits to the rlaunch
    launcher (applied in the child's own process before exec); this function
    remains the in-process applier and is no longer used as a ``preexec_fn``.

    Returns a per-limit outcome map. S3 policy: a MANDATORY limit the host
    kernel refuses raises SandboxError even when ``strict`` is False — the
    child never starts (fail closed). An OPTIONAL refusal (macOS rejects a
    finite RLIMIT_AS) is reported as not applied instead of aborting the
    child. ``strict=True`` keeps its existing meaning: any refusal aborts.
    When ``outcomes_path`` is supplied, the same map is written there (a
    parent-owned file outside the sandbox scratch) so the parent can surface
    it after the preexec child is gone.
    """
    if policy is None:
        policy = DEFAULT_LIMIT_POLICY
    targets = (
        ("cpu", resource.RLIMIT_CPU, int(limits.cpu_seconds)),
        ("address_space", resource.RLIMIT_AS, int(limits.address_space_bytes)),
        ("file_size", resource.RLIMIT_FSIZE, int(limits.file_size_bytes)),
        ("nproc", resource.RLIMIT_NPROC, int(NPROC_LIMIT)),
    )
    outcomes: dict[str, dict] = {}
    for name, limit, value in targets:
        mandatory = policy.is_mandatory(name)
        try:
            _soft, hard = resource.getrlimit(limit)
            target = value if hard == resource.RLIM_INFINITY else min(value, hard)
            resource.setrlimit(limit, (target, target))
        except (OSError, ValueError) as exc:
            if strict or mandatory:
                raise SandboxError(
                    f"cannot set resource limit {name}: {exc}"
                ) from exc
            outcomes[name] = {
                "applied": False,
                "status": "NOT applied",
                "value": value,
                "error": f"{type(exc).__name__}: {exc}",
                "mandatory": False,
            }
            continue
        outcomes[name] = {
            "applied": True,
            "status": "applied",
            "value": target,
            "mandatory": mandatory,
        }
    if outcomes_path is not None:
        try:
            Path(outcomes_path).write_text(
                json.dumps(outcomes), encoding="utf-8"
            )
        except OSError:
            pass
    return outcomes


def _escape_profile_path(path: str) -> str:
    return path.replace("\\", "\\\\").replace('"', '\\"')


def _path_ancestors(path: Path) -> list[Path]:
    """All ancestor directories of ``path``, root first, excluding ``path``."""
    parts: list[Path] = []
    current = path.parent
    while True:
        parts.append(current)
        if current.parent == current:
            break
        current = current.parent
    parts.reverse()
    return parts


def python_runtime_read_paths() -> list[Path]:
    """Filesystem paths the Python runtime needs to read.

    Computed from the active interpreter: the executable as launched, its
    resolved real path, the framework base prefix (standard library), the
    platform site-packages directory and the framework binary the macOS
    interpreter stub re-execs.
    """
    paths: list[Path] = []
    executable = Path(sys.executable)
    paths.append(executable)
    resolved = executable.resolve()
    if resolved not in paths:
        paths.append(resolved)
    base = Path(sys.base_prefix).resolve()
    if base not in paths:
        paths.append(base)
    platlib = Path(sysconfig.get_paths()["platlib"]).resolve()
    if platlib not in paths:
        paths.append(platlib)
    framework_binary = base / "Resources/Python.app/Contents/MacOS/Python"
    if framework_binary.exists() and framework_binary not in paths:
        paths.append(framework_binary)
    return paths


def python_executable_literals() -> list[str]:
    """Concrete executables allowed to run, as resolved paths.

    The macOS framework interpreter is a stub that re-execs the framework
    binary, so both the resolved interpreter and the framework binary are
    listed; the symlink path the pipeline launches needs no rule because the
    kernel resolves it before the process-exec check.
    """
    literals: list[str] = []
    resolved = str(Path(sys.executable).resolve())
    if resolved not in literals:
        literals.append(resolved)
    framework_binary = str(
        Path(sys.base_prefix).resolve()
        / "Resources/Python.app/Contents/MacOS/Python"
    )
    if Path(framework_binary).exists() and framework_binary not in literals:
        literals.append(framework_binary)
    return literals


def python_runtime_search_paths() -> list[Path]:
    """Resolved ancestor directories and symlink entries of the as-launched
    interpreter.

    The kernel walks the as-launched path component by component; a symlinked
    component resolves elsewhere (e.g. ``/opt/homebrew/opt/python@3.15`` ->
    the Cellar versioned root), so the directories the kernel actually
    searches are the RESOLVED ancestors of the as-launched path. The literal
    ancestor rules derived from the as-launched path do not match those
    resolved targets, so they are granted explicitly as literals: search
    permission on the directory itself, not on its entries.

    The kernel also reads the final symlink entry itself at the path its
    parent components resolve to (e.g. the Cellar ``bin/python3.15`` symlink
    behind the opt symlink), not only its fully resolved target, so that
    partially resolved entry is granted as a literal too.
    """
    paths: list[Path] = []
    executable = Path(sys.executable)
    for ancestor in _path_ancestors(executable):
        resolved = ancestor.resolve()
        if resolved not in paths:
            paths.append(resolved)
    entry = executable.parent.resolve() / executable.name
    if entry not in paths:
        paths.append(entry)
    return paths


def _flatten(text: str) -> str:
    """Collapse all whitespace runs (including newlines) into single spaces.

    Used for reason strings embedded in a single-line profile comment.
    """
    return " ".join(text.split())


def _conservative_package_prefix_roots(base: Path) -> list[Path]:
    """Homebrew Cellar layout: the formula root whose whole tree the runtime
    needs (symlink resolution reaches paths outside the versioned base).

    The pre-S2 conservative grant, kept as the fail-closed fallback when
    concrete runtime resolution fails.
    """
    parts = base.parts
    for index in range(len(parts) - 2):
        if parts[index] == "Cellar":
            return [Path(*parts[: index + 2])]
    return []


def _otool_dependencies(binary: Path) -> list[Path]:
    """Direct linked dependencies of ``binary``, inspected parent-side.

    Runs ``otool -L`` outside the sandbox: the parent inspects its own
    trusted runtime. Raises ``SandboxError`` when otool cannot inspect the
    binary or reports a dependency the resolver cannot concretely resolve
    (relative path, ``@rpath``/``@loader_path``), so callers fail closed to
    the conservative fallback.
    """
    try:
        completed = subprocess.run(
            [OTool, "-L", str(binary)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SandboxError(f"otool -L failed for {binary}: {exc}") from exc
    if completed.returncode != 0:
        raise SandboxError(
            f"otool -L exited {completed.returncode} for {binary}: "
            f"{_flatten(completed.stderr)}"
        )
    dependencies: list[Path] = []
    for line in completed.stdout.splitlines()[1:]:
        stripped = line.strip()
        if not stripped:
            continue
        # R3-otool-path-with-spaces: otool -L emits tab-delimited fields
        # (path<TAB>(compatibility version ...)); a dependency path may
        # contain whitespace, so the field is split on the tab, never on
        # arbitrary whitespace (``split()[0]`` would truncate such a path).
        # A line without the tab-delimited layout is a genuine parse
        # failure: fail closed (callers keep the conservative fallback).
        if "\t" not in stripped:
            raise SandboxError(
                f"otool -L reported an unparseable dependency line for "
                f"{binary}: {stripped!r}"
            )
        token = stripped.split("\t", 1)[0].strip()
        if not token:
            raise SandboxError(
                f"otool -L reported an empty dependency path for {binary}"
            )
        if token.startswith("@"):
            raise SandboxError(
                f"otool -L reported an unresolvable dependency for {binary}: "
                f"{token}"
            )
        dependency = Path(token)
        if not dependency.is_absolute():
            raise SandboxError(
                f"otool -L reported a non-absolute dependency for {binary}: "
                f"{token}"
            )
        dependencies.append(dependency)
    return dependencies


def _is_covered_by_existing_rules(
    path: Path, base: Path, scratch: Path | None
) -> bool:
    """True when ``path`` (resolved) is already readable through the rules
    the policy grants independently of the package prefix: the runtime base
    prefix, the standard system roots, or the disposable scratch."""
    resolved = path.resolve()
    for covered in (base, Path("/usr/lib"), Path("/System/Library")):
        if _is_within(resolved, covered):
            return True
    if scratch is not None and _is_within(resolved, scratch):
        return True
    return False


def _resolve_concrete_runtime_roots(
    base: Path, scratch: Path | None
) -> list[Path]:
    """Concrete read roots the runtime actually links, beyond the existing
    rules.

    Walks the interpreter's and the framework binary's full linked dependency
    closure (``otool -L``, bounded depth, cycle-safe) and returns the resolved
    paths that are not already covered by the existing rules. Raises
    ``SandboxError`` on any resolution failure so the caller fails closed.
    """
    binaries: list[Path] = []
    executable = Path(sys.executable)
    binaries.append(executable)
    resolved_executable = executable.resolve()
    if resolved_executable not in binaries:
        binaries.append(resolved_executable)
    framework_binary = base / "Resources/Python.app/Contents/MacOS/Python"
    if framework_binary.exists() and framework_binary not in binaries:
        binaries.append(framework_binary)
    roots: list[Path] = []
    seen: set[Path] = set()

    def walk(binary: Path, depth: int) -> None:
        if depth > DEPENDENCY_WALK_MAX_DEPTH or binary in seen:
            return
        seen.add(binary)
        try:
            dependencies = _otool_dependencies(binary)
        except OSError as exc:
            raise SandboxError(f"cannot inspect {binary}: {exc}") from exc
        for dependency in dependencies:
            resolved = dependency.resolve()
            if not resolved.exists():
                # Not on disk: provided by the dyld shared cache (system
                # frameworks and libraries), which lives under the already-
                # granted /System/Library tree; there is no file to read and
                # otool cannot inspect it, so it is covered, not a failure.
                continue
            if not _is_covered_by_existing_rules(resolved, base, scratch):
                if resolved not in seen:
                    seen.add(resolved)
                    roots.append(resolved)
            walk(resolved, depth + 1)

    for binary in binaries:
        walk(binary, 0)
    return roots


def resolve_runtime_read_roots(base: Path, scratch: Path | None = None) -> dict:
    """Evidence record of how the package-prefix read roots were resolved.

    S2 (audit A1): the whole-formula-tree grant is replaced by the concrete
    runtime dependency roots when they can be resolved; the conservative
    grant is the fail-closed fallback. Returns ``{"mode": ..., "reason": ...,
    "roots": [...]}``:

    - ``"concrete"``: the runtime's real linked dependencies were resolved
      (``otool -L`` over the interpreter and framework binaries); ``roots``
      are the concrete dependency files outside the already-granted trees
      (empty when the closure is fully covered). No formula-tree grant. The
      record carries the named residual note (``residual``,
      T11/R3-concrete-roots-are-files-not-directories): the closure covers
      linked dependencies only; dlopen'd libraries and non-linked data
      files outside the granted roots are not covered.
    - ``"fallback"``: concrete resolution failed; ``roots`` is the
      conservative whole-formula-tree grant and ``reason`` records why.
    - ``"not-applicable"``: the base prefix is not a Homebrew Cellar formula
      tree, so there is no package-prefix grant to narrow (as before).
    """
    conservative = _conservative_package_prefix_roots(base)
    if not conservative:
        return {
            "mode": "not-applicable",
            "reason": None,
            "roots": [],
            "residual": None,
        }
    try:
        concrete = _resolve_concrete_runtime_roots(base, scratch)
    except (SandboxError, OSError, ValueError) as exc:
        return {
            "mode": "fallback",
            "reason": _flatten(str(exc)),
            "roots": [str(root) for root in conservative],
            "residual": None,
        }
    return {
        "mode": "concrete",
        "reason": None,
        "roots": [str(root) for root in concrete],
        "residual": CONCRETE_ROOTS_RESIDUAL_NOTE,
    }


def _package_prefix_roots(base: Path, scratch: Path | None = None) -> list[Path]:
    """Read roots for the package prefix (S2/A1): the concrete runtime
    dependency roots when resolvable, otherwise the conservative
    whole-formula-tree fallback. Returns the list of Paths used to build the
    read allow rules."""
    resolution = resolve_runtime_read_roots(base, scratch)
    return [Path(root) for root in resolution["roots"]]


def _read_root_resolution_note(resolution: dict) -> str:
    """Profile comment recording how the read roots were resolved (S2).

    Seatbelt profiles are Scheme-based and ``;`` comments are accepted by
    ``sandbox-exec``; the note keeps the fallback reason visible in the policy
    output itself, next to the rules it produced.
    """
    mode = resolution.get("mode")
    if mode == "fallback":
        reason = _flatten(str(resolution.get("reason") or "unrecorded"))
        return f"; S2 read roots: conservative fallback: {reason}"
    if mode == "concrete":
        return (
            "; S2 read roots: concrete "
            "(otool -L resolution of the runtime dependency closure)"
        )
    return (
        "; S2 read roots: not applicable "
        "(base prefix is not a Homebrew Cellar formula tree)"
    )


def _read_allow_rules(
    scratch: Path,
    python_paths: list[Path],
    read_root_resolution: dict | None = None,
) -> list[str]:
    """Explicit read allowlist: deny default stays, reads are path-filtered.

    Each tree is granted as a subpath plus a literal rule for every ancestor
    directory (the kernel needs search permission on each path component); a
    symlink ancestor is granted as a subpath because Seatbelt matches the
    resolved target, not the symlink path. The root directory itself is
    granted because the dynamic loader reads it while locating the dyld
    shared cache; no subpath rule can cover "/" itself.
    """
    rules: list[str] = []
    seen: set[tuple[str, bool]] = set()

    def add(path_str: str, subpath: bool) -> None:
        key = (path_str, subpath)
        if key in seen:
            return
        seen.add(key)
        kind = "subpath" if subpath else "literal"
        rules.append(
            f'(allow file-read* ({kind} "{_escape_profile_path(path_str)}"))'
        )

    # The dynamic loader reads the root directory while locating the dyld
    # shared cache; no subpath rule can cover "/" itself.
    add("/", False)

    def add_tree(root: Path) -> None:
        add(str(root), True)
        for ancestor in _path_ancestors(root):
            if ancestor.is_symlink():
                add(str(ancestor), True)
            else:
                add(str(ancestor), False)

    add_tree(scratch)
    for path in python_paths:
        add_tree(path)
    # The kernel searches the RESOLVED ancestors of the as-launched
    # interpreter (symlinked components resolve elsewhere, e.g. the Homebrew
    # opt symlink into the Cellar); grant them as literals so the exec chain
    # is searchable without a whole-tree grant.
    for search_path in python_runtime_search_paths():
        add(str(search_path), False)
    base = Path(sys.base_prefix).resolve()
    if read_root_resolution is None:
        roots = _package_prefix_roots(base, scratch)
    else:
        roots = [Path(root) for root in read_root_resolution["roots"]]
    for root in roots:
        add(str(root), True)
    rules.append('(allow file-read* (subpath "/usr/lib"))')
    rules.append('(allow file-read* (subpath "/System/Library"))')
    rules.append('(allow file-read* (literal "/dev/null"))')
    rules.append('(allow file-read* (literal "/dev/urandom"))')
    rules.append('(allow file-read* (literal "/dev/zero"))')
    return rules


def build_profile_text(
    scratch: Path,
    *,
    python_paths: list[Path] | None = None,
    exec_literals: list[str] | None = None,
    read_root_resolution: dict | None = None,
) -> str:
    """Seatbelt profile: deny default, explicit read allowlist, no network
    rule, writes only to scratch, execution only of the concrete Python
    executables the pipeline runs."""
    if python_paths is None:
        python_paths = python_runtime_read_paths()
    if exec_literals is None:
        exec_literals = python_executable_literals()
    if read_root_resolution is None:
        read_root_resolution = resolve_runtime_read_roots(
            Path(sys.base_prefix).resolve(), scratch
        )
    escaped = _escape_profile_path(str(scratch))
    lines = [
        "(version 1)",
        "(deny default)",
        _read_root_resolution_note(read_root_resolution),
    ]
    lines.extend(
        _read_allow_rules(scratch, python_paths, read_root_resolution)
    )
    lines.append("(deny file-write*)")
    lines.append(f'(allow file-write* (subpath "{escaped}"))')
    lines.append('(allow file-write* (literal "/dev/null"))')
    for executable in exec_literals:
        lines.append(
            f'(allow process-exec (literal "{_escape_profile_path(executable)}"))'
        )
    lines.append("(allow process-fork)")
    lines.append("(allow sysctl-read)")
    lines.append("(allow signal (target self))")
    return "\n".join(lines) + "\n"


def _is_within(child: Path, parent: Path) -> bool:
    return child == parent or parent in child.parents


def _find_symlinks(root: Path) -> list[Path]:
    found: list[Path] = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in sorted(dirnames) + sorted(filenames):
            candidate = current_path / name
            if candidate.is_symlink():
                found.append(candidate)
    return found


def _make_read_only(root: Path) -> None:
    for current, _dirnames, filenames in os.walk(root, topdown=False):
        current_path = Path(current)
        for name in filenames:
            file_path = current_path / name
            if file_path.is_symlink():
                continue
            mode = stat.S_IMODE(file_path.stat().st_mode)
            os.chmod(file_path, mode & ~0o222)
        dir_mode = stat.S_IMODE(current_path.stat().st_mode)
        os.chmod(current_path, dir_mode & ~0o222)


def _force_remove(path: Path) -> None:
    if not path.exists():
        return
    for current, _dirnames, filenames in os.walk(path, topdown=False):
        current_path = Path(current)
        for name in filenames:
            try:
                os.chmod(current_path / name, 0o600)
            except OSError:
                pass
        try:
            os.chmod(current_path, 0o700)
        except OSError:
            pass
    shutil.rmtree(path, ignore_errors=False)


def _decode(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def _profile_digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _profile_file_matches(path: Path, expected_digest: str) -> bool:
    """True only when ``path`` exists and hashes to the canonical digest."""
    try:
        data = path.read_bytes()
    except OSError:
        return False
    return hashlib.sha256(data).hexdigest() == expected_digest


class Sandbox:
    """A disposable scratch area with a read-only copy of the inspected tree."""

    def __init__(
        self,
        source_root: Path | str,
        limits: SandboxLimits | None = None,
        sandbox_exec: str = SANDBOX_EXEC,
    ) -> None:
        _require_darwin()
        self.source_root = Path(source_root).resolve()
        if not self.source_root.is_dir():
            raise SandboxError(f"source root is not a directory: {self.source_root}")
        self.limits = limits or SandboxLimits()
        self.sandbox_exec = sandbox_exec
        self._destroyed = False
        # T11/R4-probe-not-cached: per-instance memoization of the tier
        # availability probes (bounded; the probes stay pure detection).
        self._probe_cache: OrderedDict = OrderedDict()
        scratch = Path(tempfile.mkdtemp(prefix="gandalf-sandbox-")).resolve()
        self.scratch = scratch
        # S3: profile resources live in a parent-owned directory outside the
        # child-writable scratch, so the child's own profile denies it write
        # access to the files that configure its own isolation.
        self.profile_dir = Path(
            tempfile.mkdtemp(prefix="gandalf-sandbox-profiles-")
        ).resolve()
        try:
            if _is_within(scratch, self.source_root):
                raise SandboxError("sandbox scratch must live outside the inspected root")
            symlinks = _find_symlinks(self.source_root)
            if symlinks:
                raise SandboxError(f"symlink in inspected root: {symlinks[0]}")
            self.work = scratch / "work"
            self.work.mkdir(parents=True)
            self.root = scratch / "repo"
            shutil.copytree(self.source_root, self.root, symlinks=True)
            _make_read_only(self.root)
            # S2: resolve the package-prefix read roots once; the same record
            # feeds the profile (rules + comment) and the evidence (to_dict).
            self._read_root_resolution = resolve_runtime_read_roots(
                Path(sys.base_prefix).resolve(), scratch
            )
            self.profile_text = build_profile_text(
                scratch, read_root_resolution=self._read_root_resolution
            )
            self._profile_digest = _profile_digest(self.profile_text)
            # F5: the canonical ``sandbox.sb`` is an unused template — no
            # launch reads it (``run`` always creates and verifies a fresh
            # per-launch file first). It exists only so ``build_command``
            # called directly, outside ``run``, still has a profile path.
            self.profile_path = self.profile_dir / "sandbox.sb"
            self._write_profile_file(self.profile_path)
            # S4 (audit A5): the isolation evidence surface. The default is
            # the current Seatbelt path; the probe is pure detection and is
            # recorded, never gating the default behavior.
            self._isolation_evidence = {
                "requested": None,
                "probe": self._probe_tier_cached("seatbelt").to_dict(),
                "effective": "seatbelt",
                "status": "ok",
                "reason": None,
            }
        except BaseException:
            _force_remove(scratch)
            _force_remove(self.profile_dir)
            raise

    def _write_profile_file(self, path: Path) -> None:
        """Create ``path`` exclusively (O_EXCL) with the canonical text, 0444.

        O_EXCL guarantees a stale or poisoned file at this path is never
        silently reused: creation fails if anything already placed a file
        there. The explicit chmod keeps the mode exact regardless of umask.
        """
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        try:
            os.write(fd, self.profile_text.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(path, 0o444)

    def _create_launch_profile(self) -> Path:
        """A unique per-launch profile file: O_EXCL creation, canonical text."""
        for _ in range(64):
            candidate = self.profile_dir / f"sandbox-{uuid.uuid4().hex}.sb"
            try:
                self._write_profile_file(candidate)
            except FileExistsError:
                continue
            return candidate
        raise SandboxError("cannot create a unique per-launch profile file")

    def env(self) -> dict[str, str]:
        """Environment handed to sandboxed commands (HOME/TMPDIR in writable scratch)."""
        return minimal_env(self.work)

    def build_command(self, command) -> list[str]:
        """Build the sandbox-exec argv for ``command``.

        Uses ``self.profile_path``: the canonical ``sandbox.sb`` template when
called directly (also after ``run`` completes, which restores ``profile_path``
to the template once the per-launch file is removed), or the fresh per-launch
profile when called from ``run`` (which sets ``profile_path`` to the launch
file before building the argv).
        """
        _require_darwin()
        if isinstance(command, (str, bytes)) or not isinstance(command, (list, tuple)):
            raise SandboxError(
                "command must be a non-empty argv sequence, never a shell string"
            )
        argv = [str(part) for part in command]
        if not argv or any(part == "" for part in argv):
            raise SandboxError("command must contain non-empty arguments")
        return [self.sandbox_exec, "-f", str(self.profile_path), *argv]

    def _watch_profile(
        self,
        launch_profile: Path,
        poisoned_during_run: threading.Event,
        stop_watch: threading.Event,
        sleep=None,
    ) -> None:
        """Re-verify the launch profile while the child runs (F6 + A4).

        Adaptive cadence: holds the tight launch-window interval
        (``WATCH_POLL_INTERVAL_START``) for the first
        ``WATCH_TIGHT_WINDOW_POLLS`` polls, then doubles each poll up to
        ``WATCH_POLL_INTERVAL_MAX``, instead of re-reading and re-hashing the
        whole profile every 10 ms for the whole child lifetime. The
        fail-closed invariant is unchanged: any mismatch the watcher observes
        sets ``poisoned_during_run`` and the watcher stops, and the
        post-execution check still verifies the final state regardless of the
        cadence. A poison fully reverted between two polls is not observed
        (residual window bounded by one poll interval, see the module
        docstring). ``sleep`` is injectable for tests.
        """
        if sleep is None:
            sleep = stop_watch.wait
        interval = WATCH_POLL_INTERVAL_START
        polls = 0
        while not stop_watch.is_set():
            if not _profile_file_matches(launch_profile, self._profile_digest):
                poisoned_during_run.set()
                return
            polls += 1
            if sleep(interval):
                return
            if polls >= WATCH_TIGHT_WINDOW_POLLS:
                interval = min(interval * 2, WATCH_POLL_INTERVAL_MAX)

    def _hash_launch_profile(self, launch_profile: Path) -> dict:
        """Hash the launch profile file and record exactly when the hash was
        taken (S3/A4). ``match`` is False when the file is missing or does
        not hash to the canonical digest, so callers fail closed on any
        mismatch. The timestamp is the wall-clock time at which the hash was
        taken, recorded in the launch evidence.
        """
        timestamp = time.time()
        try:
            data = launch_profile.read_bytes()
        except OSError:
            return {"timestamp": timestamp, "digest": None, "match": False}
        digest = hashlib.sha256(data).hexdigest()
        return {
            "timestamp": timestamp,
            "digest": digest,
            "match": digest == self._profile_digest,
        }

    def _integrity_record(
        self,
        pre_launch_at: float,
        pre_exec: dict,
        post_run: dict,
    ) -> dict:
        """The launch's profile-integrity evidence: every hash taken around
        execution with its timestamp, plus the watcher cadence used, so the
        residual undetected window is auditable (S3/A4).
        """
        return {
            "pre_launch": {"timestamp": pre_launch_at, "verified": True},
            "pre_exec": pre_exec,
            "post_run": post_run,
            "watcher": {
                "poll_interval_start": WATCH_POLL_INTERVAL_START,
                "poll_interval_max": WATCH_POLL_INTERVAL_MAX,
                "tight_window_polls": WATCH_TIGHT_WINDOW_POLLS,
                "cadence": (
                    "tight at poll_interval_start for the first "
                    "tight_window_polls polls, then doubling each poll up "
                    "to poll_interval_max"
                ),
            },
        }

    def _probe_tier_cached(self, name: str):
        """Memoized availability probe for one tier (T11/R4-probe-not-cached).

        The probe itself stays pure detection (read-only); only its RESULT
        is memoized per Sandbox instance, in a cache bounded to
        ``PROBE_CACHE_MAX_ENTRIES`` (oldest entry evicted first), so a
        pathological caller cannot grow the cache without limit.
        """
        cached = self._probe_cache.get(name)
        if cached is not None:
            return cached
        result = isolation.probe_tier(name)
        self._probe_cache[name] = result
        while len(self._probe_cache) > PROBE_CACHE_MAX_ENTRIES:
            self._probe_cache.popitem(last=False)
        return result

    def _resolve_isolation(self, requested):
        """Resolve the requested isolation tier (S4, audit A5).

        Returns ``(evidence, tier)``: ``tier`` is ``None`` for the default
        Seatbelt path (no tier requested). Fails closed with SandboxError
        when the requested tier is unknown, unavailable (probe failed) or
        has no wired launch adapter; the refusal is recorded in
        ``self._isolation_evidence`` (visible through ``to_dict``) and is
        never a silent downgrade to a weaker tier.
        """
        if requested is None or requested == "seatbelt":
            # The Seatbelt tier is implemented natively by this launch path;
            # its registry adapter is None because the native path IS the
            # adapter. Requesting it explicitly is the default path.
            return (
                {
                    "requested": requested,
                    "probe": self._probe_tier_cached("seatbelt").to_dict(),
                    "effective": "seatbelt",
                    "status": "ok",
                    "reason": None,
                },
                None,
            )
        tier = isolation.get_tier(requested)
        if tier is None:
            self._isolation_evidence = {
                "requested": requested,
                "probe": None,
                "effective": None,
                "status": "refused",
                "reason": f"unknown isolation tier: {requested}",
            }
            raise SandboxError(f"unknown isolation tier: {requested}")
        probe = self._probe_tier_cached(requested)
        probe_dict = probe.to_dict()
        if not probe.available:
            self._isolation_evidence = {
                "requested": requested,
                "probe": probe_dict,
                "effective": None,
                "status": "refused",
                "reason": (
                    f"isolation tier '{requested}' is unavailable: "
                    f"{probe.reason}"
                ),
            }
            raise SandboxError(
                f"isolation tier '{requested}' is unavailable: {probe.reason}; "
                "refusing to launch (no silent downgrade)"
            )
        if tier.adapter is None:
            self._isolation_evidence = {
                "requested": requested,
                "probe": probe_dict,
                "effective": None,
                "status": "refused",
                "reason": (
                    f"isolation tier '{requested}' has no wired launch "
                    "adapter (detection only); refusing to launch"
                ),
            }
            raise SandboxError(
                f"isolation tier '{requested}' has no wired launch adapter "
                "(detection only); refusing to launch"
            )
        return (
            {
                "requested": requested,
                "probe": probe_dict,
                "effective": requested,
                "status": "ok",
                "reason": None,
            },
            tier,
        )

    def _refuse_delegated_launch(self, evidence: dict, reason: str) -> None:
        """Record a refused delegated launch and fail closed (T11).

        The isolation evidence records the failure (status "refused",
        effective None) — it never records status "ok" for a failed launch —
        and SandboxError is raised: the launch is never trusted and never
        silently downgraded.
        """
        evidence["effective"] = None
        evidence["status"] = "refused"
        evidence["reason"] = reason
        self._isolation_evidence = evidence
        raise SandboxError(f"{reason}; refusing to launch")

    @staticmethod
    def _launch_result_shape_ok(launch) -> bool:
        """True when a LaunchResult carries a valid contract shape (T11).

        ``exit_code`` is an int or None (never a bool), ``stdout``/``stderr``
        are strings, ``timed_out`` is a bool, and ``limit_outcomes`` /
        ``evidence`` are dicts.
        """
        exit_code = launch.exit_code
        if exit_code is not None and (
            isinstance(exit_code, bool) or not isinstance(exit_code, int)
        ):
            return False
        if not isinstance(launch.stdout, str) or not isinstance(
            launch.stderr, str
        ):
            return False
        if not isinstance(launch.timed_out, bool):
            return False
        if not isinstance(launch.limit_outcomes, dict) or not isinstance(
            launch.evidence, dict
        ):
            return False
        return True

    def _delegated_expected_limit_names(self) -> set:
        """The limit names the delegated launch must report (T11).

        Mirrors the native launcher's outcomes keys for the limits this
        Sandbox requests: ``cpu_seconds`` -> ``cpu``,
        ``address_space_bytes`` -> ``address_space``, ``file_size_bytes`` ->
        ``file_size``.
        """
        limits = self.limits.to_dict()
        names = set()
        if "cpu_seconds" in limits:
            names.add("cpu")
        if "address_space_bytes" in limits:
            names.add("address_space")
        if "file_size_bytes" in limits:
            names.add("file_size")
        return names

    def _verify_delegated_enforcement(
        self, tier, evidence: dict, outcomes_path: Path
    ) -> dict:
        """Parent-side verification that the adapter enforced the contract.

        T11/R1-DELEGATED-UNENFORCED: the limit-outcomes file must exist and
        cover every limit the request asked for. An adapter whose outcomes
        are missing or partial has NOT verifiably enforced the launch
        contract: fail closed with recorded evidence, never trust the
        adapter's word alone. Returns the validated outcomes map.
        """
        outcomes = self._read_limit_outcomes(outcomes_path)
        if not outcomes:
            self._refuse_delegated_launch(
                evidence,
                f"isolation tier '{tier.name}' did not write the limit "
                "outcomes file: the delegated launch cannot be verified as "
                "enforced",
            )
        missing = sorted(self._delegated_expected_limit_names() - set(outcomes))
        if missing:
            self._refuse_delegated_launch(
                evidence,
                f"isolation tier '{tier.name}' limit outcomes do not cover "
                f"the requested limits spec (missing: {', '.join(missing)}): "
                "the delegated launch cannot be verified as enforced",
            )
        return outcomes

    def _delegate_to_adapter(
        self,
        tier,
        evidence: dict,
        argv: list,
        wall: float,
        cwd_path: Path,
        launch_profile: Path,
        outcomes_path: Path,
    ):
        """Delegate the child launch to a stronger tier's adapter (S4).

        The adapter receives the same profile/limits contract the Seatbelt
        path enforces, so the stronger tier cannot weaken the guarantees.
        Any adapter failure fails closed: the evidence records the failure
        and SandboxError is raised — the child result is never trusted and
        the launch is never silently downgraded.

        T11 hardening (delegated path):

        - R1-DELEGATED-UNENFORCED (pre-launch): the per-launch profile must
          be at 0444 at launch time (the adapter contract); verified
          parent-side before delegating.
        - R4-delegated-launch-timeout: the adapter call runs in a worker
          thread joined with a bounded deadline — the request timeout plus
          the documented ``ADAPTER_LAUNCH_GRACE_SECONDS`` grace. A hung
          adapter fails closed (the daemon worker cannot be interrupted;
          it is abandoned and the launch is refused).
        - R3-adapter-result-type-unvalidated: the returned object is
          validated against the LaunchResult contract (type and shape);
          anything else fails closed, and the isolation evidence never
          records status "ok" for a failed launch.
        """
        # R1-DELEGATED-UNENFORCED: the per-launch profile must be at 0444
        # at launch time. The parent created it O_EXCL/0444; anything else
        # means the file was touched between creation and delegation.
        try:
            profile_mode = stat.S_IMODE(launch_profile.stat().st_mode)
        except OSError as exc:
            self._refuse_delegated_launch(
                evidence,
                f"per-launch profile unreadable at launch time: {exc}",
            )
        if profile_mode != 0o444:
            self._refuse_delegated_launch(
                evidence,
                "per-launch profile is not 0444 at launch time "
                f"(mode {oct(profile_mode)}); the adapter contract requires "
                "a read-only profile",
            )
        request = isolation.LaunchRequest(
            argv=argv,
            env=self.env(),
            cwd=str(cwd_path),
            timeout=wall,
            limits=self.limits.to_dict(),
            profile_text=self.profile_text,
            profile_path=str(launch_profile),
            outcomes_path=str(outcomes_path),
        )
        # R4-delegated-launch-timeout: bounded adapter call. The adapter is
        # a synchronous callable; the parent joins a daemon worker thread
        # with a deadline of the request timeout plus the documented grace.
        box: dict = {}

        def _call_adapter() -> None:
            try:
                box["result"] = tier.adapter(request)
            except BaseException as exc:  # fail closed on ANY adapter failure
                box["error"] = exc

        worker = threading.Thread(
            target=_call_adapter,
            name="isolation-adapter-launch",
            daemon=True,
        )
        worker.start()
        worker.join(timeout=wall + ADAPTER_LAUNCH_GRACE_SECONDS)
        if worker.is_alive():
            self._refuse_delegated_launch(
                evidence,
                f"isolation tier '{tier.name}' adapter did not return within "
                f"the request timeout plus the "
                f"{ADAPTER_LAUNCH_GRACE_SECONDS}s grace; the adapter thread "
                "is a daemon and cannot be interrupted — it is abandoned",
            )
        if "error" in box:
            exc = box["error"]
            self._refuse_delegated_launch(
                evidence,
                f"isolation tier '{tier.name}' adapter failed: "
                f"{type(exc).__name__}: {exc}",
            )
        launch = box["result"]
        # R3-adapter-result-type-unvalidated: validate the returned object
        # against the LaunchResult contract before trusting it.
        if not isinstance(launch, isolation.LaunchResult):
            self._refuse_delegated_launch(
                evidence,
                f"isolation tier '{tier.name}' adapter returned "
                f"{type(launch).__name__}, not a LaunchResult; the launch "
                "result cannot be validated",
            )
        if not self._launch_result_shape_ok(launch):
            self._refuse_delegated_launch(
                evidence,
                f"isolation tier '{tier.name}' adapter returned a "
                "LaunchResult with an invalid shape (exit_code must be an "
                "int or None, stdout/stderr strings, timed_out bool, "
                "limit_outcomes/evidence dicts)",
            )
        return launch

    def run(
        self,
        command,
        timeout: float | None = 30,
        cwd: Path | str | None = None,
        isolation_tier: str | None = None,
    ) -> CommandResult:
        wall = timeout if timeout is not None else self.limits.wall_seconds
        cwd_path = (self.work if cwd is None else Path(cwd)).resolve()
        if not _is_within(cwd_path, self.scratch):
            raise SandboxError(
                f"cwd must live inside the disposable scratch: {cwd_path}"
            )
        # S4 (audit A5): resolve the isolation tier BEFORE any child starts.
        # An unknown, unavailable or unwired tier fails closed here, with
        # the probe evidence recorded in self._isolation_evidence; the
        # default (no tier requested) stays exactly the Seatbelt path.
        isolation_evidence, isolation_backend = self._resolve_isolation(
            isolation_tier
        )
        self._isolation_evidence = isolation_evidence
        # F1 profile-poison invariant: never reuse or mutate one canonical
        # profile path. Each launch gets a fresh unique file (O_EXCL, 0444),
        # so a poisoned stale file cannot affect this or any later launch.
        # ``profile_path`` tracks the profile file the most recent launch
        # used while the launch is in flight; after the run completes and
        # the per-launch file is removed (F5), it is restored to the
        # canonical template so a direct ``build_command`` call stays usable
        # (S5).
        try:
            launch_profile = self._create_launch_profile()
        except OSError as exc:
            raise SandboxError(f"cannot create per-launch profile: {exc}") from exc
        self.profile_path = launch_profile
        pre_launch_at = time.time()
        if not _profile_file_matches(launch_profile, self._profile_digest):
            # F5: remove the offending per-launch file before refusing.
            _unlink_quietly(launch_profile)
            # S5: restore a usable profile path even on the refused path.
            self.profile_path = self.profile_dir / "sandbox.sb"
            raise SandboxError(
                "sandbox profile integrity check failed before launch: "
                f"{launch_profile} does not match the canonical profile; "
                "refusing to launch"
            )
        # Build argv only after the per-launch profile is in place, so the
        # launch always points at the file that was just verified.
        argv = self.build_command(command)
        # The raw child argv (validation already done by build_command): the
        # argv a stronger isolation tier delegates to its adapter. The
        # sandbox-exec wrapper belongs to the native Seatbelt path only.
        child_argv = [str(part) for part in command]
        # The old scratch location is writable by the untrusted command; never
        # read it, and remove any file found there.
        legacy_outcomes = self.scratch / "limit-outcomes.json"
        _unlink_quietly(legacy_outcomes)
        outcomes_fd, outcomes_name = tempfile.mkstemp(
            prefix="gandalf-limit-outcomes-", suffix=".json"
        )
        os.close(outcomes_fd)
        os.chmod(outcomes_name, 0o600)
        outcomes_path = Path(outcomes_name)
        # A3/S5: the launcher's protocol status file — the launcher's own
        # report of whether the child started (``launched``) or the launcher
        # failed before the child (``refused`` / ``exec_failed`` /
        # ``usage_error``), so a child's exit code is never confused with a
        # launcher failure.
        status_fd, status_name = tempfile.mkstemp(
            prefix="gandalf-launcher-status-", suffix=".json"
        )
        os.close(status_fd)
        os.chmod(status_name, 0o600)
        status_path = Path(status_name)
        # Integrity verification during execution: a background watcher
        # re-verifies the launch profile while the child runs (F6 + A4:
        # adaptive cadence — tight for the first WATCH_TIGHT_WINDOW_POLLS
        # polls, then backed off up to WATCH_POLL_INTERVAL_MAX). The
        # verification window is anchored on execution itself: the profile
        # is hashed immediately before exec (below, same critical section as
        # the spawn) and immediately after the child exits (before any
        # cleanup), and every hash plus the watcher cadence is recorded in
        # the launch evidence with its timestamp. Real invariant: a poison
        # that persists is caught — by the pre-exec hash, the watcher on the
        # next poll it observes, or the post-execution hash. A poison that
        # lands and is fully reverted between two polls, outside the two
        # anchor points, can be missed: the bound of that undetected window
        # is one poll interval, at most WATCH_POLL_INTERVAL_MAX (250 ms)
        # once the backoff has grown. Any observed mismatch still fails
        # closed; nothing here silently allows a poison that was seen.
        stop_watch = threading.Event()
        poisoned_during_run = threading.Event()
        watcher = threading.Thread(
            target=self._watch_profile,
            args=(launch_profile, poisoned_during_run, stop_watch),
            name="profile-integrity",
            daemon=True,
        )
        watcher.start()
        try:
            if isolation_backend is None:
                # A3/S5: build the spawn-safe launcher argv/env BEFORE the
                # pre-exec hash, so the critical section between the hash and
                # the spawn is the spawn itself.
                launcher_argv, launcher_env = self._launcher_command(
                    argv, outcomes_path, status_path
                )
            # S3/A4: hash immediately before exec — same critical section as
            # the launch, no intervening work between this hash and the
            # spawn. A mismatch here means the profile was poisoned after
            # the pre-launch check and before the child started: fail closed,
            # never launch. The raise is inside the try so the finally still
            # stops the watcher and removes the per-launch file (F5).
            pre_exec = self._hash_launch_profile(launch_profile)
            if not pre_exec["match"]:
                raise SandboxError(
                    "sandbox profile integrity check failed before exec: "
                    f"{launch_profile} does not match the canonical profile; "
                    "refusing to launch"
                )
            if isolation_backend is None:
                # Default Seatbelt path: the spawn-safe launcher child launch
                # (A3/S5). The rlaunch launcher applies the resource limits in
                # its own process before exec'ing the sandbox-exec wrapper —
                # no preexec_fn anywhere, so the launch is safe from threads;
                # the Seatbelt native path keeps the sandbox-exec wrapping.
                try:
                    completed = subprocess.run(
                        launcher_argv,
                        capture_output=True,
                        text=True,
                        timeout=wall,
                        env=launcher_env,
                        cwd=str(cwd_path),
                        shell=False,
                        check=False,
                    )
                    # S3/A4: hash immediately after the child exits, before
                    # any other work (limit outcomes, cleanup): the
                    # post-execution anchor of the verification window.
                    post_run = self._hash_launch_profile(launch_profile)
                except subprocess.TimeoutExpired as exc:
                    # The child is gone (killed on timeout): the
                    # post-execution anchor still applies before cleanup.
                    post_run = self._hash_launch_profile(launch_profile)
                    result = CommandResult(
                        argv=argv,
                        exit_code=None,
                        stdout=_decode(exc.stdout),
                        stderr=_decode(exc.stderr),
                        timed_out=True,
                        limit_outcomes=self._read_limit_outcomes(outcomes_path),
                        integrity=self._integrity_record(
                            pre_launch_at, pre_exec, post_run
                        ),
                        isolation=isolation_evidence,
                    )
                except OSError as exc:
                    raise SandboxError(f"failed to launch sandbox: {exc}") from exc
                else:
                    # A3/S5: fail closed on positive evidence that the
                    # launcher did not reach the child (mandatory-limit
                    # refusal, refusal-unverifiable, exec failure, usage
                    # error, or launcher death before a final protocol
                    # state); a ``launched`` status means the child ran and
                    # its exit code/stdout/stderr flow through unchanged.
                    # R1-resource-none-failclosed (sandbox mirror): on the
                    # resource-None degradation path there is no launcher
                    # and no launcher protocol to classify — the recorded
                    # NOT applied outcomes are the degradation, never a
                    # refusal.
                    if resource is not None:
                        self._raise_launcher_failure(
                            outcomes_path, status_path, completed.returncode
                        )
                    result = CommandResult(
                        argv=argv,
                        exit_code=completed.returncode,
                        stdout=completed.stdout or "",
                        stderr=completed.stderr or "",
                        timed_out=False,
                        limit_outcomes=self._read_limit_outcomes(outcomes_path),
                        integrity=self._integrity_record(
                            pre_launch_at, pre_exec, post_run
                        ),
                        isolation=isolation_evidence,
                    )
            else:
                # S4 (audit A5): the stronger tier delegates the child
                # launch to its adapter, which receives the same
                # profile/limits contract. The per-launch profile, the
                # watcher and the integrity anchors still apply: the Seatbelt
                # guarantees remain the floor.
                launch = self._delegate_to_adapter(
                    isolation_backend,
                    isolation_evidence,
                    child_argv,
                    wall,
                    cwd_path,
                    launch_profile,
                    outcomes_path,
                )
                # S3/A4: hash immediately after the delegated child exits,
                # before any other work: the post-execution anchor.
                post_run = self._hash_launch_profile(launch_profile)
                # T11/R1-DELEGATED-UNENFORCED: parent-side verification that
                # the adapter actually enforced the launch contract — the
                # outcomes file must exist and cover the requested limits
                # spec. Any failure fails closed with recorded evidence; the
                # launch is never trusted on the adapter's word alone.
                limit_outcomes = self._verify_delegated_enforcement(
                    isolation_backend, isolation_evidence, outcomes_path
                )
                result = CommandResult(
                    argv=child_argv,
                    exit_code=launch.exit_code,
                    stdout=launch.stdout or "",
                    stderr=launch.stderr or "",
                    timed_out=launch.timed_out,
                    limit_outcomes=limit_outcomes,
                    integrity=self._integrity_record(
                        pre_launch_at, pre_exec, post_run
                    ),
                    isolation=isolation_evidence,
                )
            # T11/R3-final-check-snapshot: the decision point takes a FRESH
            # read of the profile instead of trusting the post_run snapshot —
            # a poison that lands after the post-execution anchor and
            # persists is caught here. The post_run anchor stays in the
            # evidence; the fresh read is recorded as ``final_check``.
            final_check = self._hash_launch_profile(launch_profile)
            result.integrity["final_check"] = final_check
            # Fail closed on any integrity violation: the result is not
            # trusted and is discarded rather than silently allowed.
            if (
                poisoned_during_run.is_set()
                or not post_run["match"]
                or not final_check["match"]
            ):
                # T11/R4-001: distinguish "profile deleted/unreadable" from
                # "modified during execution" in the message
                # (observability; still fail closed). A profile that is gone
                # at the decision point is reported as deleted, never as
                # modified — the watcher can flag a missing file the same
                # way it flags a changed one.
                if final_check.get("digest") is None:
                    detail = (
                        "deleted or unreadable at the decision point "
                        f"({launch_profile})"
                    )
                else:
                    detail = f"modified during execution ({launch_profile})"
                raise SandboxError(
                    "sandbox profile integrity violation: the profile file "
                    f"used by this launch was {detail}; the result is not "
                    "trusted and is discarded"
                )
            return result
        finally:
            stop_watch.set()
            watcher.join(timeout=5)
            _unlink_quietly(outcomes_path)
            _unlink_quietly(status_path)
            _unlink_quietly(legacy_outcomes)
            # F5: the per-launch profile file is removed once the launch is
            # verified (or refused), on every path — success, timeout, launch
            # failure and integrity violation — so profile files never
            # accumulate across launches.
            _unlink_quietly(launch_profile)
            # S5: the per-launch file is gone; restore the instance to the
            # canonical template so a direct build_command() after run()
            # still yields an argv whose -f target exists. The launch's own
            # evidence (the argv in the CommandResult) still names the
            # per-launch file that was actually used.
            self.profile_path = self.profile_dir / "sandbox.sb"

    def _launcher_command(
        self, argv: list, outcomes_path: Path, status_path: Path
    ) -> tuple[list, dict]:
        """The rlaunch launcher argv/env for the native Seatbelt launch.

        A3/S5 (spawn-safe): the launcher applies this sandbox's resource
        limits in its own process (no ``preexec_fn`` anywhere) and then
        ``execv``s the ``sandbox-exec`` wrapper argv, so the Seatbelt
        guarantees remain the floor and the launch is safe from threads.
        ``PYTHONPATH`` (repository root) and ``PYTHONDONTWRITEBYTECODE`` are
        added only for the launcher's own import and listed in ``pop_env`` so
        the launcher removes them before exec: the sandboxed child sees
        exactly ``self.env()``.

        R3-missing-resource-degradation-in-launcher-spec: on a platform
        without the resource module the launch goes DIRECTLY (no launcher —
        there are no limits to delegate): every limit is recorded as NOT
        applied with the platform reason (the same degradation the gate
        scanners path records) and the sandbox-exec wrapper argv launches
        with the scrubbed env.
        """
        if resource is None:
            # Record the degradation (parent-owned file, best effort) and
            # launch the wrapper directly with the scrubbed env.
            try:
                outcomes_path.write_text(
                    json.dumps(_resource_degradation_outcomes(DEFAULT_LIMIT_POLICY)),
                    encoding="utf-8",
                )
            except OSError:
                pass
            return list(argv), dict(self.env())
        pop_env = ["PYTHONPATH"]
        launcher_env = dict(self.env())
        launcher_env["PYTHONPATH"] = _REPO_ROOT
        if "PYTHONDONTWRITEBYTECODE" not in launcher_env:
            launcher_env["PYTHONDONTWRITEBYTECODE"] = "1"
            pop_env.append("PYTHONDONTWRITEBYTECODE")
        spec = _launcher_limits_spec(
            self.limits,
            DEFAULT_LIMIT_POLICY,
            outcomes_path=str(outcomes_path),
            status_path=str(status_path),
            pop_env=pop_env,
        )
        launcher_argv = [
            sys.executable,
            "-m",
            "harness.deterministic.rlaunch",
            json.dumps(spec),
            "--",
            *argv,
        ]
        return launcher_argv, launcher_env

    def _raise_launcher_failure(
        self, outcomes_path: Path, status_path: Path, returncode: int | None
    ) -> None:
        """Fail closed on positive evidence that the launcher did not reach the child.

        A refused MANDATORY limit (recognised through the outcomes file, with
        the launcher status as a belt-and-braces check), a launch-refusal-
        unverifiable outcome (R4-STATUS-WRITE-BEST-EFFORT: the reserved exit
        code or the outcomes marker), or a positive launcher-side failure
        state (usage error, exec failure) raises SandboxError — the child
        result is never trusted and the launch is never silently allowed.

        R3-launcher-death-surfaced-as-child-exit, corrected by
        R4-LAUNCHED-STATUS-BEST-EFFORT: a launcher that died before
        reporting a final protocol state — no status file, or a non-final
        state such as the startup marker — AND exited non-zero is launcher
        death only when the protocol shows it never reached the launch
        stage. The launcher writes the outcomes file after applying the
        limits and before exec, so launcher-written outcomes evidence (a
        valid JSON map; the empty pre-created file does not parse) proves
        the child ran and a non-zero exit is the child's own result — it
        flows through even when the best-effort "launched" status write
        failed. Without that evidence the launcher died before the launch
        stage: its exit code is never trusted as the child's — fail closed
        with a clear message. Exit code 0 is the one unconditional
        exception: the launcher has no path that exits 0 except ``os.execv``
        (the process image becomes the target), so exit code 0 is positive
        evidence the child ran — a missing or non-final protocol state at
        exit code 0 is a best-effort protocol-write gap, not launcher death,
        and the child result flows through. A ``launched`` status means the
        child ran and its exit code, stdout and stderr flow through
        unchanged.
        """
        if resource is None:
            # R1-resource-none-failclosed (sandbox mirror): the resource-None
            # degradation path launches directly — there is no launcher and
            # no launcher protocol to classify; the recorded NOT applied
            # outcomes are the degradation, never a refusal.
            return
        outcomes = self._read_limit_outcomes(outcomes_path)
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
            # R4-STATUS-WRITE-BEST-EFFORT: the launcher refused a mandatory
            # limit but the refusal status could not be written: fail closed
            # as launch-refusal-unverifiable, never a bare non-zero exit.
            # Checked BEFORE the generic refusal so the classification stays
            # observable.
            raise SandboxError(
                "failed to launch sandbox: mandatory resource limit(s) "
                "refused before launch and the refusal could not be verified "
                f"(launcher exit code {returncode})"
            )
        if (
            _refused_mandatory_limit(outcomes, DEFAULT_LIMIT_POLICY)
            or state == _RLAUNCH_STATE_REFUSED
        ):
            raise SandboxError(
                "failed to launch sandbox: mandatory resource limit(s) "
                "refused before launch"
            )
        if state in (_RLAUNCH_STATE_USAGE_ERROR, _RLAUNCH_STATE_EXEC_FAILED):
            detail = (status or {}).get("error") or state
            raise SandboxError(f"failed to launch sandbox: {detail}")
        if state != _RLAUNCH_STATE_LAUNCHED and returncode != 0:
            # R3-launcher-death-surfaced-as-child-exit, corrected by
            # R4-LAUNCHED-STATUS-BEST-EFFORT: protocol writes are best
            # effort, so a missing or non-final state alone does not prove
            # the child never ran — the launcher has no path that exits 0
            # except ``os.execv`` (the process image becomes the target), so
            # every launcher-side outcome is non-zero, but so is the
            # child's own exit. The outcomes file is the discriminator: the
            # launcher writes it after applying the limits and before exec,
            # so launcher-written outcomes evidence proves the launcher
            # reached the launch stage and the child ran — a non-zero exit
            # is then the child's own result and flows through even when the
            # best-effort "launched" status write failed. Without that
            # evidence (the empty pre-created file, or a write truncated by
            # a death mid-protocol) the launcher died before the launch
            # stage: the exit code is the launcher's own, never the child's
            # — fail closed. Exit code 0 is the one code that can only be
            # the child's own, so a missing or non-final protocol state at
            # exit code 0 is a best-effort protocol-write gap, not launcher
            # death: the child's exit code flows through.
            if not _launcher_wrote_outcomes(outcomes_path):
                raise SandboxError(
                    "failed to launch sandbox: the launcher died before reporting "
                    f"a launch state (exit code {returncode}); the child's exit "
                    "code cannot be trusted"
                )

    @staticmethod
    def _read_limit_outcomes(outcomes_path: Path) -> dict:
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

    def to_dict(self) -> dict:
        return {
            "scratch": str(self.scratch),
            "root": str(self.root),
            "work": str(self.work),
            "profile_dir": str(self.profile_dir),
            "profile_path": str(self.profile_path),
            "sandbox_exec": self.sandbox_exec,
            "limits": self.limits.to_dict(),
            "read_root_resolution": dict(self._read_root_resolution),
            "isolation": dict(self._isolation_evidence),
        }

    def destroy(self) -> None:
        if self._destroyed:
            return
        _force_remove(self.scratch)
        _force_remove(self.profile_dir)
        self._destroyed = True
