"""Isolation backend abstraction for Level-2 execution (B5 spike, S1/S3).

A backend is the single place where a granted run spec is (or is not)
executed. The contract is fail-closed:

- ``IsolationBackend.run(spec) -> RunResult`` never raises for a policy
  denial: a denied or unavailable request returns a ``RunResult`` with
  ``status`` ``"denied"`` or ``"unavailable"`` and a recorded reason.
- No backend may execute external code outside an explicit granted spec
  (``RunSpec.granted``): the default backend denies ungranted specs and the
  Firecracker/gVisor/runc stubs never execute at all until a real,
  host-verified integration is wired (S2/S3).
- ``describe()`` is pure detection: it reports what the backend is and
  whether the host supports it, with no side effects.

The package is stdlib-only and imports no network module.
"""

from __future__ import annotations

import json
import math
import os
import shutil
import signal
import subprocess
import sys
import time
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field

try:  # R4-ISOLATION-RESOURCE-IMPORT-PLATFORM: ``resource`` is a Unix-only
    # stdlib module. The package must stay importable on hosts without it;
    # the local backend then reports unavailable instead of failing the
    # import (and never runs unisolated).
    import resource
except ImportError:  # pragma: no cover - exercised by the platform test
    resource = None

# Run result statuses.
STATUS_OK = "ok"
STATUS_DENIED = "denied"
STATUS_UNAVAILABLE = "unavailable"
STATUS_ERROR = "error"

# Bounded default for a run whose spec carries no timeout
# (R4-ISOLATION-PREEXEC-FN-UNSAFE): ``spec.timeout=None`` must never mean
# "run forever".
DEFAULT_TIMEOUT_SECONDS = 300.0

# Bounded reap deadline for the S5 interrupt path
# (R4-ORPHANED-CHILD-ON-INTERRUPT): after the process-group SIGKILL the
# direct child is polled with this deadline instead of blocking forever,
# so a child stuck in uninterruptible sleep can never stall the handler
# that must re-raise the interruption.
BOUNDED_REAP_SECONDS = 2.0

# Resource limits the local backend can enforce through the stdlib
# ``resource`` module (hard limit is preserved; only the soft limit is set).
# Empty on hosts without the Unix ``resource`` module.
ALLOWED_LIMITS = (
    {
        "RLIMIT_CPU": resource.RLIMIT_CPU,
        "RLIMIT_FSIZE": resource.RLIMIT_FSIZE,
        "RLIMIT_DATA": resource.RLIMIT_DATA,
        "RLIMIT_AS": resource.RLIMIT_AS,
        "RLIMIT_NOFILE": resource.RLIMIT_NOFILE,
        "RLIMIT_NPROC": resource.RLIMIT_NPROC,
        "RLIMIT_CORE": resource.RLIMIT_CORE,
    }
    if resource is not None
    else {}
)

# A tiny wrapper that applies rlimit soft limits and then execs the child
# (R4-ISOLATION-PREEXEC-FN-UNSAFE): ``subprocess``'s ``preexec_fn`` is not
# safe to use in the presence of threads, so the limits are applied in a
# short-lived child that replaces itself with the granted command via
# ``os.execvp`` (the hard limit is preserved; only the soft limit is set).
# The wrapper only ever runs for an already-validated, granted spec.
_LIMITS_WRAPPER_SOURCE = """\
import json, os, resource, sys
_limits = json.loads(sys.argv[1])
_argv = sys.argv[2:]
for _name, _value in _limits.items():
    _constant = getattr(resource, _name)
    _soft, _hard = resource.getrlimit(_constant)
    resource.setrlimit(_constant, (_value, _hard))
os.execvp(_argv[0], _argv)
"""


class IsolationError(RuntimeError):
    """Raised for registry errors and invalid isolation requests."""


@dataclass(frozen=True)
class RunSpec:
    """One requested run.

    ``granted`` is the explicit operator/harness grant: no backend may
    execute external code unless the spec carries it. ``network`` requests
    are denied by the default backend (no network by default; the stdlib
    cannot enforce network isolation, which is why stronger backends exist).
    """

    argv: tuple
    env: dict = field(default_factory=dict)
    cwd: str | None = None
    timeout: float | None = None
    limits: dict = field(default_factory=dict)
    network: bool = False
    granted: bool = False

    def __post_init__(self):
        if not isinstance(self.argv, (list, tuple)):
            raise IsolationError(f"argv must be a list or tuple: {self.argv!r}")
        object.__setattr__(self, "argv", tuple(self.argv))


@dataclass(frozen=True)
class RunResult:
    """The outcome of a backend run (never an exception for a denial)."""

    status: str
    backend: str
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    reason: str | None = None
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "backend": self.backend,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "reason": self.reason,
            "details": dict(self.details),
        }


class IsolationBackend(ABC):
    """The isolation backend interface: ``run(spec) -> Result`` and ``describe()``."""

    name: str = ""

    @abstractmethod
    def run(self, spec: RunSpec) -> RunResult:
        """Run the granted spec, or deny/unavailable it. Never raises for a denial."""

    @abstractmethod
    def describe(self) -> dict:
        """Pure detection: what this backend is and whether the host supports it."""


class LocalUnprivilegedBackend(IsolationBackend):
    """The default backend: least privilege, deny-by-default.

    Deny-by-default (S1): ``run`` denies every spec that is not explicitly
    granted, denies any network request, denies unknown, invalid or
    above-hard-limit resource limits, and only then executes the child.
    It never executes anything for a denied spec. Every spec field is
    validated before use (R3-G); a missing timeout is bounded by
    ``DEFAULT_TIMEOUT_SECONDS`` (R4-ISOLATION-PREEXEC-FN-UNSAFE); and the
    rlimits are applied through a limits wrapper instead of the thread-
    unsafe ``preexec_fn``. On hosts without the Unix ``resource`` module
    the backend reports unavailable and never runs unisolated.

    Network claims are declarative only (T1.1, S5/S6 P0): ``network=True``
    is denied, and ``network=False`` is accepted as a declarative request,
    but the stdlib cannot enforce network isolation — this backend never
    claims OS-enforced zero egress (use an enforcing backend such as
    ``SandboxMcpBackend`` or the Seatbelt sandbox for that).

    Strict-env mode (R1-001 / R3-ENV-INHERIT-LEAST-PRIVILEGE, T1.2) is
    default-on: with ``strict_env=True`` (the default) an unspecified
    (empty) env runs the child with a scrubbed (empty) environment, so
    parent credentials never leak to a granted child. An explicit
    ``strict_env=False`` is the operator opt-out that keeps the R3-F
    behavior (an unspecified env inherits the parent environment). An
    explicit ``spec.env`` always takes precedence.

    Timeout hygiene (T1.3, S6 P0): the child is launched with
    ``start_new_session=True`` so it leads its own process group, and on
    ``subprocess.TimeoutExpired`` the whole process group is killed
    (``os.killpg`` SIGKILL) so long-lived descendants never survive.

    Interrupt safety (S5, R4-ORPHANED-CHILD-ON-INTERRUPT): any other
    interruption (``KeyboardInterrupt`` or ANY ``BaseException``) during
    the wait kills the whole process group the same way (with a bounded
    reap), closes the pipes and re-raises the interruption unchanged — an
    orphan child never survives and the interrupt is never swallowed.
    """

    name = "local-unprivileged"

    def __init__(self, strict_env: bool = True):
        self.strict_env = bool(strict_env)

    def run(self, spec: RunSpec) -> RunResult:
        if not isinstance(spec, RunSpec):
            return RunResult(
                status=STATUS_DENIED,
                backend=self.name,
                reason=f"not a RunSpec: {spec!r}",
            )
        if resource is None:
            return RunResult(
                status=STATUS_UNAVAILABLE,
                backend=self.name,
                reason=(
                    "the stdlib resource module is unavailable on this "
                    "platform; the local backend cannot enforce resource "
                    "limits and never runs unisolated"
                ),
            )
        if not spec.granted:
            return RunResult(
                status=STATUS_DENIED,
                backend=self.name,
                reason=(
                    "deny-by-default: spec is not explicitly granted; "
                    "no backend may execute external code outside an "
                    "explicit granted spec"
                ),
            )
        if not spec.argv:
            return RunResult(
                status=STATUS_DENIED, backend=self.name, reason="empty argv"
            )
        # R3-G: every spec field is validated before use; an invalid field
        # is denied (never raises, never spawns).
        for entry in spec.argv:
            if not isinstance(entry, str) or not entry:
                return RunResult(
                    status=STATUS_DENIED,
                    backend=self.name,
                    reason=f"argv entries must be non-empty strings: {entry!r}",
                )
        if not isinstance(spec.env, dict):
            return RunResult(
                status=STATUS_DENIED,
                backend=self.name,
                reason=f"env must be a dict: {spec.env!r}",
            )
        for key, value in spec.env.items():
            if not isinstance(key, str) or not isinstance(value, str):
                return RunResult(
                    status=STATUS_DENIED,
                    backend=self.name,
                    reason=(
                        "env keys and values must be strings: "
                        f"{key!r}={value!r}"
                    ),
                )
        if spec.timeout is not None and (
            isinstance(spec.timeout, bool)
            or not isinstance(spec.timeout, (int, float))
            or not math.isfinite(spec.timeout)
            or spec.timeout <= 0
        ):
            return RunResult(
                status=STATUS_DENIED,
                backend=self.name,
                reason=(
                    "timeout must be a positive finite number or None: "
                    f"{spec.timeout!r}"
                ),
            )
        if spec.network:
            return RunResult(
                status=STATUS_DENIED,
                backend=self.name,
                reason=(
                    "network access is not permitted by the default "
                    "backend (no network by default)"
                ),
            )
        if not isinstance(spec.limits, Mapping):
            # Follow-up (S1) / R4-LIMITS-DICT-NARROW: any
            # ``collections.abc.Mapping`` is accepted (the baseline
            # duck-typed ``.items()`` shape was intended); a non-Mapping
            # fails closed (deny) instead of raising AttributeError from
            # the validation loop below.
            return RunResult(
                status=STATUS_DENIED,
                backend=self.name,
                reason=f"limits must be a mapping: {spec.limits!r}",
            )
        for key, value in spec.limits.items():
            if key not in ALLOWED_LIMITS:
                return RunResult(
                    status=STATUS_DENIED,
                    backend=self.name,
                    reason=f"unknown resource limit: {key}",
                )
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                return RunResult(
                    status=STATUS_DENIED,
                    backend=self.name,
                    reason=f"invalid value for resource limit {key}: {value!r}",
                )
            # R3-D / R4-ISOLATION-LIMIT-ABOVE-HARD: a soft limit above the
            # hard limit is denied before any child starts; it must never
            # surface from preexec_fn (or the limits wrapper) as ok.
            _soft, hard = resource.getrlimit(ALLOWED_LIMITS[key])
            if value > hard:
                return RunResult(
                    status=STATUS_DENIED,
                    backend=self.name,
                    reason=(
                        f"resource limit {key} value {value} exceeds the "
                        f"hard limit {hard}"
                    ),
                )
        if spec.cwd is not None:
            if not os.path.isdir(spec.cwd):
                return RunResult(
                    status=STATUS_DENIED,
                    backend=self.name,
                    reason=f"cwd is not a directory: {spec.cwd}",
                )
        # R3-G: resolve the executable before spawning so a missing binary
        # fails closed as an error result on every launch path (the limits
        # wrapper would otherwise report a failed exec as a child exit).
        if not os.path.isabs(spec.argv[0]) and shutil.which(spec.argv[0]) is None:
            return RunResult(
                status=STATUS_ERROR,
                backend=self.name,
                reason=f"execution failed: FileNotFoundError: {spec.argv[0]}",
            )

        limits = dict(spec.limits)
        # R4-ISOLATION-PREEXEC-FN-UNSAFE: spec.timeout=None gets the bounded
        # default instead of running forever.
        timeout = (
            DEFAULT_TIMEOUT_SECONDS if spec.timeout is None else spec.timeout
        )
        # T1.2 (R1-001 / R3-ENV-INHERIT-LEAST-PRIVILEGE): strict-env is
        # default-on — an unspecified (empty) env scrubs to an empty child
        # environment so parent credentials never leak to a granted child.
        # An explicit spec.env always takes precedence; strict_env=False is
        # the operator opt-out that keeps the R3-F inheritance behavior.
        if spec.env:
            env = dict(spec.env)
        elif self.strict_env:
            env = {}
        else:
            env = None

        if limits:
            # R4-ISOLATION-PREEXEC-FN-UNSAFE: no preexec_fn (unsafe with
            # threads); the limits wrapper applies the rlimits and execs
            # the granted child.
            argv = [
                sys.executable,
                "-c",
                _LIMITS_WRAPPER_SOURCE,
                json.dumps(limits),
                *spec.argv,
            ]
        else:
            argv = list(spec.argv)

        # T1.3: launch via Popen (what subprocess.run does internally) so
        # the child object is directly available for the process-group kill
        # on timeout — TimeoutExpired from subprocess.run does not carry
        # the Popen on every supported Python. start_new_session=True makes
        # the child (direct or limits-wrapper path) the leader of its own
        # session/process group, so os.killpg reaches every descendant.
        try:
            process = subprocess.Popen(
                argv,
                env=env,
                cwd=spec.cwd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        except OSError as exc:
            return RunResult(
                status=STATUS_ERROR,
                backend=self.name,
                reason=f"execution failed: {type(exc).__name__}: {exc}",
            )
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            # T1.3: terminate the entire process group of the timed-out
            # child (both the direct and the limits-wrapper launch paths
            # share this handler). The timeout contract is preserved:
            # STATUS_ERROR + details={"timed_out": True}; this must never
            # raise an unhandled exception.
            self._kill_process_group(process)
            return RunResult(
                status=STATUS_ERROR,
                backend=self.name,
                reason=f"timed out after {timeout}s",
                details={"timed_out": True},
            )
        except BaseException:
            # S5 (R4-ORPHANED-CHILD-ON-INTERRUPT): an interruption (a
            # KeyboardInterrupt or ANY other BaseException) during the
            # wait must not leave the child's process group alive — the
            # child was launched with ``start_new_session=True``, so the
            # whole group takes SIGKILL together with the direct child
            # (the same group-kill helper the timeout path uses, with a
            # bounded reap so a stuck child can never stall this handler),
            # the pipes are closed and the interruption is re-raised
            # unchanged. Fail closed: an orphan child never survives and
            # the interrupt is never swallowed; the timeout contract above
            # stays untouched.
            self._kill_process_group(process, bounded=True)
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            raise
        return RunResult(
            status=STATUS_OK,
            backend=self.name,
            exit_code=process.returncode,
            stdout=stdout or "",
            stderr=stderr or "",
            details={"limits": limits},
        )

    @staticmethod
    def _kill_process_group(process, *, bounded: bool = False) -> None:
        """SIGKILL the whole process group of a killed child (T1.3/S5).

        The child was launched with ``start_new_session=True``, so its pid
        is the process-group id and ``os.killpg`` reaches every descendant
        it spawned. Every failure mode is tolerated — a missing pid,
        a non-POSIX host, an already-reaped child (ProcessLookupError) or
        a permission problem (PermissionError) — because the timeout
        contract (STATUS_ERROR + timed_out) must never be replaced by an
        exception.

        With ``bounded=True`` (the S5 interrupt path) the final reap polls
        the direct child with a ``BOUNDED_REAP_SECONDS`` deadline instead
        of blocking forever, so a child stuck in uninterruptible sleep can
        never stall the handler that must re-raise the interruption; the
        default (timeout path) keeps the original unbounded best-effort
        reap unchanged.
        """
        pid = getattr(process, "pid", None)
        if (
            pid is None
            or not hasattr(os, "killpg")
            or not hasattr(signal, "SIGKILL")
        ):
            return
        try:
            os.killpg(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            # ProcessLookupError: the child (or group) is already gone;
            # PermissionError: the group is not ours to signal. Both are
            # benign here — the timeout result is still returned.
            pass
        if bounded:
            # S5 (R4-ORPHANED-CHILD-ON-INTERRUPT): bounded reap — the
            # interruption handler must never block on a stuck child.
            deadline = time.monotonic() + BOUNDED_REAP_SECONDS
            while process.poll() is None:
                if time.monotonic() >= deadline:
                    return
                time.sleep(0.05)
            return
        try:
            process.wait()
        except Exception:  # pragma: no cover - reap is best-effort
            pass

    def describe(self) -> dict:
        available = resource is not None
        return {
            "name": self.name,
            "available": available,
            "default": True,
            "stub": False,
            "reason": None
            if available
            else (
                "the stdlib resource module is unavailable on this platform"
            ),
            "enforces": {
                "deny_by_default": True,
                "requires_explicit_grant": True,
                # T1.1 (S5/S6 P0): honest claim — network requests are
                # denied, but network=False is declarative only; the
                # stdlib cannot enforce network isolation, so this is
                # never presented as OS-enforced zero egress.
                "network": (
                    "requests denied; network=False is declarative-only "
                    "(no OS network isolation)"
                ),
                "resource_limits": sorted(ALLOWED_LIMITS),
                "env": (
                    "scrubbed (empty) child environment when unspecified"
                    if self.strict_env
                    else "caller-supplied when given, otherwise inherited "
                    "from the parent environment (operator opt-out)"
                ),
                "strict_env": self.strict_env,
                "default_timeout_seconds": DEFAULT_TIMEOUT_SECONDS,
            },
        }


class StubBackend(IsolationBackend):
    """A deny-by-default stub for a host-dependent runtime (S2/S3).

    Firecracker, gVisor and runc are host-dependent: no real integration
    ships in this spike. The stub reports host availability through
    ``describe()`` (pure ``shutil.which`` detection) and its ``run()``
    ALWAYS returns ``unavailable`` — it never executes a spec, even a
    granted one, so a request can never silently run unisolated.
    """

    def __init__(self, name: str, binary: str, description: str):
        self.name = name
        self.binary = binary
        self.description = description

    def run(self, spec: RunSpec) -> RunResult:
        return RunResult(
            status=STATUS_UNAVAILABLE,
            backend=self.name,
            reason=(
                f"{self.name} backend is a deny-by-default stub: no real "
                f"integration ships in this spike, so it never executes a "
                f"spec (host runtime probe: {self.binary})"
            ),
            details={"binary": self.binary, "stub": True},
        )

    def describe(self) -> dict:
        found = shutil.which(self.binary)
        return {
            "name": self.name,
            "available": found is not None,
            "default": False,
            "stub": True,
            "integrates": False,
            "binary": self.binary,
            "description": self.description,
            "reason": None
            if found is not None
            else f"{self.binary} not found on PATH",
        }