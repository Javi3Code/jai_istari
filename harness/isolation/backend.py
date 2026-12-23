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

import os
import resource
import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

# Run result statuses.
STATUS_OK = "ok"
STATUS_DENIED = "denied"
STATUS_UNAVAILABLE = "unavailable"
STATUS_ERROR = "error"

# Resource limits the local backend can enforce through the stdlib
# ``resource`` module (hard limit is preserved; only the soft limit is set).
ALLOWED_LIMITS = {
    "RLIMIT_CPU": resource.RLIMIT_CPU,
    "RLIMIT_FSIZE": resource.RLIMIT_FSIZE,
    "RLIMIT_DATA": resource.RLIMIT_DATA,
    "RLIMIT_AS": resource.RLIMIT_AS,
    "RLIMIT_NOFILE": resource.RLIMIT_NOFILE,
    "RLIMIT_NPROC": resource.RLIMIT_NPROC,
    "RLIMIT_CORE": resource.RLIMIT_CORE,
}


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
    """The default backend: least privilege, deny-by-default, no network.

    Deny-by-default (S1): ``run`` denies every spec that is not explicitly
    granted, denies any network request, denies unknown or invalid resource
    limits, and only then executes the child with the caller-supplied
    scrubbed environment and stdlib-enforced ``rlimit`` soft limits. It
    never executes anything for a denied spec.
    """

    name = "local-unprivileged"

    def run(self, spec: RunSpec) -> RunResult:
        if not isinstance(spec, RunSpec):
            return RunResult(
                status=STATUS_DENIED,
                backend=self.name,
                reason=f"not a RunSpec: {spec!r}",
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
        if spec.network:
            return RunResult(
                status=STATUS_DENIED,
                backend=self.name,
                reason=(
                    "network access is not permitted by the default "
                    "backend (no network by default)"
                ),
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
        if spec.cwd is not None:
            if not os.path.isdir(spec.cwd):
                return RunResult(
                    status=STATUS_DENIED,
                    backend=self.name,
                    reason=f"cwd is not a directory: {spec.cwd}",
                )

        limits = dict(spec.limits)

        def _apply_limits():
            for key, value in limits.items():
                constant = ALLOWED_LIMITS[key]
                _soft, hard = resource.getrlimit(constant)
                resource.setrlimit(constant, (value, hard))

        try:
            completed = subprocess.run(
                list(spec.argv),
                env=dict(spec.env),
                cwd=spec.cwd,
                timeout=spec.timeout,
                capture_output=True,
                text=True,
                check=False,
                preexec_fn=_apply_limits,
            )
        except subprocess.TimeoutExpired:
            return RunResult(
                status=STATUS_ERROR,
                backend=self.name,
                reason=f"timed out after {spec.timeout}s",
                details={"timed_out": True},
            )
        except OSError as exc:
            return RunResult(
                status=STATUS_ERROR,
                backend=self.name,
                reason=f"execution failed: {type(exc).__name__}: {exc}",
            )
        return RunResult(
            status=STATUS_OK,
            backend=self.name,
            exit_code=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
            details={"limits": limits},
        )

    def describe(self) -> dict:
        return {
            "name": self.name,
            "available": True,
            "default": True,
            "stub": False,
            "reason": None,
            "enforces": {
                "deny_by_default": True,
                "requires_explicit_grant": True,
                "network": "denied (no network by default)",
                "resource_limits": sorted(ALLOWED_LIMITS),
                "env": "caller-supplied only (least privilege)",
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