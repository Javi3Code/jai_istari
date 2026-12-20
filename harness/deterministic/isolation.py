"""Isolation-tier registry for the deterministic sandbox (audit A5 / S4).

A higher-level isolation tier abstraction: the sandbox can delegate child
execution to a stronger isolation backend when one is available AND
operator-enabled, failing closed with explicit evidence when the requested
tier is unavailable. This module is detection only — no new hard dependency,
no auto-install, no daemon work — and stays importable on any platform.

Tiers, weakest to strongest:

- ``seatbelt`` (strength 0): the current macOS ``sandbox-exec`` path, the
  default. The ``Sandbox`` launch path implements it natively; the tier's
  adapter is ``None`` because the native path IS the adapter.
- ``container`` (strength 10): docker/podman present. Detection only: the
  probe finds the backend and records its version, but no launch adapter is
  wired (``adapter is None``), so requesting it fails closed until an
  operator wires a real backend.
- ``microvm`` (strength 20): firecracker/lima present. Same detection-only
  contract as ``container``.

Operator enablement is explicit configuration OUTSIDE the repository (same
discipline as the capability policy): a tier is used only when the caller
passes it AND its probe succeeds AND its launch adapter is wired; otherwise
the run fails closed with a recorded reason and never silently downgrades
to a weaker tier. The default behavior with no tier requested stays exactly
the current Seatbelt path.

Probes are pure detection: ``shutil.which`` plus a read-only version probe
(``<binary> --version`` with a timeout). They never raise on missing
binaries and never mutate state.

Launch-adapter contract: a stronger tier delegates the child launch through
``adapter(request: LaunchRequest) -> LaunchResult``. The ``LaunchRequest``
carries the SAME profile/limits contract the Seatbelt path enforces (argv,
scrubbed env, cwd, timeout, resource limits, the canonical profile text and
the per-launch profile path, and the parent-owned limit-outcomes file path):
a stronger tier must not weaken the Seatbelt guarantees (per-launch
O_EXCL/0444 profiles, SHA-256 integrity window, deny rules, resource
limits). An adapter that writes limit outcomes to ``outcomes_path`` (as the
native rlaunch launcher does) has them surfaced in the launch evidence; an
adapter that cannot enforce the contract must fail, and the caller fails
closed — never silently allows an unenforced launch.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Callable

SANDBOX_EXEC = "/usr/bin/sandbox-exec"

# Detection-only backends: binaries the probes look for, per tier.
CONTAINER_BINARIES = ("docker", "podman")
MICROVM_BINARIES = ("firecracker", "limactl")

# The version probe is read-only detection; it must not hang the parent.
VERSION_PROBE_TIMEOUT_SECONDS = 10


class IsolationError(RuntimeError):
    """Raised for registry errors and unavailable isolation tiers."""


@dataclass(frozen=True)
class ProbeResult:
    """The outcome of a tier's availability probe (pure detection)."""

    available: bool
    reason: str | None = None
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "available": self.available,
            "reason": self.reason,
            "details": dict(self.details),
        }


@dataclass(frozen=True)
class LaunchRequest:
    """The contract a tier adapter receives for a delegated child launch.

    Carries the same profile/limits contract the Seatbelt path enforces, so
    a stronger tier receives (or documents a superset of) the guarantees:
    the canonical profile text, the per-launch profile path, the resource
    limits, the scrubbed environment, the working directory, the timeout and
    the parent-owned limit-outcomes file path.
    """

    argv: list
    env: dict
    cwd: str
    timeout: float | None
    limits: dict
    profile_text: str
    profile_path: str
    outcomes_path: str | None

    def to_dict(self) -> dict:
        return {
            "argv": [str(part) for part in self.argv],
            "env": dict(self.env),
            "cwd": self.cwd,
            "timeout": self.timeout,
            "limits": dict(self.limits),
            "profile_text": self.profile_text,
            "profile_path": self.profile_path,
            "outcomes_path": self.outcomes_path,
        }


@dataclass(frozen=True)
class LaunchResult:
    """The outcome a tier adapter returns for a delegated child launch."""

    exit_code: int | None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    limit_outcomes: dict = field(default_factory=dict)
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "limit_outcomes": dict(self.limit_outcomes),
            "evidence": dict(self.evidence),
        }


@dataclass(frozen=True)
class IsolationTier:
    """One isolation tier: name, availability probe, launch-adapter contract.

    ``adapter`` is ``None`` when the tier is detection-only (no launch
    backend wired): requesting it fails closed. The ``seatbelt`` tier is
    ``None`` because the ``Sandbox`` native launch path implements it.
    """

    name: str
    strength: int
    description: str
    probe: Callable[[], ProbeResult]
    adapter: Callable[[LaunchRequest], LaunchResult] | None = None


def _version_probe(binary: str) -> dict:
    """Read-only ``<binary> --version`` detection for one backend."""
    try:
        completed = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=VERSION_PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "binary": binary,
            "version": None,
            "version_probe": f"failed: {type(exc).__name__}: {exc}",
        }
    if completed.returncode != 0:
        return {
            "binary": binary,
            "version": None,
            "version_probe": f"exit {completed.returncode}",
        }
    output = (completed.stdout or completed.stderr).strip()
    first_line = output.splitlines()[0] if output else ""
    return {"binary": binary, "version": first_line, "version_probe": "ok"}


def probe_seatbelt() -> ProbeResult:
    """Pure detection for the native Seatbelt tier (no side effects)."""
    if sys.platform != "darwin":
        return ProbeResult(
            available=False,
            reason=(
                "Seatbelt sandbox requires macOS (darwin); "
                f"unsupported platform: {sys.platform}"
            ),
        )
    if not os.path.exists(SANDBOX_EXEC):
        return ProbeResult(
            available=False,
            reason=f"sandbox-exec not found at {SANDBOX_EXEC}",
        )
    return ProbeResult(
        available=True, reason=None, details={"binary": SANDBOX_EXEC}
    )


def _probe_backends(binaries: tuple[str, ...]) -> ProbeResult:
    """Detection for a backend tier: shutil.which + read-only version probe.

    Every candidate binary is tried before the tier is declared unavailable
    (T11/R3-backend-probe-early-return): a backend found on PATH whose
    version probe fails does not hide the remaining candidates. A backend
    found on PATH but whose version probe fails (non-zero exit or an exec
    error) is still treated as UNAVAILABLE for that backend: a backend that
    cannot report its own version is not trusted for delegation.
    """
    found: list[dict] = []
    failed: list[dict] = []
    for binary in binaries:
        path = shutil.which(binary)
        if path is None:
            continue
        probe = _version_probe(path)
        if probe["version_probe"] != "ok":
            failed.append(probe)
            continue
        found.append(probe)
    if found:
        return ProbeResult(available=True, reason=None, details={"backends": found})
    if failed:
        return ProbeResult(
            available=False,
            reason=(
                "version probe failed for every backend found on PATH: "
                + "; ".join(
                    f"{item['binary']} ({item['version_probe']})"
                    for item in failed
                )
            ),
            details={"backends": found + failed},
        )
    return ProbeResult(
        available=False,
        reason=f"none of {', '.join(binaries)} found on PATH",
    )


def probe_container() -> ProbeResult:
    """Detection for the container tier (docker/podman). Detection only."""
    return _probe_backends(CONTAINER_BINARIES)


def probe_microvm() -> ProbeResult:
    """Detection for the microvm tier (firecracker/lima). Detection only."""
    return _probe_backends(MICROVM_BINARIES)


def _builtin_tiers() -> list[IsolationTier]:
    return [
        IsolationTier(
            name="seatbelt",
            strength=0,
            description=(
                "macOS Seatbelt (sandbox-exec): the native Sandbox launch "
                "path, the default tier"
            ),
            probe=probe_seatbelt,
            adapter=None,
        ),
        IsolationTier(
            name="container",
            strength=10,
            description=(
                "container isolation (docker/podman): detection only; the "
                "launch-adapter contract is exposed but no backend is wired"
            ),
            probe=probe_container,
            adapter=None,
        ),
        IsolationTier(
            name="microvm",
            strength=20,
            description=(
                "micro-VM isolation (firecracker/lima): detection only; the "
                "launch-adapter contract is exposed but no backend is wired"
            ),
            probe=probe_microvm,
            adapter=None,
        ),
    ]


_TIER_REGISTRY: dict[str, IsolationTier] = {}


def register_tier(tier: IsolationTier) -> None:
    """Register (or replace) a tier in the registry.

    Validation is fail-closed: a tier without a name, a non-callable probe
    or a non-callable adapter is rejected with IsolationError.
    """
    if not isinstance(tier, IsolationTier):
        raise IsolationError(f"not an IsolationTier: {tier!r}")
    if not isinstance(tier.name, str) or not tier.name:
        raise IsolationError(f"tier name must be a non-empty string: {tier!r}")
    if not callable(tier.probe):
        raise IsolationError(
            f"tier '{tier.name}' probe must be callable, got {tier.probe!r}"
        )
    if tier.adapter is not None and not callable(tier.adapter):
        raise IsolationError(
            f"tier '{tier.name}' adapter must be callable or None, "
            f"got {tier.adapter!r}"
        )
    _TIER_REGISTRY[tier.name] = tier


def unregister_tier(name: str) -> IsolationTier:
    """Remove a tier from the registry; raises for unknown names."""
    tier = _TIER_REGISTRY.pop(name, None)
    if tier is None:
        raise IsolationError(f"unknown isolation tier: {name}")
    return tier


def get_tier(name: str) -> IsolationTier | None:
    """The registered tier with this name, or None when unknown.

    An unhashable name is unknown, not an error (T11/R1-UNHASHABLE-TIER):
    the registry lookup is guarded so callers fail closed with their own
    error type instead of a TypeError leaking from the dict lookup.
    """
    try:
        return _TIER_REGISTRY.get(name)
    except TypeError:
        return None


def tier_names() -> list[str]:
    """Registered tier names, weakest to strongest (by strength)."""
    return sorted(_TIER_REGISTRY, key=lambda name: _TIER_REGISTRY[name].strength)


def probe_tier(name: str) -> ProbeResult:
    """Probe a registered tier; raises IsolationError for unknown tiers.

    The probe is pure detection and never raises on missing backends: an
    unavailable tier returns ``ProbeResult(available=False, reason=...)``.
    An unhashable name is unknown (T11/R1-UNHASHABLE-TIER): the registry
    lookup is guarded, so the caller gets the registry's own IsolationError
    instead of a TypeError from the dict lookup.
    """
    try:
        tier = _TIER_REGISTRY.get(name)
    except TypeError:
        tier = None
    if tier is None:
        raise IsolationError(f"unknown isolation tier: {name}")
    return tier.probe()


for _tier in _builtin_tiers():
    register_tier(_tier)