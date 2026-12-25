"""Radagast monitoring plan: designed, inert, advisory-only.

This module is a DESIGN record for the planned Radagast monitoring loop
(Loop 1 of the self-improvement spec). It describes what a monitoring plan
would look like — schedule shape, local signal sources, escalation path —
and validates its own inputs, but it implements nothing executable:

- no scheduler, daemon, cron job or launchd entry is created or started;
- no subprocess is spawned and no process is watched;
- no network access of any kind;
- no file is read at import time;
- eBPF-based runtime detection is not available on macOS, so the first
  pilot uses local, non-eBPF signals only (see :func:`describe`).

The plan is advisory-only: every finding escalates to a human
(``escalation='human'``) and never triggers automatic remediation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "MonitorPlanError",
    "MonitorSchedule",
    "LocalSignal",
    "build_monitoring_plan",
    "describe",
]

MIN_INTERVAL_SECONDS = 60

ALLOWED_SOURCES = ("harness-evidence", "istari-state", "local-observer")

# Relative path, no traversal, no absolute path, no control characters.
_SAFE_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./\-*?]*$")


class MonitorPlanError(ValueError):
    """Raised when a monitoring plan input violates the design contract."""


@dataclass(frozen=True)
class MonitorSchedule:
    """Shape of a planned monitoring schedule. Inert: nothing is scheduled."""

    interval_seconds: int
    window_seconds: int
    enabled: bool = False
    kill_switch: bool = True

    def validate(self) -> "MonitorSchedule":
        if not isinstance(self.interval_seconds, int) or isinstance(
            self.interval_seconds, bool
        ):
            raise MonitorPlanError("interval_seconds must be an int")
        if self.interval_seconds < MIN_INTERVAL_SECONDS:
            raise MonitorPlanError(
                f"interval_seconds must be >= {MIN_INTERVAL_SECONDS}"
            )
        if not isinstance(self.window_seconds, int) or isinstance(
            self.window_seconds, bool
        ):
            raise MonitorPlanError("window_seconds must be an int")
        if not (0 < self.window_seconds <= self.interval_seconds):
            raise MonitorPlanError(
                "window_seconds must satisfy 0 < window <= interval"
            )
        if not isinstance(self.enabled, bool):
            raise MonitorPlanError("enabled must be a bool")
        if not isinstance(self.kill_switch, bool):
            raise MonitorPlanError("kill_switch must be a bool")
        return self


@dataclass(frozen=True)
class LocalSignal:
    """A local, read-only signal source for the first monitoring pilot."""

    source: str
    path_pattern: str
    read_only: bool = True
    tags: tuple = field(default_factory=tuple)

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> "LocalSignal":
        if self.source not in ALLOWED_SOURCES:
            raise MonitorPlanError(
                f"source must be one of {ALLOWED_SOURCES}, got {self.source!r}"
            )
        if not self.path_pattern or not _SAFE_PATTERN.match(self.path_pattern):
            raise MonitorPlanError(
                "path_pattern must be a relative path without '..', "
                "absolute paths or control characters"
            )
        if ".." in self.path_pattern.split("/"):
            raise MonitorPlanError(
                "path_pattern must not contain '..' segments"
            )
        if not self.read_only:
            raise MonitorPlanError("signals are read-only by design")
        return self


def build_monitoring_plan(
    schedule: MonitorSchedule, signals: list[LocalSignal]
) -> dict[str, Any]:
    """Return the deterministic, inert monitoring plan dict.

    The returned plan is a design record only: ``scheduled`` is always
    ``False`` because no scheduler exists, and every finding is advisory
    and escalates to a human.
    """
    schedule.validate()
    validated = [signal.validate() for signal in signals]
    return {
        "status": "designed",
        "scheduled": False,
        "network": False,
        "advisory_only": True,
        "escalation": "human",
        "auto_remediation": False,
        "schedule": {
            "interval_seconds": schedule.interval_seconds,
            "window_seconds": schedule.window_seconds,
            "enabled": schedule.enabled,
            "kill_switch": schedule.kill_switch,
        },
        "signals": [
            {
                "source": signal.source,
                "path_pattern": signal.path_pattern,
                "read_only": signal.read_only,
            }
            for signal in validated
        ],
    }


def describe() -> str:
    """Truthfully describe what this module is and is not."""
    return (
        "Radagast monitoring plan: designed but inert. No scheduler is "
        "implemented — nothing is scheduled, started or watched, and no "
        "cron/launchd entry is created. eBPF-based runtime detection is "
        "not available on macOS, so the first pilot uses local, non-eBPF "
        "signals only (harness evidence, Istari state files and the "
        "read-only local observer). "
        "The plan is advisory-only: findings escalate to a human and never "
        "trigger automatic remediation."
    )