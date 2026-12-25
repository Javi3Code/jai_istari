"""Radagast local observer: implemented, read-only, fail-closed, advisory-only.

A deterministic, pure read-only snapshot of local, non-root macOS signals
(:mod:`istari.radagast.local_audit` covers the local defense checks). The
observer runs only read-only, non-root commands through an injectable
command-runner seam and never fabricates a clean or empty state:

- every command is checked for availability with ``shutil.which`` first;
- every command runs through
  ``subprocess.run(..., shell=False, timeout=..., capture_output=True,
  text=True, check=False)`` — never a shell, never root, never an install;
- a command that is absent, fails, times out or whose output cannot be
  parsed is recorded as ``status='not-observed'`` with a durable
  "not observed" note — never as a clean/empty observation;
- the structured :class:`Observation` results render to reproducible
  Markdown evidence carrying the same advisory keys as
  :func:`istari.radagast.monitor_plan.build_monitoring_plan`
  (``advisory_only: true``, ``escalation: human``,
  ``auto_remediation: false``, ``network: false``);
- raw command output is never embedded in the evidence (only bounded
  parsed summaries), so no secrets can leak into the record;
- the observer writes nothing itself: the rendered Markdown is returned to
  the caller, which appends it only to the operator-supplied evidence path.

The observer never remediates: every finding is advisory and escalates to
a human.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from harness.probabilistic.sanitizer import clean_untrusted_text

__all__ = [
    "STATUS_OBSERVED",
    "STATUS_NOT_OBSERVED",
    "NOT_OBSERVED_NOTE",
    "OBSERVER_RECORD_HEADING",
    "LOG_WINDOW",
    "COMMAND_TIMEOUT_SECONDS",
    "Observation",
    "default_command_runner",
    "collect_observations",
    "render_observer_markdown",
]

STATUS_OBSERVED = "observed"
STATUS_NOT_OBSERVED = "not-observed"

# Durable prefix of every fail-closed note: a not-observed signal is never
# presented as a clean or empty state.
NOT_OBSERVED_NOTE = "not observed"

OBSERVER_RECORD_HEADING = "## Radagast local observer record"

# Small, bounded log window: the observer never scans unbounded history.
LOG_WINDOW = "5m"

# Hard per-command timeout: a slow or hung command fails closed.
COMMAND_TIMEOUT_SECONDS = 10.0

# Advisory contract, matching build_monitoring_plan keys exactly.
ADVISORY_ONLY = True
ESCALATION = "human"
AUTO_REMEDIATION = False
NETWORK = False

# Injectable command-runner seam: ``runner(argv, timeout)`` returns an
# object with ``returncode``/``stdout``/``stderr`` (as produced by
# ``subprocess.run``) or raises. Tests inject a fake; production uses
# :func:`default_command_runner`.
CommandRunner = Callable[[list, float], Any]
WhichFn = Callable[[str], "str | None"]


@dataclass(frozen=True)
class Observation:
    """One structured, fail-closed local observation.

    ``status`` is ``"observed"`` only when the command was available,
    exited 0 and its output parsed; otherwise it is ``"not-observed"``
    and ``note`` carries the durable reason. ``summary`` holds bounded
    parsed values only — never raw output, never secrets.
    """

    source: str
    command: str
    status: str
    available: bool
    summary: dict = field(default_factory=dict)
    note: str = ""


def default_command_runner(argv: list, timeout: float) -> Any:
    """Run one read-only command: no shell, no root, bounded timeout."""
    return subprocess.run(
        argv,
        shell=False,
        timeout=timeout,
        capture_output=True,
        text=True,
        check=False,
    )


def _parse_nettop(stdout: str) -> dict:
    lines = [line for line in stdout.splitlines() if line.strip()]
    return {"line_count": len(lines)}


def _parse_log_show(stdout: str) -> dict:
    entries = json.loads(stdout)
    if not isinstance(entries, list):
        raise ValueError("log show output is not a JSON list")
    return {"entry_count": len(entries), "window": LOG_WINDOW}


@dataclass(frozen=True)
class _CommandSpec:
    source: str
    argv: tuple
    parser: Callable[[str], dict]


# Read-only, non-root snapshot commands only. No remediation, no privilege
# escalation, no installation verbs.
COMMAND_SPECS: tuple[_CommandSpec, ...] = (
    _CommandSpec("nettop", ("nettop", "-l", "1"), _parse_nettop),
    _CommandSpec(
        "log-show",
        ("log", "show", "--last", LOG_WINDOW, "--style", "json"),
        _parse_log_show,
    ),
)


def _not_observed(
    spec: _CommandSpec, available: bool, reason: str
) -> Observation:
    return Observation(
        source=spec.source,
        command=" ".join(spec.argv),
        status=STATUS_NOT_OBSERVED,
        available=available,
        note=f"{NOT_OBSERVED_NOTE}: {reason}",
    )


def _run_observation(
    spec: _CommandSpec, runner: CommandRunner, which: WhichFn
) -> Observation:
    if which(spec.argv[0]) is None:
        return _not_observed(
            spec, False, f"command not available: {spec.argv[0]}"
        )
    try:
        result = runner(list(spec.argv), COMMAND_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return _not_observed(
            spec, True,
            f"command timed out after {COMMAND_TIMEOUT_SECONDS}s",
        )
    except OSError as exc:
        return _not_observed(spec, True, f"command failed to run: {exc}")
    if result.returncode != 0:
        return _not_observed(
            spec, True, f"command exited {result.returncode}"
        )
    try:
        summary = spec.parser(result.stdout or "")
    except ValueError as exc:
        return _not_observed(spec, True, f"output could not be parsed: {exc}")
    return Observation(
        source=spec.source,
        command=" ".join(spec.argv),
        status=STATUS_OBSERVED,
        available=True,
        summary=summary,
        note="observed",
    )


def collect_observations(
    *, runner: CommandRunner | None = None, which: WhichFn | None = None
) -> list[Observation]:
    """Collect every local observer snapshot, fail closed per command.

    A command that is absent, fails, times out or cannot be parsed yields
    a ``not-observed`` observation with a durable note; the remaining
    commands still run. Nothing is written and nothing is remediated.
    """
    if runner is None:
        runner = default_command_runner
    if which is None:
        which = shutil.which
    return [_run_observation(spec, runner, which) for spec in COMMAND_SPECS]


def render_observer_markdown(
    observations: list[Observation], *, generated_at: str | None = None
) -> str:
    """Render reproducible advisory-only Markdown for the observations.

    The record carries the ``build_monitoring_plan`` advisory keys
    (``advisory_only``, ``escalation``, ``auto_remediation``, ``network``)
    and only bounded parsed summaries — never raw command output.
    """
    timestamp = generated_at or datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    lines: list[str] = [
        f"{OBSERVER_RECORD_HEADING} — {timestamp}",
        "",
        "- Trust level: `1` "
        "(Research — read and inspect only; no execution)",
        f"- advisory_only: {str(ADVISORY_ONLY).lower()}",
        f"- escalation: {ESCALATION}",
        f"- auto_remediation: {str(AUTO_REMEDIATION).lower()}",
        f"- network: {str(NETWORK).lower()}",
        "- Mode: one-pass local observer; read-only non-root commands "
        "only; fail closed; no remediation",
    ]
    for obs in observations:
        lines.append("")
        lines.append(
            f"### Observation: `{clean_untrusted_text(obs.source)}` "
            f"(`{clean_untrusted_text(obs.command)}`)"
        )
        lines.append("")
        lines.append(f"- status: {obs.status}")
        lines.append(f"- available: {str(obs.available).lower()}")
        if obs.summary:
            summary_text = json.dumps(obs.summary, sort_keys=True)
            lines.append(
                f"- summary: `{clean_untrusted_text(summary_text)}`"
            )
        lines.append(f"- note: {clean_untrusted_text(obs.note)}")
    lines.append("")
    return "\n".join(lines)