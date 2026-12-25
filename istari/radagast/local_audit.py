"""Radagast local defense audit: implemented, read-only, fail-closed, advisory-only.

Read-only local defense checks on macOS — application firewall, FileVault,
System Integrity Protection and Time Machine — through the same injectable
command-runner seam as :mod:`istari.radagast.observer`:

- only read-only, non-root status commands are ever built
  (``socketfilterfw --getglobalstate``, ``fdesetup status``,
  ``csrutil status``, ``tmutil status``);
- every command is availability-checked with ``shutil.which`` and runs
  through ``subprocess.run(..., shell=False, timeout=..., capture_output=True,
  text=True, check=False)``;
- a check that is absent, fails, times out or whose output cannot be parsed
  fails closed: ``status='not-observed'`` with a durable "not observed"
  note — never a fabricated clean/protected state;
- results are advisory-only structured :class:`DefenseFinding` records
  rendered to reproducible Markdown carrying the same advisory keys as
  :func:`istari.radagast.monitor_plan.build_monitoring_plan`;
- NO remediation, NO root, NO installs: this module never changes any
  setting, never enables or disables any defense, and writes nothing
  itself — the rendered Markdown goes only to the caller, which appends it
  to the operator-supplied evidence path.

Every finding escalates to a human; nothing here triggers automatic
remediation.
"""

from __future__ import annotations

import json
import re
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
    "AUDIT_RECORD_HEADING",
    "COMMAND_TIMEOUT_SECONDS",
    "DefenseFinding",
    "CHECKS",
    "default_command_runner",
    "collect_findings",
    "render_audit_markdown",
]

STATUS_OBSERVED = "observed"
STATUS_NOT_OBSERVED = "not-observed"

# Durable prefix of every fail-closed note: a not-observed check is never
# presented as a clean or protected state.
NOT_OBSERVED_NOTE = "not observed"

AUDIT_RECORD_HEADING = "## Radagast local defense audit record"

# Hard per-command timeout: a slow or hung command fails closed.
COMMAND_TIMEOUT_SECONDS = 10.0

# Advisory contract, matching build_monitoring_plan keys exactly.
ADVISORY_ONLY = True
ESCALATION = "human"
AUTO_REMEDIATION = False
NETWORK = False

CommandRunner = Callable[[list, float], Any]
WhichFn = Callable[[str], "str | None"]


@dataclass(frozen=True)
class DefenseFinding:
    """One structured, fail-closed local defense check result.

    ``status`` is ``"observed"`` only when the command was available,
    exited 0 and its output parsed; ``state`` is the parsed state string
    (for example ``"enabled"``) or ``None`` when not observed.
    """

    check: str
    command: str
    status: str
    available: bool
    state: str | None
    summary: dict = field(default_factory=dict)
    note: str = ""


def default_command_runner(argv: list, timeout: float) -> Any:
    """Run one read-only status command: no shell, no root, bounded timeout."""
    return subprocess.run(
        argv,
        shell=False,
        timeout=timeout,
        capture_output=True,
        text=True,
        check=False,
    )


def _parse_firewall(stdout: str) -> dict:
    match = re.search(r"Firewall is (\w+)", stdout)
    if not match:
        raise ValueError("unexpected firewall output")
    return {"state": match.group(1).lower()}


def _parse_filevault(stdout: str) -> dict:
    match = re.search(r"FileVault is (\w+)", stdout)
    if not match:
        raise ValueError("unexpected FileVault output")
    return {"state": match.group(1).lower()}


def _parse_sip(stdout: str) -> dict:
    match = re.search(r"status: (\w+)", stdout)
    if not match:
        raise ValueError("unexpected SIP output")
    return {"state": match.group(1).lower()}


def _parse_time_machine(stdout: str) -> dict:
    payload = json.loads(stdout)
    if not isinstance(payload, dict):
        raise ValueError("tmutil status output is not a JSON object")
    running = payload.get("Running")
    if not isinstance(running, bool):
        raise ValueError("tmutil status has no boolean 'Running' field")
    return {"state": "running" if running else "stopped", "running": running}


@dataclass(frozen=True)
class DefenseCheck:
    """One read-only local defense status check. ``read_only`` is invariant."""

    check: str
    argv: tuple
    parser: Callable[[str], dict]
    read_only: bool = True

    def __post_init__(self) -> None:
        if not self.read_only:
            raise ValueError("local defense checks are read-only by design")


# Read-only, non-root status commands only. No remediation, no privilege
# escalation, no installation verbs: every argv element is a status query.
CHECKS: tuple[DefenseCheck, ...] = (
    DefenseCheck(
        "firewall",
        ("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"),
        _parse_firewall,
    ),
    DefenseCheck("filevault", ("fdesetup",), _parse_filevault),
    DefenseCheck("sip", ("csrutil",), _parse_sip),
    DefenseCheck("time-machine", ("tmutil", "status"), _parse_time_machine),
)


def _not_observed(
    check: DefenseCheck, available: bool, reason: str
) -> DefenseFinding:
    return DefenseFinding(
        check=check.check,
        command=" ".join(check.argv),
        status=STATUS_NOT_OBSERVED,
        available=available,
        state=None,
        note=f"{NOT_OBSERVED_NOTE}: {reason}",
    )


def _run_check(
    check: DefenseCheck, runner: CommandRunner, which: WhichFn
) -> DefenseFinding:
    if which(check.argv[0]) is None:
        return _not_observed(
            check, False, f"command not available: {check.argv[0]}"
        )
    try:
        result = runner(list(check.argv), COMMAND_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return _not_observed(
            check, True,
            f"command timed out after {COMMAND_TIMEOUT_SECONDS}s",
        )
    except OSError as exc:
        return _not_observed(check, True, f"command failed to run: {exc}")
    if result.returncode != 0:
        return _not_observed(
            check, True, f"command exited {result.returncode}"
        )
    try:
        summary = check.parser(result.stdout or "")
    except ValueError as exc:
        return _not_observed(
            check, True, f"output could not be parsed: {exc}"
        )
    return DefenseFinding(
        check=check.check,
        command=" ".join(check.argv),
        status=STATUS_OBSERVED,
        available=True,
        state=summary.get("state"),
        summary=summary,
        note="observed",
    )


def collect_findings(
    *, runner: CommandRunner | None = None, which: WhichFn | None = None
) -> list[DefenseFinding]:
    """Run every local defense check, fail closed per check.

    A check that is absent, fails, times out or cannot be parsed yields a
    ``not-observed`` finding with a durable note; the remaining checks
    still run. Nothing is changed, nothing is remediated.
    """
    if runner is None:
        runner = default_command_runner
    if which is None:
        which = shutil.which
    return [_run_check(check, runner, which) for check in CHECKS]


def render_audit_markdown(
    findings: list[DefenseFinding], *, generated_at: str | None = None
) -> str:
    """Render reproducible advisory-only Markdown for the findings.

    The record carries the ``build_monitoring_plan`` advisory keys
    (``advisory_only``, ``escalation``, ``auto_remediation``, ``network``)
    and states explicitly that no remediation was performed.
    """
    timestamp = generated_at or datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    lines: list[str] = [
        f"{AUDIT_RECORD_HEADING} — {timestamp}",
        "",
        "- Trust level: `1` "
        "(Research — read and inspect only; no execution)",
        f"- advisory_only: {str(ADVISORY_ONLY).lower()}",
        f"- escalation: {ESCALATION}",
        f"- auto_remediation: {str(AUTO_REMEDIATION).lower()}",
        f"- network: {str(NETWORK).lower()}",
        "- Mode: read-only local defense checks; no remediation, no root, "
        "no installs; fail closed",
    ]
    for finding in findings:
        lines.append("")
        lines.append(
            f"### Check: `{clean_untrusted_text(finding.check)}` "
            f"(`{clean_untrusted_text(finding.command)}`)"
        )
        lines.append("")
        lines.append(f"- status: {finding.status}")
        lines.append(f"- available: {str(finding.available).lower()}")
        state = finding.state if finding.state is not None else "unknown"
        lines.append(f"- state: {clean_untrusted_text(str(state))}")
        lines.append(f"- note: {clean_untrusted_text(finding.note)}")
    lines.append("")
    return "\n".join(lines)