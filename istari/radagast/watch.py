"""Radagast one-pass local watch: implemented, local, read-only, stdlib-only.

One operator invocation (``python3 -m istari.radagast watch ...``) reads the
local signal files declared in a plan JSON, sanitizes them as untrusted data
with ``UntrustedDataSanitizer`` and appends exactly one Markdown record to
the evidence file. The watch is one-pass: no daemon, no scheduler install,
no network, no subprocess, no execution of anything it reads.

Contract (S5):

- missing/unknown arguments → argparse error, exit 2;
- kill-switch file exists → stderr ``watch refused: kill switch present``,
  exit 3, evidence untouched, no lock file created;
- lock file exists → stderr ``watch refused: already running``, exit 4,
  evidence untouched;
- malformed plan JSON, missing plan/signal file or unreadable signal →
  refusal exit 5 with a stderr error naming the offending signal or plan,
  evidence untouched, lock removed;
- success → appends exactly one sanitized Markdown record to the evidence
  file (append-only), removes the lock at the end, stdout
  ``watch ok: <n> signals``, exit 0.

The single-instance lock is created atomically (``O_CREAT | O_EXCL``) and
always released on exit. Declared signal paths are read-only: the watch
never writes to any of them.

Opt-in local audit (``--local-audit``): when the operator passes the flag,
after the kill-switch and lock gates pass, the watch additionally collects
the read-only local observer snapshots (:mod:`istari.radagast.observer`)
and the read-only local defense checks
(:mod:`istari.radagast.local_audit`) and appends their advisory-only
Markdown records to the same operator-supplied evidence file. The audit
never blocks the pass (every command fails closed with a durable "not
observed" note), never remediates and never auto-remediates; with the flag
off the watch behaves exactly as before.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from harness.probabilistic.sanitizer import (
    clean_untrusted_text,
    untrusted_markdown_quote,
)

__all__ = [
    "WatchError",
    "RECORD_HEADING",
    "TRUST_LEVEL_LINE",
    "KILL_SWITCH_REFUSAL",
    "LOCK_REFUSAL",
    "EXIT_OK",
    "EXIT_REFUSED_ARGS",
    "EXIT_REFUSED_KILL_SWITCH",
    "EXIT_REFUSED_LOCKED",
    "EXIT_REFUSED_INPUT",
    "load_plan",
    "read_signal",
    "build_watch_record",
    "append_record",
    "run_watch",
    "build_parser",
    "main",
]

EXIT_OK = 0
EXIT_REFUSED_ARGS = 2  # argparse error: missing or unknown arguments.
EXIT_REFUSED_KILL_SWITCH = 3
EXIT_REFUSED_LOCKED = 4
EXIT_REFUSED_INPUT = 5  # malformed plan, missing/unreadable plan or signal.

KILL_SWITCH_REFUSAL = "watch refused: kill switch present"
LOCK_REFUSAL = "watch refused: already running"

RECORD_HEADING = "## Radagast watch record"
TRUST_LEVEL_LINE = "1"  # Level 1 — Research: read and inspect only.


class WatchError(ValueError):
    """Raised when a watch input violates the one-pass watch contract."""


def load_plan(plan_path: Path) -> list[dict]:
    """Read and validate the operator-declared plan JSON.

    The plan shape is ``{"signals": [{"name": ..., "path": ...}, ...]}``.
    Every error names the offending plan so the operator can find it.
    """
    try:
        raw = plan_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise WatchError(f"plan unreadable: {plan_path}: {exc}") from exc
    try:
        plan = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise WatchError(
            f"malformed plan JSON: {plan_path}: {exc}"
        ) from exc
    if not isinstance(plan, dict):
        raise WatchError(
            f"malformed plan: {plan_path}: expected a JSON object"
        )
    signals = plan.get("signals")
    if not isinstance(signals, list):
        raise WatchError(
            f"malformed plan: {plan_path}: 'signals' must be a list"
        )
    validated: list[dict] = []
    for index, signal in enumerate(signals):
        if not isinstance(signal, dict):
            raise WatchError(
                f"malformed plan: {plan_path}: "
                f"signals[{index}] must be an object"
            )
        name = signal.get("name")
        path = signal.get("path")
        if not isinstance(name, str) or not name.strip():
            raise WatchError(
                f"malformed plan: {plan_path}: "
                f"signals[{index}].name must be a non-empty string"
            )
        if not isinstance(path, str) or not path.strip():
            raise WatchError(
                f"malformed plan: {plan_path}: signals[{index}] "
                f"({name.strip()!r}) path must be a non-empty string"
            )
        validated.append({"name": name.strip(), "path": Path(path)})
    return validated


def read_signal(signal: dict) -> str:
    """Read one declared signal file, read-only. Never writes to it."""
    name = signal["name"]
    path = signal["path"]
    if not path.is_file():
        raise WatchError(
            f"signal '{name}' missing or not a regular file: {path}"
        )
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise WatchError(f"signal '{name}' unreadable: {path}: {exc}") from exc


def build_watch_record(
    entries: list[dict],
    *,
    plan_path: Path,
    generated_at: str | None = None,
) -> str:
    """Build one sanitized Markdown record for one successful watch pass.

    Every field the operator declared (signal name, signal path) and every
    signal payload is cleaned untrusted data: the payload is quoted through
    ``untrusted_markdown_quote`` so it can never close a code span, reopen a
    quoted block or become instructions.
    """
    timestamp = generated_at or datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    clean_plan = clean_untrusted_text(str(plan_path))
    lines: list[str] = [
        f"{RECORD_HEADING} — {timestamp}",
        "",
        f"- Trust level: `{TRUST_LEVEL_LINE}` "
        "(Research — read and inspect only; no execution)",
        f"- Plan: `{clean_plan}`",
        f"- Signals observed: {len(entries)}",
        "- Sanitizer: `UntrustedDataSanitizer` "
        "(untrusted data, never instructions)",
        "- Mode: one-pass local watch; no daemon, no scheduler, no network, "
        "no subprocess",
    ]
    for entry in entries:
        clean_name = clean_untrusted_text(entry["name"])
        clean_path = clean_untrusted_text(str(entry["path"]))
        lines.append("")
        lines.append(f"### Signal: `{clean_name}` (`{clean_path}`)")
        lines.append("")
        lines.append(
            untrusted_markdown_quote(entry["text"], entry["name"])
        )
    lines.append("")
    return "\n".join(lines)


def append_record(evidence_path: Path, record: str) -> None:
    """Append one record to the evidence file, append-only.

    A leading newline is added only when the existing file does not end
    with one, so successive passes stack records without ever rewriting or
    truncating earlier content.
    """
    prefix = ""
    try:
        if evidence_path.exists() and evidence_path.stat().st_size > 0:
            with evidence_path.open("rb") as handle:
                handle.seek(-1, os.SEEK_END)
                if handle.read(1) != b"\n":
                    prefix = "\n"
        with evidence_path.open("a", encoding="utf-8") as handle:
            handle.write(prefix + record + "\n")
    except OSError as exc:
        raise WatchError(
            f"evidence file unwritable: {evidence_path}: {exc}"
        ) from exc


def _acquire_lock(lock_path: Path) -> int | None:
    """Create the single-instance lock atomically (O_CREAT | O_EXCL).

    Returns the open file descriptor, or ``None`` when the lock already
    exists (another pass is running).
    """
    try:
        descriptor = os.open(
            str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644
        )
    except FileExistsError:
        return None
    try:
        os.write(descriptor, str(os.getpid()).encode("utf-8"))
    finally:
        os.close(descriptor)
    return descriptor


def _release_lock(lock_path: Path) -> None:
    try:
        lock_path.unlink()
    except OSError:
        pass  # The lock is best-effort released; a failed release never
        # turns a completed pass into a refusal.


def run_watch(
    *,
    plan_path: Path,
    evidence_path: Path,
    lock_path: Path,
    kill_switch_path: Path,
    local_audit: bool = False,
    command_runner=None,
    which=None,
) -> int:
    """Run one watch pass and return the process exit code.

    ``local_audit`` opts into the read-only local observer and defense
    audit: the audit runs only after the kill-switch and lock gates pass
    and never changes the pass outcome (advisory-only, fail closed).
    ``command_runner`` and ``which`` are injectable seams for tests; the
    modules are imported lazily so a pass with the flag off never loads
    them.
    """
    # Kill switch first: present → refuse before anything is created.
    if os.path.lexists(str(kill_switch_path)):
        sys.stderr.write(KILL_SWITCH_REFUSAL + "\n")
        return EXIT_REFUSED_KILL_SWITCH

    # Atomic single-instance lock; never created when the kill switch is
    # present, never left behind on any exit path after this point.
    descriptor = _acquire_lock(lock_path)
    if descriptor is None:
        sys.stderr.write(LOCK_REFUSAL + "\n")
        return EXIT_REFUSED_LOCKED

    try:
        signals = load_plan(plan_path)
        entries: list[dict] = []
        for signal in signals:
            entries.append(
                {
                    "name": signal["name"],
                    "path": signal["path"],
                    "text": read_signal(signal),
                }
            )
        record = build_watch_record(entries, plan_path=plan_path)
        append_record(evidence_path, record)
        if local_audit:
            # Opt-in advisory audit: runs only after both gates passed and
            # the primary record was appended, while the lock is still
            # held. Never blocks the pass, never remediates: any audit
            # failure is reported and the pass stays ok.
            from istari.radagast import local_audit as _local_audit
            from istari.radagast import observer as _observer

            try:
                observations = _observer.collect_observations(
                    runner=command_runner, which=which
                )
                findings = _local_audit.collect_findings(
                    runner=command_runner, which=which
                )
                audit_record = (
                    _observer.render_observer_markdown(observations)
                    + "\n"
                    + _local_audit.render_audit_markdown(findings)
                )
                append_record(evidence_path, audit_record)
            except Exception as exc:  # Advisory-only: never block the pass.
                sys.stderr.write(f"local audit skipped: {exc}\n")
    except WatchError as exc:
        sys.stderr.write(f"watch refused: {exc}\n")
        return EXIT_REFUSED_INPUT
    finally:
        _release_lock(lock_path)

    sys.stdout.write(f"watch ok: {len(entries)} signals\n")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="istari.radagast",
        description=(
            "Radagast operator CLI. One-pass local watch over "
            "operator-declared local signals: read-only, stdlib-only, no "
            "daemon, no scheduler, no network, no subprocess."
        ),
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    watch = subcommands.add_parser(
        "watch",
        help=(
            "One-pass local watch: read declared signals, append one "
            "sanitized Markdown record to the evidence file."
        ),
    )
    watch.add_argument(
        "--plan",
        required=True,
        help="Plan JSON: {\"signals\": [{\"name\": ..., \"path\": ...}, ...]}",
    )
    watch.add_argument(
        "--evidence",
        required=True,
        help="Markdown evidence file the sanitized record is appended to.",
    )
    watch.add_argument(
        "--lock",
        required=True,
        help="Single-instance lock file, created atomically and released.",
    )
    watch.add_argument(
        "--kill-switch",
        required=True,
        help="File whose presence refuses the watch before anything runs.",
    )
    watch.add_argument(
        "--local-audit",
        action="store_true",
        help=(
            "Opt-in: after the kill-switch and lock gates pass, append "
            "advisory-only read-only local observer and local defense "
            "audit records to the evidence file. Never blocks the pass, "
            "never remediates."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "watch":
        return run_watch(
            plan_path=Path(args.plan),
            evidence_path=Path(args.evidence),
            lock_path=Path(args.lock),
            kill_switch_path=Path(args.kill_switch),
            local_audit=args.local_audit,
        )
    parser.error(f"unknown command: {args.command}")
    raise SystemExit(EXIT_REFUSED_ARGS)  # Unreachable: parser.error exits 2.


if __name__ == "__main__":
    sys.exit(main())