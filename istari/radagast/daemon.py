"""Radagast resident daemon: implemented, local, stdlib-only.

Resident monitoring loop (B6 / S1-S3) built on the existing one-pass
watch (:mod:`istari.radagast.watch`) and the interval scheduler's state
machinery (:mod:`istari.radagast.scheduler`). The daemon repeatedly runs
the one-pass watch at a fixed interval:

- **Gate check before every pass**: the same gates the one-pass watch
  enforces — the kill-switch file and the single-instance lock — are
  checked before each pass (:func:`check_gates`). When either is set the
  daemon skips the pass (the watch never runs) and records why in the
  state file (``last_skip``) plus one stderr line; no pass runs while
  the kill-switch is active;
- **Reuse, never reimplement**: the default pass delegates to
  :func:`istari.radagast.watch.run_watch` via
  :func:`make_watch_pass_runner`; the daemon adds only the gate check,
  the interval wait and the state record;
- **Minimum interval floor**: intervals below ``MIN_INTERVAL_SECONDS``
  (60 s, reused from :mod:`istari.radagast.monitor_plan`) are refused
  with :class:`IntervalBelowFloorError` — no hot loops;
- **State file**: the scheduler's atomic state record (temp file +
  ``os.replace``) extended with the daemon's ``skips`` counter and
  ``last_skip`` reason;
- **Clean shutdown**: SIGINT/SIGTERM set a stop event; the loop finishes
  the current attempt, records the state and exits with the most recent
  executed pass's exit code (0 when that pass succeeded or no pass ran);
- **Explicit, never silent**: the daemon runs only when the operator
  starts it (``python3 -m istari.radagast daemon``). It does not
  auto-start, does not install a system service and does not spawn
  background processes beyond its own loop.

CLI (dispatched additively by ``istari.radagast.__main__``; the ``watch``
and ``run-scheduled`` subcommands are unchanged):

- ``python3 -m istari.radagast daemon --plan PLAN --evidence EVIDENCE
  --lock LOCK --kill-switch KS --interval N [--state FILE]
  [--max-passes N]`` — run the resident loop. ``--max-passes`` bounds
  the total number of pass attempts (runs and skips) for a bounded run.

The clock and the per-pass runner are injectable, so tests never sleep
for real. No thread or process is started at import time.
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from istari.radagast.scheduler import (
    EXIT_REFUSED_INTERVAL,
    EXIT_REFUSED_STATE,
    MIN_INTERVAL_SECONDS,
    Clock,
    IntervalBelowFloorError,
    SchedulerError,
    StateError,
    SystemClock,
    load_state,
    write_state_atomic,
)
from istari.radagast.watch import EXIT_OK, run_watch

__all__ = [
    "MIN_INTERVAL_SECONDS",
    "DEFAULT_STATE_FILENAME",
    "EXIT_REFUSED_INTERVAL",
    "EXIT_REFUSED_STATE",
    "SKIP_REASON_KILL_SWITCH",
    "SKIP_REASON_LOCK",
    "Clock",
    "IntervalBelowFloorError",
    "SchedulerError",
    "StateError",
    "SystemClock",
    "check_gates",
    "make_watch_pass_runner",
    "run_daemon",
    "build_parser",
    "main",
]

DEFAULT_STATE_FILENAME = "radagast-daemon-state.json"

# Skip reasons mirror the one-pass watch's refusal wording
# (istari.radagast.watch.KILL_SWITCH_REFUSAL / LOCK_REFUSAL).
SKIP_REASON_KILL_SWITCH = "kill switch present"
SKIP_REASON_LOCK = "already running"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def check_gates(*, kill_switch_path: Path, lock_path: Path) -> str | None:
    """Return the skip reason when a gate blocks the next pass, else None.

    The gates are the same ones the one-pass watch enforces: the
    kill-switch file (present → no pass may run) and the single-instance
    lock (present → a watch pass is already running). Both checks use
    ``os.path.lexists`` so a dangling symlink also counts, matching the
    watch's conservative kill-switch check.
    """
    if os.path.lexists(str(kill_switch_path)):
        return SKIP_REASON_KILL_SWITCH
    if os.path.lexists(str(lock_path)):
        return SKIP_REASON_LOCK
    return None


def make_watch_pass_runner(
    *,
    plan_path: Path,
    evidence_path: Path,
    lock_path: Path,
    kill_switch_path: Path,
) -> Callable[[int], int]:
    """Return a runner that performs one real one-pass watch pass.

    The runner delegates to :func:`istari.radagast.watch.run_watch` —
    the daemon reuses the existing watch, it never reimplements it. The
    pass index is accepted for interface symmetry; the watch itself is
    stateless per pass.
    """

    def runner(pass_index: int) -> int:
        return run_watch(
            plan_path=plan_path,
            evidence_path=evidence_path,
            lock_path=lock_path,
            kill_switch_path=kill_switch_path,
        )

    return runner


def _validate_interval(interval_seconds: int) -> None:
    if not isinstance(interval_seconds, int) or isinstance(
        interval_seconds, bool
    ):
        raise SchedulerError("interval_seconds must be an int")
    if interval_seconds < MIN_INTERVAL_SECONDS:
        raise IntervalBelowFloorError(
            f"interval must be >= {MIN_INTERVAL_SECONDS} seconds "
            f"(minimum interval floor), got {interval_seconds}"
        )


def _stopped(stop_event: threading.Event | None) -> bool:
    return stop_event is not None and stop_event.is_set()


def _wait_until(
    clock: Clock, next_due: float, stop_event: threading.Event | None
) -> None:
    """Wait until ``next_due``, returning early when the stop event sets."""
    while True:
        remaining = next_due - clock.now()
        if remaining <= 0 or _stopped(stop_event):
            return
        clock.sleep(remaining)


def _record_skip(state: dict, reason: str) -> None:
    """Count one skipped attempt and record the gate reason in the state."""
    try:
        skips = int(state.get("skips") or 0)
    except (TypeError, ValueError):
        skips = 0
    state["skips"] = skips + 1
    state["last_skip"] = {"reason": reason, "at": _utc_now_iso()}


def run_daemon(
    *,
    plan_path: Path,
    evidence_path: Path,
    lock_path: Path,
    kill_switch_path: Path,
    interval_seconds: int,
    state_path: Path,
    clock: Clock | None = None,
    runner: Callable[[int], int] | None = None,
    max_passes: int | None = None,
    stop_event: threading.Event | None = None,
) -> int:
    """Run the resident watch loop; return the process exit code.

    Before every pass the kill-switch and lock gates are checked
    (:func:`check_gates`): when either is set the pass is skipped (the
    watch never runs) and the reason is recorded in the state file and
    on stderr. Otherwise the pass runs through ``runner`` (default: the
    real one-pass watch). ``max_passes`` bounds the total number of pass
    attempts (runs and skips); a bounded run returns the most recent
    executed pass's exit code, so a failing final pass surfaces its
    failure code. In continuous mode a failed pass is recorded and the
    loop continues; a graceful stop returns the most recent executed
    pass's exit code (0 when that pass succeeded or no pass ran).
    """
    _validate_interval(interval_seconds)
    if clock is None:
        clock = SystemClock(stop_event=stop_event)
    if runner is None:
        runner = make_watch_pass_runner(
            plan_path=plan_path,
            evidence_path=evidence_path,
            lock_path=lock_path,
            kill_switch_path=kill_switch_path,
        )
    state = load_state(state_path, interval_seconds)
    state["interval_seconds"] = interval_seconds
    # A persisted next_due is stale across processes (monotonic clocks);
    # it is recomputed after every attempt.
    state["next_due"] = None
    state.setdefault("skips", 0)
    state.setdefault("last_skip", None)
    try:
        passes = int(state.get("runs") or 0)
    except (TypeError, ValueError):
        passes = 0
    attempts = 0
    last_code = EXIT_OK
    while True:
        if _stopped(stop_event):
            break
        attempts += 1
        bounded = max_passes is not None and attempts >= max_passes
        reason = check_gates(
            kill_switch_path=kill_switch_path, lock_path=lock_path
        )
        if reason is not None:
            # Gate set: skip the pass (the watch never runs) and record
            # why before waiting for the next attempt.
            _record_skip(state, reason)
            sys.stderr.write(f"daemon skip: {reason}\n")
        else:
            code = runner(passes)
            last_code = code
            passes += 1
            state["runs"] = passes
            state["last_run"] = _utc_now_iso()
            state["last_exit_code"] = code
            state["last_status"] = "ok" if code == EXIT_OK else f"exit {code}"
        if bounded:
            state["next_due"] = None
            write_state_atomic(state_path, state)
            return last_code
        next_due = clock.now() + interval_seconds
        state["next_due"] = next_due
        write_state_atomic(state_path, state)
        _wait_until(clock, next_due, stop_event)
        if _stopped(stop_event):
            state["next_due"] = None
            write_state_atomic(state_path, state)
            break
    return last_code


def _install_signal_handlers(stop_event: threading.Event) -> None:
    """SIGINT/SIGTERM set the stop event; the loop stops gracefully."""

    def _handler(signum, frame) -> None:
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, _handler)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="istari.radagast",
        description=(
            "Radagast resident daemon: repeatedly runs the one-pass "
            "local watch at a fixed interval, checking the kill-switch "
            "and lock gates before every pass. Local, stdlib-only, no "
            "network. Explicit only: never auto-starts, never installs "
            "a system service."
        ),
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    daemon = subcommands.add_parser(
        "daemon",
        help=(
            "Run the resident watch loop: check the kill-switch and "
            "lock gates, then run the one-pass watch at a fixed "
            "interval until stopped (SIGINT/SIGTERM)."
        ),
    )
    daemon.add_argument(
        "--plan",
        required=True,
        help="Plan JSON: {\"signals\": [{\"name\": ..., \"path\": ...}]}",
    )
    daemon.add_argument(
        "--evidence",
        required=True,
        help="Markdown evidence file the sanitized records are appended to.",
    )
    daemon.add_argument(
        "--lock",
        required=True,
        help="Single-instance lock file; its presence skips a pass.",
    )
    daemon.add_argument(
        "--kill-switch",
        required=True,
        help="File whose presence skips every pass until removed.",
    )
    daemon.add_argument(
        "--interval",
        required=True,
        type=int,
        help=(
            f"Interval in seconds; must be >= {MIN_INTERVAL_SECONDS} "
            "(minimum interval floor)."
        ),
    )
    daemon.add_argument(
        "--state",
        default=None,
        help=(
            "State file (default: radagast-daemon-state.json in the "
            "working directory); records runs, skips and the last skip "
            "reason."
        ),
    )
    daemon.add_argument(
        "--max-passes",
        default=None,
        type=int,
        help=(
            "Bound the total number of pass attempts (runs and skips) "
            "and exit; for bounded/smoke runs."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "daemon":
        stop_event = threading.Event()
        _install_signal_handlers(stop_event)
        state_path = (
            Path(args.state)
            if args.state
            else Path(DEFAULT_STATE_FILENAME)
        )
        try:
            return run_daemon(
                plan_path=Path(args.plan),
                evidence_path=Path(args.evidence),
                lock_path=Path(args.lock),
                kill_switch_path=Path(args.kill_switch),
                interval_seconds=args.interval,
                state_path=state_path,
                max_passes=args.max_passes,
                stop_event=stop_event,
            )
        except IntervalBelowFloorError as exc:
            sys.stderr.write(f"daemon refused: {exc}\n")
            return EXIT_REFUSED_INTERVAL
        except StateError as exc:
            sys.stderr.write(f"daemon refused: {exc}\n")
            return EXIT_REFUSED_STATE
        except SchedulerError as exc:
            sys.stderr.write(f"daemon refused: {exc}\n")
            return EXIT_REFUSED_INTERVAL
    parser.error(f"unknown command: {args.command}")
    raise SystemExit(2)  # Unreachable: parser.error exits 2.


if __name__ == "__main__":
    sys.exit(main())