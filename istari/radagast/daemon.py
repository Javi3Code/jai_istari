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
  the kill-switch is active. While the gate stays blocked the wait
  backs off exponentially (capped at ``SKIP_BACKOFF_MAX_SECONDS``) and
  the state write is throttled (only on a reason change or when the
  skip count is a power of two), so a long block never rewrites the
  full state on every interval;
- **Reuse, never reimplement**: the default pass delegates to
  :func:`istari.radagast.watch.run_watch` via
  :func:`make_watch_pass_runner`; the daemon adds only the gate check,
  the interval wait and the state record;
- **Minimum interval floor**: intervals below ``MIN_INTERVAL_SECONDS``
  (60 s, reused from :mod:`istari.radagast.monitor_plan`) are refused
  with :class:`IntervalBelowFloorError` — no hot loops;
- **State file**: the scheduler's atomic state record (temp file +
  ``os.replace``) extended with the daemon's ``skips`` counter and
  ``last_skip`` reason. Every in-loop write is best-effort: a write
  failure is reported on stderr and the daemon keeps running instead of
  aborting;
- **Pass failure containment**: a pass that raises is contained — the
  error is recorded in the state (``last_status`` ``error`` and
  ``last_error``) and on stderr and the loop survives; the attempt
  counts like any other. An errored pass owns the exit code as
  ``EXIT_PASS_ERROR`` (non-zero), so a run whose most recent pass
  errored — including a bounded run where every pass errors — never
  reports success. ``KeyboardInterrupt``/``SystemExit`` still
  propagate;
- **Clean shutdown**: SIGINT/SIGTERM set a stop event; the loop finishes
  the current attempt, records the state — including when it stops
  before any attempt — and exits with the most recent executed pass's
  exit code (0 when that pass succeeded or no pass ran). The CLI
  restores the previous process-wide signal handlers on exit, so
  library callers never inherit the daemon's handlers;
- **Explicit, never silent**: the daemon runs only when the operator
  starts it (``python3 -m istari.radagast daemon``). It does not
  auto-start, does not install a system service and does not spawn
  background processes beyond its own loop.

CLI (dispatched additively by ``istari.radagast.__main__``; the ``watch``
and ``run-scheduled`` subcommands are unchanged):

- ``python3 -m istari.radagast daemon --plan PLAN --evidence EVIDENCE
  --lock LOCK --kill-switch KS --interval N [--state FILE]
  [--state-dir DIR] [--max-passes N]`` — run the resident loop.
  ``--max-passes`` bounds the total number of pass attempts (runs and
  skips) for a bounded run; it must be >= 1 (a zero or negative bound
  is refused, never runs a pass).

Out-of-repo state (S3): the daemon state file and the default evidence,
lock and kill-switch paths must live outside any Git worktree and
outside the watched tree. The ``--state`` default is resolved in the
per-user state directory (macOS ``~/Library/Application
Support/istari``, elsewhere POSIX ``$XDG_STATE_HOME/istari`` or
``~/.local/state/istari``), and ``--state-dir DIR`` overrides it. Any
resolved state, lock, kill-switch or evidence path inside a Git worktree
or the watched tree is refused fail-closed (exit 10) before any state
is read or written; explicit flags pointing outside keep working
unchanged.

Exit codes: 0 success; 6 interval below the floor; 7 state file
unreadable or malformed; 8 other daemon input refused (e.g. an invalid
``--max-passes``); 9 the most recent executed pass errored (a pass
that raised); 10 a resolved state, lock, kill-switch or evidence path
falls inside a Git worktree or the watched tree (S3, fail-closed
before any pass).

The clock and the per-pass runner are injectable, so tests never sleep
for real. No thread or process is started at import time.
"""

from __future__ import annotations

import argparse
import contextlib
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
from istari.radagast.watch import (
    EXIT_OK,
    EXIT_REFUSED_STATE_PLACEMENT,
    StatePlacementError,
    default_state_dir,
    load_plan,
    run_watch,
    run_with_refusals,
    validate_state_paths,
)

__all__ = [
    "MIN_INTERVAL_SECONDS",
    "DEFAULT_STATE_FILENAME",
    "DAEMON_PLAN_FILENAME",
    "DAEMON_EVIDENCE_FILENAME",
    "DAEMON_LOCK_FILENAME",
    "DAEMON_KILL_SWITCH_FILENAME",
    "EXIT_REFUSED_INTERVAL",
    "EXIT_REFUSED_STATE",
    "EXIT_REFUSED_INPUT",
    "EXIT_REFUSED_STATE_PLACEMENT",
    "EXIT_PASS_ERROR",
    "SKIP_BACKOFF_MAX_SECONDS",
    "SKIP_REASON_KILL_SWITCH",
    "SKIP_REASON_LOCK",
    "Clock",
    "IntervalBelowFloorError",
    "SchedulerError",
    "StateError",
    "StatePlacementError",
    "SystemClock",
    "default_state_dir",
    "validate_state_paths",
    "check_gates",
    "make_watch_pass_runner",
    "run_daemon",
    "build_parser",
    "main",
]

DEFAULT_STATE_FILENAME = "radagast-daemon-state.json"

# Default daemon footprint inside the per-user state directory (S3).
DAEMON_PLAN_FILENAME = "daemon.plan.json"
DAEMON_EVIDENCE_FILENAME = "daemon.evidence.md"
DAEMON_LOCK_FILENAME = "daemon.lock"
DAEMON_KILL_SWITCH_FILENAME = "daemon.kill-switch"

# Daemon-local exit code for a non-interval input refusal (e.g. an
# invalid --max-passes); the interval floor keeps 6 and the state file
# keeps 7 (R3-J: a non-interval SchedulerError is not an interval
# refusal).
EXIT_REFUSED_INPUT = 8

# Daemon-local exit code for a pass that raised: the most recent
# executed pass errored, so the daemon must not report success
# (R3-DAEMON-ALL-ERROR-EXIT-ZERO). The error itself is recorded in
# the state file (last_status/last_error) and on stderr.
EXIT_PASS_ERROR = 9

# Cap on the blocked-gate backoff wait: however long the kill switch or
# lock stays set, the daemon never waits longer than this between
# attempts.
SKIP_BACKOFF_MAX_SECONDS = 3600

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


def _validate_max_passes(max_passes: int | None) -> None:
    """Refuse a bounded run of zero or negative attempts (R3-A).

    ``--max-passes 0`` (or a negative bound) must never run a pass: it
    is an input violation, refused with :class:`SchedulerError` before
    any state is read or written.
    """
    if max_passes is None:
        return
    if not isinstance(max_passes, int) or isinstance(max_passes, bool):
        raise SchedulerError("max_passes must be an int")
    if max_passes < 1:
        raise SchedulerError(
            f"max_passes must be >= 1 (a bounded run of zero or "
            f"negative attempts runs nothing), got {max_passes}"
        )


def _is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


def _write_state(state_path: Path, state: dict) -> bool:
    """Best-effort state write (R4-DAEMON-STATE-WRITE-ABORTS-LOOP).

    A state-write failure is reported on stderr and swallowed: the
    daemon keeps running instead of aborting on a transient write
    error. Returns True when the record was written.
    """
    try:
        write_state_atomic(state_path, state)
        return True
    except StateError as exc:
        sys.stderr.write(f"daemon state write failed: {exc}\n")
        return False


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
    on stderr. While the gate stays blocked the wait backs off
    exponentially (capped at :data:`SKIP_BACKOFF_MAX_SECONDS`) and the
    state write is throttled, so a long block is cheap. Otherwise the
    pass runs through ``runner`` (default: the real one-pass watch); a
    pass that raises is contained (recorded as ``last_status``
    ``error`` and reported on stderr) and the loop survives.
    ``max_passes`` bounds the total number of pass attempts (runs and
    skips) and must be >= 1; a bounded run returns the most recent
    executed pass's exit code, so a failing final pass surfaces its
    failure code. A pass that raises has no exit code of its own: it
    surfaces :data:`EXIT_PASS_ERROR` as the most recent executed
    pass's code, so a bounded run where every pass errors never
    reports success (the error is still recorded in the state file
    and on stderr). In continuous mode a failed pass is recorded and the
    loop continues; a graceful stop — including one that arrives before
    any attempt — records the final state and returns the most recent
    executed pass's exit code (0 when that pass succeeded or no pass
    ran). Every in-loop state write is best-effort: a write failure is
    reported on stderr and never aborts the daemon.
    """
    _validate_interval(interval_seconds)
    _validate_max_passes(max_passes)
    # Fail closed before any state read or write (S3): every resolved
    # state, evidence, lock and kill-switch path must live outside any
    # Git worktree and outside the watched tree.
    state_paths = [
        state_path,
        evidence_path,
        lock_path,
        kill_switch_path,
    ]
    validate_state_paths(state_paths)
    # The watched tree is derived from the plan; when the plan is
    # unreadable or malformed the pass refuses on its own (the watch
    # re-checks placement with the plan loaded), so the watched-tree
    # check here is best-effort.
    try:
        signals = load_plan(plan_path)
    except ValueError:  # WatchError / unreadable or malformed plan.
        signals = None
    if signals is not None:
        validate_state_paths(
            state_paths,
            watched_paths=[signal["path"] for signal in signals],
        )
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
    consecutive_skips = 0
    last_skip_reason: str | None = None
    while True:
        if _stopped(stop_event):
            # R3-B: record the final state even when the loop stops
            # before any attempt (a stop event set before the first one).
            state["next_due"] = None
            _write_state(state_path, state)
            break
        attempts += 1
        bounded = max_passes is not None and attempts >= max_passes
        reason = check_gates(
            kill_switch_path=kill_switch_path, lock_path=lock_path
        )
        if reason is not None:
            # Gate set: skip the pass (the watch never runs) and record
            # why. While the gate stays blocked the wait backs off
            # exponentially (capped) and the state write is throttled
            # (R4-DAEMON-SKIP-STATE-REWRITES-EVERY-INTERVAL).
            _record_skip(state, reason)
            consecutive_skips += 1
            sys.stderr.write(f"daemon skip: {reason}\n")
            wait_seconds = min(
                interval_seconds * (2 ** (consecutive_skips - 1)),
                SKIP_BACKOFF_MAX_SECONDS,
            )
            write_now = reason != last_skip_reason or _is_power_of_two(
                state["skips"]
            )
            last_skip_reason = reason
        else:
            try:
                code = runner(passes)
            except Exception as exc:
                # R4-DAEMON-PASS-EXCEPTION-BOUNDARY: a pass that raises
                # is contained — the error is recorded in the state and
                # on stderr and the loop survives; the attempt counts
                # like any other. KeyboardInterrupt/SystemExit
                # (BaseException) still propagate.
                sys.stderr.write(f"daemon pass error: {exc}\n")
                # R3-DAEMON-ALL-ERROR-EXIT-ZERO: an errored pass owns
                # the exit code; a run whose passes all error must not
                # report success.
                last_code = EXIT_PASS_ERROR
                passes += 1
                state["runs"] = passes
                state["last_run"] = _utc_now_iso()
                state["last_exit_code"] = None
                state["last_status"] = "error"
                state["last_error"] = str(exc)
            else:
                last_code = code
                passes += 1
                state["runs"] = passes
                state["last_run"] = _utc_now_iso()
                state["last_exit_code"] = code
                state["last_status"] = (
                    "ok" if code == EXIT_OK else f"exit {code}"
                )
                state["last_error"] = None
            consecutive_skips = 0
            last_skip_reason = None
            wait_seconds = interval_seconds
            write_now = True
        if bounded:
            state["next_due"] = None
            _write_state(state_path, state)
            return last_code
        state["next_due"] = clock.now() + wait_seconds
        if write_now:
            _write_state(state_path, state)
        _wait_until(clock, state["next_due"], stop_event)
        if _stopped(stop_event):
            state["next_due"] = None
            _write_state(state_path, state)
            break
    return last_code


@contextlib.contextmanager
def _managed_signal_handlers(stop_event: threading.Event):
    """Install SIGINT/SIGTERM stop handlers; restore the previous ones.

    The handlers are process-wide, so a library caller of ``main`` must
    not inherit the daemon's: the previous handlers are captured and
    restored on exit (R3-C).
    """

    def _handler(signum, frame) -> None:
        stop_event.set()

    previous: dict = {}
    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, _handler)
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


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
        default=None,
        help=(
            "Plan JSON: {\"signals\": [{\"name\": ..., \"path\": ...}]}. "
            f"Default: {DAEMON_PLAN_FILENAME} in the state directory."
        ),
    )
    daemon.add_argument(
        "--evidence",
        default=None,
        help=(
            "Markdown evidence file the sanitized records are appended "
            f"to. Default: {DAEMON_EVIDENCE_FILENAME} in the state "
            "directory."
        ),
    )
    daemon.add_argument(
        "--lock",
        default=None,
        help=(
            "Single-instance lock file; its presence skips a pass. "
            f"Default: {DAEMON_LOCK_FILENAME} in the state directory."
        ),
    )
    daemon.add_argument(
        "--kill-switch",
        default=None,
        help=(
            "File whose presence skips every pass until removed. "
            f"Default: {DAEMON_KILL_SWITCH_FILENAME} in the state "
            "directory."
        ),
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
            "per-user state directory); records runs, skips and the "
            "last skip reason. Every resolved path must live outside "
            "any Git worktree and the watched tree; a path inside "
            "either is refused fail-closed (exit 10)."
        ),
    )
    daemon.add_argument(
        "--state-dir",
        default=None,
        help=(
            "Per-user Radagast state directory for the default state "
            "and the default evidence, lock and kill-switch paths "
            "(default: outside any repository — macOS "
            "~/Library/Application Support/istari, else "
            "$XDG_STATE_HOME/istari or ~/.local/state/istari)."
        ),
    )
    daemon.add_argument(
        "--max-passes",
        default=None,
        type=int,
        help=(
            "Bound the total number of pass attempts (runs and skips) "
            "and exit; for bounded/smoke runs. Must be >= 1: a zero or "
            "negative bound is refused (exit 8), never runs a pass."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "daemon":
        stop_event = threading.Event()
        with _managed_signal_handlers(stop_event):
            if (args.plan and args.evidence and args.lock
                    and args.kill_switch and args.state):
                return run_with_refusals(
                    run_daemon, plan_path=Path(args.plan),
                    evidence_path=Path(args.evidence),
                    lock_path=Path(args.lock),
                    kill_switch_path=Path(args.kill_switch),
                    interval_seconds=args.interval,
                    state_path=Path(args.state),
                    max_passes=args.max_passes,
                    stop_event=stop_event, prefix="daemon",
                    codes={IntervalBelowFloorError: EXIT_REFUSED_INTERVAL,
                           StateError: EXIT_REFUSED_STATE, SchedulerError: EXIT_REFUSED_INPUT},
                )
            try:
                state_dir = (
                    Path(args.state_dir)
                    if args.state_dir
                    else default_state_dir()
                )
            except StatePlacementError as exc:
                sys.stderr.write(f"daemon refused: {exc}\n")
                return EXIT_REFUSED_STATE_PLACEMENT
            # Fail closed before creating anything: the state directory
            # itself must live outside any Git worktree and outside the
            # watched tree (when the plan is readable here).
            plan_path = (
                Path(args.plan)
                if args.plan
                else state_dir / DAEMON_PLAN_FILENAME
            )
            watched_paths: list[Path] = []
            try:
                watched_paths = [
                    signal["path"] for signal in load_plan(plan_path)
                ]
            except ValueError:  # WatchError / unreadable plan.
                watched_paths = []
            try:
                validate_state_paths(
                    [state_dir], watched_paths=watched_paths
                )
                state_dir.mkdir(parents=True, exist_ok=True)
            except StatePlacementError as exc:
                sys.stderr.write(f"daemon refused: {exc}\n")
                return EXIT_REFUSED_STATE_PLACEMENT
            except OSError as exc:
                sys.stderr.write(
                    f"daemon refused: cannot create state directory "
                    f"{state_dir}: {exc}\n"
                )
                return EXIT_REFUSED_STATE_PLACEMENT
            state_path = (
                Path(args.state)
                if args.state
                else state_dir / DEFAULT_STATE_FILENAME
            )
            try:
                return run_daemon(
                    plan_path=plan_path,
                    evidence_path=(
                        Path(args.evidence)
                        if args.evidence
                        else state_dir / DAEMON_EVIDENCE_FILENAME
                    ),
                    lock_path=(
                        Path(args.lock)
                        if args.lock
                        else state_dir / DAEMON_LOCK_FILENAME
                    ),
                    kill_switch_path=(
                        Path(args.kill_switch)
                        if args.kill_switch
                        else state_dir / DAEMON_KILL_SWITCH_FILENAME
                    ),
                    interval_seconds=args.interval,
                    state_path=state_path,
                    max_passes=args.max_passes,
                    stop_event=stop_event,
                )
            except StatePlacementError as exc:
                # S3: a resolved state, lock, kill-switch or evidence
                # path inside a Git worktree or the watched tree is
                # refused fail-closed before any pass.
                sys.stderr.write(f"daemon refused: {exc}\n")
                return EXIT_REFUSED_STATE_PLACEMENT
            except IntervalBelowFloorError as exc:
                sys.stderr.write(f"daemon refused: {exc}\n")
                return EXIT_REFUSED_INTERVAL
            except StateError as exc:
                sys.stderr.write(f"daemon refused: {exc}\n")
                return EXIT_REFUSED_STATE
            except SchedulerError as exc:
                # R3-J: a non-interval scheduler refusal is not an
                # interval refusal; it gets its own exit code.
                sys.stderr.write(f"daemon refused: {exc}\n")
                return EXIT_REFUSED_INPUT
    parser.error(f"unknown command: {args.command}")
    raise SystemExit(2)  # Unreachable: parser.error exits 2.


if __name__ == "__main__":
    sys.exit(main())