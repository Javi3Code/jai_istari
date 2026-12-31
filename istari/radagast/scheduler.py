"""Radagast interval scheduler: implemented, local, stdlib-only.

Continuous monitoring (audit A7 / S7) built on the existing one-pass
watch (:mod:`istari.radagast.watch`). The scheduler repeatedly invokes
the one-pass watch over a set of watched paths at a fixed interval:

- **Minimum interval floor**: intervals below ``MIN_INTERVAL_SECONDS``
  (60 s, reused from :mod:`istari.radagast.monitor_plan`) are refused
  with :class:`IntervalBelowFloorError` — no hot loops;
- **State file**: a JSON record (last run timestamp, run count, last
  exit code, results summary, next due) written atomically (temp file
  + ``os.replace``) after every pass;
- **Out-of-repo state (S3)**: the state file and its derived
  plan/evidence/lock/kill-switch paths must live outside any Git
  worktree and outside the watched tree. The ``--state`` default is
  resolved in the per-user state directory (macOS
  ``~/Library/Application Support/istari``, elsewhere POSIX
  ``$XDG_STATE_HOME/istari`` or ``~/.local/state/istari``), and
  ``--state-dir DIR`` overrides it. Any resolved state or derived path
  inside a Git worktree or the watched tree is refused fail-closed
  (exit 10) before any state is read or written; explicit flags pointing
  outside keep working unchanged;
- **Graceful stop**: the CLI installs SIGINT/SIGTERM handlers that set
  a stop event; the loop finishes the current pass, records the state
  and exits with the most recent pass's exit code (0 when that pass
  succeeded, so a failed last pass is never hidden);
- **Deterministic and testable**: the clock and the per-pass runner are
  injectable, so tests never sleep for real.

CLI (dispatched additively by ``istari.radagast.__main__``; the
``watch`` subcommand is unchanged):

- ``python3 -m istari.radagast run-scheduled --interval N --paths ...
  [--state FILE] [--state-dir DIR] [--once]`` — run the loop, or one
  pass with ``--once``.
- ``python3 -m istari.radagast emit-launchd --interval N --paths ...
  [--out FILE] [--label LABEL] [--state FILE]`` — PRINT a launchd plist
  (LaunchAgents, ``StartInterval``) to stdout or a file. It never
  installs the plist, never writes to ``~/Library/LaunchAgents`` and
  never runs launchctl: installation stays the operator's decision.

The scheduler is the implemented consumer of monitoring intent;
:mod:`istari.radagast.monitor_plan` stays designed-inert and untouched.
It never spawns a subprocess and never starts a thread at import time;
the only work it performs is calling the one-pass watch.
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import signal
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Protocol

from istari.radagast.monitor_plan import MIN_INTERVAL_SECONDS
from istari.radagast.watch import (
    EXIT_OK,
    EXIT_REFUSED_STATE_PLACEMENT,
    StatePlacementError,
    default_state_dir,
    run_watch,
    run_with_refusals,
    validate_state_paths,
)

__all__ = [
    "MIN_INTERVAL_SECONDS",
    "DEFAULT_LABEL",
    "DEFAULT_STATE_FILENAME",
    "EXIT_REFUSED_INTERVAL",
    "EXIT_REFUSED_STATE",
    "EXIT_REFUSED_STATE_PLACEMENT",
    "Clock",
    "SystemClock",
    "SchedulerError",
    "IntervalBelowFloorError",
    "StateError",
    "StatePlacementError",
    "default_state_dir",
    "validate_state_paths",
    "empty_state",
    "load_state",
    "write_state_atomic",
    "build_plan_from_paths",
    "derived_paths",
    "make_watch_runner",
    "run_scheduled",
    "build_launchd_plist",
    "emit_launchd",
    "build_parser",
    "main",
]

EXIT_REFUSED_INTERVAL = 6  # interval below the documented floor.
EXIT_REFUSED_STATE = 7  # state file unreadable, malformed or unwritable.

DEFAULT_LABEL = "sh.istari.radagast.watch"
DEFAULT_STATE_FILENAME = "radagast-state.json"


class SchedulerError(ValueError):
    """Raised when a scheduler input violates the scheduler contract."""


class IntervalBelowFloorError(SchedulerError):
    """Raised when the requested interval is below MIN_INTERVAL_SECONDS."""


class StateError(SchedulerError):
    """Raised when the state file (or a derived plan file) is unreadable,
    malformed or unwritable.
    """


class Clock(Protocol):
    """Injectable clock: tests supply a fake that never really sleeps."""

    def now(self) -> float: ...

    def sleep(self, seconds: float) -> None: ...


class SystemClock:
    """Monotonic clock; optionally interruptible via a stop event."""

    def __init__(self, stop_event: threading.Event | None = None) -> None:
        self._stop_event = stop_event

    def now(self) -> float:
        return time.monotonic()

    def sleep(self, seconds: float) -> None:
        if self._stop_event is not None:
            self._stop_event.wait(seconds)
        else:
            time.sleep(seconds)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def empty_state(interval_seconds: int) -> dict:
    """The fresh state record: nothing has run yet."""
    return {
        "interval_seconds": interval_seconds,
        "runs": 0,
        "last_run": None,
        "last_exit_code": None,
        "last_status": "never-run",
        "next_due": None,
    }


def load_state(state_path: Path, interval_seconds: int) -> dict:
    """Read the state file; a missing file is a fresh start.

    A malformed or unreadable state file is refused (:class:`StateError`)
    rather than silently reset, so a corrupted record is never hidden.
    """
    try:
        raw = state_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return empty_state(interval_seconds)
    except (OSError, UnicodeDecodeError) as exc:
        # UnicodeDecodeError (invalid UTF-8) is a ValueError, not an
        # OSError: without this guard it escapes as a traceback instead
        # of the documented StateError refusal.
        raise StateError(
            f"state unreadable: {state_path}: {exc}"
        ) from exc
    try:
        state = json.loads(raw)
    except (json.JSONDecodeError, ValueError) as exc:
        # R3-STATE-DECODE: malformed JSON is an explicit json.JSONDecodeError
        # (ValueError family) conversion to the documented StateError
        # refusal, never an escaping traceback.
        raise StateError(
            f"malformed state JSON: {state_path}: {exc}"
        ) from exc
    if not isinstance(state, dict):
        raise StateError(
            f"malformed state: {state_path}: expected a JSON object"
        )
    return state


def write_state_atomic(state_path: Path, state: dict) -> None:
    """Write the state record atomically (temp file + ``os.replace``).

    Readers therefore never observe a half-written state file; on any
    write failure the temp file is removed and a :class:`StateError` is
    raised, leaving the previous state file untouched.
    """
    tmp_path = state_path.with_name(f"{state_path.name}.tmp.{os.getpid()}")
    try:
        tmp_path.write_text(
            json.dumps(state, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.replace(tmp_path, state_path)
    except OSError as exc:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise StateError(
            f"state unwritable: {state_path}: {exc}"
        ) from exc


def build_plan_from_paths(paths: list[Path]) -> dict:
    """Build a one-pass watch plan JSON from the watched paths.

    Each path becomes one signal named after its stem (deduplicated with
    an index suffix); the paths stay read-only inputs to the watch.
    """
    signals: list[dict] = []
    seen: set[str] = set()
    for index, path in enumerate(paths):
        name = path.stem or path.name
        if name in seen:
            name = f"{name}-{index}"
        seen.add(name)
        signals.append({"name": name, "path": str(path)})
    return {"signals": signals}


def derived_paths(state_path: Path) -> dict:
    """Derive the watch plan/evidence/lock/kill-switch paths from the state.

    All four sit next to the state file and share its stem, so one
    ``--state`` argument fully determines the scheduler's footprint.
    """
    stem = state_path.stem or "radagast"
    parent = state_path.parent
    return {
        "plan_path": parent / f"{stem}.plan.json",
        "evidence_path": parent / f"{stem}.evidence.md",
        "lock_path": parent / f"{stem}.lock",
        "kill_switch_path": parent / f"{stem}.kill-switch",
    }


def make_watch_runner(
    paths: list[Path],
    *,
    plan_path: Path,
    evidence_path: Path,
    lock_path: Path,
    kill_switch_path: Path,
) -> Callable[[int], int]:
    """Return a runner that performs one full one-pass watch pass.

    The runner writes the plan JSON derived from the watched paths and
    delegates to :func:`istari.radagast.watch.run_watch`, returning its
    exit code. The pass index is accepted for interface symmetry; the
    watch itself is stateless per pass.
    """

    def runner(pass_index: int) -> int:
        try:
            plan_path.write_text(
                json.dumps(
                    build_plan_from_paths(paths), indent=2, sort_keys=True
                )
                + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            # A missing/read-only parent must produce the documented
            # clean refusal exit code, never a raw traceback.
            raise StateError(
                f"plan unwritable: {plan_path}: {exc}"
            ) from exc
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


def run_scheduled(
    *,
    paths: list[Path],
    interval_seconds: int,
    state_path: Path,
    clock: Clock | None = None,
    runner: Callable[[int], int] | None = None,
    once: bool = False,
    max_passes: int | None = None,
    stop_event: threading.Event | None = None,
) -> int:
    """Run the one-pass watch repeatedly; return the process exit code.

    Validation (interval floor, non-empty paths) happens before any state
    is read or written. State placement is validated fail-closed in the
    same step (S3): the state file and every derived plan/evidence/lock/
    kill-switch path must live outside any Git worktree and outside the
    watched tree; a violation raises :class:`StatePlacementError`
    before any pass runs and before any state is read or written. With
    ``once`` the single pass's exit code is returned; a bounded run
    (``max_passes``) returns the last pass's exit code, so a failing
    final pass surfaces its failure code instead of EXIT_OK; in
    continuous mode a failed pass is recorded in the state and the loop
    continues, and a graceful stop returns the most recent pass's exit
    code (0 when that pass succeeded or no pass ran).
    """
    _validate_interval(interval_seconds)
    if not paths:
        raise SchedulerError("paths must not be empty")
    # Fail closed before any state read or write: the state file and
    # every derived path must live outside any Git worktree and outside
    # the watched tree (S3).
    derived = derived_paths(state_path)
    validate_state_paths(
        [
            state_path,
            derived["plan_path"],
            derived["evidence_path"],
            derived["lock_path"],
            derived["kill_switch_path"],
        ],
        watched_paths=paths,
    )
    if clock is None:
        clock = SystemClock(stop_event=stop_event)
    if runner is None:
        runner = make_watch_runner(paths, **derived)
    state = load_state(state_path, interval_seconds)
    state["interval_seconds"] = interval_seconds
    # A persisted next_due is stale across processes (monotonic clocks);
    # it is recomputed after every pass.
    state["next_due"] = None
    try:
        passes = int(state.get("runs") or 0)
    except (TypeError, ValueError):
        passes = 0
    last_code = EXIT_OK
    while True:
        if _stopped(stop_event):
            break
        code = runner(passes)
        last_code = code
        passes += 1
        state["runs"] = passes
        state["last_run"] = _utc_now_iso()
        state["last_exit_code"] = code
        state["last_status"] = "ok" if code == EXIT_OK else f"exit {code}"
        if once or (max_passes is not None and passes >= max_passes):
            state["next_due"] = None
            write_state_atomic(state_path, state)
            return code
        next_due = clock.now() + interval_seconds
        state["next_due"] = next_due
        write_state_atomic(state_path, state)
        _wait_until(clock, next_due, stop_event)
        if _stopped(stop_event):
            state["next_due"] = None
            write_state_atomic(state_path, state)
            break
    return last_code


def build_launchd_plist(
    *,
    interval_seconds: int,
    paths: list[Path],
    label: str = DEFAULT_LABEL,
    state_path: Path | None = None,
) -> bytes:
    """Return the launchd plist XML bytes for a ``StartInterval`` job.

    The job runs ``run-scheduled --once`` on every ``StartInterval``
    tick, so each launch is a single watch pass. This function only
    formats the plist: it never installs it and never runs launchctl.
    """
    _validate_interval(interval_seconds)
    if not paths:
        raise SchedulerError("paths must not be empty")
    program = [
        sys.executable,
        "-m",
        "istari.radagast",
        "run-scheduled",
        "--interval",
        str(interval_seconds),
        "--once",
    ]
    if state_path is not None:
        program += ["--state", str(state_path)]
    program += ["--paths", *[str(path) for path in paths]]
    payload = {
        "Label": label,
        "ProgramArguments": program,
        "StartInterval": interval_seconds,
        "RunAtLoad": False,
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML)


def emit_launchd(
    *,
    interval_seconds: int,
    paths: list[Path],
    label: str = DEFAULT_LABEL,
    state_path: Path | None = None,
    out_path: Path | None = None,
) -> int:
    """Print (or write) the launchd plist; never install, never launchctl.

    Returns 0 on success. A failure to write the given output file is
    reported on stderr and returns :data:`EXIT_REFUSED_STATE`.
    """
    plist = build_launchd_plist(
        interval_seconds=interval_seconds,
        paths=paths,
        label=label,
        state_path=state_path,
    )
    if out_path is None:
        sys.stdout.write(plist.decode("utf-8"))
    else:
        try:
            out_path.write_bytes(plist)
        except OSError as exc:
            sys.stderr.write(
                f"emit-launchd refused: cannot write {out_path}: {exc}\n"
            )
            return EXIT_REFUSED_STATE
    return EXIT_OK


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
            "Radagast interval scheduler: repeatedly runs the one-pass "
            "local watch over watched paths. Local, stdlib-only, no "
            "network. emit-launchd only prints a launchd plist; it never "
            "installs it and never runs launchctl."
        ),
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    run = subcommands.add_parser(
        "run-scheduled",
        help=(
            "Run the one-pass watch repeatedly at a fixed interval "
            "(--once for a single pass)."
        ),
    )
    run.add_argument(
        "--interval",
        required=True,
        type=int,
        help=(
            f"Interval in seconds; must be >= {MIN_INTERVAL_SECONDS} "
            "(minimum interval floor)."
        ),
    )
    run.add_argument(
        "--paths",
        required=True,
        nargs="+",
        help="Watched signal paths (read-only), passed to the one-pass watch.",
    )
    run.add_argument(
        "--state",
        default=None,
        help=(
            "State file (default: radagast-state.json in the per-user "
            "state directory). The plan, evidence, lock and kill-switch "
            "paths are derived from it. Every resolved path must live "
            "outside any Git worktree and the watched tree; a path "
            "inside either is refused fail-closed (exit 10)."
        ),
    )
    run.add_argument(
        "--state-dir",
        default=None,
        help=(
            "Per-user Radagast state directory for the default state "
            "file (default: outside any repository — macOS "
            "~/Library/Application Support/istari, else "
            "$XDG_STATE_HOME/istari or ~/.local/state/istari). The "
            "derived plan, evidence, lock and kill-switch paths sit "
            "next to the state file."
        ),
    )
    run.add_argument(
        "--once",
        action="store_true",
        help="Run exactly one pass and exit with the pass's exit code.",
    )

    emit = subcommands.add_parser(
        "emit-launchd",
        help=(
            "Print a launchd plist (LaunchAgents, StartInterval). Never "
            "installs it, never runs launchctl."
        ),
    )
    emit.add_argument(
        "--interval",
        required=True,
        type=int,
        help=(
            f"StartInterval in seconds; must be >= {MIN_INTERVAL_SECONDS} "
            "(minimum interval floor)."
        ),
    )
    emit.add_argument(
        "--paths",
        required=True,
        nargs="+",
        help="Watched signal paths embedded in the emitted job.",
    )
    emit.add_argument(
        "--label",
        default=DEFAULT_LABEL,
        help=f"launchd job label (default: {DEFAULT_LABEL}).",
    )
    emit.add_argument(
        "--state",
        default=None,
        help="State file path embedded in the emitted job (optional).",
    )
    emit.add_argument(
        "--out",
        default=None,
        help=(
            "Write the plist to this file instead of stdout. The plist "
            "is never installed; installation stays the operator's "
            "decision."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "run-scheduled":
        if args.state:
            stop_event = threading.Event()
            _install_signal_handlers(stop_event)
            return run_with_refusals(
                run_scheduled, paths=[Path(p) for p in args.paths],
                interval_seconds=args.interval,
                state_path=Path(args.state),
                once=args.once,
                stop_event=stop_event, prefix="scheduler",
                codes={IntervalBelowFloorError: EXIT_REFUSED_INTERVAL,
                       StateError: EXIT_REFUSED_STATE, SchedulerError: EXIT_REFUSED_INTERVAL},
            )
        try:
            state_dir = (
                Path(args.state_dir)
                if args.state_dir
                else default_state_dir()
            )
        except StatePlacementError as exc:
            sys.stderr.write(f"scheduler refused: {exc}\n")
            return EXIT_REFUSED_STATE_PLACEMENT
        # Fail closed before creating anything: the state directory
        # itself must live outside any Git worktree and outside the
        # watched tree (the watched paths are known here).
        try:
            validate_state_paths(
                [state_dir],
                watched_paths=[Path(p) for p in args.paths],
            )
            state_dir.mkdir(parents=True, exist_ok=True)
        except StatePlacementError as exc:
            sys.stderr.write(f"scheduler refused: {exc}\n")
            return EXIT_REFUSED_STATE_PLACEMENT
        except OSError as exc:
            sys.stderr.write(
                f"scheduler refused: cannot create state directory "
                f"{state_dir}: {exc}\n"
            )
            return EXIT_REFUSED_STATE_PLACEMENT
        state_path = (
            Path(args.state)
            if args.state
            else state_dir / DEFAULT_STATE_FILENAME
        )
        stop_event = threading.Event()
        _install_signal_handlers(stop_event)
        try:
            return run_scheduled(
                paths=[Path(p) for p in args.paths],
                interval_seconds=args.interval,
                state_path=state_path,
                once=args.once,
                stop_event=stop_event,
            )
        except StatePlacementError as exc:
            # S3: a state or derived path inside a Git worktree or the
            # watched tree is refused fail-closed before any pass.
            sys.stderr.write(f"scheduler refused: {exc}\n")
            return EXIT_REFUSED_STATE_PLACEMENT
        except IntervalBelowFloorError as exc:
            sys.stderr.write(f"scheduler refused: {exc}\n")
            return EXIT_REFUSED_INTERVAL
        except StateError as exc:
            sys.stderr.write(f"scheduler refused: {exc}\n")
            return EXIT_REFUSED_STATE
        except SchedulerError as exc:
            sys.stderr.write(f"scheduler refused: {exc}\n")
            return EXIT_REFUSED_INTERVAL
    if args.command == "emit-launchd":
        try:
            return emit_launchd(
                interval_seconds=args.interval,
                paths=[Path(p) for p in args.paths],
                label=args.label,
                state_path=Path(args.state) if args.state else None,
                out_path=Path(args.out) if args.out else None,
            )
        except IntervalBelowFloorError as exc:
            sys.stderr.write(f"scheduler refused: {exc}\n")
            return EXIT_REFUSED_INTERVAL
        except SchedulerError as exc:
            sys.stderr.write(f"scheduler refused: {exc}\n")
            return EXIT_REFUSED_INTERVAL
    parser.error(f"unknown command: {args.command}")
    raise SystemExit(2)  # Unreachable: parser.error exits 2.