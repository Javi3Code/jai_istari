"""Tests for the Radagast interval scheduler (T7 / S7, audit A7).

Every test asserts observable behaviour of the scheduler's public
interface only: interval-floor refusal, the atomic state file roundtrip
(last run, results summary, next due), fake-clock repeated runs (no real
sleeping), ``--once`` mode over the real one-pass watch, graceful stop,
and ``emit-launchd`` output being a valid plist XML carrying the
configured interval while never invoking launchctl (no subprocess).
The existing one-pass watch CLI is pinned unchanged by the additive
dispatch.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

RECORD_HEADING = "## Radagast watch record"
KILL_SWITCH_REFUSAL = "watch refused: kill switch present"


def run_cli(
    *args: str, env_extra: dict | None = None
) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "istari.radagast", *args],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(REPO_ROOT),
        env=env,
    )


class FakeClock:
    """Deterministic clock: sleep advances time, never really sleeps."""

    def __init__(self, start: float = 0.0) -> None:
        self.time = start
        self.slept: list[float] = []

    def now(self) -> float:
        return self.time

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.time += seconds


class CountingRunner:
    """Runner double: records pass indices, optionally sets a stop event."""

    def __init__(
        self,
        code: int = 0,
        stop_after: int | None = None,
        stop_event: threading.Event | None = None,
    ) -> None:
        self.calls: list[int] = []
        self.code = code
        self.stop_after = stop_after
        self.stop_event = stop_event

    def __call__(self, pass_index: int) -> int:
        self.calls.append(pass_index)
        if (
            self.stop_after is not None
            and self.stop_event is not None
            and len(self.calls) >= self.stop_after
        ):
            self.stop_event.set()
        return self.code


class SchedulerImportTests(unittest.TestCase):
    """The scheduler module exists and exposes the documented surface."""

    def test_scheduler_module_imports_and_exports(self):
        from istari.radagast import scheduler

        for name in (
            "MIN_INTERVAL_SECONDS",
            "run_scheduled",
            "emit_launchd",
            "build_launchd_plist",
            "load_state",
            "write_state_atomic",
            "build_plan_from_paths",
            "derived_paths",
            "make_watch_runner",
            "SchedulerError",
            "IntervalBelowFloorError",
            "StateError",
            "Clock",
            "SystemClock",
            "build_parser",
            "main",
        ):
            with self.subTest(name=name):
                self.assertTrue(hasattr(scheduler, name))

    def test_package_exports_scheduler_surface_additively(self):
        from istari import radagast

        self.assertTrue(callable(radagast.run_scheduled))
        self.assertTrue(callable(radagast.emit_launchd))
        self.assertTrue(callable(radagast.build_launchd_plist))
        self.assertTrue(hasattr(radagast, "scheduler"))
        self.assertTrue(hasattr(radagast, "MIN_INTERVAL_SECONDS"))
        # The sanitize-flow facade entry point is untouched.
        from harness.flows import sanitize_evidence

        self.assertIs(radagast.main, sanitize_evidence.main)


class IntervalFloorTests(unittest.TestCase):
    """Intervals below the documented floor are refused, never scheduled."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-sched-"))
        self.signal = self.tmp / "signal.log"
        self.signal.write_text("alpha\n", encoding="utf-8")
        self.state_path = self.tmp / "state.json"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_library_refuses_interval_below_floor(self):
        from istari.radagast.scheduler import (
            IntervalBelowFloorError,
            run_scheduled,
        )

        runner = CountingRunner()
        with self.assertRaises(IntervalBelowFloorError) as ctx:
            run_scheduled(
                paths=[self.signal],
                interval_seconds=59,
                state_path=self.state_path,
                clock=FakeClock(),
                runner=runner,
            )
        self.assertIn("60", str(ctx.exception))
        # Refusal happens before any pass and before any state is written.
        self.assertEqual(runner.calls, [])
        self.assertFalse(self.state_path.exists())

    def test_cli_refuses_interval_below_floor_exit_6(self):
        result = run_cli(
            "run-scheduled",
            "--interval", "30",
            "--paths", str(self.signal),
            "--state", str(self.state_path),
        )
        self.assertEqual(result.returncode, 6, result.stderr)
        self.assertIn("scheduler refused", result.stderr)
        self.assertIn("60", result.stderr)
        self.assertFalse(self.state_path.exists())

    def test_cli_interval_floor_boundary_60_is_accepted(self):
        result = run_cli(
            "run-scheduled",
            "--once",
            "--interval", "60",
            "--paths", str(self.signal),
            "--state", str(self.state_path),
        )
        self.assertEqual(result.returncode, 0, result.stderr)


class StateFileTests(unittest.TestCase):
    """The state file roundtrips atomically and refuses malformed input."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-sched-"))
        self.signal = self.tmp / "signal.log"
        self.signal.write_text("alpha\n", encoding="utf-8")
        self.state_path = self.tmp / "state.json"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_load_state_missing_file_is_fresh(self):
        from istari.radagast.scheduler import load_state

        state = load_state(self.state_path, 60)
        self.assertEqual(state["runs"], 0)
        self.assertIsNone(state["last_run"])
        self.assertIsNone(state["next_due"])
        self.assertEqual(state["interval_seconds"], 60)

    def test_load_state_malformed_json_raises_state_error(self):
        from istari.radagast.scheduler import StateError, load_state

        self.state_path.write_text("{ not json", encoding="utf-8")
        with self.assertRaises(StateError):
            load_state(self.state_path, 60)

    def test_write_state_atomic_leaves_no_temp_file(self):
        from istari.radagast.scheduler import empty_state, write_state_atomic

        write_state_atomic(self.state_path, empty_state(60))
        self.assertTrue(self.state_path.is_file())
        leftovers = [
            path
            for path in self.tmp.iterdir()
            if ".tmp." in path.name and path != self.state_path
        ]
        self.assertEqual(leftovers, [])
        reloaded = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(reloaded["runs"], 0)

    def test_state_roundtrip_after_once_cli(self):
        result = run_cli(
            "run-scheduled",
            "--once",
            "--interval", "60",
            "--paths", str(self.signal),
            "--state", str(self.state_path),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["runs"], 1)
        self.assertEqual(state["last_exit_code"], 0)
        self.assertEqual(state["last_status"], "ok")
        self.assertIsNone(state["next_due"])
        self.assertEqual(state["interval_seconds"], 60)
        # last_run is a UTC ISO-8601 timestamp.
        parsed = datetime.fromisoformat(
            state["last_run"].replace("Z", "+00:00")
        )
        self.assertIsNotNone(parsed.tzinfo)


class FakeClockRepeatedRunTests(unittest.TestCase):
    """Repeated runs over a fake clock: no real sleeping, exact waits."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-sched-"))
        self.signal = self.tmp / "signal.log"
        self.signal.write_text("alpha\n", encoding="utf-8")
        self.state_path = self.tmp / "state.json"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_repeated_runs_with_fake_clock(self):
        from istari.radagast.scheduler import run_scheduled

        clock = FakeClock()
        runner = CountingRunner()
        code = run_scheduled(
            paths=[self.signal],
            interval_seconds=60,
            state_path=self.state_path,
            clock=clock,
            runner=runner,
            max_passes=3,
        )
        self.assertEqual(code, 0)
        self.assertEqual(runner.calls, [0, 1, 2])
        # Two waits between three passes, each exactly one interval.
        self.assertEqual(clock.slept, [60.0, 60.0])
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["runs"], 3)
        self.assertIsNone(state["next_due"])
        self.assertEqual(state["last_status"], "ok")

    def test_bounded_run_returns_last_pass_exit_code(self):
        """R3-MAXPASSES-RETURN-CODE / R4-001: the max_passes termination
        path returns the last pass's exit code, so a bounded run whose
        final pass fails surfaces the failure code instead of EXIT_OK.
        (The successful bounded run returning 0 is pinned by
        ``test_repeated_runs_with_fake_clock``.)"""
        from istari.radagast.scheduler import run_scheduled

        codes = iter([0, 0, 3])

        def runner(pass_index: int) -> int:
            return next(codes)

        code = run_scheduled(
            paths=[self.signal],
            interval_seconds=60,
            state_path=self.state_path,
            clock=FakeClock(),
            runner=runner,
            max_passes=3,
        )
        self.assertEqual(code, 3)
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["runs"], 3)
        self.assertEqual(state["last_exit_code"], 3)
        self.assertEqual(state["last_status"], "exit 3")
        self.assertIsNone(state["next_due"])

    def test_interval_is_respected_in_wait(self):
        from istari.radagast.scheduler import run_scheduled

        clock = FakeClock()
        run_scheduled(
            paths=[self.signal],
            interval_seconds=120,
            state_path=self.state_path,
            clock=clock,
            runner=CountingRunner(),
            max_passes=2,
        )
        self.assertEqual(clock.slept, [120.0])

    def test_stop_event_halts_loop_after_current_pass(self):
        from istari.radagast.scheduler import run_scheduled

        stop_event = threading.Event()
        clock = FakeClock()
        runner = CountingRunner(stop_after=2, stop_event=stop_event)
        code = run_scheduled(
            paths=[self.signal],
            interval_seconds=60,
            state_path=self.state_path,
            clock=clock,
            runner=runner,
            stop_event=stop_event,
        )
        self.assertEqual(code, 0)
        self.assertEqual(runner.calls, [0, 1])
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["runs"], 2)
        self.assertIsNone(state["next_due"])

    def test_preset_stop_event_runs_no_pass_and_writes_no_state(self):
        from istari.radagast.scheduler import run_scheduled

        stop_event = threading.Event()
        stop_event.set()
        runner = CountingRunner()
        code = run_scheduled(
            paths=[self.signal],
            interval_seconds=60,
            state_path=self.state_path,
            clock=FakeClock(),
            runner=runner,
            stop_event=stop_event,
        )
        self.assertEqual(code, 0)
        self.assertEqual(runner.calls, [])
        self.assertFalse(self.state_path.exists())


class OnceModeCliTests(unittest.TestCase):
    """--once runs the real one-pass watch exactly once and records state."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-sched-"))
        self.signal_a = self.tmp / "signal-a.log"
        self.signal_b = self.tmp / "signal-b.log"
        self.signal_a.write_text("alpha signal line\n", encoding="utf-8")
        self.signal_b.write_text("beta signal line\n", encoding="utf-8")
        self.state_path = self.tmp / "state.json"
        self.evidence_path = self.tmp / "state.evidence.md"
        self.kill_switch_path = self.tmp / "state.kill-switch"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_once(self, *extra: str):
        return run_cli(
            "run-scheduled",
            "--once",
            "--interval", "60",
            "--paths", str(self.signal_a), str(self.signal_b),
            "--state", str(self.state_path),
            *extra,
        )

    def test_once_runs_real_watch_once(self):
        result = self.run_once()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("watch ok: 2 signals", result.stdout)
        evidence = self.evidence_path.read_text(encoding="utf-8")
        self.assertEqual(evidence.count(RECORD_HEADING), 1)
        self.assertIn("alpha", evidence)
        self.assertIn("beta", evidence)
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["runs"], 1)
        self.assertEqual(state["last_exit_code"], 0)

    def test_once_accumulates_runs_across_invocations(self):
        first = self.run_once()
        self.assertEqual(first.returncode, 0, first.stderr)
        second = self.run_once()
        self.assertEqual(second.returncode, 0, second.stderr)
        evidence = self.evidence_path.read_text(encoding="utf-8")
        self.assertEqual(evidence.count(RECORD_HEADING), 2)
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["runs"], 2)

    def test_once_propagates_watch_kill_switch_refusal_exit_3(self):
        self.kill_switch_path.write_text("halt\n", encoding="utf-8")
        result = self.run_once()
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(result.stderr, KILL_SWITCH_REFUSAL + "\n")
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["runs"], 1)
        self.assertEqual(state["last_exit_code"], 3)
        self.assertEqual(state["last_status"], "exit 3")

    def test_missing_paths_argument_exit_2(self):
        result = run_cli(
            "run-scheduled",
            "--interval", "60",
            "--state", str(self.state_path),
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--paths", result.stderr)


class EmitLaunchdTests(unittest.TestCase):
    """emit-launchd prints a valid plist and never invokes launchctl."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-sched-"))
        self.signal_a = self.tmp / "signal-a.log"
        self.signal_b = self.tmp / "signal-b.log"
        self.signal_a.write_text("alpha\n", encoding="utf-8")
        self.signal_b.write_text("beta\n", encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_emit_stdout_is_valid_plist_with_configured_interval(self):
        result = run_cli(
            "emit-launchd",
            "--interval", "120",
            "--paths", str(self.signal_a), str(self.signal_b),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        plist = plistlib.loads(result.stdout.encode("utf-8"))
        self.assertEqual(plist["StartInterval"], 120)
        self.assertEqual(plist["Label"], "sh.istari.radagast.watch")
        program = plist["ProgramArguments"]
        self.assertIn("run-scheduled", program)
        self.assertIn("--once", program)
        self.assertIn("--interval", program)
        self.assertIn("120", program)
        self.assertIn(str(self.signal_a), program)
        self.assertIn(str(self.signal_b), program)

    def test_emit_out_file_writes_plist_and_keeps_stdout_empty(self):
        out_path = self.tmp / "job.plist"
        result = run_cli(
            "emit-launchd",
            "--interval", "300",
            "--paths", str(self.signal_a),
            "--out", str(out_path),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        plist = plistlib.loads(out_path.read_bytes())
        self.assertEqual(plist["StartInterval"], 300)

    def test_emit_label_option_is_honoured(self):
        result = run_cli(
            "emit-launchd",
            "--interval", "60",
            "--paths", str(self.signal_a),
            "--label", "com.example.custom-radagast",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        plist = plistlib.loads(result.stdout.encode("utf-8"))
        self.assertEqual(plist["Label"], "com.example.custom-radagast")

    def test_emit_never_invokes_launchctl(self):
        from istari.radagast import scheduler

        calls: list = []

        def fake_run(*args, **kwargs):
            calls.append(("run", args))
            raise AssertionError("subprocess.run invoked by emit-launchd")

        def fake_popen(*args, **kwargs):
            calls.append(("popen", args))
            raise AssertionError("subprocess.Popen invoked by emit-launchd")

        original_run = subprocess.run
        original_popen = subprocess.Popen
        subprocess.run = fake_run  # type: ignore[assignment]
        subprocess.Popen = fake_popen  # type: ignore[assignment]
        try:
            with contextlib.redirect_stdout(io.StringIO()) as captured:
                code = scheduler.main(
                    [
                        "emit-launchd",
                        "--interval", "60",
                        "--paths", str(self.signal_a),
                    ]
                )
        finally:
            subprocess.run = original_run  # type: ignore[assignment]
            subprocess.Popen = original_popen  # type: ignore[assignment]
        self.assertEqual(code, 0)
        self.assertEqual(calls, [])
        # The plist was printed to stdout, not installed anywhere.
        plist = plistlib.loads(captured.getvalue().encode("utf-8"))
        self.assertEqual(plist["StartInterval"], 60)

    def test_emit_interval_floor_exit_6(self):
        result = run_cli(
            "emit-launchd",
            "--interval", "10",
            "--paths", str(self.signal_a),
        )
        self.assertEqual(result.returncode, 6, result.stderr)
        self.assertIn("scheduler refused", result.stderr)


class WatchUnchangedTests(unittest.TestCase):
    """The additive dispatch leaves the one-pass watch behaviour intact."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-sched-"))
        self.signal = self.tmp / "signal.log"
        self.signal.write_text("alpha signal line\n", encoding="utf-8")
        self.plan_path = self.tmp / "plan.json"
        self.evidence_path = self.tmp / "evidence.md"
        self.lock_path = self.tmp / "watch.lock"
        self.kill_switch_path = self.tmp / "kill-switch"
        payload = {
            "signals": [
                {"name": "alpha", "path": str(self.signal)}
            ]
        }
        self.plan_path.write_text(json.dumps(payload), encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_watch_cli_still_works_through_new_dispatch(self):
        result = run_cli(
            "watch",
            "--plan", str(self.plan_path),
            "--evidence", str(self.evidence_path),
            "--lock", str(self.lock_path),
            "--kill-switch", str(self.kill_switch_path),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "watch ok: 1 signals\n")
        self.assertFalse(self.lock_path.exists())


class StateDecodeGuardTests(unittest.TestCase):
    """Invalid UTF-8 in the state file is a StateError refusal, not a crash.

    R3-STATE-DECODE-GUARD: ``read_text`` on invalid UTF-8 raises
    ``UnicodeDecodeError`` (a ``ValueError``), which the old
    ``FileNotFoundError``/``OSError`` guard let escape as a traceback with
    exit 1 instead of the documented ``StateError`` refusal (exit 7).
    """

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-sched-"))
        self.signal = self.tmp / "signal.log"
        self.signal.write_text("alpha\n", encoding="utf-8")
        self.state_path = self.tmp / "state.json"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_load_state_invalid_utf8_raises_state_error(self):
        from istari.radagast.scheduler import StateError, load_state

        self.state_path.write_bytes(b"\xff\xfe\x00 not utf-8")
        with self.assertRaises(StateError):
            load_state(self.state_path, 60)

    def test_cli_invalid_utf8_state_exit_7_refusal(self):
        self.state_path.write_bytes(b"\xff\xfe\x00 not utf-8")
        result = run_cli(
            "run-scheduled",
            "--once",
            "--interval", "60",
            "--paths", str(self.signal),
            "--state", str(self.state_path),
        )
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertIn("scheduler refused", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        # The refused state file is left untouched.
        self.assertEqual(
            self.state_path.read_bytes(), b"\xff\xfe\x00 not utf-8"
        )

    def test_cli_malformed_json_state_exit_7_refusal(self):
        self.state_path.write_text("{ not json", encoding="utf-8")
        result = run_cli(
            "run-scheduled",
            "--once",
            "--interval", "60",
            "--paths", str(self.signal),
            "--state", str(self.state_path),
        )
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertIn("scheduler refused", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_cli_unreadable_state_exit_7_refusal(self):
        # A directory where the state file belongs is unreadable (OSError).
        self.state_path.mkdir()
        result = run_cli(
            "run-scheduled",
            "--once",
            "--interval", "60",
            "--paths", str(self.signal),
            "--state", str(self.state_path),
        )
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertIn("scheduler refused", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_write_state_atomic_unwritable_parent_raises_state_error(self):
        from istari.radagast.scheduler import (
            StateError,
            empty_state,
            write_state_atomic,
        )

        read_only = self.tmp / "read-only"
        read_only.mkdir()
        os.chmod(read_only, 0o500)
        try:
            with self.assertRaises(StateError):
                write_state_atomic(
                    read_only / "state.json", empty_state(60)
                )
            # No temp file is left behind after the refusal.
            leftovers = [
                path for path in read_only.iterdir() if ".tmp." in path.name
            ]
            self.assertEqual(leftovers, [])
        finally:
            os.chmod(read_only, 0o700)


class GracefulStopExitCodeTests(unittest.TestCase):
    """R4-001: a graceful stop reflects the most recent pass failure.

    Previously a continuous run whose last pass failed still exited 0 on
    graceful stop; the failure was only recorded in the state file.
    """

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-sched-"))
        self.signal = self.tmp / "signal.log"
        self.signal.write_text("alpha\n", encoding="utf-8")
        self.state_path = self.tmp / "state.json"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_graceful_stop_returns_last_pass_failure_code(self):
        from istari.radagast.scheduler import run_scheduled

        stop_event = threading.Event()
        runner = CountingRunner(code=5, stop_after=2, stop_event=stop_event)
        code = run_scheduled(
            paths=[self.signal],
            interval_seconds=60,
            state_path=self.state_path,
            clock=FakeClock(),
            runner=runner,
            stop_event=stop_event,
        )
        self.assertEqual(code, 5)
        self.assertEqual(runner.calls, [0, 1])
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["last_exit_code"], 5)
        self.assertEqual(state["last_status"], "exit 5")

    def test_graceful_stop_returns_zero_when_last_pass_succeeded(self):
        from istari.radagast.scheduler import run_scheduled

        stop_event = threading.Event()
        calls: list[int] = []

        def runner(pass_index: int) -> int:
            calls.append(pass_index)
            if len(calls) >= 2:
                stop_event.set()
            # First pass fails, second (most recent) succeeds.
            return 5 if pass_index == 0 else 0

        code = run_scheduled(
            paths=[self.signal],
            interval_seconds=60,
            state_path=self.state_path,
            clock=FakeClock(),
            runner=runner,
            stop_event=stop_event,
        )
        self.assertEqual(code, 0)
        self.assertEqual(calls, [0, 1])
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["last_exit_code"], 0)
        self.assertEqual(state["last_status"], "ok")

    def test_graceful_stop_without_any_pass_returns_zero(self):
        from istari.radagast.scheduler import run_scheduled

        stop_event = threading.Event()
        stop_event.set()
        code = run_scheduled(
            paths=[self.signal],
            interval_seconds=60,
            state_path=self.state_path,
            clock=FakeClock(),
            runner=CountingRunner(),
            stop_event=stop_event,
        )
        self.assertEqual(code, 0)


class PlanWriteRefusalTests(unittest.TestCase):
    """R4-002: an unwritable plan parent is a clean refusal, not a traceback.

    ``make_watch_runner`` wrote the derived plan file with a plain
    ``Path.write_text``; a missing/read-only parent escaped as a raw
    ``OSError`` traceback instead of the documented refusal exit code.
    """

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-sched-"))
        self.signal = self.tmp / "signal.log"
        self.signal.write_text("alpha\n", encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_make_watch_runner_refuses_unwritable_plan_parent(self):
        from istari.radagast.scheduler import (
            StateError,
            make_watch_runner,
        )

        read_only = self.tmp / "read-only"
        read_only.mkdir()
        os.chmod(read_only, 0o500)
        runner = make_watch_runner(
            [self.signal],
            plan_path=read_only / "state.plan.json",
            evidence_path=read_only / "state.evidence.md",
            lock_path=read_only / "state.lock",
            kill_switch_path=read_only / "state.kill-switch",
        )
        try:
            with self.assertRaises(StateError):
                runner(0)
        finally:
            os.chmod(read_only, 0o700)

    def test_cli_plan_write_refusal_exit_7(self):
        read_only = self.tmp / "read-only"
        read_only.mkdir()
        os.chmod(read_only, 0o500)
        try:
            result = run_cli(
                "run-scheduled",
                "--once",
                "--interval", "60",
                "--paths", str(self.signal),
                "--state", str(read_only / "state.json"),
            )
        finally:
            os.chmod(read_only, 0o700)
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertIn("scheduler refused", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


class StatePlacementTests(unittest.TestCase):
    """S3: the scheduler state file and its derived plan/evidence/lock/
    kill-switch paths must live outside any Git worktree and outside the
    watched tree. ``--state-dir`` overrides the per-user default; any
    resolved path inside a worktree or the watched tree is refused
    fail-closed (exit 10) before any state is read or written."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-sched-state-"))
        self.watched = self.tmp / "watched"
        self.watched.mkdir()
        self.signal = self.watched / "signal.log"
        self.signal.write_text("alpha signal line\n", encoding="utf-8")
        # A fake Git worktree: a directory containing ``.git``.
        self.repo = self.tmp / "fake-repo"
        (self.repo / ".git").mkdir(parents=True)
        self.home = self.tmp / "home"
        self.xdg = self.tmp / "xdg-state"
        self.state_dir = self.tmp / "state-dir"
        self.env_extra = {
            "HOME": str(self.home),
            "XDG_STATE_HOME": str(self.xdg),
        }
        # Default footprint names; the old cwd-default contract could
        # drop these in the repository working tree — the test removes
        # its own footprint. The legacy cwd-default names use the full
        # state stem (``radagast-state.*``); the new contract derives
        # them from the state-dir default (``radagast.*``).
        self.repo_artifacts = [
            "radagast-state.json",
            "radagast.plan.json",
            "radagast.evidence.md",
            "radagast.lock",
            "radagast.kill-switch",
            "radagast-state.plan.json",
            "radagast-state.evidence.md",
            "radagast-state.lock",
            "radagast-state.kill-switch",
        ]

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
        for name in self.repo_artifacts:
            path = REPO_ROOT / name
            if path.exists():
                path.unlink()

    def expected_default_state_dir(self) -> Path:
        if sys.platform == "darwin":
            return self.home / "Library" / "Application Support" / "istari"
        return self.xdg / "istari"

    def run_scheduled_cli(self, *extra: str, env_extra: dict | None = None):
        return run_cli(
            "run-scheduled",
            "--once",
            "--interval", "60",
            "--paths", str(self.signal),
            *extra,
            env_extra=env_extra,
        )

    def test_default_state_resolves_outside_the_repo(self):
        result = self.run_scheduled_cli(env_extra=self.env_extra)
        self.assertEqual(result.returncode, 0, result.stderr)
        default_dir = self.expected_default_state_dir()
        state_path = default_dir / "radagast-state.json"
        self.assertTrue(state_path.is_file(), result.stdout)
        state = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["runs"], 1)
        self.assertEqual(state["last_status"], "ok")
        # The derived plan/evidence/lock/kill-switch sit next to the
        # state file, outside the repository.
        self.assertTrue((default_dir / "radagast-state.plan.json").is_file())
        self.assertTrue(
            (default_dir / "radagast-state.evidence.md").is_file()
        )
        self.assertNotIn(REPO_ROOT, default_dir.parents)
        for name in self.repo_artifacts:
            self.assertFalse((REPO_ROOT / name).exists())

    def test_explicit_state_dir_option_works(self):
        result = self.run_scheduled_cli("--state-dir", str(self.state_dir))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(
            (self.state_dir / "radagast-state.json").is_file()
        )
        self.assertTrue(
            (self.state_dir / "radagast-state.evidence.md").is_file()
        )
        state = json.loads(
            (self.state_dir / "radagast-state.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(state["runs"], 1)

    def test_explicit_state_inside_git_worktree_refused(self):
        state_path = self.repo / "radagast-state.json"
        result = self.run_scheduled_cli("--state", str(state_path))
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("scheduler refused", result.stderr)
        self.assertIn("worktree", result.stderr)
        # Fail closed: no state and no derived path written.
        self.assertFalse(state_path.exists())
        self.assertFalse((self.repo / "radagast-state.evidence.md").exists())
        self.assertFalse((self.repo / "radagast-state.lock").exists())

    def test_explicit_state_ancestor_inside_git_worktree_refused(self):
        state_path = self.repo / "nested" / "deep" / "radagast-state.json"
        result = self.run_scheduled_cli("--state", str(state_path))
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("worktree", result.stderr)
        self.assertFalse((self.repo / "nested").exists())

    def test_state_dir_inside_git_worktree_refused(self):
        result = self.run_scheduled_cli(
            "--state-dir", str(self.repo / "state")
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("scheduler refused", result.stderr)
        self.assertFalse((self.repo / "state").exists())

    def test_explicit_state_inside_watched_tree_refused(self):
        # The watched path is a directory: a state file nested inside
        # it is inside the watched tree.
        nested = self.watched / "nested"
        nested.mkdir()
        state_path = nested / "radagast-state.json"
        result = run_cli(
            "run-scheduled",
            "--once",
            "--interval", "60",
            "--paths", str(self.watched),
            "--state", str(state_path),
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("scheduler refused", result.stderr)
        self.assertIn("watched tree", result.stderr)
        self.assertFalse(state_path.exists())
        self.assertFalse((nested / "radagast-state.evidence.md").exists())

    def test_directory_watched_path_with_state_inside_it_refused(self):
        # The watched path is a directory: any state file inside it is
        # inside the watched tree.
        result = run_cli(
            "run-scheduled",
            "--once",
            "--interval", "60",
            "--paths", str(self.watched),
            "--state", str(self.watched / "radagast-state.json"),
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("watched tree", result.stderr)
        self.assertFalse((self.watched / "radagast-state.json").exists())

    def test_library_refuses_state_inside_worktree_before_any_io(self):
        from istari.radagast.scheduler import run_scheduled
        from istari.radagast.watch import StatePlacementError

        state_path = self.repo / "radagast-state.json"
        runner = CountingRunner()
        with self.assertRaises(StatePlacementError) as ctx:
            run_scheduled(
                paths=[self.signal],
                interval_seconds=60,
                state_path=state_path,
                clock=FakeClock(),
                runner=runner,
            )
        self.assertIn("worktree", str(ctx.exception))
        # Refusal happens before any pass and before any state read or
        # write.
        self.assertEqual(runner.calls, [])
        self.assertFalse(state_path.exists())

    def test_explicit_state_never_touches_default_state_dir(self):
        env = {"HOME": str(self.repo), "XDG_STATE_HOME": str(self.repo)}
        result = self.run_scheduled_cli(
            "--state", str(self.tmp / "state.json"), env_extra=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(p.name for p in self.repo.iterdir()), [".git"])

    def test_outside_explicit_state_keeps_prior_behavior(self):
        # PRESERVE: an explicit --state outside a worktree and the
        # watched tree keeps the prior pass behavior and exit codes.
        state_path = self.tmp / "state.json"
        result = run_cli(
            "run-scheduled",
            "--once",
            "--interval", "60",
            "--paths", str(self.signal),
            "--state", str(state_path),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("watch ok: 1 signals", result.stdout)
        state = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["runs"], 1)
        self.assertEqual(state["last_exit_code"], 0)

    def test_run_scheduled_help_documents_state_dir(self):
        result = run_cli("run-scheduled", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        # argparse wraps help lines; compare on whitespace-normalized text.
        help_text = " ".join(result.stdout.split())
        self.assertIn("--state-dir", help_text)
        self.assertIn("Git worktree", help_text)


if __name__ == "__main__":
    unittest.main()