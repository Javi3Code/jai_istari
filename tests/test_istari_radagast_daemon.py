"""Tests for the Radagast resident daemon (B6 / S1-S4).

Every test asserts observable behaviour of the daemon's public interface
only: the pre-pass gate check (kill switch, single-instance lock) with
skip recording, fake-clock repeated runs (no real sleeping), reuse of
the one-pass watch (spy and real evidence), bounded runs, graceful stop
via stop event and SIGTERM, and the explicit CLI dispatch
(``python3 -m istari.radagast daemon``) with no auto-start and no
service install. The existing watch and scheduler surfaces are pinned
unchanged by the additive dispatch.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

RECORD_HEADING = "## Radagast watch record"
SKIP_KILL_SWITCH = "kill switch present"
SKIP_LOCK = "already running"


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
    """Deterministic clock: sleep advances time, never really sleeps.

    ``on_sleep`` (optional) runs at every sleep, letting a test change
    the gate state between passes without any real waiting.
    """

    def __init__(self, start: float = 0.0, on_sleep=None) -> None:
        self.time = start
        self.slept: list[float] = []
        self._on_sleep = on_sleep

    def now(self) -> float:
        return self.time

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.time += seconds
        if self._on_sleep is not None:
            self._on_sleep()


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


class DaemonTestBase(unittest.TestCase):
    """Shared fixtures: a real plan/signal and the four watch paths."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-daemon-"))
        self.signal = self.tmp / "signal.log"
        self.signal.write_text("alpha signal line\n", encoding="utf-8")
        self.plan_path = self.tmp / "plan.json"
        self.plan_path.write_text(
            json.dumps(
                {"signals": [{"name": "alpha", "path": str(self.signal)}]}
            ),
            encoding="utf-8",
        )
        self.evidence_path = self.tmp / "evidence.md"
        self.lock_path = self.tmp / "watch.lock"
        self.kill_switch_path = self.tmp / "kill-switch"
        self.state_path = self.tmp / "daemon-state.json"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_daemon(self, **kwargs):
        from istari.radagast.daemon import run_daemon

        params = dict(
            plan_path=self.plan_path,
            evidence_path=self.evidence_path,
            lock_path=self.lock_path,
            kill_switch_path=self.kill_switch_path,
            interval_seconds=60,
            state_path=self.state_path,
        )
        params.update(kwargs)
        return run_daemon(**params)

    def read_state(self) -> dict:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def daemon_args(self, *extra: str) -> list[str]:
        return [
            "daemon",
            "--plan", str(self.plan_path),
            "--evidence", str(self.evidence_path),
            "--lock", str(self.lock_path),
            "--kill-switch", str(self.kill_switch_path),
            "--state", str(self.state_path),
            *extra,
        ]


class DaemonImportTests(unittest.TestCase):
    """The daemon module exists and exposes the documented surface."""

    def test_daemon_module_imports_and_exports(self):
        from istari.radagast import daemon

        for name in (
            "run_daemon",
            "check_gates",
            "make_watch_pass_runner",
            "DEFAULT_STATE_FILENAME",
            "SKIP_REASON_KILL_SWITCH",
            "SKIP_REASON_LOCK",
            "build_parser",
            "main",
        ):
            with self.subTest(name=name):
                self.assertTrue(hasattr(daemon, name))

    def test_package_exports_exit_pass_error(self):
        """F4: EXIT_PASS_ERROR is part of the package's public surface
        and is the same constant the daemon defines."""
        from istari.radagast import EXIT_PASS_ERROR
        from istari.radagast import daemon

        self.assertEqual(EXIT_PASS_ERROR, daemon.EXIT_PASS_ERROR)
        self.assertEqual(EXIT_PASS_ERROR, 9)

    def test_package_exports_daemon_surface_additively(self):
        from istari import radagast

        self.assertTrue(callable(radagast.run_daemon))
        self.assertTrue(callable(radagast.check_gates))
        self.assertTrue(callable(radagast.make_watch_pass_runner))
        self.assertTrue(hasattr(radagast, "daemon"))
        # Pre-existing surfaces are untouched by the additive export.
        from harness.flows import sanitize_evidence

        self.assertIs(radagast.main, sanitize_evidence.main)
        self.assertTrue(callable(radagast.run_scheduled))
        self.assertTrue(callable(radagast.run_watch))


class IntervalFloorTests(DaemonTestBase):
    """Intervals below the documented floor are refused, never daemoned."""

    def test_library_refuses_interval_below_floor(self):
        from istari.radagast.scheduler import IntervalBelowFloorError

        runner = CountingRunner()
        with self.assertRaises(IntervalBelowFloorError) as ctx:
            self.run_daemon(
                interval_seconds=59, clock=FakeClock(), runner=runner
            )
        self.assertIn("60", str(ctx.exception))
        # Refusal happens before any pass and before any state is written.
        self.assertEqual(runner.calls, [])
        self.assertFalse(self.state_path.exists())

    def test_cli_refuses_interval_below_floor_exit_6(self):
        result = run_cli(
            *self.daemon_args("--interval", "30", "--max-passes", "1")
        )
        self.assertEqual(result.returncode, 6, result.stderr)
        self.assertIn("daemon refused", result.stderr)
        self.assertIn("60", result.stderr)
        self.assertFalse(self.state_path.exists())


class GateSkipTests(DaemonTestBase):
    """S2: the kill-switch and lock gates are checked before every pass."""

    def test_kill_switch_skips_pass_and_records_reason(self):
        self.kill_switch_path.write_text("halt\n", encoding="utf-8")
        runner = CountingRunner()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.run_daemon(
                clock=FakeClock(), runner=runner, max_passes=1
            )
        self.assertEqual(code, 0)
        # The watch never runs while the kill switch is active.
        self.assertEqual(runner.calls, [])
        self.assertFalse(self.evidence_path.exists())
        self.assertIn("daemon skip: kill switch present", err.getvalue())
        state = self.read_state()
        self.assertEqual(state["runs"], 0)
        self.assertEqual(state["skips"], 1)
        self.assertEqual(state["last_skip"]["reason"], SKIP_KILL_SWITCH)
        parsed = datetime.fromisoformat(
            state["last_skip"]["at"].replace("Z", "+00:00")
        )
        self.assertIsNotNone(parsed.tzinfo)

    def test_lock_skips_pass_and_records_reason(self):
        self.lock_path.write_text("12345\n", encoding="utf-8")
        runner = CountingRunner()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.run_daemon(
                clock=FakeClock(), runner=runner, max_passes=1
            )
        self.assertEqual(code, 0)
        self.assertEqual(runner.calls, [])
        self.assertFalse(self.evidence_path.exists())
        self.assertIn("daemon skip: already running", err.getvalue())
        state = self.read_state()
        self.assertEqual(state["runs"], 0)
        self.assertEqual(state["skips"], 1)
        self.assertEqual(state["last_skip"]["reason"], SKIP_LOCK)

    def test_kill_switch_takes_precedence_over_lock(self):
        self.kill_switch_path.write_text("halt\n", encoding="utf-8")
        self.lock_path.write_text("12345\n", encoding="utf-8")
        reason = None
        from istari.radagast.daemon import check_gates

        reason = check_gates(
            kill_switch_path=self.kill_switch_path,
            lock_path=self.lock_path,
        )
        self.assertEqual(reason, SKIP_KILL_SWITCH)

    def test_gates_clear_returns_no_reason(self):
        from istari.radagast.daemon import check_gates

        reason = check_gates(
            kill_switch_path=self.kill_switch_path,
            lock_path=self.lock_path,
        )
        self.assertIsNone(reason)

    def test_pass_runs_when_gates_clear(self):
        runner = CountingRunner()
        code = self.run_daemon(
            clock=FakeClock(), runner=runner, max_passes=2
        )
        self.assertEqual(code, 0)
        self.assertEqual(runner.calls, [0, 1])
        state = self.read_state()
        self.assertEqual(state["runs"], 2)
        self.assertEqual(state["skips"], 0)
        self.assertIsNone(state["last_skip"])
        self.assertEqual(state["last_status"], "ok")
        self.assertEqual(state["last_exit_code"], 0)
        # One interval wait between the two passes.
        self.assertEqual(runner.calls, [0, 1])

    def test_skip_then_gates_clear_runs_next_pass(self):
        self.kill_switch_path.write_text("halt\n", encoding="utf-8")

        def clear_kill_switch():
            self.kill_switch_path.unlink()

        clock = FakeClock(on_sleep=clear_kill_switch)
        runner = CountingRunner()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.run_daemon(
                clock=clock, runner=runner, max_passes=2
            )
        self.assertEqual(code, 0)
        # First attempt skipped at the gate, second attempt ran.
        self.assertEqual(runner.calls, [0])
        self.assertEqual(clock.slept, [60.0])
        state = self.read_state()
        self.assertEqual(state["runs"], 1)
        self.assertEqual(state["skips"], 1)
        self.assertEqual(state["last_skip"]["reason"], SKIP_KILL_SWITCH)
        self.assertEqual(state["last_status"], "ok")
        self.assertIn("daemon skip: kill switch present", err.getvalue())

    def test_dangling_symlink_kill_switch_skips_pass(self):
        os.symlink(str(self.tmp / "no-such-target"), str(self.kill_switch_path))
        runner = CountingRunner()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.run_daemon(clock=FakeClock(), runner=runner, max_passes=1)
        self.assertEqual(code, 0)
        self.assertEqual(runner.calls, [])
        self.assertIn("daemon skip: kill switch present", err.getvalue())

    def test_gate_appearing_mid_run_skips_next_pass(self):
        def raise_kill_switch():
            self.kill_switch_path.write_text("halt\n", encoding="utf-8")
        clock = FakeClock(on_sleep=raise_kill_switch)
        runner = CountingRunner()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.run_daemon(clock=clock, runner=runner, max_passes=2)
        self.assertEqual(code, 0)
        self.assertEqual(runner.calls, [0])
        state = self.read_state()
        self.assertEqual(state["runs"], 1)
        self.assertEqual(state["skips"], 1)


class ShutdownTests(DaemonTestBase):
    """S1/S4: clean shutdown stops the loop; bounded runs return codes."""

    def test_stop_event_halts_loop_after_current_pass(self):
        stop_event = threading.Event()
        runner = CountingRunner(stop_after=2, stop_event=stop_event)
        code = self.run_daemon(
            clock=FakeClock(), runner=runner, stop_event=stop_event
        )
        self.assertEqual(code, 0)
        self.assertEqual(runner.calls, [0, 1])
        state = self.read_state()
        self.assertEqual(state["runs"], 2)
        self.assertIsNone(state["next_due"])

    def test_preset_stop_event_runs_no_pass_and_records_final_state(self):
        """R3-B: the top-of-loop stop break records the final state."""
        stop_event = threading.Event()
        stop_event.set()
        runner = CountingRunner()
        code = self.run_daemon(
            clock=FakeClock(), runner=runner, stop_event=stop_event
        )
        self.assertEqual(code, 0)
        self.assertEqual(runner.calls, [])
        state = self.read_state()
        self.assertEqual(state["runs"], 0)
        self.assertIsNone(state["next_due"])

    def test_bounded_run_returns_last_pass_exit_code(self):
        codes = iter([0, 5])

        def runner(pass_index: int) -> int:
            return next(codes)

        code = self.run_daemon(
            clock=FakeClock(), runner=runner, max_passes=2
        )
        self.assertEqual(code, 5)
        state = self.read_state()
        self.assertEqual(state["last_exit_code"], 5)
        self.assertEqual(state["last_status"], "exit 5")
        self.assertIsNone(state["next_due"])


class WatchReuseTests(DaemonTestBase):
    """S1/S4: the daemon reuses the existing one-pass watch, never a copy."""

    def test_default_pass_reuses_watch_run_watch(self):
        from istari.radagast import daemon

        calls: list[dict] = []

        def spy_run_watch(**kwargs):
            calls.append(kwargs)
            return 0

        original = daemon.run_watch
        daemon.run_watch = spy_run_watch
        try:
            code = self.run_daemon(
                clock=FakeClock(), max_passes=1
            )
        finally:
            daemon.run_watch = original
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["plan_path"], self.plan_path)
        self.assertEqual(calls[0]["evidence_path"], self.evidence_path)
        self.assertEqual(calls[0]["lock_path"], self.lock_path)
        self.assertEqual(
            calls[0]["kill_switch_path"], self.kill_switch_path
        )

    def test_make_watch_pass_runner_delegates_to_run_watch(self):
        from istari.radagast import daemon

        calls: list[dict] = []

        def spy_run_watch(**kwargs):
            calls.append(kwargs)
            return 0

        original = daemon.run_watch
        daemon.run_watch = spy_run_watch
        try:
            runner = daemon.make_watch_pass_runner(
                plan_path=self.plan_path,
                evidence_path=self.evidence_path,
                lock_path=self.lock_path,
                kill_switch_path=self.kill_switch_path,
            )
            code = runner(0)
        finally:
            daemon.run_watch = original
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 1)

    def test_real_watch_appends_one_record_per_pass(self):
        """End-to-end: the daemon runs the real one-pass watch."""
        clock = FakeClock()
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.run_daemon(clock=clock, max_passes=2)
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue().count("watch ok: 1 signals"), 2)
        evidence = self.evidence_path.read_text(encoding="utf-8")
        self.assertEqual(evidence.count(RECORD_HEADING), 2)
        self.assertIn("alpha signal line", evidence)
        state = self.read_state()
        self.assertEqual(state["runs"], 2)
        self.assertEqual(state["skips"], 0)
        self.assertEqual(clock.slept, [60.0])
        # The watch released its lock after the last pass.
        self.assertFalse(self.lock_path.exists())


class CliDaemonTests(DaemonTestBase):
    """S3: the explicit CLI runs the resident loop, bounded or not."""

    def test_cli_bounded_run_executes_real_watch(self):
        result = run_cli(
            *self.daemon_args("--interval", "60", "--max-passes", "1")
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("watch ok: 1 signals", result.stdout)
        evidence = self.evidence_path.read_text(encoding="utf-8")
        self.assertEqual(evidence.count(RECORD_HEADING), 1)
        state = self.read_state()
        self.assertEqual(state["runs"], 1)
        self.assertEqual(state["last_status"], "ok")
        self.assertIsNone(state["next_due"])

    def test_cli_bounded_runs_accumulate_state(self):
        first = run_cli(
            *self.daemon_args("--interval", "60", "--max-passes", "1")
        )
        self.assertEqual(first.returncode, 0, first.stderr)
        second = run_cli(
            *self.daemon_args("--interval", "60", "--max-passes", "1")
        )
        self.assertEqual(second.returncode, 0, second.stderr)
        evidence = self.evidence_path.read_text(encoding="utf-8")
        self.assertEqual(evidence.count(RECORD_HEADING), 2)
        state = self.read_state()
        self.assertEqual(state["runs"], 2)

    def test_cli_kill_switch_skip_records_and_exits_zero(self):
        self.kill_switch_path.write_text("halt\n", encoding="utf-8")
        result = run_cli(
            *self.daemon_args("--interval", "60", "--max-passes", "1")
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("daemon skip: kill switch present", result.stderr)
        self.assertFalse(self.evidence_path.exists())
        state = self.read_state()
        self.assertEqual(state["runs"], 0)
        self.assertEqual(state["skips"], 1)
        self.assertEqual(state["last_skip"]["reason"], SKIP_KILL_SWITCH)

    def test_cli_all_error_bounded_run_exits_9(self):
        """F2/T2 probe: a bounded run whose every pass errors exits
        EXIT_PASS_ERROR (9) through the CLI, and the failure is still
        recorded in the state file."""
        from istari.radagast import daemon

        # A plan that is not valid UTF-8 makes every pass raise inside
        # the real watch (UnicodeDecodeError is not a WatchError, so it
        # propagates to the daemon's pass-error containment); the gates
        # stay clear so the attempt runs and errors. A single bounded
        # pass keeps the probe free of the real inter-pass interval wait
        # (the floor is 60 s), and one errored pass is an all-error run.
        bad_plan = self.tmp / "bad-plan.json"
        bad_plan.write_bytes(b"\xff\xfe not utf-8")
        result = run_cli(
            "daemon",
            "--plan", str(bad_plan),
            "--evidence", str(self.evidence_path),
            "--lock", str(self.lock_path),
            "--kill-switch", str(self.kill_switch_path),
            "--state", str(self.state_path),
            "--interval", "60",
            "--max-passes", "1",
        )
        self.assertEqual(result.returncode, daemon.EXIT_PASS_ERROR)
        self.assertEqual(result.returncode, 9)
        self.assertIn("daemon pass error:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        state = self.read_state()
        self.assertEqual(state["runs"], 1)
        self.assertEqual(state["last_status"], "error")
        self.assertIsNone(state["last_exit_code"])

    def test_cli_missing_interval_exit_2(self):
        # --interval stays required: a missing required argument is an
        # argparse error (exit 2). The path flags (--plan and friends)
        # are no longer required — each defaults into the state
        # directory (S3) — so the missing-argument contract is pinned
        # through --interval instead.
        result = run_cli(
            "daemon",
            "--plan", str(self.plan_path),
            "--evidence", str(self.evidence_path),
            "--lock", str(self.lock_path),
            "--kill-switch", str(self.kill_switch_path),
            "--state", str(self.state_path),
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--interval", result.stderr)

    def test_cli_malformed_state_exit_7(self):
        self.state_path.write_text("{ not json", encoding="utf-8")
        result = run_cli(
            *self.daemon_args("--interval", "60", "--max-passes", "1")
        )
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertIn("daemon refused", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        # The refused state file is left untouched.
        self.assertEqual(
            self.state_path.read_text(encoding="utf-8"), "{ not json"
        )

    def test_cli_invalid_utf8_state_exit_7(self):
        self.state_path.write_bytes(b"\xff\xfe\x00 not utf-8")
        result = run_cli(
            *self.daemon_args("--interval", "60", "--max-passes", "1")
        )
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertIn("daemon refused", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


class GracefulSignalTests(DaemonTestBase):
    """S1: SIGTERM stops the resident loop cleanly after the current pass."""

    def test_cli_sigterm_stops_loop_gracefully(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        proc = subprocess.Popen(
            [
                sys.executable, "-m", "istari.radagast", "daemon",
                "--plan", str(self.plan_path),
                "--evidence", str(self.evidence_path),
                "--lock", str(self.lock_path),
                "--kill-switch", str(self.kill_switch_path),
                "--state", str(self.state_path),
                "--interval", "60",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=str(REPO_ROOT),
            env=env,
        )
        try:
            deadline = time.monotonic() + 30
            while (
                not self.evidence_path.exists()
                and proc.poll() is None
                and time.monotonic() < deadline
            ):
                time.sleep(0.05)
            self.assertTrue(
                self.evidence_path.exists(),
                "daemon never produced the first watch record",
            )
            proc.send_signal(signal.SIGTERM)
            _stdout, stderr = proc.communicate(timeout=30)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        self.assertEqual(proc.returncode, 0, stderr)
        evidence = self.evidence_path.read_text(encoding="utf-8")
        self.assertEqual(evidence.count(RECORD_HEADING), 1)
        state = self.read_state()
        self.assertEqual(state["runs"], 1)
        self.assertIsNone(state["next_due"])


class MaxPassesValidationTests(DaemonTestBase):
    """R3-A / R4-DAEMON-MAX-PASSES-ZERO-RUNS-A-PASS: --max-passes 0 or
    negative is refused before any pass runs; the refusal is not mapped
    to the interval exit code (R3-J)."""

    def test_library_refuses_max_passes_zero(self):
        from istari.radagast.scheduler import SchedulerError

        runner = CountingRunner()
        with self.assertRaises(SchedulerError) as ctx:
            self.run_daemon(
                clock=FakeClock(), runner=runner, max_passes=0
            )
        self.assertIn("max_passes", str(ctx.exception))
        # Refusal happens before any pass and before any state is written.
        self.assertEqual(runner.calls, [])
        self.assertFalse(self.state_path.exists())

    def test_library_refuses_negative_max_passes(self):
        from istari.radagast.scheduler import SchedulerError

        runner = CountingRunner()
        with self.assertRaises(SchedulerError) as ctx:
            self.run_daemon(
                clock=FakeClock(), runner=runner, max_passes=-3
            )
        self.assertIn("max_passes", str(ctx.exception))
        self.assertEqual(runner.calls, [])
        self.assertFalse(self.state_path.exists())

    def test_cli_max_passes_zero_refused_exit_8(self):
        result = run_cli(
            *self.daemon_args("--interval", "60", "--max-passes", "0")
        )
        # R3-J: a non-interval SchedulerError is not an interval refusal.
        self.assertEqual(result.returncode, 8, result.stderr)
        self.assertIn("daemon refused", result.stderr)
        self.assertIn("max_passes", result.stderr)
        # No pass ran and no state was written.
        self.assertFalse(self.evidence_path.exists())
        self.assertFalse(self.state_path.exists())

    def test_cli_max_passes_negative_refused_exit_8(self):
        result = run_cli(
            *self.daemon_args("--interval", "60", "--max-passes", "-3")
        )
        self.assertEqual(result.returncode, 8, result.stderr)
        self.assertIn("daemon refused", result.stderr)
        self.assertIn("max_passes", result.stderr)
        self.assertFalse(self.evidence_path.exists())
        self.assertFalse(self.state_path.exists())


class SignalHandlerRestoreTests(DaemonTestBase):
    """R3-C: main() restores the process-wide signal handlers it took."""

    def test_main_restores_sigint_sigterm_handlers(self):
        from istari.radagast import daemon

        before_int = signal.getsignal(signal.SIGINT)
        before_term = signal.getsignal(signal.SIGTERM)
        code = daemon.main(
            self.daemon_args("--interval", "60", "--max-passes", "1")
        )
        self.assertEqual(code, 0)
        self.assertIs(signal.getsignal(signal.SIGINT), before_int)
        self.assertIs(signal.getsignal(signal.SIGTERM), before_term)


class PassExceptionBoundaryTests(DaemonTestBase):
    """R4-DAEMON-PASS-EXCEPTION-BOUNDARY: a pass exception is contained;
    the loop survives and the error is recorded in the state."""

    def test_pass_exception_contained_loop_continues(self):
        calls: list[int] = []

        def runner(pass_index: int) -> int:
            calls.append(pass_index)
            if len(calls) == 1:
                raise RuntimeError("boom")
            return 0

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.run_daemon(
                clock=FakeClock(), runner=runner, max_passes=3
            )
        self.assertEqual(code, 0)
        # The loop survived the failing pass and ran the remaining ones.
        self.assertEqual(calls, [0, 1, 2])
        self.assertIn("daemon pass error: boom", err.getvalue())
        state = self.read_state()
        self.assertEqual(state["runs"], 3)
        self.assertEqual(state["last_status"], "ok")
        self.assertIsNone(state["last_error"])

    def test_pass_exception_recorded_in_state(self):
        from istari.radagast import daemon

        def runner(pass_index: int) -> int:
            raise RuntimeError("boom")

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.run_daemon(
                clock=FakeClock(), runner=runner, max_passes=2
            )
        # R3-DAEMON-ALL-ERROR-EXIT-ZERO: every pass errored, so the
        # run must not report success.
        self.assertNotEqual(code, 0)
        self.assertEqual(code, daemon.EXIT_PASS_ERROR)
        state = self.read_state()
        self.assertEqual(state["runs"], 2)
        self.assertEqual(state["last_status"], "error")
        self.assertEqual(state["last_error"], "boom")
        self.assertIsNone(state["last_exit_code"])

    def test_bounded_run_all_passes_error_exits_non_zero(self):
        """R3-DAEMON-ALL-ERROR-EXIT-ZERO: when every pass of a bounded
        run raises, the process must not report success: the exit code
        is non-zero (EXIT_PASS_ERROR) while the failure is still
        recorded in the state file and on stderr."""
        from istari.radagast import daemon

        def runner(pass_index: int) -> int:
            raise RuntimeError("boom")

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.run_daemon(
                clock=FakeClock(), runner=runner, max_passes=3
            )
        self.assertNotEqual(code, 0)
        self.assertEqual(code, daemon.EXIT_PASS_ERROR)
        state = self.read_state()
        self.assertEqual(state["runs"], 3)
        self.assertEqual(state["last_status"], "error")
        self.assertEqual(state["last_error"], "boom")
        self.assertIsNone(state["last_exit_code"])
        self.assertIn("daemon pass error: boom", err.getvalue())

    def test_bounded_run_error_after_success_surfaces_error_code(self):
        """The most recent executed pass owns the exit code: a pass that
        raises after a successful one surfaces EXIT_PASS_ERROR instead
        of the stale success code."""
        from istari.radagast import daemon

        calls: list[int] = []

        def runner(pass_index: int) -> int:
            calls.append(pass_index)
            if len(calls) == 2:
                raise RuntimeError("boom")
            return 0

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = self.run_daemon(
                clock=FakeClock(), runner=runner, max_passes=2
            )
        self.assertEqual(code, daemon.EXIT_PASS_ERROR)
        self.assertEqual(calls, [0, 1])
        state = self.read_state()
        self.assertEqual(state["runs"], 2)
        self.assertEqual(state["last_status"], "error")

    def test_keyboard_interrupt_still_propagates(self):
        """Containment must not swallow Ctrl-C: KeyboardInterrupt is a
        BaseException and still stops the daemon."""

        def runner(pass_index: int) -> int:
            raise KeyboardInterrupt()

        with self.assertRaises(KeyboardInterrupt):
            self.run_daemon(
                clock=FakeClock(), runner=runner, max_passes=2
            )

    def test_system_exit_still_propagates(self):
        """Containment must not swallow SystemExit: like KeyboardInterrupt
        it is a BaseException and still stops the daemon, with its exit
        code intact."""

        def runner(pass_index: int) -> int:
            raise SystemExit(3)

        with self.assertRaises(SystemExit) as ctx:
            self.run_daemon(
                clock=FakeClock(), runner=runner, max_passes=2
            )
        self.assertEqual(ctx.exception.code, 3)


class StateWriteFailureTests(DaemonTestBase):
    """R4-DAEMON-STATE-WRITE-ABORTS-LOOP: a state-write failure is
    reported and the daemon keeps running."""

    def test_state_write_failure_does_not_abort_loop(self):
        from istari.radagast import daemon

        real_write = daemon.write_state_atomic
        calls = {"n": 0}

        def flaky_write(state_path, state):
            calls["n"] += 1
            if calls["n"] == 1:
                raise daemon.StateError("state unwritable: simulated")
            real_write(state_path, state)

        daemon.write_state_atomic = flaky_write
        try:
            runner = CountingRunner()
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = self.run_daemon(
                    clock=FakeClock(), runner=runner, max_passes=2
                )
        finally:
            daemon.write_state_atomic = real_write
        self.assertEqual(code, 0)
        # The loop survived the failed write and ran both passes.
        self.assertEqual(runner.calls, [0, 1])
        self.assertIn("daemon state write failed", err.getvalue())
        state = self.read_state()
        self.assertEqual(state["runs"], 2)

    def test_state_write_failure_on_stop_break_does_not_abort(self):
        from istari.radagast import daemon

        def failing_write(state_path, state):
            raise daemon.StateError("state unwritable: simulated")

        original = daemon.write_state_atomic
        daemon.write_state_atomic = failing_write
        try:
            stop_event = threading.Event()
            stop_event.set()
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = self.run_daemon(
                    clock=FakeClock(),
                    runner=CountingRunner(),
                    stop_event=stop_event,
                )
        finally:
            daemon.write_state_atomic = original
        self.assertEqual(code, 0)
        self.assertIn("daemon state write failed", err.getvalue())
        self.assertFalse(self.state_path.exists())


class SkipBackoffTests(DaemonTestBase):
    """R4-DAEMON-SKIP-STATE-REWRITES-EVERY-INTERVAL: a blocked gate
    backs off with a capped exponential wait and throttles state writes
    instead of rewriting the full state on every interval."""

    def _run_blocked(self, max_passes: int):
        from istari.radagast import daemon

        self.kill_switch_path.write_text("halt\n", encoding="utf-8")
        writes: list[dict] = []
        real_write = daemon.write_state_atomic

        def counting_write(state_path, state):
            writes.append(json.loads(json.dumps(state)))
            real_write(state_path, state)

        daemon.write_state_atomic = counting_write
        try:
            clock = FakeClock()
            runner = CountingRunner()
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = self.run_daemon(
                    clock=clock, runner=runner, max_passes=max_passes
                )
        finally:
            daemon.write_state_atomic = real_write
        return code, clock, runner, writes

    def test_skip_streak_backs_off_and_throttles_state_writes(self):
        code, clock, runner, writes = self._run_blocked(max_passes=8)
        self.assertEqual(code, 0)
        # The watch never runs while the kill switch is active.
        self.assertEqual(runner.calls, [])
        # Capped exponential backoff between blocked attempts.
        self.assertEqual(
            clock.slept,
            [60.0, 120.0, 240.0, 480.0, 960.0, 1920.0, 3600.0],
        )
        # State writes are throttled: skips 1, 2 and 4 (powers of two)
        # plus the bounded final record — not one full rewrite per skip.
        self.assertEqual(len(writes), 4)
        state = self.read_state()
        self.assertEqual(state["skips"], 8)
        self.assertEqual(state["runs"], 0)
        self.assertEqual(state["last_skip"]["reason"], SKIP_KILL_SWITCH)
        self.assertIsNone(state["next_due"])

    def test_skip_backoff_is_capped(self):
        code, clock, runner, writes = self._run_blocked(max_passes=10)
        self.assertEqual(code, 0)
        self.assertEqual(runner.calls, [])
        # The wait never exceeds the cap, however long the block lasts.
        self.assertEqual(
            clock.slept,
            [60.0, 120.0, 240.0, 480.0, 960.0, 1920.0,
             3600.0, 3600.0, 3600.0],
        )
        self.assertEqual(self.read_state()["skips"], 10)

    def test_skip_reason_change_forces_state_write(self):
        from istari.radagast import daemon

        self.kill_switch_path.write_text("halt\n", encoding="utf-8")
        # Pre-seed the skip counter: skip 1 lands on 4 (a power of two,
        # written anyway), skip 2 lands on 5 — not a power of two — so
        # only the reason change can force that mid-streak write.
        self.state_path.write_text(
            json.dumps({"skips": 3, "runs": 0}), encoding="utf-8"
        )

        def swap_gates():
            if self.kill_switch_path.exists():
                self.kill_switch_path.unlink()
            self.lock_path.write_text("12345\n", encoding="utf-8")

        writes: list[dict] = []
        real_write = daemon.write_state_atomic

        def counting_write(state_path, state):
            writes.append(json.loads(json.dumps(state)))
            real_write(state_path, state)

        daemon.write_state_atomic = counting_write
        try:
            clock = FakeClock(on_sleep=swap_gates)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = self.run_daemon(
                    clock=clock, runner=CountingRunner(), max_passes=3
                )
        finally:
            daemon.write_state_atomic = real_write
        self.assertEqual(code, 0)
        # Skip 1 (kill switch, count 4) writes; skip 2 (lock, count 5)
        # writes because the reason changed even though the count is not
        # a power of two; skip 3 (count 6, same reason) does not write;
        # the bounded end writes the final record.
        self.assertEqual(len(writes), 3)
        self.assertEqual(writes[0]["last_skip"]["reason"], SKIP_KILL_SWITCH)
        self.assertEqual(writes[1]["last_skip"]["reason"], SKIP_LOCK)
        state = self.read_state()
        self.assertEqual(state["skips"], 6)
        self.assertEqual(state["last_skip"]["reason"], SKIP_LOCK)


class NoAutoStartTests(DaemonTestBase):
    """S3: no auto-start, no background process beyond the daemon's loop."""

    def test_import_starts_no_thread(self):
        script = (
            "import sys, threading;"
            "before = threading.active_count();"
            "import istari.radagast.daemon;"
            "after = threading.active_count();"
            "sys.exit(0 if after == before else 1)"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        result = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=str(REPO_ROOT),
            env=env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_daemon_main_never_spawns_subprocess(self):
        from istari.radagast import daemon

        calls: list = []

        def fake_run(*args, **kwargs):
            calls.append(("run", args))
            raise AssertionError("subprocess.run invoked by the daemon")

        def fake_popen(*args, **kwargs):
            calls.append(("popen", args))
            raise AssertionError("subprocess.Popen invoked by the daemon")

        original_run = subprocess.run
        original_popen = subprocess.Popen
        subprocess.run = fake_run  # type: ignore[assignment]
        subprocess.Popen = fake_popen  # type: ignore[assignment]
        try:
            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = daemon.main(
                    self.daemon_args("--interval", "60", "--max-passes", "1")
                )
        finally:
            subprocess.run = original_run  # type: ignore[assignment]
            subprocess.Popen = original_popen  # type: ignore[assignment]
        self.assertEqual(code, 0, err.getvalue())
        self.assertEqual(calls, [])


class StatePlacementTests(DaemonTestBase):
    """S3: the daemon state file and the default evidence/lock/kill-switch
    paths must live outside any Git worktree and outside the watched
    tree. ``--state-dir`` overrides the per-user default; any resolved
    path inside a worktree or the watched tree is refused fail-closed
    (exit 10) before any state is read or written."""

    def setUp(self):
        super().setUp()
        # A watched tree: a directory holding the plan's signal.
        self.watched = self.tmp / "watched"
        self.watched.mkdir()
        self.watched_signal = self.watched / "signal.log"
        self.watched_signal.write_text("beta signal line\n", encoding="utf-8")
        self.watched_plan = self.tmp / "watched-plan.json"
        self.watched_plan.write_text(
            json.dumps(
                {
                    "signals": [
                        {
                            "name": "watched-dir",
                            "path": str(self.watched),
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        # A fake Git worktree: a directory containing ``.git``.
        self.fake_repo = self.tmp / "fake-repo"
        self.fake_repo.mkdir()
        (self.fake_repo / ".git").mkdir()
        self.home = self.tmp / "home"
        self.xdg = self.tmp / "xdg-state"
        self.explicit_state_dir = self.tmp / "state-dir"
        self.env_extra = {
            "HOME": str(self.home),
            "XDG_STATE_HOME": str(self.xdg),
        }
        # Default footprint names; the old cwd-default contract could
        # drop these in the repository working tree — the test removes
        # its own footprint.
        self.repo_artifacts = [
            "radagast-daemon-state.json",
            "daemon.plan.json",
            "daemon.evidence.md",
            "daemon.lock",
            "daemon.kill-switch",
        ]

    def tearDown(self):
        super().tearDown()
        for name in self.repo_artifacts:
            path = REPO_ROOT / name
            if path.exists():
                path.unlink()

    def expected_default_state_dir(self) -> Path:
        if sys.platform == "darwin":
            return self.home / "Library" / "Application Support" / "istari"
        return self.xdg / "istari"

    def test_default_state_resolves_outside_the_repo(self):
        result = run_cli(
            "daemon",
            "--plan", str(self.plan_path),
            "--interval", "60",
            "--max-passes", "1",
            env_extra=self.env_extra,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        default_dir = self.expected_default_state_dir()
        state_path = default_dir / "radagast-daemon-state.json"
        self.assertTrue(state_path.is_file(), result.stderr)
        state = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["runs"], 1)
        self.assertEqual(state["last_status"], "ok")
        # The default evidence/lock/kill-switch also live in the state
        # directory, outside the repository working tree.
        self.assertTrue((default_dir / "daemon.evidence.md").is_file())
        self.assertFalse((default_dir / "daemon.lock").exists())
        self.assertNotIn(REPO_ROOT, default_dir.parents)
        for name in self.repo_artifacts:
            self.assertFalse((REPO_ROOT / name).exists())

    def test_explicit_state_dir_option_works(self):
        result = run_cli(
            "daemon",
            "--plan", str(self.plan_path),
            "--state-dir", str(self.explicit_state_dir),
            "--interval", "60",
            "--max-passes", "1",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(
            (self.explicit_state_dir / "radagast-daemon-state.json").is_file()
        )
        self.assertTrue(
            (self.explicit_state_dir / "daemon.evidence.md").is_file()
        )

    def test_explicit_state_inside_git_worktree_refused(self):
        state_path = self.fake_repo / "radagast-daemon-state.json"
        result = run_cli(
            "daemon",
            "--plan", str(self.plan_path),
            "--evidence", str(self.evidence_path),
            "--lock", str(self.lock_path),
            "--kill-switch", str(self.kill_switch_path),
            "--state", str(state_path),
            "--interval", "60",
            "--max-passes", "1",
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("daemon refused", result.stderr)
        self.assertIn("worktree", result.stderr)
        # Fail closed: no state, evidence or lock written.
        self.assertFalse(state_path.exists())
        self.assertFalse(self.evidence_path.exists())
        self.assertFalse(self.lock_path.exists())

    def test_explicit_state_inside_watched_tree_refused(self):
        # The plan's watched path is the watched directory: a state
        # file inside it is inside the watched tree.
        state_path = self.watched / "radagast-daemon-state.json"
        result = run_cli(
            "daemon",
            "--plan", str(self.watched_plan),
            "--evidence", str(self.evidence_path),
            "--lock", str(self.lock_path),
            "--kill-switch", str(self.kill_switch_path),
            "--state", str(state_path),
            "--interval", "60",
            "--max-passes", "1",
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("daemon refused", result.stderr)
        self.assertIn("watched tree", result.stderr)
        self.assertFalse(state_path.exists())
        self.assertFalse(self.evidence_path.exists())

    def test_library_refuses_state_inside_worktree_before_any_io(self):
        from istari.radagast.daemon import run_daemon
        from istari.radagast.watch import StatePlacementError

        runner = CountingRunner()
        with self.assertRaises(StatePlacementError) as ctx:
            self.run_daemon(
                state_path=self.fake_repo / "daemon-state.json",
                clock=FakeClock(),
                runner=runner,
            )
        self.assertIn("worktree", str(ctx.exception))
        # Refusal happens before any pass and before any state read or
        # write.
        self.assertEqual(runner.calls, [])
        self.assertFalse(self.state_path.exists())
        self.assertFalse(self.evidence_path.exists())

    def test_all_explicit_paths_never_touch_default_state_dir(self):
        # R1-001: all-explicit never touches the default state dir.
        env = {"HOME": str(self.fake_repo), "XDG_STATE_HOME": str(self.fake_repo)}
        result = run_cli(*self.daemon_args(
            "--interval", "60", "--max-passes", "1"), env_extra=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            sorted(p.name for p in self.fake_repo.iterdir()), [".git"])

    def test_outside_explicit_state_keeps_prior_behavior(self):
        # PRESERVE: an explicit --state outside a worktree and the
        # watched tree keeps the prior bounded-run behavior.
        result = run_cli(
            *self.daemon_args("--interval", "60", "--max-passes", "1")
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("watch ok: 1 signals", result.stdout)
        state = self.read_state()
        self.assertEqual(state["runs"], 1)
        self.assertEqual(state["last_status"], "ok")

    def test_daemon_help_documents_state_dir(self):
        result = run_cli("daemon", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        # argparse wraps help lines; compare on whitespace-normalized text.
        help_text = " ".join(result.stdout.split())
        self.assertIn("--state-dir", help_text)
        self.assertIn("Git worktree", help_text)


if __name__ == "__main__":
    unittest.main()