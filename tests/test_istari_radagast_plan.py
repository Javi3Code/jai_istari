"""Tests for the designed-but-inert Radagast monitoring plan (Loop 1 / T1).

Every test here asserts observable behaviour of the public interface only:
the plan is inert, advisory-only and escalates to a human. Nothing in this
module may start a scheduler, spawn a process, touch the network or read
files at import time.
"""

import ast
import subprocess
import sys
import unittest
from pathlib import Path

from istari.radagast.monitor_plan import (
    LocalSignal,
    MonitorPlanError,
    MonitorSchedule,
    build_monitoring_plan,
    describe,
)


class InvalidScheduleTests(unittest.TestCase):
    def test_invalid_schedule_rejected(self):
        # interval below the 60-second floor
        with self.assertRaises(MonitorPlanError):
            MonitorSchedule(interval_seconds=30, window_seconds=30).validate()
        # window larger than the interval
        with self.assertRaises(MonitorPlanError):
            MonitorSchedule(interval_seconds=60, window_seconds=120).validate()
        # zero or negative window
        with self.assertRaises(MonitorPlanError):
            MonitorSchedule(interval_seconds=60, window_seconds=0).validate()
        with self.assertRaises(MonitorPlanError):
            MonitorSchedule(interval_seconds=60, window_seconds=-5).validate()
        # enabled must be a bool, not a truthy non-bool
        with self.assertRaises(MonitorPlanError):
            MonitorSchedule(
                interval_seconds=60, window_seconds=60, enabled="yes"
            ).validate()
        # a valid schedule passes validation
        MonitorSchedule(
            interval_seconds=300, window_seconds=300, enabled=False,
            kill_switch=True,
        ).validate()


class UnsafeSignalTests(unittest.TestCase):
    def test_unsafe_signal_pattern_rejected(self):
        bad_patterns = [
            "../etc/passwd",          # traversal
            "evidence/../secret",     # embedded traversal
            "/etc/passwd",            # absolute path
            "~/secret",               # home expansion
            "evidence/\x00log",       # control character
            "evidence/\nlog",         # newline
            "",                       # empty
        ]
        for pattern in bad_patterns:
            with self.subTest(pattern=pattern):
                with self.assertRaises(MonitorPlanError):
                    LocalSignal(source="harness-evidence", path_pattern=pattern)

    def test_unknown_signal_source_rejected(self):
        with self.assertRaises(MonitorPlanError):
            LocalSignal(source="internet", path_pattern="evidence/log.md")

    def test_valid_signal_accepted(self):
        signal = LocalSignal(
            source="istari-state", path_pattern="state/last_run.json"
        )
        signal.validate()
        self.assertTrue(signal.read_only)


class InertPlanTests(unittest.TestCase):
    def test_plan_is_inert_and_advisory_only(self):
        schedule = MonitorSchedule(
            interval_seconds=300, window_seconds=300, enabled=False,
            kill_switch=True,
        )
        signals = [
            LocalSignal(source="harness-evidence", path_pattern="evidence/*.md"),
            LocalSignal(source="istari-state", path_pattern="state/last_run.json"),
        ]
        plan = build_monitoring_plan(schedule, signals)
        self.assertEqual(plan["status"], "designed")
        self.assertFalse(plan["scheduled"])
        self.assertFalse(plan["network"])
        self.assertTrue(plan["advisory_only"])
        self.assertEqual(plan["escalation"], "human")
        self.assertFalse(plan["auto_remediation"])
        self.assertEqual(len(plan["signals"]), 2)
        # deterministic: same inputs produce an identical dict
        again = build_monitoring_plan(schedule, signals)
        self.assertEqual(plan, again)
        # an enabled schedule is still inert: no scheduler exists
        enabled = MonitorSchedule(
            interval_seconds=300, window_seconds=300, enabled=True,
            kill_switch=True,
        )
        enabled_plan = build_monitoring_plan(enabled, signals)
        self.assertFalse(enabled_plan["scheduled"])
        self.assertEqual(enabled_plan["status"], "designed")

    def test_describe_states_no_scheduler_and_no_ebpf(self):
        text = describe()
        self.assertIn("no scheduler", text.lower())
        self.assertIn("ebpf", text.lower())
        self.assertIn("local", text.lower())


class NoSideEffectsTests(unittest.TestCase):
    ALLOWED_IMPORTS = {"__future__", "re", "dataclasses", "typing"}

    def test_monitor_plan_imports_are_inert(self):
        # The new module may only import inert stdlib pieces: no
        # subprocess, socket, http, urllib, sched, threading or friends.
        source = Path("istari/radagast/monitor_plan.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    self.assertIn(root, self.ALLOWED_IMPORTS, alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    root = node.module.split(".")[0]
                    self.assertIn(root, self.ALLOWED_IMPORTS, node.module)

    def test_import_starts_no_threads_or_binds_scheduler_modules(self):
        # Importing the new module in a fresh interpreter must not start
        # threads (no watcher/scheduler) and must not bind any
        # process/network/scheduler module in its namespace.
        code = (
            "import sys, threading;"
            "import istari.radagast.monitor_plan as m;"
            "assert threading.active_count() == 1, 'threads started at import';"
            "bad = [k for k, v in vars(m).items()"
            "       if type(v).__name__ == 'module'"
            "       and v.__name__.split('.')[0] in"
            "       ('subprocess', 'socket', 'http', 'urllib', 'sched',"
            "        'multiprocessing', 'asyncio', 'threading')];"
            "print('CLEAN' if not bad else 'FORBIDDEN:' + ','.join(bad))"
        )
        result = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True, text=True, timeout=30,
            cwd=".",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "CLEAN")


if __name__ == "__main__":
    unittest.main()