"""Tests for the Radagast one-pass local watch (T2 / S5, S8).

Every test here asserts observable behaviour of the public operator CLI
(``python3 -m istari.radagast watch ...``) only: exit codes, exact stdout
and stderr, append-only sanitized evidence, untouched evidence on refusal,
atomic single-instance lock creation and release, and read-only signals.
The watch is one-pass, local, stdlib-only: no daemon, no scheduler, no
network, no subprocess spawned by the watch itself.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

RECORD_HEADING = "## Radagast watch record"
KILL_SWITCH_REFUSAL = "watch refused: kill switch present"
LOCK_REFUSAL = "watch refused: already running"


def run_cli(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-m", "istari.radagast", *args],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(REPO_ROOT),
        env=env,
    )


class WatchCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-watch-"))
        self.plan_path = self.tmp / "plan.json"
        self.evidence_path = self.tmp / "evidence.md"
        self.lock_path = self.tmp / "watch.lock"
        self.kill_switch_path = self.tmp / "kill-switch"
        self.signal_a = self.tmp / "signal-a.log"
        self.signal_b = self.tmp / "signal-b.log"
        self.signal_a.write_text("alpha signal line\n", encoding="utf-8")
        self.signal_b.write_text("beta signal line\n", encoding="utf-8")
        self.write_plan([("alpha", self.signal_a), ("beta", self.signal_b)])

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_plan(self, signals, raw: str | None = None):
        if raw is not None:
            self.plan_path.write_text(raw, encoding="utf-8")
            return
        payload = {
            "signals": [
                {"name": name, "path": str(path)} for name, path in signals
            ]
        }
        self.plan_path.write_text(json.dumps(payload), encoding="utf-8")

    def watch_args(self):
        return [
            "watch",
            "--plan", str(self.plan_path),
            "--evidence", str(self.evidence_path),
            "--lock", str(self.lock_path),
            "--kill-switch", str(self.kill_switch_path),
        ]

    # ------------------------------------------------------------------
    # Argument handling (argparse contract)
    # ------------------------------------------------------------------

    def test_missing_arguments_exit_2(self):
        # No subcommand at all.
        result = run_cli()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("usage", result.stderr.lower())
        # Missing required --plan.
        result = run_cli(
            "watch",
            "--evidence", str(self.evidence_path),
            "--lock", str(self.lock_path),
            "--kill-switch", str(self.kill_switch_path),
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--plan", result.stderr)
        # Unknown argument.
        result = run_cli(*self.watch_args(), "--bogus", "x")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("unrecognized", result.stderr.lower())
        # Unknown subcommand.
        result = run_cli("frobnicate")
        self.assertEqual(result.returncode, 2, result.stderr)

    # ------------------------------------------------------------------
    # Kill switch (exit 3)
    # ------------------------------------------------------------------

    def test_kill_switch_present_refuses_exit_3(self):
        self.evidence_path.write_text("existing evidence\n", encoding="utf-8")
        self.kill_switch_path.write_text("halt\n", encoding="utf-8")
        result = run_cli(*self.watch_args())
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(result.stderr, KILL_SWITCH_REFUSAL + "\n")
        self.assertEqual(result.stdout, "")
        # Evidence untouched, no lock file created.
        self.assertEqual(
            self.evidence_path.read_text(encoding="utf-8"),
            "existing evidence\n",
        )
        self.assertFalse(self.lock_path.exists())

    # ------------------------------------------------------------------
    # Single-instance lock (exit 4)
    # ------------------------------------------------------------------

    def test_existing_lock_refuses_exit_4(self):
        self.evidence_path.write_text("existing evidence\n", encoding="utf-8")
        self.lock_path.write_text("9999\n", encoding="utf-8")
        result = run_cli(*self.watch_args())
        self.assertEqual(result.returncode, 4, result.stderr)
        self.assertEqual(result.stderr, LOCK_REFUSAL + "\n")
        self.assertEqual(result.stdout, "")
        # Evidence untouched; the pre-existing lock is not removed.
        self.assertEqual(
            self.evidence_path.read_text(encoding="utf-8"),
            "existing evidence\n",
        )
        self.assertTrue(self.lock_path.exists())

    # ------------------------------------------------------------------
    # Success path (exit 0): append-only record, lock removed, stdout
    # ------------------------------------------------------------------

    def test_success_appends_one_record_and_removes_lock(self):
        result = run_cli(*self.watch_args())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "watch ok: 2 signals\n")
        self.assertEqual(result.stderr, "")
        evidence = self.evidence_path.read_text(encoding="utf-8")
        self.assertEqual(evidence.count(RECORD_HEADING), 1)
        self.assertIn("alpha", evidence)
        self.assertIn("beta", evidence)
        # The lock is removed at the end of a successful pass.
        self.assertFalse(self.lock_path.exists())

    def test_success_is_append_only_across_two_passes(self):
        first = run_cli(*self.watch_args())
        self.assertEqual(first.returncode, 0, first.stderr)
        first_record = self.evidence_path.read_text(encoding="utf-8")
        second = run_cli(*self.watch_args())
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(second.stdout, "watch ok: 2 signals\n")
        evidence = self.evidence_path.read_text(encoding="utf-8")
        # Two records; the first pass record is still present verbatim.
        self.assertEqual(evidence.count(RECORD_HEADING), 2)
        self.assertTrue(evidence.startswith(first_record))
        self.assertFalse(self.lock_path.exists())

    def test_signals_are_read_only(self):
        before = {
            path: (path.read_text(encoding="utf-8"), path.stat().st_mtime_ns)
            for path in (self.signal_a, self.signal_b)
        }
        result = run_cli(*self.watch_args())
        self.assertEqual(result.returncode, 0, result.stderr)
        for path, (text, mtime) in before.items():
            self.assertEqual(path.read_text(encoding="utf-8"), text)
            self.assertEqual(path.stat().st_mtime_ns, mtime)

    # ------------------------------------------------------------------
    # Refusals naming the offending plan or signal (exit 5)
    # ------------------------------------------------------------------

    def test_malformed_plan_json_exit_5(self):
        self.evidence_path.write_text("existing evidence\n", encoding="utf-8")
        self.write_plan(None, raw="{ this is not json")
        result = run_cli(*self.watch_args())
        self.assertEqual(result.returncode, 5, result.stderr)
        self.assertIn("watch refused", result.stderr)
        self.assertIn("plan", result.stderr.lower())
        self.assertEqual(
            self.evidence_path.read_text(encoding="utf-8"),
            "existing evidence\n",
        )
        # The lock created for this pass is removed again.
        self.assertFalse(self.lock_path.exists())

    def test_missing_plan_file_exit_5(self):
        self.evidence_path.write_text("existing evidence\n", encoding="utf-8")
        self.plan_path.unlink()
        result = run_cli(*self.watch_args())
        self.assertEqual(result.returncode, 5, result.stderr)
        self.assertIn("watch refused", result.stderr)
        self.assertIn(str(self.plan_path), result.stderr)
        self.assertEqual(
            self.evidence_path.read_text(encoding="utf-8"),
            "existing evidence\n",
        )
        self.assertFalse(self.lock_path.exists())

    def test_missing_signal_file_exit_5_names_signal(self):
        self.evidence_path.write_text("existing evidence\n", encoding="utf-8")
        missing = self.tmp / "gone.log"
        self.write_plan([("alpha", self.signal_a), ("ghost", missing)])
        result = run_cli(*self.watch_args())
        self.assertEqual(result.returncode, 5, result.stderr)
        self.assertIn("watch refused", result.stderr)
        # The offending signal is named by name or by path.
        self.assertTrue(
            "ghost" in result.stderr or str(missing) in result.stderr,
            result.stderr,
        )
        self.assertEqual(
            self.evidence_path.read_text(encoding="utf-8"),
            "existing evidence\n",
        )
        self.assertFalse(self.lock_path.exists())

    def test_unreadable_signal_directory_exit_5(self):
        self.evidence_path.write_text("existing evidence\n", encoding="utf-8")
        directory = self.tmp / "a-directory"
        directory.mkdir()
        self.write_plan([("blocked", directory)])
        result = run_cli(*self.watch_args())
        self.assertEqual(result.returncode, 5, result.stderr)
        self.assertIn("watch refused", result.stderr)
        self.assertIn("blocked", result.stderr)
        self.assertEqual(
            self.evidence_path.read_text(encoding="utf-8"),
            "existing evidence\n",
        )
        self.assertFalse(self.lock_path.exists())


if __name__ == "__main__":
    unittest.main()