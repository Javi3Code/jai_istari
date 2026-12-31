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


def filesystem_folds_case_independently() -> bool:
    """Independently probe whether this filesystem folds case (R1-002).

    Creates a directory and checks whether a matching case variant of
    the SAME name is visible on this filesystem. Never consults the
    module under test, so it is an independent expectation for the
    watch module's own probe.
    """
    probe_dir = Path(tempfile.mkdtemp(prefix="istari-case-fold-probe-"))
    try:
        name = "IstariFoldProbe"
        (probe_dir / name).mkdir()
        return (probe_dir / name.lower()).exists()
    finally:
        shutil.rmtree(probe_dir, ignore_errors=True)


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
        # Unknown argument.
        result = run_cli(*self.watch_args(), "--bogus", "x")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("unrecognized", result.stderr.lower())
        # Unknown subcommand.
        result = run_cli("frobnicate")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_path_flags_default_from_the_state_dir_not_cwd(self):
        # S3: the watch path flags are no longer required — each one
        # defaults into the per-user state directory, so a bare watch
        # with a plan never touches the repository working tree.
        self.assertEqual(
            (REPO_ROOT / "watch.evidence.md").exists(), False
        )
        result = run_cli(
            "watch",
            "--plan", str(self.plan_path),
            "--state-dir", str(self.tmp / "state-dir"),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(
            (self.tmp / "state-dir" / "watch.evidence.md").is_file()
        )
        self.assertFalse((REPO_ROOT / "watch.evidence.md").exists())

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

    def test_kill_switch_present_precedes_malformed_plan_exit_3(self):
        self.kill_switch_path.write_text("halt\n", encoding="utf-8")
        self.write_plan(None, raw="{ this is not json")
        result = run_cli(*self.watch_args())
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(result.stderr, KILL_SWITCH_REFUSAL + "\n")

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


class StatePlacementHelperTests(unittest.TestCase):
    """S3: the shared state-placement helpers (watch module)."""

    def test_default_state_dir_per_platform(self):
        from unittest import mock

        from istari.radagast.watch import default_state_dir

        with mock.patch("sys.platform", "linux"), mock.patch.dict(
            os.environ, {"HOME": "/home/op"}, clear=False
        ):
            os.environ.pop("XDG_STATE_HOME", None)
            self.assertEqual(
                default_state_dir(), Path("/home/op/.local/state/istari")
            )
        with mock.patch("sys.platform", "linux"), mock.patch.dict(
            os.environ,
            {"HOME": "/home/op", "XDG_STATE_HOME": "/xdg/state"},
        ):
            self.assertEqual(default_state_dir(), Path("/xdg/state/istari"))
        with mock.patch("sys.platform", "darwin"), mock.patch.dict(
            os.environ, {"HOME": "/Users/op"}, clear=False
        ):
            self.assertEqual(
                default_state_dir(),
                Path("/Users/op/Library/Application Support/istari"),
            )

    def test_is_inside_git_worktree_detects_self_and_ancestors(self):
        from istari.radagast.watch import is_inside_git_worktree

        tmp = Path(tempfile.mkdtemp(prefix="istari-worktree-helper-"))
        try:
            repo = tmp / "repo"
            (repo / "sub" / "deep").mkdir(parents=True)
            (repo / ".git").mkdir()
            self.assertTrue(is_inside_git_worktree(repo))
            self.assertTrue(
                is_inside_git_worktree(repo / "sub" / "deep" / "state.json")
            )
            self.assertFalse(
                is_inside_git_worktree(tmp / "outside" / "state.json")
            )
            # R1-003: '..' traversal resolving outside is accepted.
            self.assertFalse(is_inside_git_worktree(
                repo / ".." / "outside" / "state.json"))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_validate_state_paths_refuses_worktree_and_watched(self):
        from istari.radagast.watch import (
            StatePlacementError,
            validate_state_paths,
        )

        tmp = Path(tempfile.mkdtemp(prefix="istari-validate-helper-"))
        try:
            repo = tmp / "repo"
            repo.mkdir()
            (repo / ".git").mkdir()
            outside = tmp / "outside"
            outside.mkdir()
            # Outside paths pass.
            validate_state_paths(
                [outside / "state.json", outside / "watch.lock"]
            )
            # A path inside a Git worktree is refused, naming it.
            with self.assertRaises(StatePlacementError) as ctx:
                validate_state_paths([repo / "state.json"])
            self.assertIn(str(repo / "state.json"), str(ctx.exception))
            # A watched directory makes everything inside it refused;
            # an outside path passes even with watched paths declared.
            watched = tmp / "watched"
            watched.mkdir()
            (watched / "signal.log").write_text("alpha\n", encoding="utf-8")
            validate_state_paths(
                [outside / "state.json"], watched_paths=[watched]
            )
            with self.assertRaises(StatePlacementError) as ctx:
                validate_state_paths(
                    [watched / "state.json"], watched_paths=[watched]
                )
            self.assertIn("watched tree", str(ctx.exception))
            # The watched path itself is refused too.
            with self.assertRaises(StatePlacementError):
                validate_state_paths(
                    [watched / "signal.log"], watched_paths=[watched]
                )
            # R1-002: case variants fold on case-insensitive filesystems.
            from istari.radagast.watch import _filesystem_is_case_insensitive
            if _filesystem_is_case_insensitive(watched):
                with self.assertRaises(StatePlacementError):
                    validate_state_paths([watched.parent / "WATCHED" / "state.json"],
                                         watched_paths=[watched])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_resolved_turns_symlink_loop_into_state_placement_refusal(self):
        # R1-005: when Path.resolve raises RuntimeError on a symlink
        # loop (platform behavior), _resolved must convert it into a
        # controlled StatePlacementError — never let it escape.
        from unittest import mock

        from istari.radagast.watch import StatePlacementError, _resolved

        with mock.patch.object(
            Path, "resolve",
            side_effect=RuntimeError("Symlink loop detected"),
        ):
            with self.assertRaises(StatePlacementError) as ctx:
                _resolved(Path("/some/path/under/a/loop"))
        self.assertIn("symlink loop", str(ctx.exception).lower())

    def test_filesystem_case_probe_matches_independent_expectation(self):
        # R1-002 regression: the watch probe must compare matching case
        # variants of the SAME name. On this filesystem its answer must
        # equal the expectation computed independently above.
        from istari.radagast.watch import _filesystem_is_case_insensitive

        self.assertEqual(
            _filesystem_is_case_insensitive(Path(tempfile.gettempdir())),
            filesystem_folds_case_independently(),
        )


class StateDirContractTests(unittest.TestCase):
    """S3: Radagast state lives outside any Git worktree and outside the
    watched tree; ``--state-dir`` overrides the per-user default and any
    resolved path inside a worktree or the watched tree is refused
    fail-closed (exit 10) before any state is read or written."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-radagast-statedir-"))
        # A fake Git worktree: a directory containing ``.git``.
        self.repo = self.tmp / "fake-repo"
        (self.repo / "nested").mkdir(parents=True)
        (self.repo / ".git").mkdir()
        # A watched tree: a directory holding the declared signal.
        self.watched = self.tmp / "watched"
        self.watched.mkdir()
        self.signal = self.watched / "signal.log"
        self.signal.write_text("alpha signal line\n", encoding="utf-8")
        self.plan_path = self.tmp / "plan.json"
        self.plan_path.write_text(
            json.dumps(
                {"signals": [{"name": "alpha", "path": str(self.signal)}]}
            ),
            encoding="utf-8",
        )
        # A plan whose watched path is the watched DIRECTORY itself: any
        # state path inside it is inside the watched tree (S3).
        self.dir_plan_path = self.tmp / "dir-plan.json"
        self.dir_plan_path.write_text(
            json.dumps(
                {
                    "signals": [
                        {"name": "watched-dir", "path": str(self.watched)}
                    ]
                }
            ),
            encoding="utf-8",
        )
        # Controlled per-user environment for the default resolution.
        self.home = self.tmp / "home"
        self.xdg = self.tmp / "xdg-state"
        self.state_dir = self.tmp / "state-dir"
        self.env_extra = {
            "HOME": str(self.home),
            "XDG_STATE_HOME": str(self.xdg),
        }
        # Artifacts the old cwd-default contract could drop in the
        # repository working tree; the test removes its own footprint.
        self.repo_artifacts = [
            "watch.plan.json",
            "watch.evidence.md",
            "watch.lock",
            "watch.kill-switch",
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

    def test_default_state_paths_resolve_outside_the_repo(self):
        result = run_cli(
            "watch",
            "--plan", str(self.plan_path),
            env_extra=self.env_extra,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "watch ok: 1 signals\n")
        default_dir = self.expected_default_state_dir()
        evidence = default_dir / "watch.evidence.md"
        self.assertTrue(evidence.is_file(), result.stdout)
        self.assertIn("alpha", evidence.read_text(encoding="utf-8"))
        # The default resolves outside the repository working tree.
        self.assertNotIn(REPO_ROOT, default_dir.parents)
        for name in self.repo_artifacts:
            self.assertFalse((REPO_ROOT / name).exists())

    def test_explicit_state_dir_option_works(self):
        result = run_cli(
            "watch",
            "--plan", str(self.plan_path),
            "--state-dir", str(self.state_dir),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "watch ok: 1 signals\n")
        evidence = self.state_dir / "watch.evidence.md"
        self.assertTrue(evidence.is_file())
        self.assertIn("alpha", evidence.read_text(encoding="utf-8"))
        # The lock is released at the end of a successful pass.
        self.assertFalse((self.state_dir / "watch.lock").exists())

    def test_explicit_lock_inside_git_worktree_refused(self):
        lock = self.repo / "nested" / "watch.lock"
        evidence = self.tmp / "evidence.md"
        result = run_cli(
            "watch",
            "--plan", str(self.plan_path),
            "--evidence", str(evidence),
            "--lock", str(lock),
            "--kill-switch", str(self.tmp / "kill-switch"),
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("watch refused", result.stderr)
        self.assertIn("worktree", result.stderr)
        # Fail closed: nothing written before the refusal.
        self.assertFalse(lock.exists())
        self.assertFalse(evidence.exists())

    def test_explicit_evidence_ancestor_inside_git_worktree_refused(self):
        evidence = self.repo / "nested" / "deep" / "evidence.md"
        result = run_cli(
            "watch",
            "--plan", str(self.plan_path),
            "--evidence", str(evidence),
            "--lock", str(self.tmp / "watch.lock"),
            "--kill-switch", str(self.tmp / "kill-switch"),
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("worktree", result.stderr)
        self.assertFalse((self.repo / "nested" / "deep").exists())

    def test_state_dir_inside_git_worktree_refused(self):
        result = run_cli(
            "watch",
            "--plan", str(self.plan_path),
            "--state-dir", str(self.repo / "state"),
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("watch refused", result.stderr)
        self.assertFalse((self.repo / "state").exists())

    def test_kill_switch_inside_git_worktree_refused(self):
        kill_switch = self.repo / "kill-switch"
        result = run_cli(
            "watch",
            "--plan", str(self.plan_path),
            "--evidence", str(self.tmp / "evidence.md"),
            "--lock", str(self.tmp / "watch.lock"),
            "--kill-switch", str(kill_switch),
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("worktree", result.stderr)
        self.assertFalse(kill_switch.exists())

    def test_lock_inside_watched_tree_refused(self):
        lock = self.watched / "watch.lock"
        evidence = self.tmp / "evidence.md"
        result = run_cli(
            "watch",
            "--plan", str(self.dir_plan_path),
            "--evidence", str(evidence),
            "--lock", str(lock),
            "--kill-switch", str(self.tmp / "kill-switch"),
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("watch refused", result.stderr)
        self.assertIn("watched tree", result.stderr)
        # Fail closed: no lock created, no evidence written.
        self.assertFalse(lock.exists())
        self.assertFalse(evidence.exists())

    def test_kill_switch_present_inside_watched_tree_refused_exit_3(self):
        # R4-001: kill-switch gate precedes watched-tree placement.
        kill_switch = self.watched / "kill-switch"
        kill_switch.write_text("halt\n", encoding="utf-8")
        result = run_cli(
            "watch",
            "--plan", str(self.dir_plan_path),
            "--evidence", str(self.tmp / "evidence.md"),
            "--lock", str(self.tmp / "watch.lock"),
            "--kill-switch", str(kill_switch),
        )
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(result.stderr, KILL_SWITCH_REFUSAL + "\n")

    def test_outside_explicit_paths_keep_prior_behavior(self):
        # PRESERVE: explicit flags pointing outside a worktree and the
        # watched tree keep the full prior pass behavior.
        evidence = self.tmp / "evidence.md"
        lock = self.tmp / "watch.lock"
        kill_switch = self.tmp / "kill-switch"
        result = run_cli(
            "watch",
            "--plan", str(self.plan_path),
            "--evidence", str(evidence),
            "--lock", str(lock),
            "--kill-switch", str(kill_switch),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "watch ok: 1 signals\n")
        self.assertEqual(
            evidence.read_text(encoding="utf-8").count(RECORD_HEADING), 1
        )
        self.assertFalse(lock.exists())
        self.assertFalse(kill_switch.exists())

    def test_all_explicit_paths_never_touch_default_state_dir(self):
        # R1-001: all-explicit never touches the default state dir.
        env = {"HOME": str(self.repo), "XDG_STATE_HOME": str(self.repo)}
        result = run_cli(
            "watch", "--plan", str(self.plan_path), "--evidence",
            str(self.tmp / "evidence.md"), "--lock", str(self.tmp / "watch.lock"),
            "--kill-switch", str(self.tmp / "kill-switch"), env_extra=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(p.name for p in self.repo.iterdir()), [".git", "nested"])

    def test_watch_help_documents_state_dir(self):
        result = run_cli("watch", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        # argparse wraps help lines; compare on whitespace-normalized text.
        help_text = " ".join(result.stdout.split())
        self.assertIn("--state-dir", help_text)
        self.assertIn("Git worktree", help_text)
        self.assertIn("exit 10", help_text)

    def test_evidence_case_variant_of_watched_tree_refused_exit_10(self):
        # R1-002 regression, UNGATED on the module's own probe: on a
        # case-insensitive filesystem a state path whose ancestor is a
        # case variant of the watched directory name is inside the
        # watched tree and must be refused (exit 10) before anything is
        # read or written. Skip only when this filesystem is
        # independently proven case-sensitive.
        if not filesystem_folds_case_independently():
            self.skipTest(
                "filesystem is case-sensitive: a case-variant path is a "
                "distinct path, not inside the watched tree"
            )
        variant_dir = self.tmp / self.watched.name.upper()
        evidence = variant_dir / "ev.md"
        lock = self.tmp / "watch.lock"
        kill_switch = self.tmp / "kill-switch"
        result = run_cli(
            "watch",
            "--plan", str(self.dir_plan_path),
            "--evidence", str(evidence),
            "--lock", str(lock),
            "--kill-switch", str(kill_switch),
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("watch refused", result.stderr)
        self.assertIn("watched tree", result.stderr)
        # Fail closed: nothing read or written.
        self.assertFalse(evidence.exists())
        self.assertFalse(lock.exists())
        self.assertFalse(kill_switch.exists())
        self.assertTrue(self.signal.is_file())

    def test_forced_case_insensitive_casefold_branch_refused(self):
        # R1-002: the casefold branch of the watched-tree containment
        # check must refuse case-variant state paths end to end on every
        # filesystem: simulate a case-insensitive filesystem by forcing
        # the probe, so the branch is never dead code.
        import contextlib
        import io
        from unittest import mock

        from istari.radagast import watch as watch_module

        variant_dir = self.tmp / self.watched.name.upper()
        evidence = variant_dir / "ev.md"
        argv = [
            "watch",
            "--plan", str(self.dir_plan_path),
            "--evidence", str(evidence),
            "--lock", str(self.tmp / "watch.lock"),
            "--kill-switch", str(self.tmp / "kill-switch"),
        ]
        stderr = io.StringIO()
        stdout = io.StringIO()
        with mock.patch.object(
            watch_module, "_filesystem_is_case_insensitive",
            lambda _: True,
        ), contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(
            stdout
        ):
            code = watch_module.main(argv)
        self.assertEqual(code, 10, stderr.getvalue())
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("watched tree", stderr.getvalue())
        # Fail closed: nothing read or written.
        self.assertFalse(evidence.exists())
        self.assertTrue(self.signal.is_file())

    def test_case_sensitive_watched_volume_not_casefolded(self):
        # R3-001: folding follows the watched path's volume.
        from unittest import mock

        from istari.radagast import watch as watch_module

        variant = self.tmp / self.watched.name.upper() / "ev.md"
        with mock.patch.object(
            watch_module, "_filesystem_is_case_insensitive", lambda _: False
        ):
            self.assertFalse(watch_module.is_inside_watched_tree(
                variant, [self.watched]))

    # ------------------------------------------------------------------
    # R1-004: watched-tree containment before any creation
    # ------------------------------------------------------------------

    def test_state_dir_inside_nonexistent_watched_tree_refused_before_creation(self):
        # R1-004: the watched directory does not exist yet; a descendant
        # state path must still be refused fail-closed BEFORE any
        # directory is created — the CLI must not create the watched
        # directory itself ahead of the containment decision.
        missing_watched = self.tmp / "watched-not-yet"
        missing_plan = self.tmp / "missing-plan.json"
        missing_plan.write_text(
            json.dumps(
                {
                    "signals": [
                        {"name": "watched-dir", "path": str(missing_watched)}
                    ]
                }
            ),
            encoding="utf-8",
        )
        state_dir = missing_watched / "radagast-state"
        result = run_cli(
            "watch",
            "--plan", str(missing_plan),
            "--state-dir", str(state_dir),
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("watch refused", result.stderr)
        self.assertIn("watched tree", result.stderr)
        self.assertEqual(result.stdout, "")
        # Fail closed: nothing created — neither the state directory nor
        # the watched directory itself.
        self.assertFalse(missing_watched.exists())
        self.assertFalse(state_dir.exists())
        # The same refusal holds with explicit flags: no lock and no
        # evidence are created before the watched-tree refusal.
        evidence = missing_watched / "evidence.md"
        lock = missing_watched / "watch.lock"
        kill_switch = missing_watched / "kill-switch"
        result = run_cli(
            "watch",
            "--plan", str(missing_plan),
            "--evidence", str(evidence),
            "--lock", str(lock),
            "--kill-switch", str(kill_switch),
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("watched tree", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertFalse(missing_watched.exists())
        self.assertFalse(evidence.exists())
        self.assertFalse(lock.exists())
        self.assertFalse(kill_switch.exists())

    def test_outside_state_path_with_nonexistent_watched_tree_keeps_working(self):
        # R1-004 PRESERVE: an outside state path whose watched tree does
        # not exist yet keeps working as before: no placement refusal;
        # the pass proceeds to its normal outcome (the declared signal is
        # missing, so the input gate refuses with exit 5, never 10).
        missing_watched = self.tmp / "watched-not-yet-outside"
        missing_plan = self.tmp / "missing-plan-outside.json"
        missing_plan.write_text(
            json.dumps(
                {
                    "signals": [
                        {
                            "name": "alpha",
                            "path": str(missing_watched / "signal.log"),
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        state_dir = self.tmp / "outside-state"
        result = run_cli(
            "watch",
            "--plan", str(missing_plan),
            "--state-dir", str(state_dir),
        )
        self.assertNotEqual(result.returncode, 10, result.stderr)
        self.assertNotIn("watched tree", result.stderr)
        self.assertEqual(result.returncode, 5, result.stderr)
        self.assertIn("watch refused", result.stderr)
        self.assertIn("alpha", result.stderr)
        self.assertEqual(result.stdout, "")
        # The state directory is created as before; no lock is left.
        self.assertTrue(state_dir.is_dir())
        self.assertFalse((state_dir / "watch.lock").exists())

    # ------------------------------------------------------------------
    # R1-005: symlink loop controlled refusal
    # ------------------------------------------------------------------

    def run_with_resolve_loop(self, argv, loop_dir):
        """Run the watch CLI in-process with ``Path.resolve`` raising
        ``RuntimeError`` for any path at or under ``loop_dir``.

        R1-005 seam: on some platforms ``Path.resolve`` raises
        ``RuntimeError`` on a symlink loop; the watch must convert that
        into a controlled refusal (clear stderr, non-zero exit, no
        traceback, nothing written), never an unhandled traceback.
        """
        import contextlib
        import io
        from unittest import mock

        from istari.radagast import watch as watch_module

        real_resolve = Path.resolve
        loop_text = str(loop_dir)

        def fake_resolve(self, strict=False):
            text = str(self)
            if text == loop_text or text.startswith(loop_text + os.sep):
                raise RuntimeError("Symlink loop detected")
            return real_resolve(self, strict=strict)

        stderr = io.StringIO()
        stdout = io.StringIO()
        with mock.patch.object(
            Path, "resolve", fake_resolve
        ), contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(
            stdout
        ):
            code = watch_module.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_symlink_loop_in_state_path_controlled_refusal(self):
        # R1-005: a symlink loop in a state path is a controlled
        # fail-closed refusal: exit 10, clear stderr, no traceback,
        # nothing written.
        loop_dir = self.tmp / "loop-state"
        loop_dir.mkdir()
        (loop_dir / "selflink").symlink_to(loop_dir / "selflink")
        evidence = loop_dir / "evidence.md"
        lock = self.tmp / "watch.lock"
        kill_switch = self.tmp / "kill-switch"
        argv = [
            "watch",
            "--plan", str(self.plan_path),
            "--evidence", str(evidence),
            "--lock", str(lock),
            "--kill-switch", str(kill_switch),
        ]
        code, stdout, stderr = self.run_with_resolve_loop(argv, loop_dir)
        self.assertEqual(code, 10, stderr)
        self.assertIn("watch refused", stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertEqual(stdout, "")
        # Fail closed: nothing written before the refusal.
        self.assertFalse(evidence.exists())
        self.assertFalse(lock.exists())
        self.assertFalse(kill_switch.exists())

    def test_symlink_loop_in_plan_signal_path_controlled_refusal(self):
        # R1-005: a symlink loop in a plan signal path is the same
        # controlled refusal, before any state is read or written.
        loop_dir = self.tmp / "loop-signal"
        loop_dir.mkdir()
        (loop_dir / "selflink").symlink_to(loop_dir / "selflink")
        loop_plan = self.tmp / "loop-plan.json"
        loop_plan.write_text(
            json.dumps(
                {
                    "signals": [
                        {"name": "loop", "path": str(loop_dir / "selflink")}
                    ]
                }
            ),
            encoding="utf-8",
        )
        evidence = self.tmp / "evidence.md"
        lock = self.tmp / "watch.lock"
        kill_switch = self.tmp / "kill-switch"
        argv = [
            "watch",
            "--plan", str(loop_plan),
            "--evidence", str(evidence),
            "--lock", str(lock),
            "--kill-switch", str(kill_switch),
        ]
        code, stdout, stderr = self.run_with_resolve_loop(argv, loop_dir)
        self.assertEqual(code, 10, stderr)
        self.assertIn("watch refused", stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertEqual(stdout, "")
        # Fail closed: nothing written before the refusal.
        self.assertFalse(evidence.exists())
        self.assertFalse(lock.exists())
        self.assertFalse(kill_switch.exists())

    def test_real_symlink_loop_in_lock_path_controlled_refusal(self):
        # S2/T1: a REAL symlink loop in the lock path (ancestor cycle
        # q -> r, r -> q) must not escape as an unhandled OSError
        # (ELOOP) traceback from _acquire_lock, which catches only
        # FileExistsError; it is the same controlled fail-closed
        # refusal as the placement errors: exit 10, clear stderr, no
        # traceback, nothing created or written.
        p = self.tmp / "loop-lock"
        p.mkdir()
        qa = p / "q"
        rb = p / "r"
        qa.symlink_to(rb)
        rb.symlink_to(qa)
        lock = p / "q" / "watch.lock"
        evidence = self.tmp / "evidence.md"
        kill_switch = self.tmp / "kill-switch"
        result = run_cli(
            "watch",
            "--plan", str(self.plan_path),
            "--evidence", str(evidence),
            "--lock", str(lock),
            "--kill-switch", str(kill_switch),
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("watch refused", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")
        # Fail closed: nothing created or written.
        self.assertFalse(evidence.exists())
        self.assertFalse(kill_switch.exists())
        self.assertFalse((p / "watch.lock").exists())
        self.assertEqual(sorted(x.name for x in p.iterdir()), ["q", "r"])
        # The loop itself is untouched.
        self.assertTrue(qa.is_symlink())
        self.assertTrue(rb.is_symlink())

    def test_real_symlink_loop_in_evidence_open_controlled_refusal(self):
        # S2/T1: the same controlled refusal when a validated state path
        # hits ELOOP while OPENING (the evidence append), not only during
        # resolution: exit 10, no traceback, nothing written, and the
        # pass lock is released and never left behind.
        p = self.tmp / "loop-open"
        p.mkdir()
        qa = p / "q"
        rb = p / "r"
        qa.symlink_to(rb)
        rb.symlink_to(qa)
        evidence = p / "q" / "evidence.md"
        lock = self.tmp / "watch.lock"
        kill_switch = self.tmp / "kill-switch"
        result = run_cli(
            "watch",
            "--plan", str(self.plan_path),
            "--evidence", str(evidence),
            "--lock", str(lock),
            "--kill-switch", str(kill_switch),
        )
        self.assertEqual(result.returncode, 10, result.stderr)
        self.assertIn("watch refused", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.stdout, "")
        # Fail closed: nothing written; the lock is released.
        self.assertFalse(evidence.exists())
        self.assertFalse(kill_switch.exists())
        self.assertFalse(lock.exists())
        self.assertFalse((p / "watch.lock").exists())


if __name__ == "__main__":
    unittest.main()