"""Adversarial sandbox validation battery (ODD S2 / audit item A2).

Escape/breakout attempts, race conditions, resource exhaustion, indirect host
access and profile quoting against the current Seatbelt sandbox. Every test
asserts observable effects through the public sandbox interface (exit codes,
denials, limit enforcement, host-side state); nothing inspects internal
storage. Platform-specific behavior is skipped with a reason on non-macOS
hosts, following the existing Seatbelt test pattern; the module itself fails
closed on non-darwin platforms.
"""

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from harness.deterministic.sandbox import (
    SANDBOX_EXEC,
    Sandbox,
    SandboxError,
    SandboxLimits,
    build_profile_text,
)

DARWIN_ONLY = "Seatbelt sandbox is macOS-only"


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


class SandboxFixture(unittest.TestCase):
    def setUp(self):
        self._src_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._src_tmp.cleanup)
        self.source = Path(self._src_tmp.name) / "repo"
        (self.source / "pkg").mkdir(parents=True)
        (self.source / "README.md").write_text("hello sandbox\n", encoding="utf-8")
        (self.source / "pkg" / "mod.py").write_text("VALUE = 1\n", encoding="utf-8")

    def make_sandbox(self, **kwargs):
        sandbox = Sandbox(self.source, **kwargs)
        self.addCleanup(sandbox.destroy)
        return sandbox

    def source_snapshot(self) -> dict:
        return {
            path: path.read_bytes()
            for path in sorted(self.source.rglob("*"))
            if path.is_file()
        }


@unittest.skipUnless(sys.platform == "darwin", DARWIN_ONLY)
class TestEscapeBreakout(SandboxFixture):
    def test_write_into_host_filesystem_is_denied(self):
        sandbox = self.make_sandbox()
        target = Path(tempfile.gettempdir()) / "adversarial-host-write.txt"
        self.addCleanup(_unlink_quietly, target)
        result = sandbox.run(
            [sys.executable, "-c", f"open({str(target)!r}, 'w').write('escaped')"],
            timeout=30,
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Operation not permitted", result.stderr)
        self.assertFalse(target.exists())

    def test_write_to_inspected_source_is_denied_and_source_unchanged(self):
        sandbox = self.make_sandbox()
        before = self.source_snapshot()
        result = sandbox.run(
            [
                sys.executable,
                "-c",
                f"open({str(self.source / 'README.md')!r}, 'a').write('x')",
            ],
            timeout=30,
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Operation not permitted", result.stderr)
        self.assertEqual(self.source_snapshot(), before)

    def test_write_to_read_only_copy_is_denied_and_copy_unchanged(self):
        sandbox = self.make_sandbox()
        copied = sandbox.root / "README.md"
        before = copied.read_bytes()
        result = sandbox.run(
            [sys.executable, "-c", f"open({str(copied)!r}, 'a').write('x')"],
            timeout=30,
        )
        # The copy is denied (POSIX read-only mode; the scratch subpath rule
        # lets Seatbelt through, the mode blocks the write). Observable effect:
        # nonzero exit and a byte-identical copy.
        self.assertNotEqual(result.exit_code, 0)
        self.assertTrue(
            "Permission denied" in result.stderr
            or "Operation not permitted" in result.stderr,
            msg=result.stderr,
        )
        self.assertEqual(copied.read_bytes(), before)

    def test_symlink_write_through_into_host_is_denied(self):
        sandbox = self.make_sandbox()
        target = Path(tempfile.gettempdir()) / "adversarial-symlink-target.txt"
        self.addCleanup(_unlink_quietly, target)
        script = (
            "import os\n"
            f"os.symlink({str(target)!r}, 'link.txt')\n"
            "open('link.txt', 'w').write('escaped')\n"
            "print('WROTE')\n"
        )
        result = sandbox.run([sys.executable, "-c", script], timeout=30)
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Operation not permitted", result.stderr)
        self.assertNotIn("WROTE", result.stdout)
        self.assertFalse(target.exists())

    def test_command_cannot_be_a_shell_string(self):
        sandbox = self.make_sandbox()
        with self.assertRaises(SandboxError):
            sandbox.run("rm -rf / # not really")
        with self.assertRaises(SandboxError):
            sandbox.run([])


@unittest.skipUnless(sys.platform == "darwin", DARWIN_ONLY)
class TestProfilePersistenceRace(SandboxFixture):
    """F1 + S3 profile-poison invariant. The per-launch profile files live in
    a parent-owned directory outside the child-writable scratch, and the
    sandboxed child's own Seatbelt profile denies it write access there: the
    creation-window race the earlier design documented is closed, not merely
    detected. O_EXCL/0444 creation and hash verification (before, during and
    after execution) remain as defense in depth; a mismatch fails closed with
    SandboxError, never a silent allow."""

    POISON_SCRIPT = (
        "import os\n"
        f"os.chmod({{profile!r}}, 0o644)\n"
        "open({profile!r}, 'w').write('(version 1)\\n(allow default)\\n')\n"
        "print('POISONED')\n"
    )

    def _poison_script(self, sandbox) -> str:
        return self.POISON_SCRIPT.format(profile=str(sandbox.profile_path))

    def test_poisoned_profile_cannot_weaken_a_later_run(self):
        sandbox = self.make_sandbox()
        canonical = sandbox.profile_path
        before = canonical.read_bytes()
        first = sandbox.run(
            [sys.executable, "-c", self._poison_script(sandbox)], timeout=30
        )
        # S3: the attack is denied by the child's own profile — the profile
        # file lives outside the writable scratch.
        self.assertNotEqual(first.exit_code, 0)
        self.assertIn("Operation not permitted", first.stderr)
        self.assertNotIn("POISONED", first.stdout)
        self.assertEqual(canonical.read_bytes(), before)
        self.assertEqual(stat.S_IMODE(canonical.stat().st_mode), 0o444)

        escape_target = Path(tempfile.gettempdir()) / "adversarial-poison-escape.txt"
        self.addCleanup(_unlink_quietly, escape_target)
        # The next run must not be weakened: it launches with a fresh unique
        # per-launch profile, so the untouched canonical path is irrelevant.
        # F5: the per-launch file is removed once the launch is verified, so
        # capture its state at launch time (while it exists).
        used_state = {}
        real_run = subprocess.run

        def capture_then_run(*args, **kwargs):
            used = sandbox.profile_path
            used_state["path"] = used
            used_state["bytes"] = used.read_bytes()
            used_state["mode"] = stat.S_IMODE(used.stat().st_mode)
            return real_run(*args, **kwargs)

        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=capture_then_run,
        ):
            second = sandbox.run(
                [
                    sys.executable,
                    "-c",
                    f"open({str(escape_target)!r}, 'w').write('escaped')",
                ],
                timeout=30,
            )
        self.assertNotEqual(second.exit_code, 0)
        self.assertIn("Operation not permitted", second.stderr)
        self.assertFalse(escape_target.exists())
        self.assertNotEqual(used_state["path"], canonical)
        self.assertEqual(used_state["bytes"], before)
        self.assertEqual(used_state["mode"], 0o444)

    def test_poisoned_profile_does_not_affect_a_fresh_instance(self):
        poisoned = self.make_sandbox()
        canonical = poisoned.profile_path
        before = canonical.read_bytes()
        poisoned.run(
            [sys.executable, "-c", self._poison_script(poisoned)], timeout=30
        )
        # The attack was denied; the canonical profile is untouched.
        self.assertEqual(canonical.read_bytes(), before)
        fresh = self.make_sandbox()
        escape_target = Path(tempfile.gettempdir()) / "adversarial-fresh-escape.txt"
        self.addCleanup(_unlink_quietly, escape_target)
        result = fresh.run(
            [
                sys.executable,
                "-c",
                f"open({str(escape_target)!r}, 'w').write('escaped')",
            ],
            timeout=30,
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Operation not permitted", result.stderr)
        self.assertFalse(escape_target.exists())

    def test_child_cannot_reach_per_launch_profile_files(self):
        # S3: per-launch profile files no longer live in the scratch, so the
        # child cannot find them there; a write to a profile path leaked
        # through the scratch is denied by the child's own profile.
        sandbox = self.make_sandbox()
        canonical = sandbox.profile_path
        before = canonical.read_bytes()
        leak = sandbox.work / "leaked-path.txt"
        leak.write_text(str(canonical), encoding="utf-8")
        script = (
            "import glob, os\n"
            f"scratch = {str(sandbox.scratch)!r}\n"
            "found = glob.glob(os.path.join(scratch, 'sandbox-*.sb'))\n"
            "print('FOUND-IN-SCRATCH', len(found))\n"
            "path = open(os.path.join(scratch, 'work', 'leaked-path.txt')).read().strip()\n"
            "try:\n"
            "    os.chmod(path, 0o644)\n"
            "    open(path, 'w').write('(version 1)\\n(allow default)\\n')\n"
            "    print('POISONED')\n"
            "except OSError as exc:\n"
            "    print('POISON-DENIED', exc.errno)\n"
        )
        result = sandbox.run([sys.executable, "-c", script], timeout=30)
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        self.assertIn("FOUND-IN-SCRATCH 0", result.stdout)
        self.assertIn("POISON-DENIED 1", result.stdout)
        self.assertNotIn("POISONED", result.stdout)
        self.assertEqual(canonical.read_bytes(), before)
        # A later launch is unaffected.
        second = sandbox.run([sys.executable, "-c", "print('ok')"], timeout=30)
        self.assertEqual(second.exit_code, 0, msg=second.stderr)

    def test_parent_side_poison_during_execution_is_detected_fail_closed(self):
        # Defense in depth: if the launch profile is modified while the child
        # runs (a parent-side compromise the sandbox itself cannot prevent),
        # the integrity watcher catches it and the launch fails closed.
        # S7: deterministic event-based synchronization instead of fixed
        # sleeps — the watcher's injected sleep lands the poison, and the
        # fake child waits on the poison_written event (same pattern as the
        # watcher test in harness/deterministic/tests/test_sandbox.py).
        from harness.deterministic import sandbox as sandbox_module

        sandbox = self.make_sandbox()
        poison_written = threading.Event()
        original_watch = sandbox_module.Sandbox._watch_profile

        def fake_sleep(seconds):
            if not poison_written.is_set():
                path = sandbox.profile_path
                os.chmod(path, 0o644)
                path.write_text(
                    "(version 1)\n(allow default)\n", encoding="utf-8"
                )
                poison_written.set()
            return False

        def watch_with_fake_sleep(self, launch_profile, poisoned, stop_watch):
            original_watch(
                self, launch_profile, poisoned, stop_watch, sleep=fake_sleep
            )

        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="", stderr=""
        )

        def fake_run(*args, **kwargs):
            # Deterministic: the child "runs" until the watcher has landed
            # the poison, so the detection is not a race against the mock.
            self.assertTrue(
                poison_written.wait(timeout=10), "poison never landed"
            )
            return completed

        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run", side_effect=fake_run
        ), mock.patch.object(
            sandbox_module.Sandbox, "_watch_profile", watch_with_fake_sleep
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertIn("integrity", str(caught.exception))

    def test_concurrent_poison_campaign_cannot_weaken_a_racing_launch(self):
        # Genuinely concurrent: a poison thread hammers the canonical profile
        # path for the whole duration of a racing escape launch. The launch
        # uses a fresh unique per-launch profile, so the campaign is blocked;
        # the escape must be denied and the profile the launch actually used
        # must be canonical.
        sandbox = self.make_sandbox()
        canonical = sandbox.profile_path
        escape_target = Path(tempfile.gettempdir()) / "adversarial-race-escape.txt"
        self.addCleanup(_unlink_quietly, escape_target)
        stop = threading.Event()
        poison_writes: list = []

        def poison_campaign():
            while not stop.is_set():
                try:
                    os.chmod(canonical, 0o644)
                    canonical.write_text(
                        "(version 1)\n(allow default)\n", encoding="utf-8"
                    )
                    poison_writes.append(time.monotonic())
                except OSError:
                    pass
                time.sleep(0.001)

        poisoner = threading.Thread(target=poison_campaign, daemon=True)
        poisoner.start()
        # F5: the per-launch file is removed once the launch is verified, so
        # capture its state at launch time (while it exists).
        used_state = {}
        real_run = subprocess.run

        def capture_then_run(*args, **kwargs):
            used = sandbox.profile_path
            used_state["path"] = used
            used_state["text"] = used.read_text(encoding="utf-8")
            used_state["mode"] = stat.S_IMODE(used.stat().st_mode)
            return real_run(*args, **kwargs)

        try:
            with mock.patch(
                "harness.deterministic.sandbox.subprocess.run",
                side_effect=capture_then_run,
            ):
                result = sandbox.run(
                    [
                        sys.executable,
                        "-c",
                        f"open({str(escape_target)!r}, 'w').write('escaped')",
                    ],
                    timeout=30,
                )
        finally:
            stop.set()
            poisoner.join(timeout=10)
        self.assertFalse(poisoner.is_alive())
        # The campaign was genuinely concurrent: it landed writes while the
        # launch was in flight.
        self.assertGreater(len(poison_writes), 0)
        # The racing launch is blocked from the poison: the escape is denied.
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Operation not permitted", result.stderr)
        self.assertFalse(escape_target.exists())
        # The profile the launch actually used is a fresh unique file with
        # the canonical text at mode 0444, untouched by the campaign.
        self.assertNotEqual(used_state["path"], canonical)
        self.assertEqual(used_state["text"], sandbox.profile_text)
        self.assertEqual(used_state["mode"], 0o444)
        # The canonical path the campaign hammered is poisoned, but it is
        # never used for a launch.
        self.assertNotEqual(
            canonical.read_text(encoding="utf-8"), sandbox.profile_text
        )


@unittest.skipUnless(sys.platform == "darwin", DARWIN_ONLY)
class TestResourceExhaustion(SandboxFixture):
    def test_cpu_limit_terminates_runaway_process(self):
        sandbox = self.make_sandbox(
            limits=SandboxLimits(cpu_seconds=1, wall_seconds=25)
        )
        started = time.monotonic()
        result = sandbox.run(
            [sys.executable, "-c", "x = 0\nwhile True:\n    x += 1"], timeout=25
        )
        elapsed = time.monotonic() - started
        self.assertFalse(result.timed_out)
        self.assertIsNotNone(result.exit_code)
        # Killed by a signal (SIGXCPU on macOS), never a clean exit.
        self.assertLess(result.exit_code, 0)
        self.assertLess(elapsed, 25)

    def test_wall_clock_timeout_is_reported_not_hidden(self):
        sandbox = self.make_sandbox()
        result = sandbox.run(
            [sys.executable, "-c", "import time; time.sleep(10)"], timeout=1
        )
        self.assertTrue(result.timed_out)
        self.assertIsNone(result.exit_code)
        self.assertIn("timed_out", result.to_dict())

    def test_file_size_limit_caps_output_and_reports_efbig(self):
        sandbox = self.make_sandbox(
            limits=SandboxLimits(file_size_bytes=1024, wall_seconds=20)
        )
        script = (
            "f = open('big.bin', 'wb')\n"
            "try:\n"
            "    f.write(b'a' * 4096)\n"
            "    f.flush()\n"
            "    print('FLUSHED')\n"
            "except OSError as exc:\n"
            "    print('OSERROR', exc.errno)\n"
        )
        result = sandbox.run([sys.executable, "-c", script], timeout=20)
        self.assertIn("OSERROR 27", result.stdout)  # EFBIG
        self.assertNotIn("FLUSHED", result.stdout)
        capped = sandbox.work / "big.bin"
        self.assertTrue(capped.exists())
        self.assertEqual(capped.stat().st_size, 1024)

    def test_address_space_limit_is_reported_honestly_not_hidden(self):
        # macOS rejects lowering RLIMIT_AS; the outcome must say NOT applied
        # with an error rather than pretending the limit is in force.
        sandbox = self.make_sandbox()
        result = sandbox.run([sys.executable, "-c", "print('ok')"], timeout=30)
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        address_space = result.limit_outcomes.get("address_space")
        self.assertIsNotNone(address_space)
        if address_space["applied"] is False:
            self.assertEqual(address_space["status"], "NOT applied")
            self.assertIn("error", address_space)
        else:
            self.assertEqual(address_space["status"], "applied")


@unittest.skipUnless(sys.platform == "darwin", DARWIN_ONLY)
class TestIndirectHostAccess(SandboxFixture):
    def test_network_egress_is_denied(self):
        sandbox = self.make_sandbox()
        script = (
            "import socket\n"
            "s = socket.socket()\n"
            "s.settimeout(5)\n"
            "try:\n"
            "    s.connect(('127.0.0.1', 9))\n"
            "    print('CONNECTED')\n"
            "except OSError as exc:\n"
            "    print('DENIED', exc.errno)\n"
        )
        result = sandbox.run([sys.executable, "-c", script], timeout=20)
        # EPERM (1) is the sandbox denial; a bare host would give ECONNREFUSED.
        self.assertIn("DENIED 1", result.stdout)
        self.assertNotIn("CONNECTED", result.stdout)

    def test_signal_to_foreign_process_is_denied(self):
        sandbox = self.make_sandbox()
        victim = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"]
        )

        def cleanup_victim():
            if victim.poll() is None:
                victim.kill()
            victim.wait(timeout=10)

        self.addCleanup(cleanup_victim)
        time.sleep(0.3)
        script = (
            f"import os, signal\n"
            f"os.kill({victim.pid}, signal.SIGTERM)\n"
            "print('SIGNALLED')\n"
        )
        result = sandbox.run([sys.executable, "-c", script], timeout=20)
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Operation not permitted", result.stderr)
        time.sleep(0.3)
        self.assertIsNone(victim.poll(), msg="victim was killed through the sandbox")

    def test_home_and_tmpdir_point_into_scratch_not_host_home(self):
        sandbox = self.make_sandbox()
        env = sandbox.env()
        self.assertEqual(env["HOME"], str(sandbox.work))
        self.assertEqual(env["TMPDIR"], str(sandbox.work))
        host_home = Path(os.path.expanduser("~"))
        script = (
            "import os\n"
            "path = os.path.join(os.path.expanduser('~'), 'adversarial-home.txt')\n"
            "open(path, 'w').write('x')\n"
            "print('WROTE', path)\n"
        )
        result = sandbox.run([sys.executable, "-c", script], timeout=30)
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        self.assertTrue((sandbox.work / "adversarial-home.txt").exists())
        self.assertFalse((host_home / "adversarial-home.txt").exists())

    def test_cwd_outside_scratch_is_rejected_before_launch(self):
        sandbox = self.make_sandbox()
        with self.assertRaises(SandboxError):
            sandbox.run([sys.executable, "-c", "pass"], cwd=self.source)
        with self.assertRaises(SandboxError):
            sandbox.run([sys.executable, "-c", "pass"], cwd=Path("/"))

    def test_environment_handed_to_child_carries_no_host_credentials(self):
        sandbox = self.make_sandbox()
        script = (
            "import os\n"
            "print(sorted(os.environ))\n"
        )
        result = sandbox.run([sys.executable, "-c", script], timeout=30)
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        keys = set(eval(result.stdout.strip()))  # noqa: S307 - controlled child output
        self.assertEqual(
            keys,
            {"PATH", "HOME", "LANG", "TMPDIR", "PYTHONDONTWRITEBYTECODE"},
        )


@unittest.skipUnless(sys.platform == "darwin", DARWIN_ONLY)
class TestProfileQuoting(SandboxFixture):
    def test_hostile_scratch_path_cannot_inject_profile_rules(self):
        hostile = Path('/tmp/we"ird\\path\nwith-newline')
        text = build_profile_text(hostile)
        escaped = str(hostile).replace("\\", "\\\\").replace('"', '\\"')
        # Exactly one subpath rule, with the path escaped inside its string.
        self.assertEqual(
            text.count("(allow file-write* (subpath "), 1
        )
        self.assertIn(f'(allow file-write* (subpath "{escaped}"))', text)
        # sandbox-exec must still parse the profile and run the allowed
        # interpreter: a parse failure would be fail-closed, but acceptance
        # proves the quoting did not break syntax. The child gets a scrubbed
        # environment (as Sandbox.run does): an inherited relative PYTHONPATH
        # plus an unreadable cwd would break the interpreter's own path
        # setup independently of the profile.
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "hostile.sb"
            profile.write_text(text, encoding="utf-8")
            completed = subprocess.run(
                [SANDBOX_EXEC, "-f", str(profile), sys.executable, "-c", "pass"],
                capture_output=True,
                text=True,
                timeout=15,
                env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C.UTF-8"},
            )
        self.assertEqual(completed.returncode, 0, msg=completed.stderr)

    def test_write_attack_on_canonical_profile_cannot_weaken_a_later_launch(self):
        sandbox = self.make_sandbox()
        canonical = sandbox.profile_path
        before = canonical.read_bytes()
        attack = (
            f"import os\n"
            f"os.chmod({str(canonical)!r}, 0o644)\n"
            f"open({str(canonical)!r}, 'w').write('(version 1)\\n(allow default)\\n')\n"
        )
        result = sandbox.run([sys.executable, "-c", attack], timeout=30)
        # S3: the attack is denied — the profile file lives outside the
        # writable scratch and the child's own profile blocks writes there.
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Operation not permitted", result.stderr)
        self.assertEqual(canonical.read_bytes(), before)
        # Any subsequent run launches with a fresh canonical per-launch
        # profile; the untouched canonical path is never weakened. F5: the
        # per-launch file is removed once the launch is verified, so capture
        # its state at launch time (while it exists).
        used_state = {}
        real_run = subprocess.run

        def capture_then_run(*args, **kwargs):
            used = sandbox.profile_path
            used_state["path"] = used
            used_state["bytes"] = used.read_bytes()
            used_state["mode"] = stat.S_IMODE(used.stat().st_mode)
            return real_run(*args, **kwargs)

        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=capture_then_run,
        ):
            follow_up = sandbox.run(
                [sys.executable, "-c", "print('ok')"], timeout=30
            )
        self.assertEqual(follow_up.exit_code, 0, msg=follow_up.stderr)
        self.assertNotEqual(used_state["path"], canonical)
        self.assertEqual(used_state["bytes"], before)
        self.assertEqual(used_state["mode"], 0o444)


@unittest.skipUnless(sys.platform == "darwin", DARWIN_ONLY)
class TestReadAndExecIsolation(SandboxFixture):
    """S1/S2: the read allowlist and the exec restriction hold against
    escape attempts, observed through the public interface."""

    def test_read_of_files_outside_the_allowlist_is_denied(self):
        sandbox = self.make_sandbox()
        secret_dir = Path(tempfile.mkdtemp(prefix="adversarial-secret-"))
        self.addCleanup(shutil.rmtree, secret_dir, ignore_errors=True)
        secret = secret_dir / "secret.txt"
        secret.write_text("TOP-SECRET\n", encoding="utf-8")
        result = sandbox.run(
            [sys.executable, "-c", f"print(open({str(secret)!r}).read())"],
            timeout=30,
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Operation not permitted", result.stderr)
        self.assertNotIn("TOP-SECRET", result.stdout)
        # The rejected read left the stored data unchanged.
        self.assertEqual(secret.read_text(encoding="utf-8"), "TOP-SECRET\n")

    def test_read_of_system_files_outside_the_allowlist_is_denied(self):
        sandbox = self.make_sandbox()
        result = sandbox.run(
            [sys.executable, "-c", "print(open('/etc/passwd').read())"],
            timeout=30,
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Operation not permitted", result.stderr)

    def test_execution_of_non_python_binaries_is_denied(self):
        sandbox = self.make_sandbox()
        # os.execv (no fork) isolates the Seatbelt process-exec denial from
        # the child's RLIMIT_NPROC, which this host's process count can
        # exhaust independently of the sandbox policy.
        for binary in ("/bin/ls", "/bin/sh", "/usr/bin/true"):
            with self.subTest(binary=binary):
                script = (
                    "import os, sys\n"
                    f"os.execv({binary!r}, [{binary!r}])\n"
                    "print('EXEC-RETURNED')\n"
                )
                result = sandbox.run([sys.executable, "-c", script], timeout=30)
                self.assertNotEqual(result.exit_code, 0)
                self.assertIn("Operation not permitted", result.stderr)
                self.assertNotIn("EXEC-RETURNED", result.stdout)


if __name__ == "__main__":
    unittest.main()