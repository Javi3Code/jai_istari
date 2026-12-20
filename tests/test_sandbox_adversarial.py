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
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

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
    """F1 profile-poison invariant. The scratch directory is writable by the
    sandboxed command, so a command could chmod and overwrite a profile file.
    Every launch therefore uses a fresh unique profile file (O_EXCL, 0444):
    a poisoned stale file can never affect a later launch, the profile the
    launch actually used is hash-verified before, during and after execution
    (a mismatch fails closed with SandboxError, never a silent allow), and a
    genuinely concurrent poison campaign racing a launch is blocked."""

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
        first = sandbox.run(
            [sys.executable, "-c", self._poison_script(sandbox)], timeout=30
        )
        self.assertEqual(first.exit_code, 0, msg=first.stderr)
        self.assertIn("POISONED", first.stdout)
        # The attack landed on the canonical path the script knew.
        self.assertNotEqual(canonical.read_text(encoding="utf-8"), sandbox.profile_text)

        escape_target = Path(tempfile.gettempdir()) / "adversarial-poison-escape.txt"
        self.addCleanup(_unlink_quietly, escape_target)
        second = sandbox.run(
            [
                sys.executable,
                "-c",
                f"open({str(escape_target)!r}, 'w').write('escaped')",
            ],
            timeout=30,
        )
        # The next run must not be weakened: it launches with a fresh unique
        # per-launch profile, so the poisoned canonical path is irrelevant.
        self.assertNotEqual(second.exit_code, 0)
        self.assertIn("Operation not permitted", second.stderr)
        self.assertFalse(escape_target.exists())
        used = sandbox.profile_path
        self.assertNotEqual(used, canonical)
        self.assertEqual(used.read_text(encoding="utf-8"), sandbox.profile_text)
        self.assertEqual(stat.S_IMODE(used.stat().st_mode), 0o444)

    def test_poisoned_profile_does_not_affect_a_fresh_instance(self):
        poisoned = self.make_sandbox()
        poisoned.run(
            [sys.executable, "-c", self._poison_script(poisoned)], timeout=30
        )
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

    def test_poison_during_execution_is_detected_fail_closed(self):
        # A command that overwrites the profile file its own launch is using
        # must not yield a trusted result: the launch fails closed with
        # SandboxError, never a silent allow.
        sandbox = self.make_sandbox()
        script = (
            "import glob, os\n"
            f"scratch = {str(sandbox.scratch)!r}\n"
            "targets = glob.glob(os.path.join(scratch, 'sandbox-*.sb'))\n"
            "assert targets, 'no per-launch profile file found'\n"
            "for path in targets:\n"
            "    os.chmod(path, 0o644)\n"
            "    open(path, 'w').write('(version 1)\\n(allow default)\\n')\n"
            "print('POISONED', len(targets))\n"
        )
        with self.assertRaises(SandboxError) as caught:
            sandbox.run([sys.executable, "-c", script], timeout=30)
        self.assertIn("integrity", str(caught.exception))
        # The attack really landed: the per-launch profile is poisoned.
        used = sandbox.profile_path
        self.assertNotEqual(used.read_text(encoding="utf-8"), sandbox.profile_text)
        # A later launch is unaffected: fresh unique profile, escape denied.
        escape_target = Path(tempfile.gettempdir()) / "adversarial-detected-escape.txt"
        self.addCleanup(_unlink_quietly, escape_target)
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

    def test_concurrent_poison_campaign_cannot_weaken_a_racing_launch(self):
        # Genuinely concurrent: a poison thread hammers the canonical profile
        # path -- the only path the pre-F1 design exposed and the only one an
        # attacker can know in advance -- for the whole duration of a racing
        # escape launch. The launch uses a fresh unique per-launch profile, so
        # the campaign is blocked; the escape must be denied and the profile
        # the launch actually used must be canonical.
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
        try:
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
        used = sandbox.profile_path
        self.assertNotEqual(used, canonical)
        self.assertEqual(used.read_text(encoding="utf-8"), sandbox.profile_text)
        self.assertEqual(stat.S_IMODE(used.stat().st_mode), 0o444)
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
        # sandbox-exec must still parse the profile: a parse failure would be
        # fail-closed, but acceptance proves the quoting did not break syntax.
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "hostile.sb"
            profile.write_text(text, encoding="utf-8")
            completed = subprocess.run(
                [SANDBOX_EXEC, "-f", str(profile), "/usr/bin/true"],
                capture_output=True,
                text=True,
                timeout=15,
            )
        self.assertEqual(completed.returncode, 0, msg=completed.stderr)

    def test_write_attack_on_canonical_profile_cannot_weaken_a_later_launch(self):
        sandbox = self.make_sandbox()
        canonical = sandbox.profile_path
        attack = (
            f"import os\n"
            f"os.chmod({str(canonical)!r}, 0o644)\n"
            f"open({str(canonical)!r}, 'w').write('(version 1)\\n(allow default)\\n')\n"
        )
        result = sandbox.run([sys.executable, "-c", attack], timeout=30)
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        self.assertNotEqual(canonical.read_text(encoding="utf-8"), sandbox.profile_text)
        # Any subsequent run launches with a fresh canonical per-launch
        # profile; the poisoned canonical path is never used for a launch.
        follow_up = sandbox.run([sys.executable, "-c", "print('ok')"], timeout=30)
        self.assertEqual(follow_up.exit_code, 0, msg=follow_up.stderr)
        used = sandbox.profile_path
        self.assertNotEqual(used, canonical)
        self.assertEqual(used.read_text(encoding="utf-8"), sandbox.profile_text)


if __name__ == "__main__":
    unittest.main()