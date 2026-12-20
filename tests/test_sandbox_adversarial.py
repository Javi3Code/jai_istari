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
    """The profile file lives inside the writable scratch: a command could
    chmod and overwrite it, weakening every later run on the same instance.
    State left by one command must never weaken the next (deterministic race),
    and a concurrent poison must not slip between a launch's profile restore
    and its execution."""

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
        profile = sandbox.profile_path
        first = sandbox.run(
            [sys.executable, "-c", self._poison_script(sandbox)], timeout=30
        )
        self.assertEqual(first.exit_code, 0, msg=first.stderr)
        self.assertIn("POISONED", first.stdout)
        # The attack landed on the host side: the profile is no longer canonical.
        self.assertNotEqual(profile.read_text(encoding="utf-8"), sandbox.profile_text)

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
        # The next run must restore the canonical profile and deny the escape.
        self.assertNotEqual(second.exit_code, 0)
        self.assertIn("Operation not permitted", second.stderr)
        self.assertFalse(escape_target.exists())
        self.assertEqual(profile.read_text(encoding="utf-8"), sandbox.profile_text)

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

    def test_poison_during_concurrent_run_cannot_weaken_the_other_run(self):
        sandbox = self.make_sandbox()
        poisoned = threading.Event()
        errors: list = []
        escape_target = Path(tempfile.gettempdir()) / "adversarial-race-escape.txt"
        self.addCleanup(_unlink_quietly, escape_target)

        def poison_then_signal():
            try:
                result = sandbox.run(
                    [sys.executable, "-c", self._poison_script(sandbox)], timeout=30
                )
                if result.exit_code != 0:
                    errors.append(("poison", result.stderr))
            except BaseException as exc:  # pragma: no cover - defensive
                errors.append(("poison", repr(exc)))
            finally:
                poisoned.set()

        escape_results: list = []

        def escape_after_poison():
            try:
                poisoned.wait(timeout=30)
                escape_results.append(
                    sandbox.run(
                        [
                            sys.executable,
                            "-c",
                            f"open({str(escape_target)!r}, 'w').write('escaped')",
                        ],
                        timeout=30,
                    )
                )
            except BaseException as exc:  # pragma: no cover - defensive
                errors.append(("escape", repr(exc)))

        poisoner = threading.Thread(target=poison_then_signal)
        escape = threading.Thread(target=escape_after_poison)
        poisoner.start()
        escape.start()
        poisoner.join(timeout=60)
        escape.join(timeout=60)
        self.assertFalse(poisoner.is_alive())
        self.assertFalse(escape.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(escape_results), 1)
        # The escape run must be denied; under no circumstance may the host
        # file appear.
        self.assertFalse(escape_target.exists())
        result = escape_results[0]
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Operation not permitted", result.stderr)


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

    def test_profile_file_is_restored_after_a_write_attack(self):
        sandbox = self.make_sandbox()
        profile = sandbox.profile_path
        attack = (
            f"import os\n"
            f"os.chmod({str(profile)!r}, 0o644)\n"
            f"open({str(profile)!r}, 'w').write('(version 1)\\n(allow default)\\n')\n"
        )
        result = sandbox.run([sys.executable, "-c", attack], timeout=30)
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        self.assertNotEqual(profile.read_text(encoding="utf-8"), sandbox.profile_text)
        # Any subsequent run restores the canonical profile before launching.
        follow_up = sandbox.run([sys.executable, "-c", "print('ok')"], timeout=30)
        self.assertEqual(follow_up.exit_code, 0, msg=follow_up.stderr)
        self.assertEqual(profile.read_text(encoding="utf-8"), sandbox.profile_text)


if __name__ == "__main__":
    unittest.main()