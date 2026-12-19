"""Behavior tests for the disposable Seatbelt sandbox."""

import json
import os
import resource
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness.deterministic.sandbox import (
    DEFAULT_PATH,
    NPROC_LIMIT,
    SANDBOX_EXEC,
    CommandResult,
    Sandbox,
    SandboxError,
    SandboxLimits,
    apply_limits,
    build_profile_text,
    minimal_env,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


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


class TestSandboxPlatformGuard(SandboxFixture):
    def test_construction_fails_closed_on_non_darwin_host(self):
        before = set(Path(tempfile.gettempdir()).glob("gandalf-sandbox-*"))
        with mock.patch("harness.deterministic.sandbox.sys.platform", "linux"):
            with self.assertRaises(SandboxError) as caught:
                Sandbox(self.source)
        message = str(caught.exception)
        self.assertIn("unsupported platform", message)
        self.assertIn("linux", message)
        after = set(Path(tempfile.gettempdir()).glob("gandalf-sandbox-*"))
        self.assertEqual(before, after)

    def test_build_command_fails_closed_when_platform_is_not_darwin(self):
        with mock.patch("harness.deterministic.sandbox.sys.platform", "darwin"):
            sandbox = self.make_sandbox()
        with mock.patch("harness.deterministic.sandbox.sys.platform", "linux"):
            with self.assertRaises(SandboxError) as caught:
                sandbox.build_command([sys.executable, "-c", "pass"])
        self.assertIn("unsupported platform", str(caught.exception))
        self.assertIn("linux", str(caught.exception))


class TestSandboxLayout(SandboxFixture):
    def test_scratch_lives_outside_the_inspected_root(self):
        sandbox = self.make_sandbox()
        self.assertTrue(sandbox.scratch.is_dir())
        self.assertNotEqual(sandbox.scratch, self.source)
        self.assertNotIn(self.source.resolve(), sandbox.scratch.parents)
        self.assertNotIn(self.source.resolve(), sandbox.scratch.resolve().parents)
        self.assertEqual(
            sandbox.scratch.parent, Path(tempfile.gettempdir()).resolve()
        )

    def test_copy_of_inspected_root_is_read_only(self):
        sandbox = self.make_sandbox()
        copied = sandbox.root / "README.md"
        self.assertTrue(copied.is_file())
        self.assertEqual(copied.read_text(encoding="utf-8"), "hello sandbox\n")
        self.assertEqual((sandbox.root / "pkg" / "mod.py").read_text(), "VALUE = 1\n")
        for path in (copied, sandbox.root / "pkg" / "mod.py", sandbox.root / "pkg", sandbox.root):
            mode = path.stat().st_mode
            self.assertEqual(mode & 0o222, 0, msg=f"{path} still writable")
        self.assertFalse(copied.samefile(self.source / "README.md"))

    def test_rejects_symlinks_in_inspected_root_and_cleans_scratch(self):
        os.symlink("README.md", self.source / "link.md")
        before = set(Path(tempfile.gettempdir()).glob("gandalf-sandbox-*"))
        with self.assertRaises(SandboxError):
            Sandbox(self.source)
        after = set(Path(tempfile.gettempdir()).glob("gandalf-sandbox-*"))
        self.assertEqual(before, after)

    def test_rejects_missing_source_root(self):
        with self.assertRaises(SandboxError):
            Sandbox(self.source / "does-not-exist")

    def test_destroy_removes_scratch(self):
        sandbox = self.make_sandbox()
        scratch = sandbox.scratch
        self.assertTrue(scratch.exists())
        sandbox.destroy()
        self.assertFalse(scratch.exists())
        sandbox.destroy()  # idempotent

    def test_limits_expose_required_fields(self):
        sandbox = self.make_sandbox()
        self.assertEqual(
            tuple(SandboxLimits.__dataclass_fields__),
            ("cpu_seconds", "address_space_bytes", "file_size_bytes", "wall_seconds"),
        )
        self.assertIsInstance(sandbox.limits, SandboxLimits)
        self.assertEqual(
            set(sandbox.limits.to_dict()),
            {"cpu_seconds", "address_space_bytes", "file_size_bytes", "wall_seconds"},
        )
        custom = SandboxLimits(
            cpu_seconds=5,
            address_space_bytes=1024,
            file_size_bytes=2048,
            wall_seconds=9,
        )
        sandbox2 = self.make_sandbox(limits=custom)
        self.assertEqual(sandbox2.limits, custom)


class TestSandboxProfile(SandboxFixture):
    def test_profile_denies_network_and_writes_except_scratch(self):
        sandbox = self.make_sandbox()
        text = sandbox.profile_text
        self.assertEqual(text, build_profile_text(sandbox.scratch))
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        self.assertEqual(lines[0], "(version 1)")
        self.assertIn("(deny default)", lines)
        self.assertIn("(allow file-read*)", lines)
        self.assertIn("(deny file-write*)", lines)
        self.assertIn(f'(allow file-write* (subpath "{sandbox.scratch}"))', lines)
        self.assertIn("(allow process-exec)", lines)
        self.assertIn("(allow process-fork)", lines)
        self.assertIn("(allow sysctl-read)", lines)
        self.assertNotIn("network", text.lower())
        self.assertNotIn("(allow network", text)
        self.assertEqual(sandbox.profile_path.read_text(encoding="utf-8"), text)
        self.assertLess(
            lines.index("(deny file-write*)"),
            lines.index(f'(allow file-write* (subpath "{sandbox.scratch}"))'),
        )

    def test_profile_quotes_are_escaped(self):
        text = build_profile_text(Path('/tmp/we"ird\\path'))
        self.assertIn('\\"', text)

    def test_env_is_scrubbed_of_host_secrets(self):
        sandbox = self.make_sandbox()
        poisoned = {
            "GITHUB_TOKEN": "ghp_secret",
            "AWS_SECRET_ACCESS_KEY": "secret",
            "OPENAI_API_KEY": "sk-x",
            "SOME_PASSWORD": "pw",
        }
        with mock.patch.dict(os.environ, poisoned, clear=False):
            env = sandbox.env()
        self.assertEqual(
            set(env),
            {"PATH", "HOME", "LANG", "TMPDIR", "PYTHONDONTWRITEBYTECODE"},
        )
        self.assertEqual(env["HOME"], str(sandbox.work))
        self.assertEqual(env["TMPDIR"], str(sandbox.work))
        self.assertEqual(env["PATH"], DEFAULT_PATH)
        self.assertIn("/opt/homebrew/bin", DEFAULT_PATH)
        for key, value in env.items():
            self.assertNotRegex(
                key.upper(), r"TOKEN|SECRET|KEY|PASS|CREDENTIAL|AUTH"
            )
            self.assertNotIn("ghp_secret", value)
            self.assertNotIn("secret", value)

    def test_minimal_env_helper_matches_sandbox_env(self):
        sandbox = self.make_sandbox()
        self.assertEqual(minimal_env(sandbox.work), sandbox.env())


class TestSandboxCommand(SandboxFixture):
    def test_build_command_uses_sandbox_exec_and_profile(self):
        sandbox = self.make_sandbox()
        self.assertEqual(sandbox.sandbox_exec, SANDBOX_EXEC)
        self.assertEqual(SANDBOX_EXEC, "/usr/bin/sandbox-exec")
        argv = sandbox.build_command([sys.executable, "-m", "unittest", "discover"])
        self.assertEqual(
            argv,
            [
                SANDBOX_EXEC,
                "-f",
                str(sandbox.profile_path),
                sys.executable,
                "-m",
                "unittest",
                "discover",
            ],
        )

    def test_build_command_rejects_shell_strings_and_empty_commands(self):
        sandbox = self.make_sandbox()
        with self.assertRaises(SandboxError):
            sandbox.build_command("ls -la")
        with self.assertRaises(SandboxError):
            sandbox.build_command([])
        with self.assertRaises(SandboxError):
            sandbox.build_command(["echo", ""])

    def test_run_never_uses_shell_and_scrubs_env(self):
        sandbox = self.make_sandbox()
        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="out", stderr="err"
        )
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run", return_value=completed
        ) as runner:
            result = sandbox.run([sys.executable, "-m", "unittest"], timeout=7)
        args, kwargs = runner.call_args
        argv = args[0]
        self.assertEqual(argv[:3], [SANDBOX_EXEC, "-f", str(sandbox.profile_path)])
        self.assertEqual(argv[3:], [sys.executable, "-m", "unittest"])
        self.assertFalse(kwargs.get("shell", False))
        self.assertEqual(kwargs["env"], sandbox.env())
        self.assertEqual(kwargs["timeout"], 7)
        self.assertEqual(kwargs["cwd"], str(sandbox.work))
        self.assertTrue(callable(kwargs["preexec_fn"]))
        self.assertNotIn("GITHUB_TOKEN", kwargs["env"])
        self.assertIsInstance(result, CommandResult)
        self.assertEqual(result.exit_code, 0)
        self.assertFalse(result.timed_out)
        self.assertEqual(result.stdout, "out")
        self.assertEqual(result.stderr, "err")

    def test_run_uses_explicit_cwd_inside_scratch(self):
        sandbox = self.make_sandbox()
        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="", stderr=""
        )
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run", return_value=completed
        ) as runner:
            sandbox.run(
                [sys.executable, "-m", "unittest", "discover"],
                timeout=7,
                cwd=sandbox.root,
            )
        kwargs = runner.call_args.kwargs
        self.assertEqual(kwargs["cwd"], str(sandbox.root.resolve()))

    def test_run_rejects_cwd_outside_scratch(self):
        sandbox = self.make_sandbox()
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("must not launch"),
        ):
            with self.assertRaises(SandboxError):
                sandbox.run([sys.executable, "-c", "pass"], cwd=self.source)
            with self.assertRaises(SandboxError):
                sandbox.run([sys.executable, "-c", "pass"], cwd=Path("/"))

    def test_run_reports_timeout(self):
        sandbox = self.make_sandbox()
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["x"], timeout=3),
        ):
            result = sandbox.run([sys.executable, "-c", "pass"], timeout=3)
        self.assertTrue(result.timed_out)
        self.assertIsNone(result.exit_code)
        self.assertIn("timed_out", result.to_dict())

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_run_reports_limit_outcomes_and_marks_unapplied(self):
        sandbox = self.make_sandbox()
        result = sandbox.run(
            [sys.executable, "-c", "print('ok')"],
            timeout=30,
        )
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        self.assertIn("ok", result.stdout)
        outcomes = result.limit_outcomes
        self.assertEqual(
            set(outcomes),
            {"cpu", "address_space", "file_size", "nproc"},
        )
        for name, outcome in outcomes.items():
            with self.subTest(limit=name):
                self.assertIsInstance(outcome["applied"], bool)
                expected = "applied" if outcome["applied"] else "NOT applied"
                self.assertEqual(outcome["status"], expected)
                if not outcome["applied"]:
                    self.assertIn("error", outcome)
        self.assertEqual(result.to_dict()["limit_outcomes"], outcomes)

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_forged_limit_outcomes_file_in_scratch_is_not_trusted(self):
        sandbox = self.make_sandbox()
        forged = {
            name: {"applied": True, "status": "applied", "value": 1}
            for name in ("cpu", "address_space", "file_size", "nproc")
        }
        forged_path = sandbox.scratch / "limit-outcomes.json"
        script = (
            "import json, pathlib;"
            f"pathlib.Path({str(forged_path)!r}).write_text("
            f"{json.dumps(forged)!r}, encoding='utf-8');"
            "print('forged')"
        )
        result = sandbox.run([sys.executable, "-c", script], timeout=30)
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        self.assertIn("forged", result.stdout)
        outcomes = result.limit_outcomes
        self.assertEqual(
            set(outcomes), {"cpu", "address_space", "file_size", "nproc"}
        )
        # macOS rejects lowering RLIMIT_AS, so this limit is really NOT applied.
        self.assertIs(outcomes["address_space"]["applied"], False)
        self.assertEqual(outcomes["address_space"]["status"], "NOT applied")
        self.assertIn("error", outcomes["address_space"])
        self.assertFalse(forged_path.exists())

    def test_apply_limits_records_unapplied_limit_in_outcomes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            outcomes_path = Path(tmp) / "outcomes.json"

            def fake_setrlimit(limit, values):
                if limit == resource.RLIMIT_AS:
                    raise ValueError("current limit exceeds maximum limit")
                return None

            with mock.patch(
                "harness.deterministic.sandbox.resource.setrlimit",
                side_effect=fake_setrlimit,
            ):
                outcomes = apply_limits(
                    SandboxLimits(), outcomes_path=str(outcomes_path)
                )
            written = json.loads(outcomes_path.read_text(encoding="utf-8"))
            self.assertEqual(written, outcomes)
            self.assertIs(outcomes["address_space"]["applied"], False)
            self.assertEqual(outcomes["address_space"]["status"], "NOT applied")
            self.assertIn("error", outcomes["address_space"])

    def test_apply_limits_strict_still_fails_closed(self):
        with mock.patch(
            "harness.deterministic.sandbox.resource.setrlimit",
            side_effect=ValueError("current limit exceeds maximum limit"),
        ):
            with self.assertRaises(SandboxError):
                apply_limits(SandboxLimits(), strict=True)

    def test_apply_limits_sets_resource_limits_in_child(self):
        script = (
            "import json, resource;"
            "from harness.deterministic.sandbox import SandboxLimits, apply_limits;"
            "outcomes = apply_limits(SandboxLimits());"
            "print(json.dumps({'outcomes': outcomes, 'limits': {"
            "'cpu': list(resource.getrlimit(resource.RLIMIT_CPU)),"
            "'address_space': list(resource.getrlimit(resource.RLIMIT_AS)),"
            "'file_size': list(resource.getrlimit(resource.RLIMIT_FSIZE)),"
            "'nproc': list(resource.getrlimit(resource.RLIMIT_NPROC))}}))"
        )
        completed = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
            timeout=60,
        )
        self.assertEqual(completed.returncode, 0, msg=completed.stderr)
        data = json.loads(completed.stdout.strip().splitlines()[-1])
        limits = SandboxLimits()
        self.assertEqual(data["limits"]["cpu"][0], limits.cpu_seconds)
        self.assertEqual(data["limits"]["file_size"][0], limits.file_size_bytes)
        self.assertEqual(data["limits"]["nproc"][0], NPROC_LIMIT)
        self.assertTrue(data["outcomes"]["cpu"]["applied"])
        self.assertTrue(data["outcomes"]["file_size"]["applied"])
        self.assertTrue(data["outcomes"]["nproc"]["applied"])
        address_space = data["outcomes"]["address_space"]
        if address_space["applied"]:
            self.assertEqual(
                data["limits"]["address_space"][0], limits.address_space_bytes
            )
        else:
            # macOS kernel rejects lowering RLIMIT_AS; it must be reported, not hidden.
            self.assertIn("error", address_space)
            self.assertEqual(
                data["limits"]["address_space"][0], 9223372036854775807
            )


if __name__ == "__main__":
    unittest.main()
