"""Behavior tests for the disposable Seatbelt sandbox."""

import hashlib
import json
import os
import resource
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

from harness.deterministic import isolation as isolation_module
from harness.deterministic.isolation import (
    IsolationTier,
    LaunchRequest,
    LaunchResult,
    ProbeResult,
)
from harness.deterministic.sandbox import (
    DEFAULT_PATH,
    NPROC_LIMIT,
    SANDBOX_EXEC,
    CommandResult,
    Sandbox,
    SandboxError,
    SandboxLimits,
    _conservative_package_prefix_roots,
    apply_limits,
    build_profile_text,
    minimal_env,
    resolve_runtime_read_roots,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _fake_tier_for_probe(name):
    """A detection-only fake tier with a pure probe (probe-cache tests)."""

    def probe():
        return ProbeResult(available=True, details={"fake": True})

    return IsolationTier(
        name=name,
        strength=15,
        description="test fake tier",
        probe=probe,
        adapter=None,
    )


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
    def test_profile_replaces_blanket_read_with_an_explicit_allowlist(self):
        # S1: the blanket (allow file-read*) is gone; every read rule is
        # path-filtered and covers the working tree and the Python runtime.
        sandbox = self.make_sandbox()
        text = sandbox.profile_text
        self.assertEqual(text, build_profile_text(sandbox.scratch))
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        self.assertEqual(lines[0], "(version 1)")
        self.assertIn("(deny default)", lines)
        self.assertNotIn("(allow file-read*)", lines)
        read_rules = [l for l in lines if l.startswith("(allow file-read")]
        self.assertTrue(read_rules)
        for rule in read_rules:
            self.assertTrue(
                '(literal "' in rule or '(subpath "' in rule,
                msg=f"unfiltered read rule: {rule}",
            )
        self.assertIn('(allow file-read* (literal "/"))', lines)
        self.assertIn(f'(allow file-read* (subpath "{sandbox.scratch}"))', lines)
        base_prefix = str(Path(sys.base_prefix).resolve())
        self.assertTrue(
            any(base_prefix in rule for rule in read_rules),
            msg="python runtime base not in the read allowlist",
        )
        self.assertIn("(deny file-write*)", lines)
        self.assertIn(f'(allow file-write* (subpath "{sandbox.scratch}"))', lines)
        self.assertIn("(allow process-fork)", lines)
        self.assertIn("(allow sysctl-read)", lines)
        self.assertNotIn("network", text.lower())
        self.assertNotIn("(allow network", text)
        self.assertLess(
            lines.index("(deny file-write*)"),
            lines.index(f'(allow file-write* (subpath "{sandbox.scratch}"))'),
        )
        self.assertEqual(sandbox.profile_path.read_text(encoding="utf-8"), text)

    def test_profile_restricts_execution_to_concrete_executables(self):
        # S2: no blanket process-exec; every exec rule names a concrete file.
        sandbox = self.make_sandbox()
        lines = [
            line.strip()
            for line in sandbox.profile_text.splitlines()
            if line.strip()
        ]
        self.assertNotIn("(allow process-exec)", lines)
        exec_rules = [l for l in lines if l.startswith("(allow process-exec")]
        self.assertTrue(exec_rules)
        for rule in exec_rules:
            self.assertIn('(literal "', rule, msg=f"unfiltered exec rule: {rule}")
        interpreter = str(Path(sys.executable).resolve())
        self.assertIn(f'(allow process-exec (literal "{interpreter}"))', lines)
        # Documented residual: fork alone cannot execute a binary that is not
        # already in the image; the exec allowlist is the enforcement boundary.
        self.assertIn("(allow process-fork)", lines)

    def test_profile_file_lives_outside_the_child_writable_scratch(self):
        # S3: the profile resources live in a parent-owned directory outside
        # the scratch the child's own profile lets it write.
        sandbox = self.make_sandbox()
        self.assertFalse(
            sandbox.profile_path == sandbox.scratch
            or sandbox.scratch in sandbox.profile_path.parents
        )
        self.assertEqual(sandbox.profile_path.parent, sandbox.profile_dir)
        self.assertEqual(stat.S_IMODE(sandbox.profile_path.stat().st_mode), 0o444)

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


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
class TestSandboxRuntimeReadRoots(SandboxFixture):
    """S2 (audit A1): the package-prefix read roots are the concrete runtime
    dependency closure when it can be resolved, and the conservative
    whole-formula-tree grant only as a recorded fail-closed fallback.

    The synthetic Cellar base keeps the resolution tests host-independent;
    the run-through tests use the real runtime and skip when the host has no
    Homebrew Cellar layout (nothing to narrow there).
    """

    SYNTHETIC_BASE = Path(
        "/opt/homebrew/Cellar/python@3.9/3.9.18/Frameworks/Python.framework/Versions/3.9"
    )
    FORMULA_ROOT = "/opt/homebrew/Cellar/python@3.9"

    def test_concrete_resolution_returns_linked_dependency_roots(self):
        from harness.deterministic import sandbox as sandbox_module

        # The uncovered dependency must exist on disk: a dependency that is
        # not on disk is provided by the dyld shared cache and is covered
        # (see test_shared_cache_dependency_is_covered_not_a_failure).
        with tempfile.TemporaryDirectory() as tmp:
            dependency = Path(tmp) / "libmpdec.3.dylib"
            dependency.write_bytes(b"")
            covered = self.SYNTHETIC_BASE / "Python"
            with mock.patch.object(
                sandbox_module,
                "_otool_dependencies",
                return_value=[
                    Path("/usr/lib/libSystem.B.dylib"),
                    covered,
                    dependency,
                ],
            ):
                resolution = sandbox_module.resolve_runtime_read_roots(
                    self.SYNTHETIC_BASE, scratch=Path("/tmp/scratch-x")
                )
        self.assertEqual(resolution["mode"], "concrete")
        self.assertIsNone(resolution["reason"])
        self.assertEqual(resolution["roots"], [str(dependency.resolve())])

    def test_shared_cache_dependency_is_covered_not_a_failure(self):
        # System frameworks live in the dyld shared cache, not on disk:
        # otool cannot inspect them and there is no file to read, so they
        # are covered rather than a resolution failure (the real host hits
        # this on every CoreFoundation/libSystem dependency).
        from harness.deterministic import sandbox as sandbox_module

        with tempfile.TemporaryDirectory() as tmp:
            dependency = Path(tmp) / "libfoo.dylib"
            dependency.write_bytes(b"")
            with mock.patch.object(
                sandbox_module,
                "_otool_dependencies",
                return_value=[
                    Path(
                        "/System/Library/Frameworks/CoreFoundation.framework/"
                        "Versions/A/CoreFoundation"
                    ),
                    dependency,
                ],
            ):
                resolution = sandbox_module.resolve_runtime_read_roots(
                    self.SYNTHETIC_BASE, scratch=Path("/tmp/scratch-x")
                )
        self.assertEqual(resolution["mode"], "concrete")
        self.assertEqual(resolution["roots"], [str(dependency.resolve())])

    def test_fallback_when_resolution_fails_records_reason(self):
        from harness.deterministic import sandbox as sandbox_module

        with mock.patch.object(
            sandbox_module,
            "_otool_dependencies",
            side_effect=SandboxError("otool -L failed: tool not found"),
        ):
            resolution = sandbox_module.resolve_runtime_read_roots(
                self.SYNTHETIC_BASE, scratch=Path("/tmp/scratch-x")
            )
        self.assertEqual(resolution["mode"], "fallback")
        self.assertIn("otool", resolution["reason"])
        self.assertEqual(resolution["roots"], [self.FORMULA_ROOT])

    def test_not_applicable_without_cellar_base(self):
        resolution = resolve_runtime_read_roots(
            Path("/usr/local/Frameworks/Python.framework/Versions/3.11")
        )
        self.assertEqual(resolution["mode"], "not-applicable")
        self.assertIsNone(resolution["reason"])
        self.assertEqual(resolution["roots"], [])

    def test_generated_profile_uses_concrete_roots_and_drops_formula_tree(self):
        from harness.deterministic import sandbox as sandbox_module

        with tempfile.TemporaryDirectory() as tmp:
            dependency = Path(tmp) / "libmpdec.3.dylib"
            dependency.write_bytes(b"")
            with mock.patch(
                "harness.deterministic.sandbox.sys.base_prefix",
                str(self.SYNTHETIC_BASE),
            ), mock.patch.object(
                sandbox_module,
                "_otool_dependencies",
                return_value=[dependency],
            ):
                sandbox = self.make_sandbox()
        text = sandbox.profile_text
        # The concrete dependency root is granted...
        self.assertIn(
            f'(allow file-read* (subpath "{dependency.resolve()}"))', text
        )
        # ...and the whole-formula-tree grant is gone for the resolvable case.
        self.assertNotIn(
            f'(allow file-read* (subpath "{self.FORMULA_ROOT}"))', text
        )
        self.assertIn("S2 read roots: concrete", text)
        resolution = sandbox.to_dict()["read_root_resolution"]
        self.assertEqual(resolution["mode"], "concrete")
        self.assertEqual(resolution["roots"], [str(dependency.resolve())])

    def test_fallback_profile_keeps_formula_tree_root_and_records_reason(self):
        from harness.deterministic import sandbox as sandbox_module

        with mock.patch(
            "harness.deterministic.sandbox.sys.base_prefix",
            str(self.SYNTHETIC_BASE),
        ), mock.patch.object(
            sandbox_module,
            "_otool_dependencies",
            side_effect=OSError("otool not found"),
        ):
            sandbox = self.make_sandbox()
        text = sandbox.profile_text
        # PRESERVE: with resolution unavailable the conservative grant is
        # kept exactly as before...
        self.assertIn(
            f'(allow file-read* (subpath "{self.FORMULA_ROOT}"))', text
        )
        # ...and the reason is recorded in the policy output and the evidence.
        self.assertIn("S2 read roots: conservative fallback", text)
        self.assertIn("otool not found", text)
        resolution = sandbox.to_dict()["read_root_resolution"]
        self.assertEqual(resolution["mode"], "fallback")
        self.assertIn("otool not found", resolution["reason"])

    @unittest.skipUnless(
        _conservative_package_prefix_roots(Path(sys.base_prefix).resolve()),
        "requires a Homebrew Cellar layout to narrow",
    )
    def test_fallback_still_executes_child_on_real_runtime(self):
        # PRESERVE differential: with resolution unavailable the sandbox
        # behaves exactly as before — the conservative policy still launches
        # the interpreter successfully.
        from harness.deterministic import sandbox as sandbox_module

        with mock.patch.object(
            sandbox_module,
            "_otool_dependencies",
            side_effect=OSError("otool not found"),
        ):
            sandbox = self.make_sandbox()
            resolution = sandbox.to_dict()["read_root_resolution"]
            result = sandbox.run(
                [sys.executable, "-c", "print('ok')"], timeout=30
            )
        self.assertEqual(resolution["mode"], "fallback")
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        self.assertIn("ok", result.stdout)

    @unittest.skipUnless(
        _conservative_package_prefix_roots(Path(sys.base_prefix).resolve()),
        "requires a Homebrew Cellar layout to narrow",
    )
    def test_concrete_mode_executes_child_end_to_end_on_real_runtime(self):
        # T11/R3-concrete-mode-execution-unproved: end-to-end proof that the
        # concrete resolution path actually executes the sandboxed child on
        # this host — NO mocked otool: the real resolver runs, the
        # formula-tree grant is dropped from the profile, and the child
        # still executes (exit 0, expected stdout).
        sandbox = self.make_sandbox()
        resolution = sandbox.to_dict()["read_root_resolution"]
        if resolution["mode"] != "concrete":
            self.skipTest(
                "concrete resolution not available on this host "
                f"(mode={resolution['mode']})"
            )
        formula_root = _conservative_package_prefix_roots(
            Path(sys.base_prefix).resolve()
        )[0]
        # The whole-formula-tree grant is dropped in the concrete mode...
        self.assertNotIn(
            f'(allow file-read* (subpath "{formula_root}"))',
            sandbox.profile_text,
        )
        # ...and the sandboxed child still executes with the expected output.
        result = sandbox.run(
            [sys.executable, "-c", "print('concrete-ok')"], timeout=30
        )
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        self.assertIn("concrete-ok", result.stdout)

    def test_concrete_resolution_evidence_carries_named_residual_note(self):
        # T11/R3-concrete-roots-are-files-not-directories: the otool -L
        # closure does not cover dlopen'd libraries or non-linked data files
        # outside the granted trees, and because resolution succeeds the
        # fail-closed fallback is not triggered. The allow surface is NOT
        # widened: the residual is documented honestly in the evidence as a
        # named residual note.
        from harness.deterministic import sandbox as sandbox_module

        with tempfile.TemporaryDirectory() as tmp:
            dependency = Path(tmp) / "libmpdec.3.dylib"
            dependency.write_bytes(b"")
            with mock.patch.object(
                sandbox_module,
                "_otool_dependencies",
                return_value=[dependency],
            ):
                resolution = sandbox_module.resolve_runtime_read_roots(
                    self.SYNTHETIC_BASE, scratch=Path("/tmp/scratch-x")
                )
        self.assertEqual(resolution["mode"], "concrete")
        residual = resolution.get("residual")
        self.assertIsInstance(residual, str)
        self.assertIn("R3-concrete-roots-are-files-not-directories", residual)
        self.assertIn("dlopen", residual)

    def test_non_concrete_modes_carry_no_residual_note(self):
        # The residual note names the concrete-mode gap; the fallback and
        # not-applicable records carry no residual (the conservative grant
        # or the absence of a package-prefix grant is the whole story).
        from harness.deterministic import sandbox as sandbox_module

        with mock.patch.object(
            sandbox_module,
            "_otool_dependencies",
            side_effect=OSError("otool not found"),
        ):
            fallback = sandbox_module.resolve_runtime_read_roots(
                self.SYNTHETIC_BASE, scratch=Path("/tmp/scratch-x")
            )
        self.assertEqual(fallback["mode"], "fallback")
        self.assertIsNone(fallback["residual"])
        not_applicable = resolve_runtime_read_roots(
            Path("/usr/local/Frameworks/Python.framework/Versions/3.11")
        )
        self.assertEqual(not_applicable["mode"], "not-applicable")
        self.assertIsNone(not_applicable["residual"])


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
        # S5: after run() the per-launch profile is removed (F5) and
        # profile_path is restored to the canonical template, so capture the
        # profile the launch actually used at launch time (while it exists).
        used_state = {}

        def capture_run(*args, **kwargs):
            used_state["path"] = sandbox.profile_path
            return completed

        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=capture_run,
        ) as runner:
            result = sandbox.run([sys.executable, "-m", "unittest"], timeout=7)
        args, kwargs = runner.call_args
        launcher_argv = args[0]
        # A3/S5: the launch goes through the rlaunch launcher (spawn-safe,
        # no preexec_fn anywhere); the launcher execs the sandbox-exec
        # wrapper argv, so the Seatbelt path keeps its wrapping.
        self.assertEqual(launcher_argv[0], sys.executable)
        self.assertEqual(launcher_argv[1], "-m")
        self.assertEqual(launcher_argv[2], "harness.deterministic.rlaunch")
        spec = json.loads(launcher_argv[3])
        self.assertEqual(launcher_argv[4], "--")
        argv = launcher_argv[5:]
        self.assertEqual(
            argv[:3], [SANDBOX_EXEC, "-f", str(used_state["path"])]
        )
        self.assertEqual(argv[3:], [sys.executable, "-m", "unittest"])
        # The spec carries the S3 limit policy and the launcher protocol.
        self.assertEqual(
            set(spec["limits"]), {"cpu", "address_space", "file_size", "nproc"}
        )
        self.assertEqual(set(spec["mandatory"]), {"cpu", "file_size", "nproc"})
        self.assertTrue(spec["outcomes_path"])
        self.assertTrue(spec["status_path"])
        self.assertIn("PYTHONPATH", spec["pop_env"])
        self.assertFalse(kwargs.get("shell", False))
        # A3/S5: no preexec_fn; the launcher env is the scrubbed env plus
        # only the launcher's own import variable (the launcher removes it
        # before exec, so the sandboxed child sees exactly sandbox.env()).
        self.assertNotIn("preexec_fn", kwargs)
        self.assertEqual(
            kwargs["env"],
            {**sandbox.env(), "PYTHONPATH": str(REPO_ROOT)},
        )
        self.assertEqual(kwargs["timeout"], 7)
        self.assertEqual(kwargs["cwd"], str(sandbox.work))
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


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
class TestSandboxIsolationBehavior(SandboxFixture):
    """Observable effects of the S1-S3 hardening through the public interface."""

    def test_child_cannot_read_files_outside_the_read_allowlist(self):
        sandbox = self.make_sandbox()
        secret_dir = Path(tempfile.mkdtemp(prefix="gandalf-secret-"))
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

    def test_child_cannot_read_system_files_outside_the_allowlist(self):
        sandbox = self.make_sandbox()
        result = sandbox.run(
            [sys.executable, "-c", "print(open('/etc/passwd').read())"],
            timeout=30,
        )
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Operation not permitted", result.stderr)

    def test_child_cannot_execute_binaries_outside_the_allowlist(self):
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
                # Denied: the child raises PermissionError (EPERM) instead of
                # becoming the binary; exit code 1 with the denial in stderr.
                self.assertNotEqual(result.exit_code, 0)
                self.assertIn("Operation not permitted", result.stderr)
                self.assertNotIn("EXEC-RETURNED", result.stdout)

    def test_child_cannot_modify_the_profile_file(self):
        sandbox = self.make_sandbox()
        canonical = sandbox.profile_path
        before = canonical.read_bytes()
        script = (
            "import os\n"
            f"os.chmod({str(canonical)!r}, 0o644)\n"
            f"open({str(canonical)!r}, 'w').write('(version 1)\\n(allow default)\\n')\n"
            "print('POISONED')\n"
        )
        result = sandbox.run([sys.executable, "-c", script], timeout=30)
        # S3: the profile lives outside the writable scratch; the child's own
        # profile denies the modification.
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("Operation not permitted", result.stderr)
        self.assertNotIn("POISONED", result.stdout)
        self.assertEqual(canonical.read_bytes(), before)
        self.assertEqual(stat.S_IMODE(canonical.stat().st_mode), 0o444)
        # A later launch is unaffected and still denies the escape.
        escape_target = Path(tempfile.gettempdir()) / "gandalf-post-poison-escape.txt"
        self.addCleanup(
            lambda: escape_target.unlink(missing_ok=True)
        )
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

    def test_unittest_discover_runs_inside_the_sandbox(self):
        # S2 must not break legitimate test execution: the pipeline's own
        # command form still runs unittest discover inside the sandbox.
        sandbox = self.make_sandbox()
        tests_dir = sandbox.work / "tests"
        tests_dir.mkdir()
        (tests_dir / "test_sample.py").write_text(
            "import unittest\n"
            "class SampleTest(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        self.assertEqual(1, 1)\n",
            encoding="utf-8",
        )
        result = sandbox.run(
            [
                sys.executable,
                "-m",
                "unittest",
                "discover",
                "-s",
                str(tests_dir),
                "-p",
                "test_*.py",
            ],
            timeout=30,
            cwd=sandbox.work,
        )
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        # unittest reports results on stderr.
        self.assertIn("Ran 1 test", result.stderr)
        self.assertIn("OK", result.stderr)


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
class TestSandboxProfileHygieneAndWatcher(SandboxFixture):
    """F5 (resource hygiene) + F6 (watcher cost) through the public interface.

    F5: the per-launch ``sandbox-<uuid>.sb`` file is removed once the launch
    is verified (success, timeout, launch failure, integrity violation and
    pre-launch integrity failure alike), so profile files never accumulate
    across launches; ``destroy`` still removes the whole profile directory.
    F6: the integrity watcher backs off instead of re-hashing every 10 ms for
    the whole child lifetime, while the fail-closed invariant is unchanged:
    a poison that lands during execution and persists is still detected and
    the result is discarded; a poison fully reverted between two polls falls
    in the documented residual window (see the S4 boundary test).
    """

    def _profile_files(self, sandbox):
        return sorted(sandbox.profile_dir.glob("sandbox-*.sb"))

    def test_per_launch_profile_file_is_removed_after_a_successful_run(self):
        sandbox = self.make_sandbox()
        result = sandbox.run([sys.executable, "-c", "print('ok')"], timeout=30)
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        self.assertEqual(self._profile_files(sandbox), [])

    def test_per_launch_profile_file_is_removed_after_a_failed_run(self):
        # Failure path: the launch profile is removed even when the child
        # exits nonzero, so a failed launch leaves no accumulated file.
        sandbox = self.make_sandbox()
        result = sandbox.run(
            [sys.executable, "-c", "import sys; sys.exit(3)"], timeout=30
        )
        self.assertEqual(result.exit_code, 3, msg=result.stderr)
        self.assertEqual(self._profile_files(sandbox), [])

    def test_per_launch_profile_file_is_removed_after_a_timeout(self):
        sandbox = self.make_sandbox()
        result = sandbox.run(
            [sys.executable, "-c", "import time; time.sleep(5)"], timeout=1
        )
        self.assertTrue(result.timed_out)
        self.assertEqual(self._profile_files(sandbox), [])

    def test_per_launch_profile_file_is_removed_when_launch_fails(self):
        # Failure path: an OSError from subprocess.run (launch failure) must
        # not leave the per-launch profile file behind.
        sandbox = self.make_sandbox()
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=OSError("launch refused"),
        ):
            with self.assertRaises(SandboxError):
                sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertEqual(self._profile_files(sandbox), [])

    def test_per_launch_profile_file_is_removed_after_an_integrity_violation(self):
        # Failure path: a poison that lands mid-execution fails the launch
        # closed, and the poisoned per-launch file is removed, not left on
        # disk for a later launch or inspection to trip over.
        # S7: deterministic event-based synchronization instead of fixed
        # sleeps — the watcher's injected sleep lands the poison, and the
        # fake child waits on the poison_written event, so the ordering is
        # guaranteed on any runner (same pattern as the watcher test below).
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
        self.assertEqual(self._profile_files(sandbox), [])

    def test_poison_landed_and_reverted_between_polls_is_not_observed(self):
        # S4 boundary, documented honestly: with the backed-off cadence the
        # watcher polls at intervals up to WATCH_POLL_INTERVAL_MAX, so a
        # poison that lands and is fully reverted between two polls is not
        # observed by the watcher, and the post-execution check only sees
        # the final state. The residual undetected window is one poll
        # interval; a poison that persists is still caught (the detection
        # test above). This test pins the residual window instead of
        # pretending it does not exist.
        from harness.deterministic import sandbox as sandbox_module

        sandbox = self.make_sandbox()
        path = sandbox.profile_path
        canonical = path.read_bytes()
        original_watch = sandbox_module.Sandbox._watch_profile
        events: dict = {}

        def fake_sleep(seconds):
            # Land the poison, then fully revert it before the next poll.
            os.chmod(path, 0o644)
            path.write_text("(version 1)\n(allow default)\n", encoding="utf-8")
            path.write_bytes(canonical)
            os.chmod(path, 0o444)
            return True

        def watch_with_fake_sleep(self, launch_profile, poisoned, stop_watch):
            events["poisoned"] = poisoned
            original_watch(
                self, launch_profile, poisoned, stop_watch, sleep=fake_sleep
            )

        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="", stderr=""
        )
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run", return_value=completed
        ), mock.patch.object(
            sandbox_module.Sandbox, "_watch_profile", watch_with_fake_sleep
        ):
            result = sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        # The watcher never observed a mismatch: the poison was reverted
        # before the next poll, and the final state is canonical, so the
        # launch is not failed closed — the documented residual window.
        self.assertFalse(events["poisoned"].is_set())
        self.assertFalse(result.timed_out)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(path.read_bytes(), canonical)

    def test_build_command_after_run_yields_an_existing_profile_target(self):
        # S5: run() removes the per-launch profile (F5); afterwards a direct
        # build_command() must still produce an argv whose -f target exists
        # and carries the canonical profile text. The run's own evidence
        # (argv) still names the per-launch file that was actually used.
        sandbox = self.make_sandbox()
        launch_paths: dict = {}
        real_run = subprocess.run

        def capture_then_run(*args, **kwargs):
            launch_paths["path"] = sandbox.profile_path
            return real_run(*args, **kwargs)

        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=capture_then_run,
        ):
            result = sandbox.run([sys.executable, "-c", "print('ok')"], timeout=30)
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        # The evidence names the per-launch file the launch actually used.
        self.assertEqual(result.argv[2], str(launch_paths["path"]))
        self.assertFalse(launch_paths["path"].exists())
        # A direct build_command after the run points at an existing file
        # with the canonical profile text.
        argv = sandbox.build_command([sys.executable, "-c", "print('ok')"])
        self.assertEqual(argv[:3], [SANDBOX_EXEC, "-f", str(sandbox.profile_path)])
        target = Path(argv[2])
        self.assertTrue(target.is_file())
        self.assertEqual(target.read_text(encoding="utf-8"), sandbox.profile_text)

    def test_per_launch_profile_file_is_removed_when_pre_launch_check_fails(self):
        # Failure path: if the pre-launch hash verification fails, the
        # offending per-launch file is removed before the launch is refused.
        sandbox = self.make_sandbox()
        with mock.patch(
            "harness.deterministic.sandbox._profile_file_matches",
            return_value=False,
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertIn("integrity", str(caught.exception))
        self.assertEqual(self._profile_files(sandbox), [])

    def test_destroy_removes_the_whole_profile_directory(self):
        # PRESERVE: destroy still removes the profile directory outright.
        sandbox = self.make_sandbox()
        profile_dir = sandbox.profile_dir
        self.assertTrue(profile_dir.is_dir())
        sandbox.run([sys.executable, "-c", "print('ok')"], timeout=30)
        sandbox.destroy()
        self.assertFalse(profile_dir.exists())

    def test_watcher_backoff_schedule_is_capped_and_growing(self):
        # F6: driving the watcher directly with an injected sleep proves the
        # poll schedule starts at the launch-window cadence, grows, and is
        # capped far below the old fixed 10 ms cadence.
        from harness.deterministic import sandbox as sandbox_module

        sandbox = self.make_sandbox()
        stop_watch = threading.Event()
        poisoned_during_run = threading.Event()
        intervals: list = []

        def fake_sleep(seconds):
            intervals.append(seconds)
            if len(intervals) >= 12:
                stop_watch.set()

        sandbox._watch_profile(
            sandbox.profile_path, poisoned_during_run, stop_watch, sleep=fake_sleep
        )
        self.assertGreaterEqual(len(intervals), 12)
        self.assertEqual(intervals[0], sandbox_module.WATCH_POLL_INTERVAL_START)
        for previous, current in zip(intervals, intervals[1:]):
            self.assertLessEqual(previous, current)
            self.assertLessEqual(current, sandbox_module.WATCH_POLL_INTERVAL_MAX)
        # The steady-state cadence is at least 10x cheaper than the old
        # fixed 10 ms poll: the cap bounds the interval.
        self.assertGreaterEqual(
            sandbox_module.WATCH_POLL_INTERVAL_MAX, 0.1
        )

    def test_watcher_still_detects_poison_during_execution_with_backoff(self):
        # F6 + fail-closed invariant: with the backed-off cadence, a poison
        # that lands during execution is still detected by the watcher and
        # the launch fails closed.
        from harness.deterministic import sandbox as sandbox_module

        sandbox = self.make_sandbox()
        poison_calls = {"count": 0}
        poison_written = threading.Event()
        original_watch = sandbox_module.Sandbox._watch_profile

        def fake_sleep(seconds):
            poison_calls["count"] += 1
            if poison_calls["count"] == 3:
                path = sandbox.profile_path
                os.chmod(path, 0o644)
                path.write_text(
                    "(version 1)\n(allow default)\n", encoding="utf-8"
                )
                poison_written.set()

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
        # The poisoned per-launch file is cleaned up on the failure path.
        self.assertEqual(self._profile_files(sandbox), [])


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
class TestSandboxIntegrityWindow(SandboxFixture):
    """S3 (audit A4): the verification window around execution.

    The launch profile is hashed immediately before exec (same critical
    section as the spawn) and immediately after the child exits (before any
    cleanup); every hash and the watcher cadence are recorded in the launch
    evidence with timestamps, so the residual undetected window is auditable.
    The watcher stays as defense in depth with an adaptive cadence: the tight
    start interval for the first ``WATCH_TIGHT_WINDOW_POLLS`` polls, then a
    backed-off cadence capped at ``WATCH_POLL_INTERVAL_MAX``.
    """

    def _profile_files(self, sandbox):
        return sorted(sandbox.profile_dir.glob("sandbox-*.sb"))

    def test_pre_exec_and_post_run_hashes_are_recorded_with_timestamps(self):
        sandbox = self.make_sandbox()
        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="", stderr=""
        )
        run_called_at = {}

        def fake_run(*args, **kwargs):
            run_called_at["t"] = time.time()
            return completed

        before = time.time()
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run", side_effect=fake_run
        ):
            result = sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        after = time.time()

        integrity = result.integrity
        self.assertEqual(
            set(integrity),
            {"pre_launch", "pre_exec", "post_run", "final_check", "watcher"},
        )
        canonical_digest = hashlib.sha256(
            sandbox.profile_text.encode("utf-8")
        ).hexdigest()
        for key in ("pre_launch", "pre_exec", "post_run", "final_check"):
            entry = integrity[key]
            self.assertIsInstance(entry["timestamp"], float)
            self.assertGreaterEqual(entry["timestamp"], before)
            self.assertLessEqual(entry["timestamp"], after)
        self.assertEqual(integrity["pre_exec"]["digest"], canonical_digest)
        self.assertTrue(integrity["pre_exec"]["match"])
        self.assertEqual(integrity["post_run"]["digest"], canonical_digest)
        self.assertTrue(integrity["post_run"]["match"])
        # T11/R3-final-check-snapshot: the decision point takes a FRESH read
        # of the profile (the final_check anchor), not the post_run snapshot;
        # the post_run anchor stays in the evidence.
        self.assertEqual(integrity["final_check"]["digest"], canonical_digest)
        self.assertTrue(integrity["final_check"]["match"])
        # The hashes bracket the spawn: the pre-exec hash is taken before
        # the child is launched and the post-run hash after it exits.
        self.assertLessEqual(
            integrity["pre_exec"]["timestamp"], run_called_at["t"]
        )
        self.assertGreaterEqual(
            integrity["post_run"]["timestamp"], run_called_at["t"]
        )
        self.assertLessEqual(
            integrity["pre_launch"]["timestamp"],
            integrity["pre_exec"]["timestamp"],
        )
        self.assertLessEqual(
            integrity["pre_exec"]["timestamp"],
            integrity["post_run"]["timestamp"],
        )
        self.assertLessEqual(
            integrity["post_run"]["timestamp"],
            integrity["final_check"]["timestamp"],
        )
        # The evidence dict exposes the same record.
        self.assertEqual(result.to_dict()["integrity"], integrity)

    def test_watcher_interval_schedule_is_recorded_in_evidence(self):
        from harness.deterministic import sandbox as sandbox_module

        sandbox = self.make_sandbox()
        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="", stderr=""
        )
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            return_value=completed,
        ):
            result = sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        watcher = result.integrity["watcher"]
        self.assertEqual(
            watcher["poll_interval_start"],
            sandbox_module.WATCH_POLL_INTERVAL_START,
        )
        self.assertEqual(
            watcher["poll_interval_max"],
            sandbox_module.WATCH_POLL_INTERVAL_MAX,
        )
        self.assertEqual(
            watcher["tight_window_polls"],
            sandbox_module.WATCH_TIGHT_WINDOW_POLLS,
        )
        self.assertLess(
            watcher["poll_interval_start"], watcher["poll_interval_max"]
        )

    def test_watcher_holds_the_tight_interval_then_backs_off_to_the_cap(self):
        from harness.deterministic import sandbox as sandbox_module

        sandbox = self.make_sandbox()
        stop_watch = threading.Event()
        poisoned_during_run = threading.Event()
        intervals: list = []
        target = sandbox_module.WATCH_TIGHT_WINDOW_POLLS + 6

        def fake_sleep(seconds):
            intervals.append(seconds)
            if len(intervals) >= target:
                stop_watch.set()

        sandbox._watch_profile(
            sandbox.profile_path, poisoned_during_run, stop_watch, sleep=fake_sleep
        )
        tight = sandbox_module.WATCH_TIGHT_WINDOW_POLLS
        self.assertGreaterEqual(len(intervals), target)
        # The first WATCH_TIGHT_WINDOW_POLLS polls stay at the tight start
        # interval (the launch window), then the cadence backs off.
        self.assertEqual(
            intervals[:tight],
            [sandbox_module.WATCH_POLL_INTERVAL_START] * tight,
        )
        grown = intervals[tight:]
        self.assertTrue(grown)
        self.assertGreater(grown[0], sandbox_module.WATCH_POLL_INTERVAL_START)
        for previous, current in zip(grown, grown[1:]):
            self.assertLessEqual(previous, current)
            self.assertLessEqual(current, sandbox_module.WATCH_POLL_INTERVAL_MAX)

    def test_pre_exec_hash_mismatch_fails_closed_before_the_child_launches(self):
        # S3: a poison that lands between the pre-launch check and the spawn
        # is caught by the pre-exec hash: the child never launches. The
        # poison is landed deterministically from build_command (called by
        # run() before the watcher starts), simulating an external
        # same-privilege process.
        from harness.deterministic import sandbox as sandbox_module

        sandbox = self.make_sandbox()
        original_build = sandbox_module.Sandbox.build_command

        def build_command_and_poison(self, command):
            argv = original_build(self, command)
            path = self.profile_path  # the per-launch profile at this point
            os.chmod(path, 0o644)
            path.write_text(
                "(version 1)\n(allow default)\n", encoding="utf-8"
            )
            return argv

        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("must not launch"),
        ), mock.patch.object(
            sandbox_module.Sandbox, "build_command", build_command_and_poison
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertIn("integrity", str(caught.exception))
        # F5: the offending per-launch file is still removed.
        self.assertEqual(self._profile_files(sandbox), [])

    def test_post_run_hash_mismatch_fails_closed_when_the_watcher_missed_it(self):
        # PRESERVE + S3: a poison that persists through the child's exit is
        # caught by the post-run hash even when the watcher never observed
        # it; the result is discarded and the file is cleaned up.
        from harness.deterministic import sandbox as sandbox_module

        sandbox = self.make_sandbox()
        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="", stderr=""
        )

        def fake_run(*args, **kwargs):
            path = sandbox.profile_path
            os.chmod(path, 0o644)
            path.write_text(
                "(version 1)\n(allow default)\n", encoding="utf-8"
            )
            return completed

        def no_watch(self, launch_profile, poisoned, stop_watch):
            return None

        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run", side_effect=fake_run
        ), mock.patch.object(
            sandbox_module.Sandbox, "_watch_profile", no_watch
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertIn("integrity", str(caught.exception))
        self.assertEqual(self._profile_files(sandbox), [])

    def test_final_check_catches_poison_landing_after_the_post_run_anchor(self):
        # T11/R3-final-check-snapshot: the final fail-closed check re-reads
        # the profile at the decision point instead of trusting the post_run
        # snapshot. A poison that lands AFTER the post-execution anchor and
        # persists is caught by the fresh final read (the watcher is disabled
        # here, so only the final check can catch it).
        from harness.deterministic import sandbox as sandbox_module

        sandbox = self.make_sandbox()
        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="", stderr=""
        )
        original_hash = sandbox._hash_launch_profile
        hash_calls = {"count": 0}

        def poison_on_final_read(self, launch_profile):
            # Hash calls in order: pre_exec (1), post_run (2), final_check (3).
            hash_calls["count"] += 1
            if hash_calls["count"] == 3:
                # The poison lands after the post_run anchor was taken.
                os.chmod(launch_profile, 0o644)
                launch_profile.write_text(
                    "(version 1)\n(allow default)\n", encoding="utf-8"
                )
            return original_hash(launch_profile)

        def no_watch(self, launch_profile, poisoned, stop_watch):
            return None

        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            return_value=completed,
        ), mock.patch.object(
            sandbox_module.Sandbox, "_watch_profile", no_watch
        ), mock.patch.object(
            sandbox_module.Sandbox, "_hash_launch_profile", poison_on_final_read
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertIn("integrity", str(caught.exception))
        self.assertIn("modified", str(caught.exception))
        self.assertEqual(self._profile_files(sandbox), [])

    def test_timeout_path_records_the_integrity_anchors(self):
        # T11/R3-timeout-integrity-untested: the TimeoutExpired path still
        # records the full integrity evidence — the post-execution anchor is
        # taken even when the child is gone (killed on timeout), and the
        # decision point still takes the fresh final read.
        sandbox = self.make_sandbox()
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["x"], timeout=3),
        ):
            result = sandbox.run([sys.executable, "-c", "pass"], timeout=3)
        self.assertTrue(result.timed_out)
        self.assertIsNone(result.exit_code)
        integrity = result.integrity
        self.assertEqual(
            set(integrity),
            {"pre_launch", "pre_exec", "post_run", "final_check", "watcher"},
        )
        canonical_digest = hashlib.sha256(
            sandbox.profile_text.encode("utf-8")
        ).hexdigest()
        self.assertEqual(integrity["post_run"]["digest"], canonical_digest)
        self.assertTrue(integrity["post_run"]["match"])
        self.assertEqual(integrity["final_check"]["digest"], canonical_digest)
        self.assertTrue(integrity["final_check"]["match"])
        self.assertLessEqual(
            integrity["post_run"]["timestamp"],
            integrity["final_check"]["timestamp"],
        )
        self.assertEqual(self._profile_files(sandbox), [])

    def test_timeout_with_persisting_poison_fails_closed(self):
        # T11/R3-timeout-integrity-untested: a poison that persists through
        # a timed-out run fails closed — the timeout result is discarded and
        # the per-launch profile is cleaned up.
        from harness.deterministic import sandbox as sandbox_module

        sandbox = self.make_sandbox()

        def poison_then_timeout(*args, **kwargs):
            path = sandbox.profile_path
            os.chmod(path, 0o644)
            path.write_text("(version 1)\n(allow default)\n", encoding="utf-8")
            raise subprocess.TimeoutExpired(cmd=["x"], timeout=3)

        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=poison_then_timeout,
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run([sys.executable, "-c", "pass"], timeout=3)
        self.assertIn("integrity", str(caught.exception))
        self.assertIn("modified", str(caught.exception))
        self.assertEqual(self._profile_files(sandbox), [])

    def test_timeout_with_deleted_profile_reports_deleted_not_modified(self):
        # T11/R4-001: the fail-closed message distinguishes "profile
        # deleted/unreadable" from "modified during execution" — a profile
        # that is GONE at the decision point is reported as deleted,
        # never as modified (observability; still fail closed).
        sandbox = self.make_sandbox()

        def delete_then_timeout(*args, **kwargs):
            sandbox.profile_path.unlink()
            raise subprocess.TimeoutExpired(cmd=["x"], timeout=3)

        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=delete_then_timeout,
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run([sys.executable, "-c", "pass"], timeout=3)
        message = str(caught.exception)
        self.assertIn("integrity", message)
        self.assertIn("deleted or unreadable", message)
        self.assertNotIn("modified", message)

    def test_timeout_with_modified_profile_reports_modified(self):
        # T11/R4-001: the other side of the distinction — a profile that
        # still exists but no longer matches the canonical text is reported
        # as modified during execution.
        sandbox = self.make_sandbox()

        def modify_then_timeout(*args, **kwargs):
            path = sandbox.profile_path
            os.chmod(path, 0o644)
            path.write_text("(version 1)\n(allow default)\n", encoding="utf-8")
            raise subprocess.TimeoutExpired(cmd=["x"], timeout=3)

        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=modify_then_timeout,
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run([sys.executable, "-c", "pass"], timeout=3)
        message = str(caught.exception)
        self.assertIn("integrity", message)
        self.assertIn("modified", message)
        self.assertNotIn("deleted or unreadable", message)


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
class TestSandboxIsolationTiers(SandboxFixture):
    """S4 (audit A5): the higher-level isolation tier.

    The Sandbox launch path accepts an optional isolation tier. The default
    (no tier requested) stays exactly the current Seatbelt path. A requested
    tier is used only when its probe succeeds AND its launch adapter is
    wired; otherwise the run fails closed BEFORE any child starts, with the
    probe evidence recorded. The requested tier, the probe outcome and the
    effective tier are recorded in ``Sandbox.to_dict()`` and in the
    ``CommandResult``.
    """

    def _profile_files(self, sandbox):
        return sorted(sandbox.profile_dir.glob("sandbox-*.sb"))

    def _register_fake_tier(self, name, adapter, available=True):
        def probe():
            return ProbeResult(
                available=available,
                reason=None if available else "fake tier not available",
                details={"fake": True},
            )

        isolation_module.register_tier(
            IsolationTier(
                name=name,
                strength=15,
                description="test fake tier",
                probe=probe,
                adapter=adapter,
            )
        )
        self.addCleanup(isolation_module.unregister_tier, name)

    def test_default_run_records_seatbelt_isolation_evidence(self):
        # PRESERVE: with no tier requested the launch is the current Seatbelt
        # path, and the evidence records requested=None, effective=seatbelt.
        sandbox = self.make_sandbox()
        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="out", stderr=""
        )
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run", return_value=completed
        ) as runner:
            result = sandbox.run([sys.executable, "-c", "print('ok')"], timeout=7)
        argv = runner.call_args.args[0]
        # A3/S5: the launch goes through the rlaunch launcher, which execs
        # the sandbox-exec wrapper: the Seatbelt path keeps its wrapping.
        self.assertEqual(argv[2], "harness.deterministic.rlaunch")
        self.assertEqual(argv[5], SANDBOX_EXEC)
        self.assertEqual(argv[6], "-f")
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.stdout, "out")
        evidence = result.isolation
        self.assertEqual(
            set(evidence), {"requested", "probe", "effective", "status", "reason"}
        )
        self.assertIsNone(evidence["requested"])
        self.assertEqual(evidence["effective"], "seatbelt")
        self.assertEqual(evidence["status"], "ok")
        self.assertTrue(evidence["probe"]["available"])
        # The instance evidence matches the launch evidence.
        self.assertEqual(sandbox.to_dict()["isolation"], evidence)

    def test_explicit_seatbelt_tier_is_differentially_identical_to_default(self):
        # PRESERVE differential: requesting the default tier explicitly
        # produces the same child execution and the same evidence as no tier.
        sandbox = self.make_sandbox()
        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="out", stderr=""
        )
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run", return_value=completed
        ) as runner:
            default = sandbox.run([sys.executable, "-c", "print('ok')"], timeout=7)
            default_argv = runner.call_args.args[0]
            explicit = sandbox.run(
                [sys.executable, "-c", "print('ok')"],
                timeout=7,
                isolation_tier="seatbelt",
            )
            explicit_argv = runner.call_args.args[0]
        # A3/S5: both launches go through the rlaunch launcher, which execs
        # the sandbox-exec wrapper at argv[5:].
        self.assertEqual(default_argv[5:7], [SANDBOX_EXEC, "-f"])
        self.assertEqual(explicit_argv[5:7], [SANDBOX_EXEC, "-f"])
        self.assertEqual(default.exit_code, explicit.exit_code)
        self.assertEqual(default.stdout, explicit.stdout)
        self.assertEqual(default.stderr, explicit.stderr)
        self.assertEqual(default.timed_out, explicit.timed_out)
        # The evidence is identical except the requested field, which
        # honestly records what the caller asked for (None vs "seatbelt").
        self.assertEqual(
            {k: v for k, v in default.isolation.items() if k != "requested"},
            {k: v for k, v in explicit.isolation.items() if k != "requested"},
        )
        self.assertEqual(explicit.isolation["requested"], "seatbelt")
        self.assertEqual(explicit.isolation["effective"], "seatbelt")

    def test_real_seatbelt_run_still_enforces_denials_with_no_tier(self):
        # PRESERVE differential through the public interface: the default
        # path still executes the child and still denies out-of-policy reads.
        sandbox = self.make_sandbox()
        ok = sandbox.run([sys.executable, "-c", "print('ok')"], timeout=30)
        self.assertEqual(ok.exit_code, 0, msg=ok.stderr)
        self.assertIn("ok", ok.stdout)
        denied = sandbox.run(
            [sys.executable, "-c", "print(open('/etc/passwd').read())"], timeout=30
        )
        self.assertNotEqual(denied.exit_code, 0)
        self.assertIn("Operation not permitted", denied.stderr)

    def test_requested_unknown_tier_fails_closed_before_launch(self):
        sandbox = self.make_sandbox()
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("must not launch"),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run(
                    [sys.executable, "-c", "pass"], isolation_tier="no-such-tier"
                )
        self.assertIn("no-such-tier", str(caught.exception))
        evidence = sandbox.to_dict()["isolation"]
        self.assertEqual(evidence["status"], "refused")
        self.assertEqual(evidence["requested"], "no-such-tier")
        self.assertIsNone(evidence["effective"])
        # Fail closed BEFORE any child starts: no launch profile was created.
        self.assertEqual(self._profile_files(sandbox), [])

    def test_requested_unavailable_tier_fails_closed_with_probe_evidence(self):
        # No silent downgrade: an unavailable requested tier refuses the run
        # and records the probe evidence; the Seatbelt path is never used as
        # a silent fallback.
        sandbox = self.make_sandbox()
        with mock.patch.object(
            isolation_module.shutil, "which", return_value=None
        ), mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("must not launch"),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run(
                    [sys.executable, "-c", "pass"], isolation_tier="container"
                )
        self.assertIn("container", str(caught.exception))
        self.assertIn("unavailable", str(caught.exception))
        evidence = sandbox.to_dict()["isolation"]
        self.assertEqual(evidence["status"], "refused")
        self.assertEqual(evidence["requested"], "container")
        self.assertIsNone(evidence["effective"])
        self.assertFalse(evidence["probe"]["available"])
        self.assertIn("docker", evidence["probe"]["reason"])
        self.assertEqual(self._profile_files(sandbox), [])

    def test_requested_available_tier_delegates_to_adapter_with_same_contract(self):
        # A requested tier whose probe succeeds AND whose adapter is wired
        # delegates the child launch to the adapter, which receives the same
        # profile/limits contract; the native subprocess path is not used.
        sandbox = self.make_sandbox()
        received: dict = {}

        def adapter(request: LaunchRequest) -> LaunchResult:
            received["request"] = request
            # Capture the per-launch profile state at delegation time: the
            # file is removed after the run (F5), so it cannot be inspected
            # from the test afterwards.
            profile = Path(request.profile_path)
            received["profile_text_at_launch"] = profile.read_text(
                encoding="utf-8"
            )
            received["profile_mode_at_launch"] = stat.S_IMODE(
                profile.stat().st_mode
            )
            # The adapter honours the outcomes contract: it writes the limit
            # outcomes file the parent reads after the launch, covering the
            # requested limits spec (T11/R1-DELEGATED-UNENFORCED: the parent
            # verifies the outcomes file exists and covers the requested
            # limits before trusting the delegated launch).
            if request.outcomes_path:
                Path(request.outcomes_path).write_text(
                    json.dumps(
                        {
                            "cpu": {"applied": True, "status": "applied", "value": 30},
                            "address_space": {
                                "applied": False,
                                "status": "NOT applied",
                                "value": 4 * 1024 * 1024 * 1024,
                            },
                            "file_size": {
                                "applied": True,
                                "status": "applied",
                                "value": 64 * 1024 * 1024,
                            },
                        }
                    ),
                    encoding="utf-8",
                )
            return LaunchResult(
                exit_code=0, stdout="delegated", stderr="", evidence={"tier": "fake"}
            )

        self._register_fake_tier("fake-strong", adapter)
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("native path must not be used"),
        ):
            result = sandbox.run(
                [sys.executable, "-c", "print('x')"],
                timeout=7,
                isolation_tier="fake-strong",
            )
        request = received["request"]
        # The same profile/limits contract the Seatbelt path enforces.
        self.assertEqual(request.argv, [sys.executable, "-c", "print('x')"])
        self.assertEqual(request.env, sandbox.env())
        self.assertEqual(request.cwd, str(sandbox.work))
        self.assertEqual(request.timeout, 7)
        self.assertEqual(request.limits, sandbox.limits.to_dict())
        self.assertEqual(request.profile_text, sandbox.profile_text)
        # The per-launch profile file existed at delegation time, carried the
        # canonical text at mode 0444, and is removed after the run (F5).
        self.assertEqual(
            received["profile_text_at_launch"], sandbox.profile_text
        )
        self.assertEqual(received["profile_mode_at_launch"], 0o444)
        self.assertFalse(Path(request.profile_path).exists())
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.stdout, "delegated")
        self.assertFalse(result.timed_out)
        self.assertEqual(result.isolation["requested"], "fake-strong")
        self.assertEqual(result.isolation["effective"], "fake-strong")
        self.assertEqual(result.isolation["status"], "ok")
        self.assertTrue(result.isolation["probe"]["available"])
        # Limit outcomes flow through the outcomes-file contract.
        self.assertEqual(
            result.limit_outcomes,
            {
                "cpu": {"applied": True, "status": "applied", "value": 30},
                "address_space": {
                    "applied": False,
                    "status": "NOT applied",
                    "value": 4 * 1024 * 1024 * 1024,
                },
                "file_size": {
                    "applied": True,
                    "status": "applied",
                    "value": 64 * 1024 * 1024,
                },
            },
        )
        # T11/R3-delegated-path-result-argv: the delegated path records the
        # RAW CHILD argv in the CommandResult (the sandbox-exec wrapper
        # belongs to the Seatbelt native path only) — deliberate decision,
        # not a regression.
        self.assertEqual(
            result.argv, [sys.executable, "-c", "print('x')"]
        )
        # F5 hygiene preserved on the delegated path too.
        self.assertEqual(self._profile_files(sandbox), [])
        self.assertEqual(
            sandbox.profile_path, sandbox.profile_dir / "sandbox.sb"
        )

    def test_adapter_failure_fails_closed(self):
        # An adapter that fails refuses the launch: no result is returned and
        # the evidence records the failure instead of a silent downgrade.
        sandbox = self.make_sandbox()

        def adapter(request: LaunchRequest) -> LaunchResult:
            raise RuntimeError("backend exploded")

        self._register_fake_tier("fake-broken", adapter)
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("native path must not be used"),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run(
                    [sys.executable, "-c", "pass"],
                    isolation_tier="fake-broken",
                )
        self.assertIn("backend exploded", str(caught.exception))
        evidence = sandbox.to_dict()["isolation"]
        self.assertEqual(evidence["status"], "refused")
        self.assertEqual(evidence["requested"], "fake-broken")
        self.assertIsNone(evidence["effective"])
        self.assertIn("backend exploded", evidence["reason"])
        self.assertEqual(self._profile_files(sandbox), [])

    def test_available_tier_without_wired_adapter_fails_closed(self):
        # Detection only: a tier whose probe succeeds but whose launch
        # adapter is not wired refuses the run with recorded evidence.
        sandbox = self.make_sandbox()
        self._register_fake_tier("fake-unwired", None)
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("must not launch"),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run(
                    [sys.executable, "-c", "pass"], isolation_tier="fake-unwired"
                )
        self.assertIn("fake-unwired", str(caught.exception))
        evidence = sandbox.to_dict()["isolation"]
        self.assertEqual(evidence["status"], "refused")
        self.assertTrue(evidence["probe"]["available"])
        self.assertIsNone(evidence["effective"])
        self.assertEqual(self._profile_files(sandbox), [])

    def test_unhashable_isolation_tier_fails_closed_with_sandbox_error(self):
        # T11/R1-UNHASHABLE-TIER: an unhashable isolation_tier must fail
        # closed with SandboxError('unknown isolation tier'), never leak a
        # TypeError from the registry dict lookup.
        sandbox = self.make_sandbox()
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("must not launch"),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run(
                    [sys.executable, "-c", "pass"],
                    isolation_tier=["unhashable"],
                )
        self.assertIn("unknown isolation tier", str(caught.exception))
        evidence = sandbox.to_dict()["isolation"]
        self.assertEqual(evidence["status"], "refused")
        self.assertIsNone(evidence["effective"])
        self.assertEqual(self._profile_files(sandbox), [])

    def test_delegated_launch_without_outcomes_file_fails_closed(self):
        # T11/R1-DELEGATED-UNENFORCED: the parent verifies post-launch that
        # the adapter actually enforced the contract — the outcomes file must
        # exist. An adapter that returns a result without writing it fails
        # closed with recorded evidence; the launch is never trusted.
        sandbox = self.make_sandbox()

        def adapter(request: LaunchRequest) -> LaunchResult:
            # Deliberately does NOT write the outcomes file.
            return LaunchResult(exit_code=0, stdout="delegated")

        self._register_fake_tier("fake-no-outcomes", adapter)
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("native path must not be used"),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run(
                    [sys.executable, "-c", "pass"],
                    timeout=7,
                    isolation_tier="fake-no-outcomes",
                )
        self.assertIn("fake-no-outcomes", str(caught.exception))
        self.assertIn("outcomes", str(caught.exception))
        evidence = sandbox.to_dict()["isolation"]
        # The evidence must NOT record status "ok" for a failed launch.
        self.assertEqual(evidence["status"], "refused")
        self.assertIsNone(evidence["effective"])
        self.assertIn("outcomes", evidence["reason"])
        self.assertEqual(self._profile_files(sandbox), [])

    def test_delegated_launch_with_partial_outcomes_fails_closed(self):
        # T11/R1-DELEGATED-UNENFORCED: the outcomes file must match the
        # requested limits spec — an outcomes file that does not cover every
        # requested limit fails closed with recorded evidence.
        sandbox = self.make_sandbox()

        def adapter(request: LaunchRequest) -> LaunchResult:
            if request.outcomes_path:
                Path(request.outcomes_path).write_text(
                    json.dumps(
                        {"cpu": {"applied": True, "status": "applied", "value": 30}}
                    ),
                    encoding="utf-8",
                )
            return LaunchResult(exit_code=0, stdout="delegated")

        self._register_fake_tier("fake-partial-outcomes", adapter)
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("native path must not be used"),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run(
                    [sys.executable, "-c", "pass"],
                    timeout=7,
                    isolation_tier="fake-partial-outcomes",
                )
        self.assertIn("fake-partial-outcomes", str(caught.exception))
        evidence = sandbox.to_dict()["isolation"]
        self.assertEqual(evidence["status"], "refused")
        self.assertIsNone(evidence["effective"])
        self.assertEqual(self._profile_files(sandbox), [])

    def test_delegated_launch_with_non_launchresult_result_fails_closed(self):
        # T11/R3-adapter-result-type-unvalidated: the adapter's returned
        # object is validated against the LaunchResult contract; anything
        # else fails closed with SandboxError, and the isolation evidence
        # must NOT record status "ok" for a failed launch.
        sandbox = self.make_sandbox()

        def adapter(request: LaunchRequest):
            # Returns a dict instead of a LaunchResult.
            return {"exit_code": 0, "stdout": "delegated"}

        self._register_fake_tier("fake-bad-type", adapter)
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("native path must not be used"),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run(
                    [sys.executable, "-c", "pass"],
                    timeout=7,
                    isolation_tier="fake-bad-type",
                )
        self.assertIn("fake-bad-type", str(caught.exception))
        self.assertIn("LaunchResult", str(caught.exception))
        evidence = sandbox.to_dict()["isolation"]
        self.assertEqual(evidence["status"], "refused")
        self.assertIsNone(evidence["effective"])
        self.assertEqual(self._profile_files(sandbox), [])

    def test_delegated_launch_with_malformed_launchresult_fails_closed(self):
        # T11/R3-adapter-result-type-unvalidated: a LaunchResult whose shape
        # violates the contract (non-int exit code) fails closed.
        sandbox = self.make_sandbox()

        def adapter(request: LaunchRequest) -> LaunchResult:
            if request.outcomes_path:
                Path(request.outcomes_path).write_text(
                    json.dumps(
                        {
                            "cpu": {"applied": True, "status": "applied", "value": 30},
                            "address_space": {
                                "applied": False,
                                "status": "NOT applied",
                                "value": 4 * 1024 * 1024 * 1024,
                            },
                            "file_size": {
                                "applied": True,
                                "status": "applied",
                                "value": 64 * 1024 * 1024,
                            },
                        }
                    ),
                    encoding="utf-8",
                )
            return LaunchResult(exit_code="0")  # shape violation: str

        self._register_fake_tier("fake-bad-shape", adapter)
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("native path must not be used"),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run(
                    [sys.executable, "-c", "pass"],
                    timeout=7,
                    isolation_tier="fake-bad-shape",
                )
        self.assertIn("fake-bad-shape", str(caught.exception))
        evidence = sandbox.to_dict()["isolation"]
        self.assertEqual(evidence["status"], "refused")
        self.assertIsNone(evidence["effective"])
        self.assertEqual(self._profile_files(sandbox), [])

    def test_delegated_adapter_hang_fails_closed(self):
        # T11/R4-delegated-launch-timeout: the parent enforces a timeout on
        # the adapter call (the request timeout plus a documented grace);
        # a hung adapter fails closed with recorded evidence.
        from harness.deterministic import sandbox as sandbox_module

        sandbox = self.make_sandbox()

        def adapter(request: LaunchRequest) -> LaunchResult:
            time.sleep(30)  # hangs far beyond timeout + grace
            return LaunchResult(exit_code=0)

        self._register_fake_tier("fake-hanging", adapter)
        with mock.patch.object(
            sandbox_module, "ADAPTER_LAUNCH_GRACE_SECONDS", 0.2
        ), mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("native path must not be used"),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run(
                    [sys.executable, "-c", "pass"],
                    timeout=1,
                    isolation_tier="fake-hanging",
                )
        self.assertIn("fake-hanging", str(caught.exception))
        self.assertIn("timeout", str(caught.exception).lower())
        evidence = sandbox.to_dict()["isolation"]
        self.assertEqual(evidence["status"], "refused")
        self.assertIsNone(evidence["effective"])
        self.assertEqual(self._profile_files(sandbox), [])

    def test_probe_is_memoized_per_sandbox_instance(self):
        # T11/R4-probe-not-cached: the availability probe is memoized per
        # Sandbox instance — a second launch with the same requested tier
        # does not re-probe (the probe stays pure detection; only its result
        # is cached).
        sandbox = self.make_sandbox()
        probe_calls = {"count": 0}

        def adapter(request: LaunchRequest) -> LaunchResult:
            if request.outcomes_path:
                Path(request.outcomes_path).write_text(
                    json.dumps(
                        {
                            "cpu": {"applied": True, "status": "applied", "value": 30},
                            "address_space": {
                                "applied": False,
                                "status": "NOT applied",
                                "value": 4 * 1024 * 1024 * 1024,
                            },
                            "file_size": {
                                "applied": True,
                                "status": "applied",
                                "value": 64 * 1024 * 1024,
                            },
                        }
                    ),
                    encoding="utf-8",
                )
            return LaunchResult(exit_code=0, stdout="delegated")

        def counting_probe():
            probe_calls["count"] += 1
            return ProbeResult(available=True, details={"fake": True})

        isolation_module.register_tier(
            IsolationTier(
                name="fake-cached-probe",
                strength=15,
                description="test fake tier",
                probe=counting_probe,
                adapter=adapter,
            )
        )
        self.addCleanup(isolation_module.unregister_tier, "fake-cached-probe")
        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="", stderr=""
        )
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=AssertionError("native path must not be used"),
        ):
            sandbox.run(
                [sys.executable, "-c", "pass"],
                timeout=7,
                isolation_tier="fake-cached-probe",
            )
            first = probe_calls["count"]
            sandbox.run(
                [sys.executable, "-c", "pass"],
                timeout=7,
                isolation_tier="fake-cached-probe",
            )
        self.assertEqual(first, 1)
        self.assertEqual(probe_calls["count"], 1)

    def test_probe_cache_is_bounded(self):
        # T11/R4-probe-not-cached: the per-instance probe cache is bounded —
        # probing more tiers than the cap evicts the oldest entries instead
        # of growing without limit.
        from harness.deterministic import sandbox as sandbox_module

        sandbox = self.make_sandbox()
        cap = sandbox_module.PROBE_CACHE_MAX_ENTRIES
        self.assertGreater(cap, 0)
        for index in range(cap + 8):
            name = f"bounded-probe-{index}"
            isolation_module.register_tier(_fake_tier_for_probe(name))
            self.addCleanup(isolation_module.unregister_tier, name)
            sandbox._probe_tier_cached(name)
        self.assertLessEqual(len(sandbox._probe_cache), cap)
        # The most recently probed tier is still cached.
        self.assertIn(f"bounded-probe-{cap + 7}", sandbox._probe_cache)


class TestRlaunchLauncher(unittest.TestCase):
    """A3/S5: the rlaunch launcher protocol, exercised through its CLI.

    The launcher is the spawn-safe replacement for the preexec_fn hooks: it
    applies the resource limits in its own single-threaded process before
    ``os.execv`` of the target, so the parent never needs a fork-time hook.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def _run_launcher(self, spec, *target):
        """Run the launcher CLI; returns (completed, outcomes, status)."""
        from harness.deterministic import rlaunch

        outcomes_path = self.tmp / "outcomes.json"
        status_path = self.tmp / "status.json"
        if isinstance(spec, dict):
            spec = dict(spec)
            spec["outcomes_path"] = str(outcomes_path)
            spec["status_path"] = str(status_path)
            raw = json.dumps(spec)
        else:
            raw = spec
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "harness.deterministic.rlaunch",
                raw,
                "--",
                *target,
            ],
            capture_output=True,
            text=True,
            timeout=60,
            env={"PYTHONPATH": str(REPO_ROOT)},
            cwd=str(self.tmp),
        )
        outcomes = (
            json.loads(outcomes_path.read_text(encoding="utf-8"))
            if outcomes_path.exists()
            else None
        )
        status = (
            json.loads(status_path.read_text(encoding="utf-8"))
            if status_path.exists()
            else None
        )
        return completed, outcomes, status, rlaunch

    def test_execs_target_and_preserves_exit_code_and_streams(self):
        completed, outcomes, status, rlaunch = self._run_launcher(
            {"limits": {}, "mandatory": []},
            "/bin/sh",
            "-c",
            "echo out; echo err >&2; exit 42",
        )
        # The exec'd target's exit code, stdout and stderr flow through.
        self.assertEqual(completed.returncode, 42)
        self.assertEqual(completed.stdout, "out\n")
        self.assertEqual(completed.stderr, "err\n")
        self.assertEqual(status["state"], rlaunch.STATE_LAUNCHED)
        self.assertEqual(outcomes, {})

    def test_mandatory_refusal_fails_closed_without_exec(self):
        marker = self.tmp / "child-ran.txt"
        completed, outcomes, status, rlaunch = self._run_launcher(
            {"limits": {"cpu": {"soft": -1, "hard": -1}}, "mandatory": ["cpu"]},
            "/bin/sh",
            "-c",
            f"touch '{marker}'",
        )
        # Fail closed: the reserved refusal exit code, the target never ran,
        # and the refusal is recorded in both protocol files.
        self.assertEqual(completed.returncode, rlaunch.REFUSAL_EXIT_CODE)
        self.assertFalse(marker.exists())
        self.assertEqual(status["state"], rlaunch.STATE_REFUSED)
        self.assertEqual(status["refused"], ["cpu"])
        self.assertIs(outcomes["cpu"]["applied"], False)
        self.assertEqual(outcomes["cpu"]["status"], "NOT applied")
        self.assertIn("error", outcomes["cpu"])
        self.assertTrue(outcomes["cpu"]["mandatory"])

    def test_optional_refusal_is_recorded_and_launch_continues(self):
        completed, outcomes, status, rlaunch = self._run_launcher(
            {
                "limits": {"address_space": {"soft": -1, "hard": -1}},
                "mandatory": [],
            },
            "/bin/sh",
            "-c",
            "echo ran",
        )
        # An optional refusal never blocks: the target ran and the refusal is
        # recorded as NOT applied with the kernel's own error.
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, "ran\n")
        self.assertEqual(status["state"], rlaunch.STATE_LAUNCHED)
        self.assertIs(outcomes["address_space"]["applied"], False)
        self.assertEqual(outcomes["address_space"]["status"], "NOT applied")
        self.assertIn("error", outcomes["address_space"])

    def test_exec_failure_is_recorded_as_launcher_failure(self):
        bad = self.tmp / "bad-interpreter"
        bad.write_text("#!/nonexistent/interpreter\n", encoding="utf-8")
        bad.chmod(0o755)
        completed, _outcomes, status, rlaunch = self._run_launcher(
            {"limits": {}, "mandatory": []}, str(bad)
        )
        # The target never started: the reserved exec-failure exit code and a
        # positive launcher-failure status (never the target's exit code).
        self.assertEqual(completed.returncode, rlaunch.EXEC_FAILURE_EXIT_CODE)
        self.assertEqual(status["state"], rlaunch.STATE_EXEC_FAILED)
        self.assertIn("error", status)

    def test_malformed_spec_is_a_usage_error(self):
        # Unparseable JSON: the reserved usage exit code, the target never ran.
        completed, _outcomes, _status, rlaunch = self._run_launcher(
            "not-json", "/usr/bin/true"
        )
        self.assertEqual(completed.returncode, rlaunch.USAGE_EXIT_CODE)
        # A spec that parses but is invalid records a usage_error status.
        completed, _outcomes, status, rlaunch = self._run_launcher(
            {"limits": "not-an-object", "mandatory": []}, "/usr/bin/true"
        )
        self.assertEqual(completed.returncode, rlaunch.USAGE_EXIT_CODE)
        self.assertEqual(status["state"], rlaunch.STATE_USAGE_ERROR)

    def test_pop_env_removes_launcher_import_variables_before_exec(self):
        completed, _outcomes, _status, _rlaunch = self._run_launcher(
            {"limits": {}, "mandatory": [], "pop_env": ["PYTHONPATH"]},
            "/bin/sh",
            "-c",
            "echo [${PYTHONPATH-unset}]",
        )
        # The launcher removes the variables the parent added for its own
        # import before exec: the target sees exactly the parent's env.
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout.strip(), "[unset]")

    def test_empty_argv_elements_are_passed_through_to_execv(self):
        # R4-EMPTY-ARG-REFUSAL: an empty argv element is baseline-legal
        # (execv passes it through unchanged); the launcher must not turn it
        # into a launch refusal.
        completed, _outcomes, status, _rlaunch = self._run_launcher(
            {"limits": {}, "mandatory": []},
            sys.executable,
            "-c",
            "import sys; print(repr(sys.argv[1:]))",
            "",
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), "['']")
        self.assertEqual(status["state"], "launched")

    def test_missing_separator_is_still_a_usage_error(self):
        # R4-EMPTY-ARG-REFUSAL: the rest of the argv validation is kept —
        # without the "--" separator the launcher is a usage error.
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "harness.deterministic.rlaunch",
                json.dumps({"limits": {}, "mandatory": []}),
                "/usr/bin/true",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            env={"PYTHONPATH": str(REPO_ROOT)},
            cwd=str(self.tmp),
        )
        self.assertEqual(completed.returncode, 64)

    def test_refusal_with_unwritable_status_file_uses_reserved_unverifiable_code(self):
        # R4-STATUS-WRITE-BEST-EFFORT: if the refusal status write fails
        # (here: the status path is a directory, so the write cannot land),
        # the launcher retries once and then exits with the distinct reserved
        # code the parents classify as launch-refusal-unverifiable, and marks
        # the outcomes file — fail closed, never a bare non-zero exit.
        from harness.deterministic import rlaunch

        bad_status = self.tmp / "status-dir"
        bad_status.mkdir()
        outcomes_path = self.tmp / "outcomes.json"
        spec = {
            "limits": {"cpu": {"soft": -1, "hard": -1}},
            "mandatory": ["cpu"],
            "outcomes_path": str(outcomes_path),
            "status_path": str(bad_status),  # a directory: writes fail
        }
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "harness.deterministic.rlaunch",
                json.dumps(spec),
                "--",
                "/bin/sh",
                "-c",
                "echo ran",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            env={"PYTHONPATH": str(REPO_ROOT)},
            cwd=str(self.tmp),
        )
        # The target never ran; the distinct reserved code marks the refusal
        # as unverifiable (never the plain refusal code, never 0).
        self.assertEqual(
            completed.returncode, rlaunch.REFUSAL_UNVERIFIABLE_EXIT_CODE
        )
        self.assertNotEqual(completed.returncode, rlaunch.REFUSAL_EXIT_CODE)
        # The outcomes file still records the refusal, marked unverifiable.
        outcomes = json.loads(outcomes_path.read_text(encoding="utf-8"))
        self.assertIs(outcomes["cpu"]["applied"], False)
        self.assertTrue(outcomes["cpu"]["refusal_unverifiable"])
        self.assertFalse(bad_status.is_file())

    def test_startup_marker_is_a_protocol_state(self):
        # R3-launcher-death-surfaced-as-child-exit: the launcher writes a
        # startup marker first (best effort), so a launcher that dies
        # mid-protocol leaves a non-final protocol state the parents fail
        # closed on; the final state overwrites the marker.
        from harness.deterministic import rlaunch

        self.assertEqual(rlaunch.STATE_STARTUP, "startup")
        _completed, _outcomes, status, _rlaunch = self._run_launcher(
            {"limits": {}, "mandatory": []},
            "/bin/sh",
            "-c",
            "echo ran",
        )
        # The final state overwrites the marker: the parent sees "launched".
        self.assertEqual(status["state"], rlaunch.STATE_LAUNCHED)


class OtoolDependencyParsingTests(unittest.TestCase):
    """R3-otool-path-with-spaces (carried from the T2 review): the tab-
    delimited otool field is parsed robustly so a dependency path containing
    whitespace is not truncated by ``split()[0]``; only a genuine parse
    failure fails closed to the conservative fallback."""

    def test_dependency_path_with_whitespace_is_not_truncated(self):
        from harness.deterministic import sandbox as sandbox_module

        completed = subprocess.CompletedProcess(
            args=["otool"],
            returncode=0,
            stdout=(
                "/bin/ls:\n"
                "\t/usr/lib/lib foo.dylib\t(compatibility version 1.0.0, "
                "current version 1.0.0)\n"
                "\t/System/Library/Foo.framework/Versions/A/Foo"
                "\t(compatibility version 1.0.0, current version 1.0.0)\n"
            ),
            stderr="",
        )
        with mock.patch.object(
            sandbox_module.subprocess, "run", return_value=completed
        ):
            dependencies = sandbox_module._otool_dependencies(Path("/bin/ls"))
        self.assertEqual(
            dependencies,
            [
                Path("/usr/lib/lib foo.dylib"),
                Path("/System/Library/Foo.framework/Versions/A/Foo"),
            ],
        )

    def test_unparseable_dependency_line_fails_closed(self):
        # A line without the tab-delimited otool field layout is a genuine
        # parse failure: fail closed (callers keep the conservative
        # fallback), never guess a truncated path.
        from harness.deterministic import sandbox as sandbox_module

        completed = subprocess.CompletedProcess(
            args=["otool"],
            returncode=0,
            stdout=(
                "/bin/ls:\n"
                "\t/usr/lib/libfoo.dylib (compatibility version 1.0.0)\n"
            ),
            stderr="",
        )
        with mock.patch.object(
            sandbox_module.subprocess, "run", return_value=completed
        ):
            with self.assertRaises(sandbox_module.SandboxError):
                sandbox_module._otool_dependencies(Path("/bin/ls"))

    def test_rpath_dependency_still_fails_closed(self):
        # The existing @rpath/@loader_path contract is kept: an unresolvable
        # dependency still fails closed.
        from harness.deterministic import sandbox as sandbox_module

        completed = subprocess.CompletedProcess(
            args=["otool"],
            returncode=0,
            stdout=(
                "/bin/ls:\n"
                "\t@rpath/libfoo.dylib\t(compatibility version 1.0.0)\n"
            ),
            stderr="",
        )
        with mock.patch.object(
            sandbox_module.subprocess, "run", return_value=completed
        ):
            with self.assertRaises(sandbox_module.SandboxError):
                sandbox_module._otool_dependencies(Path("/bin/ls"))


class LauncherFailureClassificationTests(SandboxFixture):
    """T16 advisory findings on the sandbox native launch path: a launcher
    that dies before writing the outcomes evidence fails closed instead of
    surfacing as the child's exit code (R3-launcher-death-surfaced-as-child-
    exit, corrected by R4-LAUNCHED-STATUS-BEST-EFFORT: a child that ran
    flows through when only the best-effort "launched" status write failed),
    the resource-None degradation launches without limits (R3-missing-
    resource-degradation-in-launcher-spec), and the exec-failure / usage-
    error / refusal-unverifiable classifications are pinned end to end."""

    @staticmethod
    def _fake_run(returncode, stdout="", stderr="", protocol=None):
        """A subprocess.run double whose child writes the given protocol files."""

        def fake(*args, **kwargs):
            if protocol is not None:
                spec = json.loads(args[0][3])
                for key, payload in protocol.items():
                    Path(spec[f"{key}_path"]).write_text(
                        json.dumps(payload), encoding="utf-8"
                    )
            return subprocess.CompletedProcess(
                args=["x"], returncode=returncode, stdout=stdout, stderr=stderr
            )

        return fake

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_launcher_death_without_protocol_files_fails_closed(self):
        # R3-launcher-death-surfaced-as-child-exit: the launcher died before
        # writing any protocol file — its exit code is the launcher's own,
        # never the child's: fail closed with a clear message.
        sandbox = self.make_sandbox()
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=self._fake_run(9, stderr="launcher boom"),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertIn("launcher died", str(caught.exception))

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_launcher_death_mid_protocol_fails_closed(self):
        # The launcher wrote the startup marker but died before the final
        # protocol state: also launcher death, never the child's exit code.
        sandbox = self.make_sandbox()
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=self._fake_run(
                1, protocol={"status": {"state": "startup"}}
            ),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertIn("launcher died", str(caught.exception))

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_exit_code_zero_without_protocol_state_is_the_childs_own(self):
        # The launcher has no path that exits 0 except os.execv (the process
        # image becomes the target), so exit code 0 is positive evidence the
        # child ran: a missing or non-final protocol state at exit code 0 is
        # a best-effort protocol-write gap, never launcher death — the
        # child's exit code, stdout and stderr flow through unchanged.
        sandbox = self.make_sandbox()
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=self._fake_run(0, stdout="out"),
        ):
            result = sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.stdout, "out")

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_launched_status_passes_the_child_exit_code_through(self):
        # Positive control: a genuine child exit (status "launched") still
        # flows through unchanged — the launcher-death check must not
        # swallow it.
        sandbox = self.make_sandbox()
        outcomes = {
            "cpu": {"applied": True, "status": "applied", "value": 30,
                    "mandatory": True},
            "file_size": {"applied": True, "status": "applied", "value": 1,
                          "mandatory": True},
            "nproc": {"applied": True, "status": "applied", "value": 256,
                      "mandatory": True},
            "address_space": {"applied": False, "status": "NOT applied",
                              "value": 1, "error": "refused",
                              "mandatory": False},
        }
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=self._fake_run(
                7,
                stdout="out",
                protocol={"status": {"state": "launched"},
                          "outcomes": outcomes},
            ),
        ):
            result = sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertEqual(result.exit_code, 7)
        self.assertEqual(result.stdout, "out")

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_nonzero_child_exit_without_final_status_returns_child_result(self):
        # R4-LAUNCHED-STATUS-BEST-EFFORT: the protocol writes are best
        # effort — a sandboxed child that ran and exited non-zero flows
        # through as its own result when only the final "launched" status
        # write failed: the launcher-written outcomes file (written after
        # the limits are applied and before exec) is the positive evidence
        # the launcher reached the launch stage, so the exit code is the
        # child's own, never a launcher-death SandboxError.
        sandbox = self.make_sandbox()
        outcomes = {
            "cpu": {"applied": True, "status": "applied", "value": 30,
                    "mandatory": True},
            "file_size": {"applied": True, "status": "applied", "value": 1,
                          "mandatory": True},
            "nproc": {"applied": True, "status": "applied", "value": 256,
                      "mandatory": True},
        }
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=self._fake_run(
                5, stdout="child-out", protocol={"outcomes": outcomes}
            ),
        ):
            result = sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertEqual(result.exit_code, 5)
        self.assertEqual(result.stdout, "child-out")

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_nonzero_child_exit_with_startup_marker_and_outcomes_returns_child_result(self):
        # Boundary mirror of the preserved mid-protocol death test: the
        # startup marker WITHOUT launcher-written outcomes is launcher death;
        # WITH the outcomes evidence the same non-zero exit is the child's
        # own — the final status write failed, the launcher did not die
        # before exec.
        sandbox = self.make_sandbox()
        outcomes = {
            "cpu": {"applied": True, "status": "applied", "value": 30,
                    "mandatory": True},
        }
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=self._fake_run(
                4,
                protocol={"status": {"state": "startup"},
                          "outcomes": outcomes},
            ),
        ):
            result = sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertEqual(result.exit_code, 4)

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_exec_failed_status_is_classified_as_launch_failure(self):
        # R3-untested-exec-failure-classification-in-parents (sandbox
        # parent): the exec_failed launcher status fails the launch closed.
        sandbox = self.make_sandbox()
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=self._fake_run(
                73,
                protocol={"status": {"state": "exec_failed",
                                     "error": "exec failed: boom"}},
            ),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertIn("exec failed: boom", str(caught.exception))

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_usage_error_status_is_classified_as_launch_failure(self):
        # R3-untested-exec-failure-classification-in-parents (sandbox
        # parent): the usage_error launcher status fails the launch closed.
        sandbox = self.make_sandbox()
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=self._fake_run(
                64,
                protocol={"status": {"state": "usage_error",
                                     "error": "invalid limits spec: bad"}},
            ),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertIn("invalid limits spec: bad", str(caught.exception))

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_refusal_unverifiable_fails_closed(self):
        # R4-STATUS-WRITE-BEST-EFFORT (parent side): the reserved
        # launch-refusal-unverifiable exit code (and the outcomes marker)
        # fail closed as a refusal, never as the child's exit code.
        sandbox = self.make_sandbox()
        outcomes = {
            "cpu": {"applied": False, "status": "NOT applied", "value": -1,
                    "error": "ValueError: refused", "mandatory": True,
                    "refusal_unverifiable": True},
        }
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=self._fake_run(78, protocol={"outcomes": outcomes}),
        ):
            with self.assertRaises(SandboxError) as caught:
                sandbox.run([sys.executable, "-c", "pass"], timeout=30)
        self.assertIn("could not be verified", str(caught.exception))

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_resource_none_degradation_launches_without_limits(self):
        # R3-missing-resource-degradation-in-launcher-spec: on a platform
        # without the resource module the sandbox records every limit as NOT
        # applied and launches directly (no launcher), exactly as the gate
        # scanners path degrades — never a refusal, never a crash.
        from harness.deterministic import sandbox as sandbox_module

        sandbox = self.make_sandbox()
        with mock.patch.object(sandbox_module, "resource", None):
            result = sandbox.run([sys.executable, "-c", "print('ok')"], timeout=30)
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        self.assertIn("ok", result.stdout)
        outcomes = result.limit_outcomes
        self.assertEqual(
            set(outcomes), {"cpu", "address_space", "file_size", "nproc"}
        )
        for outcome in outcomes.values():
            self.assertFalse(outcome["applied"])
            self.assertEqual(outcome["status"], "NOT applied")
            self.assertIn("resource module", outcome["error"])

    def test_launcher_limits_spec_degrades_without_resource_module(self):
        # R3-missing-resource-degradation-in-launcher-spec: the spec builder
        # does not dereference the resource module unconditionally; without
        # it the desired values pass through uncapped (the launcher records
        # them as NOT applied with the platform reason).
        from harness.deterministic import sandbox as sandbox_module

        with mock.patch.object(sandbox_module, "resource", None):
            spec = sandbox_module._launcher_limits_spec(
                SandboxLimits(),
                sandbox_module.DEFAULT_LIMIT_POLICY,
                outcomes_path="/tmp/o.json",
                status_path="/tmp/s.json",
                pop_env=[],
            )
        self.assertEqual(
            set(spec["limits"]), {"cpu", "address_space", "file_size", "nproc"}
        )
        for value in spec["limits"].values():
            self.assertIsInstance(value["soft"], int)
            self.assertIsInstance(value["hard"], int)


class TestSpawnSafeLaunch(SandboxFixture):
    """A3/S5: the sandbox launch is spawn-safe — no preexec_fn anywhere in
    the launch path; the rlaunch launcher applies the limits in the child's
    own process before exec, and the sandboxed child sees exactly the
    scrubbed minimal env.
    """

    def test_launch_path_has_no_preexec_fn(self):
        import ast

        source = (
            REPO_ROOT / "harness" / "deterministic" / "sandbox.py"
        ).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "preexec_fn":
                self.fail(
                    f"sandbox.py still uses preexec_fn at line {node.lineno}"
                )

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_launcher_applies_limits_in_the_child(self):
        # The limits the launcher applied in its own process are inherited
        # by the sandboxed child through the exec chain.
        sandbox = self.make_sandbox()
        script = (
            "import json, resource;"
            "print(json.dumps({"
            "'cpu': resource.getrlimit(resource.RLIMIT_CPU)[0],"
            "'file_size': resource.getrlimit(resource.RLIMIT_FSIZE)[0],"
            "'nproc': resource.getrlimit(resource.RLIMIT_NPROC)[0]}))"
        )
        result = sandbox.run([sys.executable, "-c", script], timeout=30)
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        observed = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertEqual(observed["cpu"], sandbox.limits.cpu_seconds)
        self.assertEqual(observed["file_size"], sandbox.limits.file_size_bytes)
        self.assertEqual(observed["nproc"], NPROC_LIMIT)

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_sandboxed_child_env_has_no_launcher_import_variables(self):
        # The launcher removes its own import variables before exec: the
        # sandboxed child sees exactly the scrubbed minimal env.
        sandbox = self.make_sandbox()
        script = "import json, os; print(json.dumps(sorted(os.environ)))"
        result = sandbox.run([sys.executable, "-c", script], timeout=30)
        self.assertEqual(result.exit_code, 0, msg=result.stderr)
        keys = set(json.loads(result.stdout.strip().splitlines()[-1]))
        # The launcher removes its own import variables (and the macOS
        # CoreFoundation variable its runtime injects at startup) before
        # exec: the sandboxed child sees exactly the scrubbed minimal env.
        self.assertEqual(
            keys,
            {"PATH", "HOME", "LANG", "TMPDIR", "PYTHONDONTWRITEBYTECODE"},
        )


if __name__ == "__main__":
    unittest.main()
