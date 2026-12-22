"""Baseline structural tests for the disposable Seatbelt sandbox.

Follows the Seatbelt test pattern established in
``harness/deterministic/tests/test_sandbox.py``: the structural guards the
adversarial battery in ``tests/test_sandbox_adversarial.py`` builds on. Tests
assert observable effects through the public sandbox interface; platform-
specific behavior is skipped with a reason on non-macOS hosts (the module
itself fails closed there).
"""

import json
import os
import resource
import stat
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
    resolve_runtime_read_roots,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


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
        self.assertEqual(
            sandbox.scratch.parent, Path(tempfile.gettempdir()).resolve()
        )

    def test_copy_of_inspected_root_is_read_only(self):
        sandbox = self.make_sandbox()
        copied = sandbox.root / "README.md"
        self.assertTrue(copied.is_file())
        self.assertEqual(copied.read_text(encoding="utf-8"), "hello sandbox\n")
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

    def test_destroy_removes_scratch_and_is_idempotent(self):
        sandbox = self.make_sandbox()
        scratch = sandbox.scratch
        self.assertTrue(scratch.exists())
        sandbox.destroy()
        self.assertFalse(scratch.exists())
        sandbox.destroy()  # idempotent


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
        self.assertIn("\\\\", text)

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
        for key, value in env.items():
            self.assertNotRegex(
                key.upper(), r"TOKEN|SECRET|KEY|PASS|CREDENTIAL|AUTH"
            )
            self.assertNotIn("ghp_secret", value)

    def test_minimal_env_helper_matches_sandbox_env(self):
        sandbox = self.make_sandbox()
        self.assertEqual(minimal_env(sandbox.work), sandbox.env())


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
class TestSandboxReadRootResolution(SandboxFixture):
    """S2 (audit A1): the read-root resolution is recorded in the evidence
    (``Sandbox.to_dict``) and in the profile itself, and a failed concrete
    resolution falls back to the conservative grant with the reason kept."""

    def test_resolution_record_is_present_and_well_formed(self):
        sandbox = self.make_sandbox()
        resolution = sandbox.to_dict()["read_root_resolution"]
        self.assertEqual(
            set(resolution), {"mode", "reason", "roots", "residual"}
        )
        self.assertIn(resolution["mode"], {"concrete", "fallback", "not-applicable"})
        self.assertIsInstance(resolution["roots"], list)
        if resolution["mode"] == "fallback":
            self.assertTrue(resolution["reason"])
        else:
            self.assertIsNone(resolution["reason"])
        # T11/R3-concrete-roots-are-files-not-directories: the concrete mode
        # carries a named residual note (the otool -L closure does not cover
        # dlopen'd libraries or non-linked data files outside the granted
        # trees); the other modes carry no residual.
        if resolution["mode"] == "concrete":
            self.assertIsInstance(resolution["residual"], str)
            self.assertIn(
                "R3-concrete-roots-are-files-not-directories",
                resolution["residual"],
            )
        else:
            self.assertIsNone(resolution["residual"])

    def test_failed_resolution_falls_back_with_reason_in_policy_and_evidence(self):
        from harness.deterministic import sandbox as sandbox_module

        # Hermetic (CI run 50930525829): the otool inspection path is taken
        # only when the base prefix is a Homebrew Cellar formula tree —
        # resolve_runtime_read_roots reports not-applicable otherwise (e.g.
        # the CI runner's hostedtoolcache Python, which has no Cellar
        # component), so the _otool_dependencies patch would never fire.
        # Pin the base prefix to a synthetic Cellar layout, exactly as the
        # harness suite's TestSandboxRuntimeReadRoots does, so the
        # "otool fails -> fallback with reason" contract is exercised on
        # ANY host and Python version.
        synthetic_base = (
            "/opt/homebrew/Cellar/python@3.9/3.9.18/Frameworks/"
            "Python.framework/Versions/3.9"
        )
        with mock.patch(
            "harness.deterministic.sandbox.sys.base_prefix", synthetic_base
        ), mock.patch.object(
            sandbox_module,
            "_otool_dependencies",
            side_effect=OSError("otool not found"),
        ):
            sandbox = self.make_sandbox()
        text = sandbox.profile_text
        resolution = sandbox.to_dict()["read_root_resolution"]
        self.assertEqual(resolution["mode"], "fallback")
        self.assertIn("otool not found", resolution["reason"])
        # The reason is visible in the policy output itself.
        self.assertIn("S2 read roots: conservative fallback", text)
        self.assertIn("otool not found", text)

    def test_resolver_matches_the_package_prefix_roots_contract(self):
        # The contract of _package_prefix_roots (the list of Paths used to
        # build the read rules) is preserved: it returns exactly the roots
        # the resolution record reports.
        from harness.deterministic.sandbox import _package_prefix_roots

        base = Path(sys.base_prefix).resolve()
        resolution = resolve_runtime_read_roots(base)
        roots = _package_prefix_roots(base)
        self.assertEqual([str(root) for root in roots], resolution["roots"])


class TestSandboxCommand(SandboxFixture):
    def test_build_command_uses_sandbox_exec_and_profile(self):
        sandbox = self.make_sandbox()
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
        canonical_before = sandbox.profile_path
        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="out", stderr="err"
        )
        # F5: the per-launch profile file is removed once the launch is
        # verified, so capture its state at launch time (while it exists).
        used_state = {}

        def capture_run(*args, **kwargs):
            used = sandbox.profile_path
            used_state["path"] = used
            used_state["text"] = used.read_text(encoding="utf-8")
            used_state["mode"] = stat.S_IMODE(used.stat().st_mode)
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
        self.assertEqual(argv[:3], [SANDBOX_EXEC, "-f", str(used_state["path"])])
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
        # F1: the launch used a fresh unique per-launch profile file, never
        # the canonical template path, and it carries the canonical text at
        # mode 0444.
        self.assertNotEqual(used_state["path"], canonical_before)
        self.assertEqual(used_state["text"], sandbox.profile_text)
        self.assertEqual(used_state["mode"], 0o444)

    def test_each_launch_uses_a_fresh_unique_profile_file(self):
        # F1: every launch gets its own unique profile file (O_EXCL, 0444),
        # so a poisoned stale file can never affect a later launch.
        sandbox = self.make_sandbox()
        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="", stderr=""
        )
        # F5: the per-launch files are removed once each launch is verified,
        # so capture each launch profile's state at launch time.
        used_states = []

        def capture_run(*args, **kwargs):
            used = sandbox.profile_path
            used_states.append(
                (
                    used,
                    used.read_text(encoding="utf-8"),
                    stat.S_IMODE(used.stat().st_mode),
                )
            )
            return completed

        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run",
            side_effect=capture_run,
        ):
            sandbox.run([sys.executable, "-c", "pass"], timeout=7)
            sandbox.run([sys.executable, "-c", "pass"], timeout=7)
        self.assertNotEqual(used_states[0][0], used_states[1][0])
        for _path, text, mode in used_states:
            self.assertEqual(text, sandbox.profile_text)
            self.assertEqual(mode, 0o444)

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
        result = sandbox.run([sys.executable, "-c", "print('ok')"], timeout=30)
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
        outcomes = result.limit_outcomes
        self.assertEqual(
            set(outcomes), {"cpu", "address_space", "file_size", "nproc"}
        )
        # macOS rejects lowering RLIMIT_AS, so on this host the limit is
        # really NOT applied; handle both applied and not-applied outcomes
        # conditionally, aligned with the adversarial test's pattern.
        address_space = outcomes["address_space"]
        if address_space["applied"] is False:
            self.assertEqual(address_space["status"], "NOT applied")
            self.assertIn("error", address_space)
        else:
            self.assertEqual(address_space["status"], "applied")
        self.assertFalse(forged_path.exists())

    def test_apply_limits_strict_still_fails_closed(self):
        with mock.patch(
            "harness.deterministic.sandbox.resource.setrlimit",
            side_effect=ValueError("current limit exceeds maximum limit"),
        ):
            with self.assertRaises(SandboxError):
                apply_limits(SandboxLimits(), strict=True)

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

    def test_limits_expose_required_fields(self):
        sandbox = self.make_sandbox()
        self.assertEqual(
            tuple(SandboxLimits.__dataclass_fields__),
            ("cpu_seconds", "address_space_bytes", "file_size_bytes", "wall_seconds"),
        )
        custom = SandboxLimits(
            cpu_seconds=5,
            address_space_bytes=1024,
            file_size_bytes=2048,
            wall_seconds=9,
        )
        sandbox2 = self.make_sandbox(limits=custom)
        self.assertEqual(sandbox2.limits, custom)
        self.assertEqual(NPROC_LIMIT, 256)


class TestLimitPolicy(SandboxFixture):
    """S3 (audit H3): mandatory vs optional resource limits.

    A mandatory limit the host kernel refuses must prevent the child from
    ever starting (fail closed); an optional refusal (macOS rejects a finite
    RLIMIT_AS) is recorded as NOT applied and never blocks.
    """

    def test_default_policy_classifies_address_space_as_optional(self):
        from harness.deterministic.sandbox import (
            DEFAULT_LIMIT_POLICY,
            LimitPolicy,
        )

        policy = DEFAULT_LIMIT_POLICY
        self.assertIsInstance(policy, LimitPolicy)
        self.assertIn("address_space", policy.optional)
        for name in ("cpu", "file_size", "nproc"):
            self.assertIn(name, policy.mandatory)
        self.assertFalse(policy.mandatory & policy.optional)
        self.assertFalse(policy.is_mandatory("address_space"))
        self.assertTrue(policy.is_mandatory("cpu"))

    def test_apply_limits_mandatory_refusal_fails_closed_without_strict(self):
        def fake_setrlimit(limit, values):
            if limit == resource.RLIMIT_CPU:
                raise ValueError("refused")
            return None

        with mock.patch(
            "harness.deterministic.sandbox.resource.setrlimit",
            side_effect=fake_setrlimit,
        ):
            with self.assertRaises(SandboxError):
                apply_limits(SandboxLimits())

    def test_apply_limits_optional_refusal_is_recorded_and_continues(self):
        def fake_setrlimit(limit, values):
            if limit == resource.RLIMIT_AS:
                raise ValueError("current limit exceeds maximum limit")
            return None

        with mock.patch(
            "harness.deterministic.sandbox.resource.setrlimit",
            side_effect=fake_setrlimit,
        ):
            outcomes = apply_limits(SandboxLimits())
        self.assertIs(outcomes["address_space"]["applied"], False)
        self.assertEqual(outcomes["address_space"]["status"], "NOT applied")
        self.assertIn("error", outcomes["address_space"])
        for name in ("cpu", "file_size", "nproc"):
            self.assertIs(outcomes[name]["applied"], True)

    def test_negative_mandatory_limit_is_refused_before_setrlimit(self):
        # Hermetic (CI run 50930525829): CPython only rejects negative rlimit
        # values at the API level from 3.13 on (ValueError "Cannot convert
        # negative int"); Python 3.12 and earlier pass them to the kernel,
        # which on macOS accepts them (effectively no limit) — the fail-open
        # gap this test pins. Simulate that kernel behaviour by letting
        # setrlimit succeed, and assert the launcher refuses a negative
        # MANDATORY value deterministically, WITHOUT calling setrlimit at
        # all — the refusal is the launcher's own on every Python version.
        from harness.deterministic import rlaunch

        spec = {
            "limits": {
                "cpu": {"soft": -1, "hard": -1},
                "address_space": {"soft": 1024, "hard": 1024},
            },
            "mandatory": ["cpu"],
        }
        with mock.patch.object(
            rlaunch.resource, "setrlimit", return_value=None
        ) as setrlimit:
            outcomes, refused = rlaunch.apply_limits(spec)
        self.assertEqual(refused, ["cpu"])
        self.assertIs(outcomes["cpu"]["applied"], False)
        self.assertEqual(outcomes["cpu"]["status"], "NOT applied")
        self.assertIn("error", outcomes["cpu"])
        self.assertIn("negative", outcomes["cpu"]["error"])
        # The negative value never reached the kernel.
        for call in setrlimit.call_args_list:
            self.assertGreaterEqual(call.args[1][0], 0)

    def test_negative_optional_limit_is_recorded_not_applied_without_setrlimit(self):
        # Same hermetic simulation as the mandatory case: a negative OPTIONAL
        # value is recorded as NOT applied (the scanner-bridge contract) and
        # never blocks — and never reaches setrlimit either.
        from harness.deterministic import rlaunch

        spec = {
            "limits": {"address_space": {"soft": -1, "hard": -1}},
            "mandatory": [],
        }
        with mock.patch.object(
            rlaunch.resource, "setrlimit", return_value=None
        ) as setrlimit:
            outcomes, refused = rlaunch.apply_limits(spec)
        self.assertEqual(refused, [])
        self.assertIs(outcomes["address_space"]["applied"], False)
        self.assertEqual(outcomes["address_space"]["status"], "NOT applied")
        self.assertIn("error", outcomes["address_space"])
        setrlimit.assert_not_called()

    def test_apply_limits_negative_mandatory_value_fails_closed_without_setrlimit(self):
        # The in-process applier has the same contract as the launcher: with
        # a kernel that accepts negative values (Python 3.12 on macOS), a
        # negative MANDATORY value still fails closed WITHOUT ever calling
        # setrlimit with it.
        with mock.patch(
            "harness.deterministic.sandbox.resource.setrlimit",
            return_value=None,
        ) as setrlimit:
            with self.assertRaises(SandboxError):
                apply_limits(SandboxLimits(cpu_seconds=-1))
        setrlimit.assert_not_called()

    def test_negative_asymmetric_pairs_are_refused_before_setrlimit(self):
        # Boundary of the same deterministic refusal: a negative value on
        # EITHER side of the (soft, hard) pair is refused before setrlimit —
        # the check covers the pair, not soft alone.
        from harness.deterministic import rlaunch

        for pair in ({"soft": -1, "hard": 100}, {"soft": 100, "hard": -1}):
            with self.subTest(pair=pair):
                spec = {
                    "limits": {"cpu": dict(pair)},
                    "mandatory": ["cpu"],
                }
                with mock.patch.object(
                    rlaunch.resource, "setrlimit", return_value=None
                ) as setrlimit:
                    outcomes, refused = rlaunch.apply_limits(spec)
                self.assertEqual(refused, ["cpu"])
                self.assertIs(outcomes["cpu"]["applied"], False)
                self.assertEqual(outcomes["cpu"]["status"], "NOT applied")
                self.assertIn("error", outcomes["cpu"])
                self.assertIn("negative", outcomes["cpu"]["error"])
                # The negative value never reached the kernel.
                setrlimit.assert_not_called()

    def test_huge_non_negative_value_is_passed_to_setrlimit(self):
        # The refusal is for negative values only: a huge NON-NEGATIVE value
        # is delegated to the kernel unchanged — no clamping, no rejection.
        from harness.deterministic import rlaunch

        huge = 2 ** 62
        spec = {
            "limits": {"cpu": {"soft": huge, "hard": huge}},
            "mandatory": ["cpu"],
        }
        with mock.patch.object(
            rlaunch.resource, "setrlimit", return_value=None
        ) as setrlimit:
            outcomes, refused = rlaunch.apply_limits(spec)
        self.assertEqual(refused, [])
        self.assertIs(outcomes["cpu"]["applied"], True)
        self.assertEqual(outcomes["cpu"]["status"], "applied")
        setrlimit.assert_called_once_with(
            rlaunch.resource.RLIMIT_CPU, (huge, huge)
        )

    def test_apply_limits_negative_optional_value_is_recorded_without_raising(self):
        # R3 advisory (in-process non-mandatory negative path): the in-process
        # applier refuses a negative value deterministically like the launcher,
        # and for an OPTIONAL non-strict limit the ValueError is caught and
        # the limit is recorded as NOT applied — without raising and without
        # ever calling setrlimit.
        with mock.patch(
            "harness.deterministic.sandbox.resource.setrlimit",
            return_value=None,
        ) as setrlimit:
            outcomes = apply_limits(SandboxLimits(address_space_bytes=-1))
        self.assertIs(outcomes["address_space"]["applied"], False)
        self.assertEqual(outcomes["address_space"]["status"], "NOT applied")
        self.assertIn("error", outcomes["address_space"])
        self.assertIn("negative", outcomes["address_space"]["error"])
        # The negative value never reached the kernel; the other limits did.
        for call in setrlimit.call_args_list:
            self.assertGreaterEqual(call.args[1][0], 0)
        for name in ("cpu", "file_size", "nproc"):
            self.assertIs(outcomes[name]["applied"], True)

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_sandbox_run_refuses_launch_when_mandatory_limit_refused(self):
        # A3/S5: the launcher applies the limits in the child's own process;
        # a mandatory limit the kernel refuses (here: a negative CPU limit)
        # fails the launch closed BEFORE the child starts — the child never
        # runs. The refusal is deterministic on every Python version: the
        # launcher rejects a negative mandatory value itself, before
        # setrlimit (CI run 50930525829: Python 3.12 passed negative values
        # to the macOS kernel, which accepted them — fail open).
        sandbox = self.make_sandbox(limits=SandboxLimits(cpu_seconds=-1))
        marker = sandbox.work / "child-ran.txt"
        script = f"open({str(marker)!r}, 'w').write('x')"
        with self.assertRaises((SandboxError, subprocess.SubprocessError)):
            sandbox.run([sys.executable, "-c", script], timeout=30)
        # The child never started: no mandatory limit, no execution.
        self.assertFalse(marker.exists())


class TestSandboxIsolationEvidence(SandboxFixture):
    """S4 (audit A5): the isolation evidence surface.

    ``Sandbox.to_dict()`` and ``CommandResult`` record the requested tier,
    the probe outcome and the effective tier used. The default (no tier
    requested) keeps the Seatbelt path and records it as the effective tier.
    """

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_to_dict_records_isolation_evidence(self):
        sandbox = self.make_sandbox()
        evidence = sandbox.to_dict()["isolation"]
        self.assertEqual(
            set(evidence), {"requested", "probe", "effective", "status", "reason"}
        )
        self.assertIsNone(evidence["requested"])
        self.assertEqual(evidence["effective"], "seatbelt")
        self.assertEqual(evidence["status"], "ok")

    @unittest.skipUnless(sys.platform == "darwin", "Seatbelt sandbox is macOS-only")
    def test_command_result_records_isolation_evidence(self):
        sandbox = self.make_sandbox()
        completed = subprocess.CompletedProcess(
            args=["x"], returncode=0, stdout="", stderr=""
        )
        with mock.patch(
            "harness.deterministic.sandbox.subprocess.run", return_value=completed
        ):
            result = sandbox.run([sys.executable, "-c", "pass"], timeout=7)
        self.assertIn("isolation", result.to_dict())
        self.assertEqual(result.to_dict()["isolation"], result.isolation)
        self.assertEqual(result.isolation["effective"], "seatbelt")
        self.assertIsNone(result.isolation["requested"])


if __name__ == "__main__":
    unittest.main()