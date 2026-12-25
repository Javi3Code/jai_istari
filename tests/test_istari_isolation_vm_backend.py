"""Behavior tests for the operator-granted VM isolation backends
(W5 T5.1: Firecracker / gVisor).

``OperatorVmBackend`` replaces the firecracker/gvisor deny-by-default
stubs with a real, operator-granted integration:

- the operator supplies the runtime binary (``JAI_FIRECRACKER_BIN`` /
  ``JAI_GVISOR_BIN``: absolute executable path) and the runtime asset
  (``JAI_FIRECRACKER_RUNTIME`` / ``JAI_GVISOR_RUNTIME``); nothing is
  vendored, nothing is auto-installed;
- ``describe()`` is pure detection: no process is ever spawned;
- ``run()`` is deny-by-default and fail-closed: ungranted, empty-argv,
  invalid-timeout, network, limits, cwd and env specs are denied; a
  missing binary/runtime asset is ``unavailable`` and never spawns;
  only a complete, well-formed success (exit 0, bounded output) is
  ``ok``;
- the child runs with separate argv (``shell=False``), in its own
  process group, with bounded stdout/stderr, and a timeout takes the
  whole process group (descendants included) down;
- the honesty rule: ``describe()["enforces"]["network"]`` never carries
  the enforcing marker unless the operator-supplied config explicitly
  declares network isolation in the strictly validated schema;
- registry: the builtin names are unchanged, ``runc`` stays a stub, the
  default backend is unchanged, and ``resolve_enforcing_backend`` still
  refuses these backends unless they report the enforcement marker AND
  are available.

Tests go through the public interface only; the subprocess seam is
injected (or ``subprocess.Popen`` is patched) so no real Firecracker or
gVisor runtime is ever required.
"""

import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from harness.isolation import (
    DEFAULT_BACKEND_NAME,
    IsolationError,
    LocalUnprivilegedBackend,
    RunSpec,
    StubBackend,
    backend_names,
    default_backend,
    resolve_backend,
)
from harness.isolation.registry import (
    ENFORCING_NETWORK_MARKER,
    resolve_enforcing_backend,
)
from harness.isolation.vm_backend import (
    MAX_OUTPUT_BYTES,
    OperatorVmBackend,
)


def _make_executable(path: Path, content: str) -> Path:
    path.write_text(content)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _wrapper_script(argv_file: Path) -> str:
    """A fake operator runtime wrapper: records its argv, prints, exits 0."""
    return (
        "#!/bin/sh\n"
        f"printf '%s\\n' \"$@\" > {argv_file}\n"
        'echo "wrapper-ok"\n'
        "exit 0\n"
    )


class _RecordingRunner:
    """Injectable subprocess seam: records the call, then really spawns."""

    def __init__(self):
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        return subprocess.Popen(argv, **kwargs)


class _FirecrackerFixture(unittest.TestCase):
    """Base fixture: a firecracker-named backend over temp-dir fakes."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.binary = _make_executable(
            self.tmp / "fake-firecracker",
            _wrapper_script(self.tmp / "argv.txt"),
        )
        self.runtime = self.tmp / "runtime-asset"
        self.runtime.write_text("operator runtime asset\n")
        self.config = self.tmp / "config.json"
        self.backend = OperatorVmBackend(
            name="firecracker",
            binary_env="JAI_FIRECRACKER_BIN",
            runtime_env="JAI_FIRECRACKER_RUNTIME",
            config_env="JAI_FIRECRACKER_CONFIG",
        )
        self.env = {
            "JAI_FIRECRACKER_BIN": str(self.binary),
            "JAI_FIRECRACKER_RUNTIME": str(self.runtime),
        }

    def _run(self, spec, env=None):
        merged = {**self.env, **(env or {})}
        with mock.patch.dict(os.environ, merged, clear=False):
            return self.backend.run(spec)


class TestDenyByDefaultValidation(_FirecrackerFixture):
    def test_ungranted_spec_is_denied_and_never_spawns(self):
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("spawned")
        ) as popen:
            result = self.backend.run(RunSpec(argv=("echo", "hi"), granted=False))
        self.assertEqual(result.status, "denied")
        self.assertIn("grant", (result.reason or "").lower())
        popen.assert_not_called()

    def test_empty_argv_is_denied(self):
        result = self._run(RunSpec(argv=(), granted=True))
        self.assertEqual(result.status, "denied")

    def test_non_string_argv_entry_is_denied(self):
        result = self._run(RunSpec(argv=("ok", 42), granted=True))
        self.assertEqual(result.status, "denied")

    def test_negative_timeout_is_denied(self):
        result = self._run(RunSpec(argv=("x",), timeout=-1, granted=True))
        self.assertEqual(result.status, "denied")

    def test_non_numeric_timeout_is_denied(self):
        result = self._run(RunSpec(argv=("x",), timeout="soon", granted=True))
        self.assertEqual(result.status, "denied")

    def test_bool_timeout_is_denied(self):
        result = self._run(RunSpec(argv=("x",), timeout=True, granted=True))
        self.assertEqual(result.status, "denied")

    def test_non_finite_timeout_is_denied(self):
        result = self._run(RunSpec(argv=("x",), timeout=float("inf"), granted=True))
        self.assertEqual(result.status, "denied")

    def test_network_request_is_denied_even_when_granted(self):
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("spawned")
        ) as popen:
            result = self._run(RunSpec(argv=("x",), network=True, granted=True))
        self.assertEqual(result.status, "denied")
        self.assertIn("network", (result.reason or "").lower())
        popen.assert_not_called()

    def test_limits_are_denied_not_silently_dropped(self):
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("spawned")
        ) as popen:
            result = self._run(
                RunSpec(argv=("x",), limits={"RLIMIT_CPU": 1}, granted=True)
            )
        self.assertEqual(result.status, "denied")
        popen.assert_not_called()

    def test_cwd_is_denied_not_silently_dropped(self):
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("spawned")
        ) as popen:
            result = self._run(RunSpec(argv=("x",), cwd=str(self.tmp), granted=True))
        self.assertEqual(result.status, "denied")
        popen.assert_not_called()

    def test_env_is_denied_not_silently_dropped(self):
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("spawned")
        ) as popen:
            result = self._run(
                RunSpec(argv=("x",), env={"A": "b"}, granted=True)
            )
        self.assertEqual(result.status, "denied")
        popen.assert_not_called()

    def test_non_runspec_is_denied(self):
        result = self.backend.run("not-a-runspecc")
        self.assertEqual(result.status, "denied")


class TestMissingRuntimeIsUnavailable(_FirecrackerFixture):
    def test_unset_binary_env_is_unavailable_without_spawn(self):
        env = {"JAI_FIRECRACKER_BIN": ""}
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("spawned")
        ) as popen:
            result = self._run(RunSpec(argv=("x",), granted=True), env=env)
        self.assertEqual(result.status, "unavailable")
        self.assertIn("JAI_FIRECRACKER_BIN", result.reason or "")
        popen.assert_not_called()

    def test_relative_binary_path_is_unavailable(self):
        env = {"JAI_FIRECRACKER_BIN": "relative/path"}
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("spawned")
        ) as popen:
            result = self._run(RunSpec(argv=("x",), granted=True), env=env)
        self.assertEqual(result.status, "unavailable")
        popen.assert_not_called()

    def test_non_executable_binary_is_unavailable(self):
        plain = self.tmp / "plain-file"
        plain.write_text("not executable\n")
        env = {"JAI_FIRECRACKER_BIN": str(plain)}
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("spawned")
        ) as popen:
            result = self._run(RunSpec(argv=("x",), granted=True), env=env)
        self.assertEqual(result.status, "unavailable")
        popen.assert_not_called()

    def test_missing_runtime_asset_is_unavailable_without_spawn(self):
        env = {"JAI_FIRECRACKER_RUNTIME": str(self.tmp / "no-such-asset")}
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("spawned")
        ) as popen:
            result = self._run(RunSpec(argv=("x",), granted=True), env=env)
        self.assertEqual(result.status, "unavailable")
        self.assertIn("runtime asset", result.reason or "")
        popen.assert_not_called()

    def test_unset_runtime_env_is_unavailable(self):
        env = {"JAI_FIRECRACKER_RUNTIME": ""}
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("spawned")
        ) as popen:
            result = self._run(RunSpec(argv=("x",), granted=True), env=env)
        self.assertEqual(result.status, "unavailable")
        popen.assert_not_called()


class TestDescribeIsPureDetection(_FirecrackerFixture):
    def test_describe_never_spawns_and_reports_honest_shape(self):
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("spawned")
        ) as popen, mock.patch.object(
            subprocess, "run", side_effect=AssertionError("spawned")
        ) as run_mock:
            description = self.backend.describe()
        popen.assert_not_called()
        run_mock.assert_not_called()
        self.assertEqual(description["name"], "firecracker")
        self.assertFalse(description["default"])
        self.assertFalse(description["stub"])
        self.assertTrue(description["integrates"])
        self.assertEqual(description["binary_env"], "JAI_FIRECRACKER_BIN")
        self.assertEqual(description["runtime_env"], "JAI_FIRECRACKER_RUNTIME")
        self.assertIsInstance(description["available"], bool)

    def test_describe_reports_unavailable_on_this_host_shape(self):
        # On a host with no operator binaries the backend must never
        # claim available (the fixture env is NOT applied to describe()).
        with mock.patch.dict(os.environ, {"JAI_FIRECRACKER_BIN": ""}, clear=False):
            description = self.backend.describe()
        self.assertFalse(description["available"])
        self.assertIn("JAI_FIRECRACKER_BIN", description["reason"] or "")

    def test_describe_reports_available_when_operator_assets_exist(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            description = self.backend.describe()
        self.assertTrue(description["available"])
        self.assertIsNone(description["reason"])
        self.assertEqual(description["binary"], str(self.binary))
        self.assertEqual(description["runtime"], str(self.runtime))

    def test_describe_never_spawns_even_when_operator_assets_present(self):
        # Durable probe (W5 verifier advisory): on the fully configured
        # available=True path — operator binary, runtime asset and a
        # strictly validated zero-egress config — describe() is still
        # pure detection: subprocess.Popen/run are patched to raise and
        # must stay uncalled, availability is honestly reported, and the
        # enforcing marker appears in enforces.network.
        config = self.tmp / "strict-config.json"
        config.write_text(
            json.dumps(
                {"network_isolation": {"egress": "deny", "allow_list": []}}
            )
        )
        env = dict(self.env, JAI_FIRECRACKER_CONFIG=str(config))
        with mock.patch.dict(os.environ, env, clear=False):
            with mock.patch.object(
                subprocess, "Popen", side_effect=AssertionError("spawned")
            ) as popen, mock.patch.object(
                subprocess, "run", side_effect=AssertionError("spawned")
            ) as run_mock:
                description = self.backend.describe()
        popen.assert_not_called()
        run_mock.assert_not_called()
        self.assertTrue(description["available"])
        self.assertIn(
            ENFORCING_NETWORK_MARKER, description["enforces"]["network"]
        )


class TestNetworkHonestyRule(_FirecrackerFixture):
    def _describe_with_config(self, config_text):
        self.config.write_text(config_text)
        env = dict(self.env, JAI_FIRECRACKER_CONFIG=str(self.config))
        with mock.patch.dict(os.environ, env, clear=False):
            return self.backend.describe()

    def test_no_config_never_carries_the_enforcing_marker(self):
        with mock.patch.dict(os.environ, self.env, clear=False):
            description = self.backend.describe()
        network = description["enforces"]["network"]
        self.assertNotIn(ENFORCING_NETWORK_MARKER, network)
        self.assertIn("operator", network.lower())

    def test_valid_zero_egress_declaration_carries_the_marker(self):
        config = {"network_isolation": {"egress": "deny", "allow_list": []}}
        description = self._describe_with_config(json.dumps(config))
        network = description["enforces"]["network"]
        self.assertIn(ENFORCING_NETWORK_MARKER, network)

    def test_malformed_configs_never_carry_the_marker(self):
        cases = [
            "not json at all",
            json.dumps(["list", "not", "object"]),
            json.dumps({"network_isolation": {"egress": "allow", "allow_list": []}}),
            json.dumps({"network_isolation": {"egress": "deny", "allow_list": ["1.2.3.4"]}}),
            json.dumps({"network_isolation": {"egress": "deny"}}),
            json.dumps({"network_isolation": {"egress": "deny", "allow_list": [], "extra": 1}}),
            json.dumps({"unexpected_key": True}),
            json.dumps({"network_isolation": "deny"}),
        ]
        for text in cases:
            with self.subTest(config=text[:40]):
                description = self._describe_with_config(text)
                self.assertNotIn(
                    ENFORCING_NETWORK_MARKER, description["enforces"]["network"]
                )

    def test_missing_config_file_never_carries_the_marker(self):
        env = dict(self.env, JAI_FIRECRACKER_CONFIG=str(self.tmp / "no-such.json"))
        with mock.patch.dict(os.environ, env, clear=False):
            description = self.backend.describe()
        self.assertNotIn(ENFORCING_NETWORK_MARKER, description["enforces"]["network"])


class TestRunExecution(_FirecrackerFixture):
    def test_granted_spec_runs_with_separate_argv_and_shell_false(self):
        runner = _RecordingRunner()
        backend = OperatorVmBackend(
            name="firecracker",
            binary_env="JAI_FIRECRACKER_BIN",
            runtime_env="JAI_FIRECRACKER_RUNTIME",
            config_env="JAI_FIRECRACKER_CONFIG",
            runner=runner,
        )
        spec = RunSpec(argv=("hello world", "second-arg"), granted=True)
        with mock.patch.dict(os.environ, self.env, clear=False):
            result = backend.run(spec)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.exit_code, 0)
        self.assertIn("wrapper-ok", result.stdout)
        self.assertEqual(len(runner.calls), 1)
        argv, kwargs = runner.calls[0]
        # Separate argv: the binary first, then each spec argv entry as
        # its own argument (no shell string is ever built).
        self.assertEqual(argv, [str(self.binary), "hello world", "second-arg"])
        self.assertIs(kwargs.get("shell"), False)
        self.assertIs(kwargs.get("start_new_session"), True)
        # The wrapper recorded exactly the spec argv, one per line.
        recorded = (self.tmp / "argv.txt").read_text().splitlines()
        self.assertEqual(recorded, ["hello world", "second-arg"])

    def test_nonzero_exit_is_never_ok(self):
        _make_executable(
            self.tmp / "failing-runtime",
            "#!/bin/sh\necho 'boom' >&2\nexit 3\n",
        )
        env = {"JAI_FIRECRACKER_BIN": str(self.tmp / "failing-runtime")}
        result = self._run(RunSpec(argv=("x",), granted=True), env=env)
        self.assertNotEqual(result.status, "ok")
        self.assertEqual(result.status, "error")
        self.assertEqual(result.exit_code, 3)
        self.assertIn("boom", result.stderr)

    def test_spawn_oserror_is_error_never_ok(self):
        class _OSErrorRunner:
            def __call__(self, argv, **kwargs):
                raise OSError("no permission")

        backend = OperatorVmBackend(
            name="firecracker",
            binary_env="JAI_FIRECRACKER_BIN",
            runtime_env="JAI_FIRECRACKER_RUNTIME",
            config_env="JAI_FIRECRACKER_CONFIG",
            runner=_OSErrorRunner(),
        )
        with mock.patch.dict(os.environ, self.env, clear=False):
            result = backend.run(RunSpec(argv=("x",), granted=True))
        self.assertEqual(result.status, "error")
        self.assertIn("execution failed", result.reason or "")

    def test_baseexception_propagates(self):
        class _InterruptingRunner:
            def __call__(self, argv, **kwargs):
                raise KeyboardInterrupt

        backend = OperatorVmBackend(
            name="firecracker",
            binary_env="JAI_FIRECRACKER_BIN",
            runtime_env="JAI_FIRECRACKER_RUNTIME",
            config_env="JAI_FIRECRACKER_CONFIG",
            runner=_InterruptingRunner(),
        )
        with mock.patch.dict(os.environ, self.env, clear=False):
            with self.assertRaises(KeyboardInterrupt):
                backend.run(RunSpec(argv=("x",), granted=True))

    def test_oversized_output_is_denied_and_bounded(self):
        _make_executable(
            self.tmp / "chatty-runtime",
            "#!/bin/sh\nyes 'x' | head -c 2000000\n",
        )
        env = {"JAI_FIRECRACKER_BIN": str(self.tmp / "chatty-runtime")}
        self.assertLess(MAX_OUTPUT_BYTES, 2000000)
        result = self._run(RunSpec(argv=("x",), granted=True), env=env)
        self.assertNotEqual(result.status, "ok")
        self.assertEqual(result.status, "denied")
        self.assertIn("bound", (result.reason or "").lower())
        self.assertLessEqual(len(result.stdout.encode()), MAX_OUTPUT_BYTES)

    def test_timeout_kills_the_whole_process_group_including_descendants(self):
        if not hasattr(os, "killpg") or not hasattr(signal, "SIGKILL"):
            self.skipTest("POSIX process groups (os.killpg/SIGKILL) required")
        pidfile = self.tmp / "descendant.pid"
        code = (
            "import subprocess, sys, time\n"
            "child = subprocess.Popen(\n"
            "    [sys.executable, '-c', 'import time; time.sleep(300)']\n"
            ")\n"
            f"with open({str(pidfile)!r}, 'w') as fh:\n"
            "    fh.write(str(child.pid))\n"
            "time.sleep(300)\n"
        )
        code_file = self.tmp / "sleepy-code.py"
        code_file.write_text(code)
        _make_executable(
            self.tmp / "sleepy-runtime",
            "#!/bin/sh\nexec "
            + repr(sys.executable)
            + " "
            + str(code_file)
            + "\n",
        )
        env = {"JAI_FIRECRACKER_BIN": str(self.tmp / "sleepy-runtime")}
        result = self._run(
            RunSpec(argv=("x",), timeout=1.0, granted=True), env=env
        )
        self.assertEqual(result.status, "error")
        self.assertTrue(result.details.get("timed_out"))
        self.assertIsNone(result.exit_code)
        # The descendant pid file must exist (written before the timeout
        # fired); poll briefly in case of a slow start.
        deadline = time.monotonic() + 5.0
        descendant_pid = None
        while time.monotonic() < deadline:
            if pidfile.exists():
                descendant_pid = int(pidfile.read_text().strip())
                break
            time.sleep(0.05)
        self.assertIsNotNone(descendant_pid, "descendant pid file was never written")
        # The descendant must be dead: poll os.kill(pid, 0) until it
        # reports ProcessLookupError (no sleep-only heuristic).
        deadline = time.monotonic() + 10.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(descendant_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.1)
        self.assertFalse(alive, f"descendant {descendant_pid} survived the timeout")


class TestRegistryIntegration(unittest.TestCase):
    def test_builtin_names_are_unchanged(self):
        # PRESERVE: the registry surface is unchanged — the same five
        # builtin names, only firecracker/gvisor change implementation.
        self.assertEqual(
            backend_names(),
            [
                "firecracker",
                "gvisor",
                "jai-sandbox-mcp",
                "local-unprivileged",
                "runc",
            ],
        )

    def test_firecracker_and_gvisor_are_operator_vm_backends(self):
        firecracker = resolve_backend("firecracker")
        self.assertIsInstance(firecracker, OperatorVmBackend)
        self.assertEqual(firecracker.name, "firecracker")
        self.assertEqual(firecracker.binary_env, "JAI_FIRECRACKER_BIN")
        gvisor = resolve_backend("gvisor")
        self.assertIsInstance(gvisor, OperatorVmBackend)
        self.assertEqual(gvisor.name, "gvisor")
        self.assertEqual(gvisor.binary_env, "JAI_GVISOR_BIN")

    def test_runc_remains_a_deny_by_default_stub(self):
        # PRESERVE: runc keeps its stub contract.
        runc = resolve_backend("runc")
        self.assertIsInstance(runc, StubBackend)
        self.assertEqual(runc.binary, "runc")

    def test_default_backend_is_unchanged(self):
        # PRESERVE: the default backend and its name are untouched.
        self.assertEqual(DEFAULT_BACKEND_NAME, "local-unprivileged")
        self.assertIsInstance(default_backend(), LocalUnprivilegedBackend)

    def test_vm_backends_describe_as_integrating_not_stubs(self):
        for name in ("firecracker", "gvisor"):
            with self.subTest(backend=name):
                description = resolve_backend(name).describe()
                self.assertFalse(description["stub"])
                self.assertTrue(description["integrates"])
                self.assertFalse(description["default"])
                self.assertIsInstance(description["available"], bool)

    def test_resolve_enforcing_backend_refuses_vm_backends_without_declaration(self):
        # Fail closed: without an operator zero-egress declaration (and
        # on this host without operator binaries) the VM backends are
        # never treated as enforcing, and there is no fallback.
        for name in ("firecracker", "gvisor"):
            with self.subTest(backend=name):
                with mock.patch.dict(
                    os.environ,
                    {"JAI_FIRECRACKER_BIN": "", "JAI_GVISOR_BIN": ""},
                    clear=False,
                ):
                    with self.assertRaises(IsolationError) as caught:
                        resolve_enforcing_backend(name)
                self.assertIn(name, str(caught.exception))
                self.assertIn("zero-egress", str(caught.exception))

    def test_resolve_enforcing_backend_accepts_declared_available_vm_backend(self):
        # The designed path: an operator binary + runtime asset + a
        # strictly validated zero-egress declaration make the VM backend
        # a legitimate enforcing candidate (marker AND available).
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            binary = _make_executable(tmp_path / "fake-vm", "#!/bin/sh\nexit 0\n")
            runtime = tmp_path / "runtime"
            runtime.write_text("asset\n")
            config = tmp_path / "config.json"
            config.write_text(
                json.dumps(
                    {"network_isolation": {"egress": "deny", "allow_list": []}}
                )
            )
            env = {
                "JAI_FIRECRACKER_BIN": str(binary),
                "JAI_FIRECRACKER_RUNTIME": str(runtime),
                "JAI_FIRECRACKER_CONFIG": str(config),
            }
            with mock.patch.dict(os.environ, env, clear=False):
                resolved = resolve_enforcing_backend("firecracker")
            self.assertIsInstance(resolved, OperatorVmBackend)
            self.assertEqual(resolved.name, "firecracker")

    def test_constructor_rejects_unknown_backend_names(self):
        with self.assertRaises(IsolationError):
            OperatorVmBackend(name="xen", binary_env="JAI_XEN_BIN")
        with self.assertRaises(IsolationError):
            OperatorVmBackend(name="firecracker", binary_env="")


if __name__ == "__main__":
    unittest.main()