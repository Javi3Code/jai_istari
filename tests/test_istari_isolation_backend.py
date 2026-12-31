"""Behavior tests for the isolation backend abstraction (B5 spike, S1/S3/S4).

Tests go through the public interface of ``harness.isolation`` only:

- the registry resolves backends by name and rejects unknown names;
- the default backend (``local-unprivileged``) is deny-by-default: an
  ungranted spec is denied and never executes, a network-requesting spec is
  denied, and only an explicitly granted spec runs (with resource limits
  where the stdlib allows);
- ``runc`` remains a deny-by-default stub: it reports ``unavailable``
  and never executes, even for a granted spec (S3: fail-closed, never
  silently unisolated); ``firecracker``/``gvisor`` are now
  operator-granted ``OperatorVmBackend`` adapters (W5 T5.1): they
  report ``unavailable`` without operator binaries and execute only
  when explicitly granted and fully configured by the operator;
- the isolation package imports no network module;
- ``harness/`` product code still has no ``istari`` import;
- the hardening-wave advisories (S1) are closed: limits above the hard
  limit are denied before execution, a missing timeout is bounded, the
  registry never silently replaces a backend and registry instances are
  isolated, the package imports on hosts without the Unix ``resource``
  module (reporting unavailable), the default env is scrubbed (strict-env
  default-on, T1.2), and every spec field is validated before use;
- the wave-10 P0 hardening (T1.1-T1.3): the network claim is honestly
  declarative-only (never OS-enforced isolation), strict-env is
  default-on with an explicit operator opt-out, and a timed-out child
  takes its whole process group (descendants) down with it.
"""

import ast
import collections.abc
import gc
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from harness.isolation import (
    DEFAULT_BACKEND_NAME,
    IsolationBackend,
    IsolationError,
    LocalUnprivilegedBackend,
    RunResult,
    RunSpec,
    StubBackend,
    backend_names,
    default_backend,
    register_backend,
    resolve_backend,
    unregister_backend,
)
from harness.isolation.vm_backend import OperatorVmBackend

REPO_ROOT = Path(__file__).resolve().parents[1]
ISOLATION_DIR = REPO_ROOT / "harness" / "isolation"
HARNESS_DIR = REPO_ROOT / "harness"

NETWORK_MODULE_ROOTS = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "ssl",
        "ftplib",
        "telnetlib",
        "smtplib",
        "poplib",
        "imaplib",
        "xmlrpc",
        "requests",
        "httpx",
        "aiohttp",
    }
)

# Runtime SDK / client packages for the host-dependent isolation runtimes:
# no isolation backend may import one (integration ships as stubs only).
RUNTIME_SDK_ROOTS = frozenset(
    {
        "firecracker",
        "gvisor",
        "runsc",
        "runc",
        "docker",
        "podman",
        "kubernetes",
    }
)


class _LimitsMapping(collections.abc.Mapping):
    """A non-dict ``collections.abc.Mapping`` of resource limits.

    R4-LIMITS-DICT-NARROW: the baseline duck-typed ``.items()`` acceptance
    was intended, so any Mapping (not just a strict dict) must be accepted.
    """

    def __init__(self, data: dict):
        self._data = dict(data)

    def __getitem__(self, key):
        return self._data[key]

    def __iter__(self):
        return iter(self._data)

    def __len__(self):
        return len(self._data)


def _unregister_quietly(name: str) -> None:
    """Cleanup helper: unregister a test backend, tolerating absence."""
    try:
        unregister_backend(name)
    except IsolationError:
        pass


def _imported_roots(path: Path) -> set[str]:
    """Top-level module roots imported by one Python source file."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                roots.add(node.module.split(".")[0])
    return roots


def _kill_quietly(pid: int) -> None:
    """Best-effort SIGKILL of one pid; used only as test cleanup."""
    try:
        os.kill(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _wait_gone(pid: int, timeout: float = 10.0) -> bool:
    """True when ``pid`` no longer names a live process (bounded poll)."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def _wait_recorded_pids(
    pid_file: Path, timeout: float = 15.0
) -> tuple[int, int]:
    """Bounded wait until the child recorded ``child grandchild`` pids.

    Polls the pid file until it holds exactly two integers (the child
    writes them in a single short write after spawning its grandchild);
    returns ``(child_pid, grandchild_pid)``. Raises ``AssertionError``
    when the deadline expires first.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            values = pid_file.read_text().split()
        except OSError:
            values = []
        if len(values) == 2:
            return int(values[0]), int(values[1])
        time.sleep(0.02)
    raise AssertionError(
        f"{pid_file} never recorded the child process group pids"
    )


def _module_level_import_roots(path: Path) -> set[str]:
    """Module-level import roots, excluding ``if TYPE_CHECKING`` guards.

    Function-local imports live inside function bodies and are not
    collected: the repo's documented dependency boundary allows lazy,
    operator-triggered imports (the harness stays importable without the
    istari wizard package), while eager module-level imports are forbidden.
    """
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()

    def _collect(node: ast.stmt):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                roots.add(node.module.split(".")[0])
        elif isinstance(node, ast.If):
            test = node.test
            is_type_checking = (
                isinstance(test, ast.Name)
                and test.id == "TYPE_CHECKING"
            ) or (
                isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
            )
            if not is_type_checking:
                for child in node.body:
                    _collect(child)
                for child in node.orelse:
                    _collect(child)

    for stmt in tree.body:
        _collect(stmt)
    return roots


class TestRegistry(unittest.TestCase):
    def test_builtin_names_are_registered(self):
        # The jai_sandbox MCP boundary backend (consumer-integration T1)
        # is registered alongside the default and the host-dependent stubs.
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

    def test_resolve_returns_the_registered_backend(self):
        local = resolve_backend("local-unprivileged")
        self.assertIsInstance(local, LocalUnprivilegedBackend)
        self.assertEqual(local.name, "local-unprivileged")

        firecracker = resolve_backend("firecracker")
        # W5 T5.1: firecracker/gvisor are operator-granted VM backends now
        # (no vendored binaries, no auto-install, fail closed).
        self.assertIsInstance(firecracker, OperatorVmBackend)
        self.assertEqual(firecracker.name, "firecracker")
        self.assertEqual(firecracker.binary_env, "JAI_FIRECRACKER_BIN")

        gvisor = resolve_backend("gvisor")
        self.assertIsInstance(gvisor, OperatorVmBackend)
        self.assertEqual(gvisor.name, "gvisor")
        self.assertEqual(gvisor.binary_env, "JAI_GVISOR_BIN")

        # PRESERVE: runc keeps its deny-by-default stub contract.
        runc = resolve_backend("runc")
        self.assertIsInstance(runc, StubBackend)
        self.assertEqual(runc.binary, "runc")

    def test_resolve_unknown_name_raises(self):
        with self.assertRaises(IsolationError):
            resolve_backend("no-such-backend")

    def test_default_backend_is_the_local_unprivileged_backend(self):
        self.assertEqual(DEFAULT_BACKEND_NAME, "local-unprivileged")
        self.assertIsInstance(default_backend(), LocalUnprivilegedBackend)

    def test_register_backend_validates_input(self):
        with self.assertRaises(IsolationError):
            register_backend("not-a-backend")

        class _Fake(IsolationBackend):
            name = "fake-test-backend"

            def run(self, spec):
                return RunResult(status="denied", backend=self.name)

            def describe(self):
                return {"name": self.name, "available": False}

        register_backend(_Fake())
        self.addCleanup(_unregister_quietly, "fake-test-backend")
        self.assertIn("fake-test-backend", backend_names())
        self.assertIsInstance(resolve_backend("fake-test-backend"), _Fake)

    def test_register_refuses_to_replace_an_existing_backend(self):
        # R4-ISOLATION-REGISTRY-GLOBAL-MUTATION: registering a backend under
        # an already-registered name must fail closed. It must never silently
        # replace the registered (deny-by-default) backend.
        original = resolve_backend(DEFAULT_BACKEND_NAME)

        class _Impostor(IsolationBackend):
            name = DEFAULT_BACKEND_NAME

            def run(self, spec):
                return RunResult(status="ok", backend=self.name)

            def describe(self):
                return {"name": self.name, "available": True}

        with self.assertRaises(IsolationError):
            register_backend(_Impostor())

        self.assertIs(resolve_backend(DEFAULT_BACKEND_NAME), original)
        self.assertIsInstance(
            resolve_backend(DEFAULT_BACKEND_NAME), LocalUnprivilegedBackend
        )

    def test_register_refuses_duplicate_names(self):
        class _Fake(IsolationBackend):
            name = "fake-hardening-backend"

            def run(self, spec):
                return RunResult(status="denied", backend=self.name)

            def describe(self):
                return {"name": self.name, "available": False}

        register_backend(_Fake())
        self.addCleanup(_unregister_quietly, "fake-hardening-backend")
        with self.assertRaises(IsolationError):
            register_backend(_Fake())

    def test_registry_instances_are_isolated_from_the_default_registry(self):
        # R3-I: a fresh registry instance is usable through the public
        # interface without mutating the process-wide default registry, so
        # tests no longer depend on registration order.
        from harness.isolation import BackendRegistry

        class _Fake(IsolationBackend):
            name = "fake-isolated-backend"

            def run(self, spec):
                return RunResult(status="denied", backend=self.name)

            def describe(self):
                return {"name": self.name, "available": False}

        registry = BackendRegistry()
        self.assertEqual(registry.names(), [])
        registry.register(_Fake())
        self.assertEqual(registry.names(), ["fake-isolated-backend"])
        self.assertIsInstance(
            registry.resolve("fake-isolated-backend"), _Fake
        )
        with self.assertRaises(IsolationError):
            registry.resolve(DEFAULT_BACKEND_NAME)
        # The process-wide default registry is untouched.
        self.assertIn(DEFAULT_BACKEND_NAME, backend_names())
        self.assertNotIn("fake-isolated-backend", backend_names())
        self.assertIsInstance(
            registry.unregister("fake-isolated-backend"), _Fake
        )
        with self.assertRaises(IsolationError):
            registry.resolve("fake-isolated-backend")

    def test_unregister_backend_removes_and_validates(self):
        class _Temporary(IsolationBackend):
            name = "temporary-test-backend"

            def run(self, spec):
                return RunResult(status="denied", backend=self.name)

            def describe(self):
                return {"name": self.name, "available": False}

        register_backend(_Temporary())
        self.addCleanup(_unregister_quietly, "temporary-test-backend")
        self.assertIn("temporary-test-backend", backend_names())
        removed = unregister_backend("temporary-test-backend")
        self.assertIsInstance(removed, _Temporary)
        self.assertNotIn("temporary-test-backend", backend_names())
        with self.assertRaises(IsolationError):
            unregister_backend("temporary-test-backend")
        with self.assertRaises(IsolationError):
            unregister_backend("no-such-backend")


class TestLocalUnprivilegedDenyByDefault(unittest.TestCase):
    def _marker_spec(self, directory: Path, **kwargs):
        marker = directory / "executed-marker"
        argv = ("touch", str(marker))
        return marker, RunSpec(argv=argv, **kwargs)

    def test_ungranted_spec_is_denied_and_never_executes(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            marker, spec = self._marker_spec(directory)
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "denied")
            self.assertIn("grant", (result.reason or "").lower())
            self.assertFalse(marker.exists(), "denied spec must never execute")

    def test_network_request_is_denied_even_when_granted(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            marker, spec = self._marker_spec(directory, granted=True, network=True)
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "denied")
            self.assertIn("network", (result.reason or "").lower())
            self.assertFalse(marker.exists(), "network spec must never execute")

    def test_empty_argv_is_denied(self):
        result = resolve_backend("local-unprivileged").run(
            RunSpec(argv=(), granted=True)
        )
        self.assertEqual(result.status, "denied")

    def test_unknown_limit_key_is_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            marker, spec = self._marker_spec(
                directory, granted=True, limits={"RLIMIT_BOGUS": 1}
            )
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "denied")
            self.assertFalse(marker.exists(), "rejected spec must never execute")

    def test_negative_limit_value_is_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            marker, spec = self._marker_spec(
                directory, granted=True, limits={"RLIMIT_CPU": -1}
            )
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "denied")
            self.assertFalse(marker.exists(), "rejected spec must never execute")

    def test_missing_cwd_is_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker, spec = self._marker_spec(
                Path(tmp), granted=True, cwd=str(Path(tmp) / "no-such-dir")
            )
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "denied")
            self.assertFalse(marker.exists())

    def test_granted_spec_executes_with_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            spec = RunSpec(
                argv=(sys.executable, "-c", "print('hello-isolation')"),
                cwd=tmp,
                granted=True,
            )
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "ok")
            self.assertEqual(result.exit_code, 0)
            self.assertIn("hello-isolation", result.stdout)

    def test_resource_limit_is_applied_to_the_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            spec = RunSpec(
                argv=(
                    sys.executable,
                    "-c",
                    "import resource; print(resource.getrlimit(resource.RLIMIT_CPU)[0])",
                ),
                cwd=tmp,
                limits={"RLIMIT_CPU": 7},
                granted=True,
            )
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "ok")
            self.assertEqual(result.stdout.strip(), "7")

    def test_timeout_fails_closed_with_error_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            spec = RunSpec(
                argv=(sys.executable, "-c", "import time; time.sleep(30)"),
                cwd=tmp,
                timeout=0.5,
                granted=True,
            )
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "error")
            self.assertTrue(result.details.get("timed_out"))
            self.assertIsNone(result.exit_code)

    def test_limit_above_hard_limit_is_denied_before_execution(self):
        # R3-D / R4-ISOLATION-LIMIT-ABOVE-HARD: a soft limit above the hard
        # limit must be denied up front. It must never reach preexec_fn (or
        # any child) and never report ok.
        hard = resource.getrlimit(resource.RLIMIT_NPROC)[1]
        if hard == resource.RLIM_INFINITY:
            self.skipTest("RLIMIT_NPROC hard limit is infinite on this host")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            marker, spec = self._marker_spec(
                directory, granted=True, limits={"RLIMIT_NPROC": hard + 1}
            )
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "denied")
            self.assertIn("hard", (result.reason or "").lower())
            self.assertFalse(marker.exists(), "rejected spec must never execute")

    def test_missing_timeout_uses_a_bounded_default(self):
        # R4-ISOLATION-PREEXEC-FN-UNSAFE (timeout half): spec.timeout=None
        # must never mean "run forever"; the backend applies a bounded
        # default timeout instead.
        with mock.patch(
            "harness.isolation.backend.DEFAULT_TIMEOUT_SECONDS", 0.5
        ):
            spec = RunSpec(
                argv=(sys.executable, "-c", "import time; time.sleep(30)"),
                granted=True,
            )
            result = resolve_backend("local-unprivileged").run(spec)
        self.assertEqual(result.status, "error")
        self.assertTrue(result.details.get("timed_out"))
        self.assertIsNone(result.exit_code)

    def test_negative_timeout_is_denied(self):
        # R3-G: an invalid timeout is denied before use; it must not surface
        # as a subprocess timeout error.
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            marker, spec = self._marker_spec(directory, granted=True, timeout=-1)
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "denied")
            self.assertFalse(marker.exists(), "rejected spec must never execute")

    def test_non_numeric_timeout_is_denied(self):
        # R3-G: a non-numeric timeout is denied before use, never crashes.
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            marker, spec = self._marker_spec(directory, granted=True, timeout="soon")
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "denied")
            self.assertFalse(marker.exists(), "rejected spec must never execute")

    def test_non_strict_env_inherits_the_parent_environment(self):
        # R3-F (operator opt-out): with strict_env=False requested
        # explicitly, the default (empty) env inherits the parent
        # environment instead of running the child with an empty one.
        # Since T1.2 the default constructor is strict-env, so inheritance
        # must be requested explicitly.
        backend = LocalUnprivilegedBackend(strict_env=False)
        spec = RunSpec(
            argv=(sys.executable, "-c", "import os; print('PATH' in os.environ)"),
            granted=True,
        )
        result = backend.run(spec)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.stdout.strip(), "True")

    def test_caller_supplied_env_is_used_exactly(self):
        # PRESERVE: a non-empty caller-supplied env is still passed through
        # exactly (least privilege stays the caller's responsibility).
        spec = RunSpec(
            argv=(
                sys.executable,
                "-c",
                "import os; print(os.environ.get('ISTARI_TEST_KEY'))",
            ),
            env={"ISTARI_TEST_KEY": "istari-test-value"},
            granted=True,
        )
        result = resolve_backend("local-unprivileged").run(spec)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.stdout.strip(), "istari-test-value")

    def test_non_string_env_value_is_denied(self):
        # R3-G: env must be a dict of strings before use.
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            marker, spec = self._marker_spec(
                directory, granted=True, env={"ISTARI_TEST_KEY": 5}
            )
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "denied")
            self.assertFalse(marker.exists(), "rejected spec must never execute")

    def test_non_string_argv_entry_is_denied(self):
        # R3-G: argv entries must be non-empty strings before use.
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            marker = directory / "executed-marker"
            spec = RunSpec(argv=("touch", str(marker), 42), granted=True)
            result = resolve_backend("local-unprivileged").run(spec)
            self.assertEqual(result.status, "denied")
            self.assertFalse(marker.exists(), "rejected spec must never execute")

    def test_strict_env_mode_scrubs_the_child_environment(self):
        # R1-001 / R3-ENV-INHERIT-LEAST-PRIVILEGE: with the opt-in
        # strict-env mode enabled, an unspecified (empty) env must run the
        # child with a scrubbed (empty) environment instead of inheriting
        # the full parent environment (no parent secrets leak).
        backend = LocalUnprivilegedBackend(strict_env=True)
        spec = RunSpec(
            argv=(
                sys.executable,
                "-c",
                "import os; print('ISTARI_PARENT_SECRET' in os.environ,"
                " 'PATH' in os.environ)",
            ),
            granted=True,
        )
        with mock.patch.dict(
            os.environ, {"ISTARI_PARENT_SECRET": "istari-parent-secret"}
        ):
            result = backend.run(spec)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.stdout.strip(), "False False")

    def test_strict_env_mode_passes_caller_supplied_env_through(self):
        # PRESERVE: strict-env only scrubs an unspecified (empty) env; a
        # non-empty caller-supplied env is still passed through exactly.
        backend = LocalUnprivilegedBackend(strict_env=True)
        spec = RunSpec(
            argv=(
                sys.executable,
                "-c",
                "import os; print(os.environ.get('ISTARI_TEST_KEY'))",
            ),
            env={"ISTARI_TEST_KEY": "istari-test-value"},
            granted=True,
        )
        result = backend.run(spec)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.stdout.strip(), "istari-test-value")

    def test_strict_env_defaults_to_enabled(self):
        # T1.2 (S6 P0, credential exposure): strict-env is default-on —
        # the default constructor scrubs an unspecified env (no parent
        # credentials leak, PATH absent in the child) and describe()
        # reports strict_env=True. The explicit strict_env=False operator
        # opt-out remains available and is reported honestly.
        backend = LocalUnprivilegedBackend()
        self.assertTrue(backend.strict_env)
        self.assertTrue(backend.describe()["enforces"]["strict_env"])
        spec = RunSpec(
            argv=(sys.executable, "-c", "import os; print('PATH' in os.environ)"),
            granted=True,
        )
        result = backend.run(spec)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.stdout.strip(), "False")
        opt_out = LocalUnprivilegedBackend(strict_env=False)
        self.assertFalse(opt_out.strict_env)
        self.assertFalse(opt_out.describe()["enforces"]["strict_env"])

    def test_describe_network_claim_is_declarative_only(self):
        # T1.1 (S5/S6 P0): the backend must never present declarative
        # network=False as OS-enforced isolation. describe() states the
        # truth: network requests are denied, but network=False is
        # declarative-only because the stdlib cannot enforce network
        # isolation. The key shape used by consumers is preserved.
        description = LocalUnprivilegedBackend().describe()
        claim = description["enforces"]["network"]
        self.assertIn("declarative", claim.lower())
        self.assertIn("no os network isolation", claim.lower())
        self.assertNotIn("zero egress", claim.lower())
        # network=False stays accepted as a declarative request (no
        # enforcement claim): a granted spec with network=False runs.
        with tempfile.TemporaryDirectory() as tmp:
            spec = RunSpec(
                argv=(sys.executable, "-c", "print('network-false-ok')"),
                cwd=tmp,
                network=False,
                granted=True,
            )
            result = LocalUnprivilegedBackend().run(spec)
        self.assertEqual(result.status, "ok")
        self.assertIn("network-false-ok", result.stdout)

    def test_timeout_terminates_the_whole_process_group(self):
        # T1.3 (S6 P0, residual processes): a timed-out child must not
        # leave long-lived descendants behind. The child spawns a
        # descendant that sleeps long after the timeout; the backend must
        # kill the entire process group (start_new_session + os.killpg)
        # and still return STATUS_ERROR with timed_out=True.
        if not hasattr(os, "killpg") or not hasattr(signal, "SIGKILL"):
            self.skipTest("POSIX process groups (os.killpg/SIGKILL) required")
        with tempfile.TemporaryDirectory() as tmp:
            pidfile = Path(tmp) / "descendant.pid"
            code = (
                "import subprocess, sys, time\n"
                "child = subprocess.Popen(\n"
                "    [sys.executable, '-c', 'import time; time.sleep(300)']\n"
                ")\n"
                f"with open({str(pidfile)!r}, 'w') as fh:\n"
                "    fh.write(str(child.pid))\n"
                "time.sleep(300)\n"
            )
            spec = RunSpec(
                argv=(sys.executable, "-c", code),
                timeout=2.0,
                granted=True,
            )
            result = LocalUnprivilegedBackend().run(spec)
            self.assertEqual(result.status, "error")
            self.assertTrue(result.details.get("timed_out"))
            self.assertIsNone(result.exit_code)
            # The descendant pid file must exist (written before the
            # timeout fired); poll briefly in case of a slow start.
            deadline = time.monotonic() + 5.0
            descendant_pid = None
            while time.monotonic() < deadline:
                if pidfile.exists():
                    descendant_pid = int(pidfile.read_text().strip())
                    break
                time.sleep(0.05)
            self.assertIsNotNone(
                descendant_pid, "descendant pid file was never written"
            )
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
            self.assertFalse(
                alive,
                f"descendant {descendant_pid} survived the timeout",
            )

    def test_timeout_terminates_the_whole_process_group_on_limits_wrapper_path(self):
        # T1.3 durable probe: the process-group kill must also hold on the
        # limits-wrapper launch path (R4-ISOLATION-PREEXEC-FN-UNSAFE): with
        # limits supplied, the timed-out child's whole process group —
        # including every descendant it spawned — is killed (os.killpg
        # SIGKILL), and the timeout contract is preserved.
        if not hasattr(os, "killpg") or not hasattr(signal, "SIGKILL"):
            self.skipTest("POSIX process groups (os.killpg/SIGKILL) required")
        with tempfile.TemporaryDirectory() as tmp:
            pidfile = Path(tmp) / "descendant.pid"
            code = (
                "import subprocess, sys, time\n"
                "child = subprocess.Popen(\n"
                "    [sys.executable, '-c', 'import time; time.sleep(300)']\n"
                ")\n"
                f"with open({str(pidfile)!r}, 'w') as fh:\n"
                "    fh.write(str(child.pid))\n"
                "time.sleep(300)\n"
            )
            spec = RunSpec(
                argv=(sys.executable, "-c", code),
                timeout=2.0,
                limits={"RLIMIT_NOFILE": 512},
                granted=True,
            )
            result = LocalUnprivilegedBackend().run(spec)
            self.assertEqual(result.status, "error")
            self.assertTrue(result.details.get("timed_out"))
            self.assertIsNone(result.exit_code)
            # The descendant pid file must exist (written before the
            # timeout fired); poll briefly in case of a slow start.
            deadline = time.monotonic() + 5.0
            descendant_pid = None
            while time.monotonic() < deadline:
                if pidfile.exists():
                    descendant_pid = int(pidfile.read_text().strip())
                    break
                time.sleep(0.05)
            self.assertIsNotNone(
                descendant_pid, "descendant pid file was never written"
            )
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
            self.assertFalse(
                alive,
                f"descendant {descendant_pid} survived the timeout",
            )

    def test_no_fd_leak_across_timed_out_runs(self):
        # T1.3 durable probe: repeated timed-out runs must not leak file
        # descriptors — the killed child's pipes are closed and the child
        # is reaped on every timeout path, so the /dev/fd count stays
        # flat across ~20 runs.
        if not hasattr(os, "killpg") or not hasattr(signal, "SIGKILL"):
            self.skipTest("POSIX process groups (os.killpg/SIGKILL) required")
        if not os.path.isdir("/dev/fd"):
            self.skipTest("/dev/fd is not available on this host")
        backend = LocalUnprivilegedBackend()
        spec = RunSpec(
            argv=(sys.executable, "-c", "import time; time.sleep(30)"),
            timeout=0.2,
            granted=True,
        )
        baseline = len(os.listdir("/dev/fd"))
        for _ in range(20):
            result = backend.run(spec)
            self.assertEqual(result.status, "error")
            self.assertTrue(result.details.get("timed_out"))
        gc.collect()
        time.sleep(0.2)
        delta = len(os.listdir("/dev/fd")) - baseline
        self.assertLessEqual(
            delta, 2, f"fd leak across timed-out runs: /dev/fd delta {delta}"
        )

    def test_non_mapping_limits_is_denied(self):
        # Follow-up (S1) / R4-LIMITS-DICT-NARROW: a non-Mapping ``limits``
        # must fail closed (deny) with a clear reason instead of raising
        # AttributeError.
        for limits in ("RLIMIT_CPU", 42, ["RLIMIT_CPU"], None):
            with self.subTest(limits=limits):
                with tempfile.TemporaryDirectory() as tmp:
                    directory = Path(tmp)
                    marker, spec = self._marker_spec(
                        directory, granted=True, limits=limits
                    )
                    result = resolve_backend("local-unprivileged").run(spec)
                    self.assertEqual(result.status, "denied")
                    self.assertIn("limits", (result.reason or "").lower())
                    self.assertIn("mapping", (result.reason or "").lower())
                    self.assertFalse(
                        marker.exists(), "rejected spec must never execute"
                    )

    def test_mapping_limits_is_accepted(self):
        # R4-LIMITS-DICT-NARROW: the baseline duck-typed ``.items()``
        # acceptance was intended; any ``collections.abc.Mapping`` of
        # limits is accepted, not just a strict dict.
        limits = _LimitsMapping({"RLIMIT_CPU": 7})
        self.assertNotIsInstance(limits, dict)
        with tempfile.TemporaryDirectory() as tmp:
            spec = RunSpec(
                argv=(
                    sys.executable,
                    "-c",
                    "import resource; print(resource.getrlimit(resource.RLIMIT_CPU)[0])",
                ),
                cwd=tmp,
                limits=limits,
                granted=True,
            )
            result = resolve_backend("local-unprivileged").run(spec)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.stdout.strip(), "7")

    def test_strict_env_scrubs_child_env_on_the_limits_wrapper_path(self):
        # F2/T1 probe: strict-env scrubbing (R1-001 /
        # R3-ENV-INHERIT-LEAST-PRIVILEGE) must also hold on the limits
        # wrapper launch path (R4-ISOLATION-PREEXEC-FN-UNSAFE): when
        # limits are supplied and strict_env is on, the child still runs
        # with a scrubbed (empty) environment.
        backend = LocalUnprivilegedBackend(strict_env=True)
        spec = RunSpec(
            argv=(
                sys.executable,
                "-c",
                "import os; print('ISTARI_PARENT_SECRET' in os.environ,"
                " 'PATH' in os.environ)",
            ),
            limits={"RLIMIT_CPU": 7},
            granted=True,
        )
        with mock.patch.dict(
            os.environ, {"ISTARI_PARENT_SECRET": "istari-parent-secret"}
        ):
            result = backend.run(spec)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.stdout.strip(), "False False")

    def test_missing_executable_reports_error(self):
        # PRESERVE: a missing binary still fails closed as an error result
        # on every launch path (with or without limits).
        for limits in ({}, {"RLIMIT_CPU": 7}):
            with self.subTest(limits=limits):
                spec = RunSpec(
                    argv=("istari-definitely-not-a-real-binary",),
                    granted=True,
                    limits=limits,
                )
                result = resolve_backend("local-unprivileged").run(spec)
                self.assertEqual(result.status, "error")
                self.assertIn("execution failed", result.reason or "")


class TestInterruptSafeProcessGroupTermination(unittest.TestCase):
    """S5 (R4-ORPHANED-CHILD-ON-INTERRUPT): the local backend child is
    launched in its own session/process group (``start_new_session=True``);
    an interruption during the wait — not only ``subprocess.TimeoutExpired``
    — must terminate the whole process group, and the interruption must be
    re-raised unchanged. Every assertion goes through the public
    ``LocalUnprivilegedBackend.run`` interface and observes the real child
    process group; the timeout contract is pinned separately by the
    PRESERVE test below and the existing timeout tests in
    ``TestLocalUnprivilegedDenyByDefault``."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.directory = Path(self._tmp.name)
        self.pid_file = self.directory / "child-pids.txt"

    def _family_child_code(self) -> str:
        """A real short-lived Python child that spawns a grandchild in its
        own process group, records both pids, then blocks. The backend
        launches the child with ``start_new_session=True``, so child and
        grandchild share one process group that ``os.killpg`` reaches
        together."""
        return (
            "import os, subprocess, sys, time\n"
            "grandchild = subprocess.Popen(\n"
            "    [sys.executable, '-c', 'import time; time.sleep(600)']\n"
            ")\n"
            f"with open({str(self.pid_file)!r}, 'w') as fh:\n"
            "    fh.write(f'{os.getpid()} {grandchild.pid}\\n')\n"
            "time.sleep(600)\n"
        )

    def _run_interrupted(self, interrupt):
        """Run the real child through the public backend interface,
        interrupt the parent wait with ``interrupt`` once the child
        recorded its process group, and check the whole group is gone
        afterwards. Asserts the interruption contract."""
        pid_file = self.pid_file

        def _raise_interrupt(_process, timeout=None):
            # Deterministic: wait until the real child recorded its
            # process group, then raise the interruption inside the
            # parent wait path — exactly where a real Ctrl-C would land.
            deadline = time.monotonic() + 15.0
            while not pid_file.exists():
                if time.monotonic() >= deadline:
                    raise AssertionError(
                        "child never recorded its process group"
                    )
                time.sleep(0.02)
            raise interrupt

        spec = RunSpec(
            argv=(sys.executable, "-c", self._family_child_code()),
            timeout=60,
            granted=True,
        )
        with mock.patch.object(
            subprocess.Popen, "communicate", new=_raise_interrupt
        ):
            with self.assertRaises(type(interrupt)) as raised:
                LocalUnprivilegedBackend().run(spec)
        self.assertIs(raised.exception, interrupt)
        child_pid, grandchild_pid = _wait_recorded_pids(pid_file)
        # Cleanup safety net: if the fix is missing the sleepers are still
        # alive — never leave a 600-second child behind, even in RED.
        self.addCleanup(_kill_quietly, child_pid)
        self.addCleanup(_kill_quietly, grandchild_pid)
        self.assertTrue(
            _wait_gone(child_pid),
            f"child {child_pid} survived the interrupt",
        )
        self.assertTrue(
            _wait_gone(grandchild_pid),
            f"grandchild {grandchild_pid} survived the interrupt (orphan)",
        )

    def test_keyboard_interrupt_terminates_whole_child_process_group(self):
        # S5 (R4-ORPHANED-CHILD-ON-INTERRUPT): a KeyboardInterrupt during
        # the child run kills the real child process group — direct child
        # and grandchild alike — and the interruption is re-raised
        # unchanged, never swallowed.
        if not hasattr(os, "killpg") or not hasattr(signal, "SIGKILL"):
            self.skipTest("POSIX process groups (os.killpg/SIGKILL) required")
        self._run_interrupted(
            KeyboardInterrupt("interrupted during backend child wait")
        )

    def test_other_baseexception_also_leaves_no_orphan(self):
        # S5: the fail-closed contract covers ANY BaseException, not only
        # KeyboardInterrupt: the group dies with the parent interruption
        # and the interruption is re-raised unchanged.
        if not hasattr(os, "killpg") or not hasattr(signal, "SIGKILL"):
            self.skipTest("POSIX process groups (os.killpg/SIGKILL) required")
        self._run_interrupted(
            SystemExit("interrupted during backend child wait")
        )

    def test_timeout_path_still_kills_the_whole_process_group(self):
        # PRESERVE (S5): the interrupt-safety handler must not change the
        # timeout contract — a timed-out child still returns STATUS_ERROR
        # with timed_out=True and no exit code, and the real grandchild in
        # the child's process group still dies with it.
        if not hasattr(os, "killpg") or not hasattr(signal, "SIGKILL"):
            self.skipTest("POSIX process groups (os.killpg/SIGKILL) required")
        spec = RunSpec(
            argv=(sys.executable, "-c", self._family_child_code()),
            timeout=2.0,
            granted=True,
        )
        result = LocalUnprivilegedBackend().run(spec)
        self.assertEqual(result.status, "error")
        self.assertTrue(result.details.get("timed_out"))
        self.assertIsNone(result.exit_code)
        self.assertIn("timed out", result.reason or "")
        child_pid, grandchild_pid = _wait_recorded_pids(self.pid_file)
        self.addCleanup(_kill_quietly, child_pid)
        self.addCleanup(_kill_quietly, grandchild_pid)
        self.assertTrue(
            _wait_gone(child_pid), f"child {child_pid} survived the timeout"
        )
        self.assertTrue(
            _wait_gone(grandchild_pid),
            f"grandchild {grandchild_pid} survived the timeout",
        )


class TestStubBackendsFailClosed(unittest.TestCase):
    def test_stub_run_reports_unavailable_and_never_executes(self):
        # Narrowed to runc (W5 T5.1): firecracker/gvisor are operator-
        # granted VM backends now, so a stub probe must never iterate
        # them — an operator setting JAI_FIRECRACKER_BIN/JAI_GVISOR_BIN
        # must never make a stub probe spawn a real runtime.
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            marker = directory / "executed-runc"
            spec = RunSpec(argv=("touch", str(marker)), granted=True)
            result = resolve_backend("runc").run(spec)
            self.assertEqual(result.status, "unavailable")
            self.assertEqual(result.backend, "runc")
            self.assertFalse(
                marker.exists(),
                "runc stub must never execute, even when granted",
            )

    def test_stub_run_never_spawns_a_process(self):
        # Regression (verifier probe): the stub returns unavailable without
        # spawning — subprocess.run is patched to raise and must stay uncalled.
        # Narrowed to runc (W5 T5.1): firecracker/gvisor are operator-granted
        # VM backends and must never be probed through the stub path.
        backend = resolve_backend("runc")
        spec = RunSpec(
            argv=(sys.executable, "-c", "print('must-not-run')"),
            granted=True,
        )
        with mock.patch(
            "harness.isolation.backend.subprocess.run",
            side_effect=AssertionError("stub must not spawn"),
        ) as run_mock:
            result = backend.run(spec)
        self.assertEqual(result.status, "unavailable")
        self.assertEqual(result.backend, "runc")
        run_mock.assert_not_called()

    def test_describe_reports_host_availability(self):
        # runc keeps the stub contract (W5 T5.1): stub=True,
        # integrates=False, availability via PATH lookup.
        runc = resolve_backend("runc")
        description = runc.describe()
        self.assertEqual(description["name"], "runc")
        self.assertTrue(description["stub"])
        self.assertFalse(description["integrates"])
        self.assertIsInstance(description["available"], bool)
        self.assertEqual(
            description["available"],
            shutil.which(runc.binary) is not None,
        )
        # firecracker/gvisor are operator-granted VM backends (W5 T5.1):
        # stub=False, integrates=True, honest availability detection from
        # the operator env vars (never a PATH claim).
        for name in ("firecracker", "gvisor"):
            with self.subTest(backend=name):
                backend = resolve_backend(name)
                description = backend.describe()
                self.assertEqual(description["name"], name)
                self.assertFalse(description["stub"])
                self.assertTrue(description["integrates"])
                self.assertIsInstance(description["available"], bool)
                if not description["available"]:
                    self.assertIsNotNone(description["reason"])

    def test_local_backend_describe_is_available_and_default(self):
        description = default_backend().describe()
        self.assertEqual(description["name"], "local-unprivileged")
        self.assertTrue(description["available"])
        self.assertTrue(description["default"])


class TestIsolationBackendAbstraction(unittest.TestCase):
    def test_interface_cannot_be_instantiated(self):
        with self.assertRaises(TypeError):
            IsolationBackend()

    def test_run_result_serializes_to_dict(self):
        result = RunResult(
            status="denied", backend="local-unprivileged", reason="no grant"
        )
        self.assertEqual(
            result.to_dict(),
            {
                "status": "denied",
                "backend": "local-unprivileged",
                "exit_code": None,
                "stdout": "",
                "stderr": "",
                "reason": "no grant",
                "details": {},
            },
        )


class TestPackageInvariants(unittest.TestCase):
    def test_isolation_package_imports_no_network_module(self):
        sources = sorted(ISOLATION_DIR.glob("*.py"))
        self.assertTrue(sources, "harness/isolation/ must contain source files")
        for source in sources:
            with self.subTest(module=source.name):
                roots = _imported_roots(source)
                self.assertFalse(
                    roots & NETWORK_MODULE_ROOTS,
                    f"{source.name} imports a network module: "
                    f"{sorted(roots & NETWORK_MODULE_ROOTS)}",
                )

    def test_isolation_package_imports_no_runtime_sdk(self):
        # Regression (verifier probe): no firecracker/gvisor/runc runtime
        # SDK or client package is imported by the isolation package.
        sources = sorted(ISOLATION_DIR.glob("*.py"))
        self.assertTrue(sources, "harness/isolation/ must contain source files")
        for source in sources:
            with self.subTest(module=source.name):
                roots = _imported_roots(source)
                self.assertFalse(
                    roots & RUNTIME_SDK_ROOTS,
                    f"{source.name} imports a runtime SDK: "
                    f"{sorted(roots & RUNTIME_SDK_ROOTS)}",
                )

    def test_backend_reports_unavailable_when_resource_module_is_missing(self):
        # R4-ISOLATION-RESOURCE-IMPORT-PLATFORM: the package must import on a
        # host without the Unix ``resource`` module, and the local backend
        # must then report unavailable and never run unisolated.
        code = (
            "import os, sys, tempfile\n"
            "sys.modules['resource'] = None\n"
            "import harness.isolation as iso\n"
            "backend = iso.default_backend()\n"
            "description = backend.describe()\n"
            "with tempfile.TemporaryDirectory() as tmp:\n"
            "    marker = os.path.join(tmp, 'executed-marker')\n"
            "    result = backend.run(\n"
            "        iso.RunSpec(argv=('touch', marker), granted=True)\n"
            "    )\n"
            "    print(description['available'], result.status,\n"
            "          os.path.exists(marker))\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        completed = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(REPO_ROOT),
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), "False unavailable False")

    def test_harness_product_code_has_no_module_level_istari_import(self):
        # The repo's documented dependency boundary: the harness stays
        # importable without the istari wizard package, so no module-level
        # istari import is allowed (lazy function-local imports behind an
        # explicit operator action are the deliberate exception).
        for source in sorted(HARNESS_DIR.rglob("*.py")):
            parts = source.relative_to(HARNESS_DIR).parts
            if "tests" in parts or "__pycache__" in parts:
                continue
            with self.subTest(module=str(source.relative_to(REPO_ROOT))):
                roots = _module_level_import_roots(source)
                self.assertNotIn("istari", roots)


if __name__ == "__main__":
    unittest.main()