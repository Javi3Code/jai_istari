"""Behavior tests for the zero-egress enforcing-backend routing helper
(roadmap W1 T1.4, S5/S6 P0).

``resolve_enforcing_backend`` is the fail-closed routing helper for
callers that require OS-enforced zero egress: it returns a backend only
when its ``describe()`` reports the honest enforcement marker and host
availability, and raises ``IsolationError`` otherwise — it never falls
back to the declarative-only ``local-unprivileged`` backend.

Tests go through the public interface only and use fake backends with
``describe()`` (plus the real ``SandboxMcpBackend`` against a fake
binary/msb in a temp dir) so no MCP server is ever required or spawned.
"""

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness.isolation import (
    DEFAULT_BACKEND_NAME,
    STATUS_DENIED,
    IsolationBackend,
    IsolationError,
    LocalUnprivilegedBackend,
    RunResult,
    SandboxMcpBackend,
    StubBackend,
    default_backend,
    register_backend,
    resolve_backend,
    unregister_backend,
)
from harness.isolation.vm_backend import OperatorVmBackend
from harness.isolation.registry import (
    ENFORCING_BACKEND_NAME,
    ENFORCING_NETWORK_MARKER,
    resolve_enforcing_backend,
)


class _FakeBackend(IsolationBackend):
    """A fake backend whose ``describe()`` is fully caller-controlled.

    ``run()`` records that it was called and denies: the routing helper
    must never execute anything.
    """

    def __init__(self, name, *, available=True, network=None, stub=False):
        self.name = name
        self._available = available
        self._network = network
        self._stub = stub
        self.describe_calls = 0
        self.run_calls = 0

    def run(self, spec):
        self.run_calls += 1
        return RunResult(
            status=STATUS_DENIED, backend=self.name, reason="fake backend"
        )

    def describe(self):
        self.describe_calls += 1
        described = {
            "name": self.name,
            "available": self._available,
            "default": False,
            "stub": self._stub,
            "reason": None if self._available else "fake: unavailable",
        }
        if self._network is not None:
            described["enforces"] = {
                "deny_by_default": True,
                "network": self._network,
            }
        return described


def _unregister_quietly(name):
    try:
        unregister_backend(name)
    except IsolationError:
        pass


def _register_fake(test, backend):
    register_backend(backend)
    test.addCleanup(_unregister_quietly, backend.name)
    return backend


class TestResolveEnforcingBackend(unittest.TestCase):
    def test_default_helper_selects_jai_sandbox_mcp_when_enforcing_and_available(self):
        # The default candidate is jai-sandbox-mcp, and it is selected
        # only when its describe() reports available + the honest
        # enforcement marker. The real backend is exercised against a
        # fake binary/msb in a temp dir (describe() is pure detection;
        # nothing is spawned).
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            server = tmp_path / "fake-mcp-server"
            server.write_text("#!/bin/sh\nexit 0\n")
            server.chmod(server.stat().st_mode | stat.S_IXUSR)
            msb_dir = tmp_path / "msb-bin"
            msb_dir.mkdir()
            msb = msb_dir / "msb"
            msb.write_text("#!/bin/sh\nexit 0\n")
            msb.chmod(msb.stat().st_mode | stat.S_IXUSR)
            env = {
                "JAI_SANDBOX_MCP_BIN": str(server),
                "PATH": str(msb_dir),
            }
            with mock.patch.dict(os.environ, env, clear=False):
                with mock.patch.object(
                    subprocess, "Popen", side_effect=AssertionError("spawned")
                ) as popen:
                    backend = resolve_enforcing_backend()
            self.assertIsInstance(backend, SandboxMcpBackend)
            self.assertEqual(backend.name, ENFORCING_BACKEND_NAME)
            popen.assert_not_called()

    def test_default_helper_fails_closed_when_enforcing_backend_unavailable(self):
        # Missing binary / missing msb: the helper raises and NEVER
        # falls back to the declarative-only local backend.
        with tempfile.TemporaryDirectory() as tmp:
            empty_dir = Path(tmp) / "empty"
            empty_dir.mkdir()
            env = {"JAI_SANDBOX_MCP_BIN": "", "PATH": str(empty_dir)}
            with mock.patch.dict(os.environ, env, clear=False):
                with self.assertRaises(IsolationError) as caught:
                    resolve_enforcing_backend()
            message = str(caught.exception)
            self.assertIn(ENFORCING_BACKEND_NAME, message)
            self.assertIn("zero-egress", message)

    def test_helper_refuses_local_unprivileged_even_when_explicitly_requested(self):
        # The declarative-only default backend is never a zero-egress
        # substitute, even when the caller names it explicitly.
        with self.assertRaises(IsolationError) as caught:
            resolve_enforcing_backend(DEFAULT_BACKEND_NAME)
        self.assertIn(DEFAULT_BACKEND_NAME, str(caught.exception))
        self.assertIn("zero-egress", str(caught.exception))

    def test_helper_refuses_stub_backends(self):
        # W5 T5.1: runc is the remaining deny-by-default stub — never
        # enforcing, regardless of host availability (StubBackend's
        # describe() always reports stub=True, so this refusal is
        # deterministic on any host).
        runc = resolve_backend("runc")
        self.assertIsInstance(runc, StubBackend)
        with self.assertRaises(IsolationError) as caught:
            resolve_enforcing_backend("runc")
        self.assertIn("runc", str(caught.exception))

        # firecracker/gvisor are operator-granted OperatorVmBackend
        # adapters now, not stubs — but they are still refused unless
        # they report available + the honest enforcement marker. The
        # describe() results are patched so the outcome is deterministic
        # regardless of operator env vars present on the host.
        for name in ("firecracker", "gvisor"):
            with self.subTest(backend=name):
                backend = resolve_backend(name)
                self.assertIsInstance(backend, OperatorVmBackend)
                # available but declarative (no marker): refused.
                with mock.patch.object(
                    backend,
                    "describe",
                    return_value={
                        "name": name,
                        "available": True,
                        "stub": False,
                        "enforces": {
                            "network": "not asserted by this adapter"
                        },
                    },
                ):
                    with self.assertRaises(IsolationError) as caught:
                        resolve_enforcing_backend(name)
                self.assertIn(name, str(caught.exception))
                # marker present but unavailable: still refused.
                with mock.patch.object(
                    backend,
                    "describe",
                    return_value={
                        "name": name,
                        "available": False,
                        "stub": False,
                        "reason": "fake: unavailable",
                        "enforces": {"network": ENFORCING_NETWORK_MARKER},
                    },
                ):
                    with self.assertRaises(IsolationError) as caught:
                        resolve_enforcing_backend(name)
                self.assertIn(name, str(caught.exception))
                # available + the honest marker: the designed acceptance
                # path (returned, never executed).
                with mock.patch.object(
                    backend,
                    "describe",
                    return_value={
                        "name": name,
                        "available": True,
                        "stub": False,
                        "enforces": {
                            "network": "denied: " + ENFORCING_NETWORK_MARKER
                        },
                    },
                ):
                    self.assertIs(resolve_enforcing_backend(name), backend)

    def test_helper_refuses_enforcing_marker_but_unavailable(self):
        # A backend that carries the honest marker but reports
        # unavailable still fails closed (no fallback).
        fake = _register_fake(
            self,
            _FakeBackend(
                "fake-enforcing-unavailable",
                available=False,
                network=ENFORCING_NETWORK_MARKER,
            ),
        )
        with self.assertRaises(IsolationError) as caught:
            resolve_enforcing_backend(fake.name)
        self.assertIn(fake.name, str(caught.exception))
        self.assertEqual(fake.run_calls, 0)

    def test_helper_refuses_available_but_declarative_backend(self):
        # available + a declarative network string (no enforcement
        # marker) is NOT enforcing: fail closed.
        fake = _register_fake(
            self,
            _FakeBackend(
                "fake-declarative",
                available=True,
                network="denied (no network by default)",
            ),
        )
        with self.assertRaises(IsolationError) as caught:
            resolve_enforcing_backend(fake.name)
        self.assertIn(fake.name, str(caught.exception))
        self.assertEqual(fake.run_calls, 0)

    def test_helper_refuses_backend_without_enforces_key(self):
        # No enforces section at all: nothing honest to verify, so the
        # request fails closed.
        fake = _register_fake(
            self, _FakeBackend("fake-no-enforces", available=True)
        )
        with self.assertRaises(IsolationError):
            resolve_enforcing_backend(fake.name)

    def test_helper_refuses_stub_flag_even_with_enforcement_marker(self):
        # StubBackend entries are never enforcing, even if a describe()
        # claimed the marker while available.
        fake = _register_fake(
            self,
            _FakeBackend(
                "fake-stub-marker",
                available=True,
                stub=True,
                network=ENFORCING_NETWORK_MARKER,
            ),
        )
        with self.assertRaises(IsolationError):
            resolve_enforcing_backend(fake.name)

    def test_helper_returns_named_enforcing_backend_without_running(self):
        # An explicit enforcing + available candidate is returned, and
        # the helper never executes anything (run() is never called).
        fake = _register_fake(
            self,
            _FakeBackend(
                "fake-enforcing-ok",
                available=True,
                network=ENFORCING_NETWORK_MARKER,
            ),
        )
        resolved = resolve_enforcing_backend(fake.name)
        self.assertIs(resolved, fake)
        self.assertEqual(fake.run_calls, 0)
        self.assertGreaterEqual(fake.describe_calls, 1)

    def test_helper_does_not_spawn_processes(self):
        # Routing is pure detection: no subprocess is ever spawned.
        fake = _register_fake(
            self,
            _FakeBackend(
                "fake-enforcing-nospawn",
                available=True,
                network=ENFORCING_NETWORK_MARKER,
            ),
        )
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("spawned")
        ) as popen, mock.patch.object(
            subprocess, "run", side_effect=AssertionError("spawned")
        ) as run:
            resolved = resolve_enforcing_backend(fake.name)
        self.assertIs(resolved, fake)
        popen.assert_not_called()
        run.assert_not_called()

    def test_unknown_required_enforcement_fails_closed(self):
        # Only the 'network' zero-egress dimension is defined; anything
        # else fails closed instead of silently passing.
        with self.assertRaises(IsolationError):
            resolve_enforcing_backend(required_enforcement="filesystem")

    def test_unknown_backend_name_raises(self):
        with self.assertRaises(IsolationError):
            resolve_enforcing_backend("no-such-enforcing-backend")


class TestDefaultRegistryUnchanged(unittest.TestCase):
    def test_default_backend_name_is_unchanged(self):
        # PRESERVE: the routing helper must not move the default.
        self.assertEqual(DEFAULT_BACKEND_NAME, "local-unprivileged")
        self.assertIsInstance(default_backend(), LocalUnprivilegedBackend)
        resolve_enforcing_backend.__name__  # helper exists and is importable
        self.assertEqual(DEFAULT_BACKEND_NAME, "local-unprivileged")


if __name__ == "__main__":
    unittest.main()