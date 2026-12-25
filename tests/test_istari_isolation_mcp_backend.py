"""Behavior tests for the MCP isolation backend (T1 of consumer-integration,
S2-S4): one isolated exec through the jai_sandbox MCP boundary over the
shared ``JAI_SANDBOX_MCP_BIN`` convention.

The fail-closed mapping contract (the convention's client rule) is exercised
through the public interface of ``harness.isolation`` only:

- the tools/call request carries the MCP-spec-compliant envelope the real
  jai_sandbox server validates: ``params = {name: "sandbox_exec",
  arguments: {command, allow, timeoutMs?}}`` — the tool name is flat on
  params, the tool arguments are nested under ``arguments`` (see
  the jai_sandbox MCP server — Go, ``cmd/jai-sandbox-mcp`` /
  ``internal/mcp``). The fake server below enforces
  the same validation, so a regression to the flat envelope (or a missing
  name) is caught here as -32602 → denied;
- a complete, well-formed success result ``{exitCode, signal, stdout,
  stderr}`` is the ONLY ``ok`` (including a non-zero guest exit code);
- a deny result ``{isError: true, denied}`` is ``denied``;
- a JSON-RPC error response is ``denied``;
- a timeout, transport loss, unexpected EOF, malformed stdout, a protocol
  mismatch, a wrong response id or an unexpected result shape is
  ``denied`` — never ``ok``;
- a missing/unusable server binary or a missing ``msb`` on PATH is
  ``unavailable``;
- an ungranted (or boundary-unexpressible) spec is denied WITHOUT ever
  spawning the server;
- the request carries only ``{name: "sandbox_exec", arguments:
  {command, allow, timeoutMs?}}`` — an empty allow-list (no egress) and
  never a client-supplied policy.

The mapping tests run against a fake stdlib MCP server (no real binary and
no ``msb`` needed: the ``msb`` probe is mocked), so the fail-closed logic is
covered on any host. The real-boundary integration test skips cleanly —
mirroring jai_sandbox's ``JAI_SANDBOX_INTEGRATION`` gate — when the env var
is unset, when ``JAI_SANDBOX_MCP_BIN`` or ``msb`` is absent.
"""

import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from harness.isolation import (
    IsolationError,
    RunSpec,
    SandboxMcpBackend,
    backend_names,
    register_backend,
    resolve_backend,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

INTEGRATION = os.environ.get("JAI_SANDBOX_INTEGRATION") == "1"

# A fake MCP server: newline-delimited JSON-RPC 2.0 over stdio, shaped like
# the jai_sandbox MCP server — Go, cmd/jai-sandbox-mcp / internal/mcp
# (initialize handshake, then tools/call sandbox_exec). The scenario is
# selected by FAKE_MCP_SCENARIO; the tools/call
# params are appended to FAKE_MCP_PARAMS_LOG so tests can assert what the
# client actually sent; FAKE_MCP_MARKER records that the server was spawned.
FAKE_SERVER_SOURCE = r'''#!/usr/bin/env python3
"""Fake MCP server for the istari fail-closed mapping tests."""
import json
import os
import sys
import time

scenario = os.environ.get("FAKE_MCP_SCENARIO", "success")
params_log = os.environ.get("FAKE_MCP_PARAMS_LOG")
marker = os.environ.get("FAKE_MCP_MARKER")

if marker:
    with open(marker, "w") as fh:
        fh.write("spawned\n")


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def read_request():
    line = sys.stdin.readline()
    if not line:
        sys.exit(0)
    try:
        return json.loads(line)
    except ValueError:
        sys.exit(0)


init = read_request()
if scenario == "eof_init":
    sys.exit(0)
if scenario == "hang_init":
    time.sleep(120)
if scenario == "bad_init":
    send({"jsonrpc": "2.0", "id": init.get("id"),
          "result": {"protocolVersion": "1999-01-01", "capabilities": {},
                     "serverInfo": {"name": "fake", "version": "0"}}})
else:
    send({"jsonrpc": "2.0", "id": init.get("id"),
          "result": {"protocolVersion": "2025-06-18", "capabilities": {},
                     "serverInfo": {"name": "jai_sandbox", "version": "0"}}})

# The client must complete the handshake with the
# notifications/initialized notification (no id) before tools/call;
# anything else here is a handshake violation (fail closed).
notif = read_request()
if (not isinstance(notif, dict)
        or notif.get("method") != "notifications/initialized"
        or "id" in notif):
    send({"jsonrpc": "2.0",
          "error": {"code": -32600,
                    "message": "expected notifications/initialized "
                               "before tools/call"}})
    sys.exit(0)

call = read_request()
params = call.get("params")
if not isinstance(params, dict):
    params = {}
if params_log:
    with open(params_log, "a") as fh:
        fh.write(json.dumps(params) + "\n")

# Envelope validation mirroring the real jai_sandbox MCP server
# (Go, cmd/jai-sandbox-mcp / internal/mcp):
# params.name is flat and required (sandbox_exec); the MCP-spec-compliant
# tool arguments are nested under params.arguments (an object; missing/null
# is treated as an empty object); a client-supplied policy/defaultAction is
# a bypass and is rejected wherever it appears (params OR arguments).
name = params.get("name")
if not isinstance(name, str) or not name:
    send({"jsonrpc": "2.0", "id": call.get("id"),
          "error": {"code": -32602,
                    "message": "tools/call: params.name must be a non-empty string"}})
    sys.exit(0)
if name != "sandbox_exec":
    send({"jsonrpc": "2.0", "id": call.get("id"),
          "error": {"code": -32602, "message": f"Unknown tool: {name}"}})
    sys.exit(0)
arguments = params.get("arguments")
if arguments is None:
    arguments = {}
if not isinstance(arguments, dict):
    send({"jsonrpc": "2.0", "id": call.get("id"),
          "error": {"code": -32602,
                    "message": "tools/call: params.arguments must be an object"}})
    sys.exit(0)
if ("policy" in params or "defaultAction" in params
        or "policy" in arguments or "defaultAction" in arguments):
    send({"jsonrpc": "2.0", "id": call.get("id"),
          "error": {"code": -32602,
                    "message": "client-supplied policy is rejected"}})
    sys.exit(0)
command = arguments.get("command")
if (not isinstance(command, list) or not command
        or not all(isinstance(c, str) and c for c in command)):
    send({"jsonrpc": "2.0", "id": call.get("id"),
          "error": {"code": -32602,
                    "message": "tools/call: arguments.command is required"}})
    sys.exit(0)

if scenario == "success":
    send({"jsonrpc": "2.0", "id": call.get("id"),
          "result": {"exitCode": 0, "signal": None,
                     "stdout": "hello\n", "stderr": ""}})
elif scenario == "success_nonzero":
    send({"jsonrpc": "2.0", "id": call.get("id"),
          "result": {"exitCode": 7, "signal": None,
                     "stdout": "", "stderr": "boom\n"}})
elif scenario == "deny":
    send({"jsonrpc": "2.0", "id": call.get("id"),
          "result": {"isError": True,
                     "denied": "egress denied: allow-list empty"}})
elif scenario == "rpc_error":
    send({"jsonrpc": "2.0", "id": call.get("id"),
          "error": {"code": -32602,
                    "message": "client-supplied policy is rejected"}})
elif scenario == "eof":
    sys.exit(0)
elif scenario == "hang":
    time.sleep(120)
elif scenario == "garbage":
    sys.stdout.write("this is not json-rpc\n")
    sys.stdout.flush()
elif scenario == "empty_result":
    send({"jsonrpc": "2.0", "id": call.get("id"), "result": {}})
elif scenario == "null_exit":
    send({"jsonrpc": "2.0", "id": call.get("id"),
          "result": {"exitCode": None, "signal": None,
                     "stdout": "", "stderr": ""}})
elif scenario == "wrong_id":
    send({"jsonrpc": "2.0", "id": 999,
          "result": {"exitCode": 0, "signal": None,
                     "stdout": "", "stderr": ""}})
elif scenario == "signal_only":
    send({"jsonrpc": "2.0", "id": call.get("id"),
          "result": {"exitCode": None, "signal": "SIGKILL",
                     "stdout": "", "stderr": ""}})
elif scenario == "partial_line":
    # A partial JSON line (no newline) followed by a stall: the client
    # must terminate with a timed-out denial at or before its deadline,
    # never block past it.
    sys.stdout.write('{"jsonrpc": "2.0", "id": 2, "res')
    sys.stdout.flush()
    time.sleep(3)
    sys.exit(0)
elif scenario == "partial_line_kill":
    # A partial JSON line followed by the server dying: the client must
    # terminate with a transport-loss denial, never a false ok.
    sys.stdout.write('{"jsonrpc": "2.0", "id": 2, "res')
    sys.stdout.flush()
    sys.exit(0)
elif scenario == "oversized_line":
    # A response line over the 1 MiB cap with no newline, then a stall:
    # the client must deny with the oversized-line reason, never
    # accumulate the buffer without bound or wait out the deadline.
    sys.stdout.write("x" * (1024 * 1024 + 10))
    sys.stdout.flush()
    time.sleep(120)
'''


def _integration_skip_reason():
    """Why the real-boundary test must skip, or None when it may run."""
    if not INTEGRATION:
        return "set JAI_SANDBOX_INTEGRATION=1 to run"
    if not os.environ.get("JAI_SANDBOX_MCP_BIN"):
        return "set JAI_SANDBOX_MCP_BIN to the built MCP server binary"
    if shutil.which("msb") is None:
        return "the microsandbox runtime msb is not on PATH"
    return None


class _FakeServerTestCase(unittest.TestCase):
    """Base class: a fake MCP server binary in a fresh temp directory."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="istari-mcp-backend-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.binary = self.tmp / "fake-mcp-server"
        self.binary.write_text(FAKE_SERVER_SOURCE, encoding="utf-8")
        self.binary.chmod(0o755)
        self.params_log = self.tmp / "params.jsonl"
        self.marker = self.tmp / "spawned-marker"

    def backend(self, **kwargs):
        return SandboxMcpBackend(**kwargs)

    def run_scenario(self, scenario, spec=None, backend_kwargs=None,
                     msb="/usr/bin/msb", binary=None):
        """Run one scenario against the fake server; return the RunResult."""
        env = {
            "JAI_SANDBOX_MCP_BIN": str(binary if binary is not None
                                      else self.binary),
            "FAKE_MCP_SCENARIO": scenario,
            "FAKE_MCP_PARAMS_LOG": str(self.params_log),
            "FAKE_MCP_MARKER": str(self.marker),
        }
        backend = self.backend(**(backend_kwargs or {}))
        with mock.patch.dict(os.environ, env), \
                mock.patch("harness.isolation.mcp_backend.shutil.which",
                           return_value=msb):
            return backend.run(
                spec if spec is not None
                else RunSpec(argv=("echo", "hi"), granted=True)
            )

    def logged_params(self):
        lines = self.params_log.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]


class TestMcpBackendFailClosedMapping(_FakeServerTestCase):
    def test_success_result_maps_to_ok(self):
        result = self.run_scenario("success")
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.stdout, "hello\n")
        self.assertEqual(result.stderr, "")
        self.assertIsNone(result.reason)

    def test_success_nonzero_exit_maps_to_ok_with_exit_code(self):
        # A non-zero guest exit code is data, not a backend failure: the
        # boundary ran the command and reported the outcome honestly.
        result = self.run_scenario("success_nonzero")
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.exit_code, 7)
        self.assertEqual(result.stderr, "boom\n")

    def test_deny_result_maps_to_denied(self):
        result = self.run_scenario("deny")
        self.assertEqual(result.status, "denied")
        self.assertIn("egress denied", result.reason)
        self.assertNotEqual(result.status, "ok")

    def test_jsonrpc_error_maps_to_denied(self):
        result = self.run_scenario("rpc_error")
        self.assertEqual(result.status, "denied")
        self.assertIn("-32602", result.reason)

    def test_transport_loss_eof_maps_to_denied(self):
        # The convention's fail-closed rule: transport loss / unexpected EOF
        # is failure — deny, never success.
        result = self.run_scenario("eof")
        self.assertEqual(result.status, "denied")
        self.assertNotEqual(result.status, "ok")

    def test_eof_during_initialize_maps_to_denied(self):
        result = self.run_scenario("eof_init")
        self.assertEqual(result.status, "denied")

    def test_timeout_maps_to_denied(self):
        result = self.run_scenario(
            "hang",
            backend_kwargs={"max_session_seconds": 0.5,
                            "exit_grace_seconds": 0.2},
        )
        self.assertEqual(result.status, "denied")
        self.assertTrue(result.details.get("timed_out"))
        self.assertNotEqual(result.status, "ok")

    def test_timeout_during_initialize_maps_to_denied(self):
        result = self.run_scenario(
            "hang_init",
            backend_kwargs={"max_session_seconds": 0.5,
                            "exit_grace_seconds": 0.2},
        )
        self.assertEqual(result.status, "denied")
        self.assertTrue(result.details.get("timed_out"))

    def test_non_json_stdout_maps_to_denied(self):
        result = self.run_scenario("garbage")
        self.assertEqual(result.status, "denied")

    def test_protocol_version_mismatch_maps_to_denied(self):
        result = self.run_scenario("bad_init")
        self.assertEqual(result.status, "denied")
        self.assertIn("protocolVersion", result.reason)

    def test_unexpected_result_shape_maps_to_denied(self):
        result = self.run_scenario("empty_result")
        self.assertEqual(result.status, "denied")

    def test_null_exit_and_signal_maps_to_denied(self):
        # Neither exitCode nor signal: the outcome is unknown, so it is
        # never ok (fail-closed).
        result = self.run_scenario("null_exit")
        self.assertEqual(result.status, "denied")

    def test_signal_only_result_maps_to_denied(self):
        # exitCode null with a non-null signal (e.g. the guest killed by
        # SIGKILL/OOM): the run did not complete normally, so it is never
        # ok, and the reason names the signal.
        result = self.run_scenario("signal_only")
        self.assertEqual(result.status, "denied")
        self.assertIn("SIGKILL", result.reason)
        self.assertNotEqual(result.status, "ok")

    def test_ok_result_always_carries_int_exit_code(self):
        # Pin: no ok result can carry exit_code=None — every ok carries a
        # real integer guest exit code.
        for scenario in ("success", "success_nonzero"):
            with self.subTest(scenario=scenario):
                result = self.run_scenario(scenario)
                self.assertEqual(result.status, "ok")
                self.assertIsInstance(result.exit_code, int)
                self.assertNotIsInstance(result.exit_code, bool)

    def test_wrong_response_id_maps_to_denied(self):
        result = self.run_scenario("wrong_id")
        self.assertEqual(result.status, "denied")

    def test_missing_binary_maps_to_unavailable(self):
        backend = self.backend()
        cases = {
            "unset": None,
            "empty": "",
            "relative": "relative/path",
            "absent": str(self.tmp / "absent"),
        }
        for label, value in cases.items():
            with self.subTest(case=label):
                env = {"FAKE_MCP_SCENARIO": "success"}
                if value is not None:
                    env["JAI_SANDBOX_MCP_BIN"] = value
                with mock.patch.dict(os.environ, env, clear=False):
                    if value is None:
                        os.environ.pop("JAI_SANDBOX_MCP_BIN", None)
                    with mock.patch(
                        "harness.isolation.mcp_backend.shutil.which",
                        return_value="/usr/bin/msb",
                    ):
                        result = backend.run(
                            RunSpec(argv=("echo", "hi"), granted=True)
                        )
                self.assertEqual(result.status, "unavailable")
                self.assertNotEqual(result.status, "ok")
        self.assertFalse(self.marker.exists())

    def test_missing_msb_maps_to_unavailable(self):
        result = self.run_scenario("success", msb=None)
        self.assertEqual(result.status, "unavailable")
        self.assertIn("msb", result.reason)
        self.assertNotEqual(result.status, "ok")

    def test_params_use_the_spec_envelope_with_no_client_policy_and_no_egress(self):
        # The boundary derives the egress policy server-side from `allow`
        # only; the client sends the MCP-spec-compliant envelope (tool name
        # flat on params, arguments nested under `arguments`) with an empty
        # allow-list and NEVER a policy. The fake server validated the
        # envelope before reaching this scenario, so a regression to the
        # flat envelope (or a missing name) would have surfaced as -32602 →
        # denied instead.
        result = self.run_scenario("success")
        self.assertEqual(result.status, "ok")
        params = self.logged_params()
        self.assertEqual(len(params), 1)
        self.assertEqual(params[0]["name"], "sandbox_exec")
        arguments = params[0]["arguments"]
        self.assertIsInstance(arguments, dict)
        self.assertEqual(arguments["command"], ["echo", "hi"])
        self.assertEqual(arguments["allow"], [])
        # No bypass keys anywhere, and no flat tool arguments on params
        # (the pre-envelope regression shape).
        for obj in (params[0], arguments):
            self.assertNotIn("policy", obj)
            self.assertNotIn("defaultAction", obj)
        self.assertNotIn("command", params[0])
        self.assertNotIn("allow", params[0])

    def test_timeout_ms_forwarded_from_spec(self):
        self.run_scenario(
            "success", spec=RunSpec(argv=("echo", "hi"), granted=True,
                                    timeout=2.5)
        )
        params = self.logged_params()
        self.assertEqual(params[0]["arguments"]["timeoutMs"], 2500)

    def test_oversized_spec_timeout_denied_without_spawning(self):
        # A spec timeout whose session budget (timeout + margin) would
        # exceed max_session_seconds is denied at validation (fail closed)
        # instead of being accepted and later abandoned; the server is
        # never spawned.
        result = self.run_scenario(
            "success",
            spec=RunSpec(argv=("echo", "hi"), granted=True, timeout=10000),
        )
        self.assertEqual(result.status, "denied")
        self.assertIn("session budget", result.reason)
        self.assertFalse(self.marker.exists())

    def test_spec_timeout_at_session_budget_boundary_accepted(self):
        # timeout + margin exactly equal to max_session_seconds is within
        # budget: accepted, and timeoutMs is still forwarded.
        result = self.run_scenario(
            "success",
            spec=RunSpec(argv=("echo", "hi"), granted=True, timeout=30),
            backend_kwargs={"max_session_seconds": 60.0},
        )
        self.assertEqual(result.status, "ok")
        params = self.logged_params()
        self.assertEqual(params[0]["arguments"]["timeoutMs"], 30000)

    def test_partial_line_stall_maps_to_denied_within_bound(self):
        # A partial JSON line (no newline) followed by a stall: the read
        # is deadline-bounded, so the session terminates with a timed-out
        # denial at or before the deadline — it never blocks past it.
        start = time.monotonic()
        result = self.run_scenario(
            "partial_line",
            backend_kwargs={"max_session_seconds": 0.5,
                            "exit_grace_seconds": 0.2},
        )
        elapsed = time.monotonic() - start
        self.assertEqual(result.status, "denied")
        self.assertTrue(result.details.get("timed_out"))
        self.assertNotEqual(result.status, "ok")
        self.assertLess(elapsed, 5.0)

    def test_partial_line_then_server_kill_maps_to_denied(self):
        # A partial JSON line followed by the server dying: transport
        # loss, never a false ok.
        result = self.run_scenario(
            "partial_line_kill",
            backend_kwargs={"max_session_seconds": 2.0,
                            "exit_grace_seconds": 0.2},
        )
        self.assertEqual(result.status, "denied")
        self.assertNotEqual(result.status, "ok")

    def test_oversized_response_line_maps_to_denied(self):
        # A response line over the 1 MiB cap (no newline) must be denied
        # fail-closed with the oversized-line reason: the partial buffer
        # is never accumulated without bound, and the session denies as
        # soon as the cap is crossed — it never waits out the deadline.
        start = time.monotonic()
        result = self.run_scenario(
            "oversized_line",
            backend_kwargs={"max_session_seconds": 5.0,
                            "exit_grace_seconds": 0.2},
        )
        elapsed = time.monotonic() - start
        self.assertEqual(result.status, "denied")
        self.assertIn("exceeds", result.reason)
        self.assertNotEqual(result.status, "ok")
        self.assertLess(elapsed, 5.0)

    def test_ungranted_spec_denied_without_spawning_server(self):
        result = self.run_scenario(
            "success", spec=RunSpec(argv=("echo", "hi"), granted=False)
        )
        self.assertEqual(result.status, "denied")
        self.assertFalse(self.marker.exists())

    def test_network_spec_denied_without_spawning_server(self):
        result = self.run_scenario(
            "success",
            spec=RunSpec(argv=("wget", "https://example.com"), granted=True,
                         network=True),
        )
        self.assertEqual(result.status, "denied")
        self.assertFalse(self.marker.exists())

    def test_boundary_unexpressible_spec_fields_denied_without_spawning(self):
        # env/cwd/limits have no sandbox_exec parameter: they are denied
        # instead of being silently dropped (fail-closed).
        cases = {
            "env": RunSpec(argv=("echo", "hi"), granted=True,
                           env={"A": "B"}),
            "cwd": RunSpec(argv=("echo", "hi"), granted=True,
                           cwd=str(self.tmp)),
            "limits": RunSpec(argv=("echo", "hi"), granted=True,
                              limits={"RLIMIT_CPU": 1}),
        }
        for label, spec in cases.items():
            with self.subTest(field=label):
                result = self.run_scenario("success", spec=spec)
                self.assertEqual(result.status, "denied")
        self.assertFalse(self.marker.exists())

    def test_empty_argv_denied(self):
        result = self.run_scenario(
            "success", spec=RunSpec(argv=(), granted=True)
        )
        self.assertEqual(result.status, "denied")
        self.assertFalse(self.marker.exists())


class TestMcpBackendRegistry(unittest.TestCase):
    def test_registered_in_default_registry(self):
        self.assertIn("jai-sandbox-mcp", backend_names())
        backend = resolve_backend("jai-sandbox-mcp")
        self.assertIsInstance(backend, SandboxMcpBackend)
        self.assertEqual(backend.name, "jai-sandbox-mcp")

    def test_register_refuses_to_replace_the_registered_backend(self):
        # The registry's refusal-to-replace rule applies to this backend
        # like every other: a second registration under the same name is
        # rejected, never a silent replacement.
        with self.assertRaises(IsolationError):
            register_backend(SandboxMcpBackend())

    def test_describe_reports_availability_without_side_effects(self):
        backend = SandboxMcpBackend()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("JAI_SANDBOX_MCP_BIN", None)
            with mock.patch(
                "harness.isolation.mcp_backend.shutil.which",
                return_value=None,
            ):
                description = backend.describe()
        self.assertFalse(description["available"])
        self.assertIn("JAI_SANDBOX_MCP_BIN", description["reason"])
        self.assertFalse(description["default"])
        self.assertFalse(description["stub"])

        with mock.patch.dict(
            os.environ, {"JAI_SANDBOX_MCP_BIN": sys.executable}
        ):
            with mock.patch(
                "harness.isolation.mcp_backend.shutil.which",
                return_value="/usr/bin/msb",
            ):
                description = backend.describe()
        self.assertTrue(description["available"])
        self.assertIsNone(description["reason"])

    def test_describe_msb_missing_reports_exact_unavailable_reason(self):
        # The msb-missing branch of describe(): the binary exists and is
        # executable, but msb is not on PATH.
        backend = SandboxMcpBackend()
        with mock.patch.dict(
            os.environ, {"JAI_SANDBOX_MCP_BIN": sys.executable}
        ):
            with mock.patch(
                "harness.isolation.mcp_backend.shutil.which",
                return_value=None,
            ):
                description = backend.describe()
        self.assertFalse(description["available"])
        self.assertEqual(
            description["reason"],
            "the microsandbox runtime 'msb' is not on PATH "
            "(the boundary's runtime dependency)",
        )


class TestRealBoundaryIntegration(unittest.TestCase):
    """The S3 proof: ONE isolated exec through the real boundary.

    Skips cleanly (mirroring jai_sandbox's JAI_SANDBOX_INTEGRATION gate)
    when the env var is unset, when JAI_SANDBOX_MCP_BIN or msb is absent.
    """

    def setUp(self):
        reason = _integration_skip_reason()
        if reason:
            self.skipTest(reason)

    def test_single_isolated_exec_over_mcp(self):
        backend = SandboxMcpBackend()
        result = backend.run(
            RunSpec(
                argv=("echo", "hello-from-sandbox"),
                granted=True,
                timeout=60,
            )
        )
        self.assertEqual(result.status, "ok", result.reason)
        self.assertIn("hello-from-sandbox", result.stdout)
        self.assertEqual(result.exit_code, 0)


if __name__ == "__main__":
    unittest.main()