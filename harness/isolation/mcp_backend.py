"""MCP isolation backend for the jai_sandbox boundary (consumer-integration
T1, S2-S4).

Runs one isolated exec through the jai_sandbox MCP boundary over the shared
``JAI_SANDBOX_MCP_BIN`` convention: the backend spawns the prebuilt MCP
server binary (it never builds or vendors the server), performs the
``initialize`` handshake (protocolVersion ``2025-06-18``) over
newline-delimited JSON-RPC 2.0 on stdio, emits the
``notifications/initialized`` notification to complete the handshake, and
calls ``tools/call`` with the
MCP-spec-compliant envelope params ``{name: "sandbox_exec",
arguments: {command, allow, timeoutMs?}}``: the tool name is flat on
params, the tool arguments are nested under ``arguments`` (the jai_sandbox
server requires this envelope; a flat-arguments request is rejected with
-32602).

Fail-closed mapping (the convention's client rule — only a complete,
well-formed response line may be trusted):

- a success result ``{exitCode, signal, stdout, stderr}`` is the only
  ``ok`` (a non-zero guest exit code is data, not a backend failure);
- a deny result ``{isError: true, denied}`` is ``denied``;
- a JSON-RPC error response is ``denied`` (the boundary rejected the
  request);
- a timeout, transport loss, unexpected EOF, malformed stdout, a protocol
  mismatch, a wrong response id or an unexpected result shape is
  ``denied`` — never ``ok``;
- a missing/unusable server binary or a missing ``msb`` on PATH is
  ``unavailable``.

The egress policy is derived server-side from the ``allow`` list only; this
backend always sends an empty allow-list (no egress) and never sends a
client-supplied policy (the server rejects it with -32602 anyway). RunSpec
fields the boundary cannot honour (network, resource limits, cwd, env) are
denied instead of silently dropped, so a granted spec is never weakened.

The package is stdlib-only and imports no network module.
"""

from __future__ import annotations

import json
import math
import os
import selectors
import shutil
import subprocess
import threading
import time

from harness.isolation.backend import (
    DEFAULT_TIMEOUT_SECONDS,
    STATUS_DENIED,
    STATUS_OK,
    STATUS_UNAVAILABLE,
    IsolationBackend,
    RunResult,
    RunSpec,
)

# The MCP protocol version the convention pins (jai_sandbox README,
# "MCP boundary — client convention (consumers)").
PROTOCOL_VERSION = "2025-06-18"

# The boundary tool this backend calls. The MCP-spec-compliant tools/call
# envelope is ``{name: TOOL_NAME, arguments: {command, allow, timeoutMs?}}``
# — the tool name is flat on params, the tool arguments are nested under
# ``arguments``.
TOOL_NAME = "sandbox_exec"

# The shared convention: env var holding the absolute path to the built
# MCP server binary; the runtime dependency is the microsandbox ``msb`` CLI.
DEFAULT_BINARY_ENV = "JAI_SANDBOX_MCP_BIN"
DEFAULT_MSB_COMMAND = "msb"

CLIENT_INFO = {"name": "istari-isolation-mcp-backend", "version": "0.0.0"}

# Grace period for the server to exit on its own after its last response
# (or after the session ends) before the backend kills it.
DEFAULT_EXIT_GRACE_SECONDS = 5.0

# Bound on one buffered response line: a partial line that never completes
# must not grow the buffer without bound (fail-closed: oversized lines are
# denied, never accumulated forever).
MAX_RESPONSE_LINE_BYTES = 1024 * 1024

# Chunk size for the deadline-bounded stdout reads.
READ_CHUNK_BYTES = 65536


class _SessionFailure(Exception):
    """An internal session failure (timeout / transport loss / EOF /
    malformed line): always maps to ``denied``, never to ``ok``."""

    def __init__(self, reason: str, timed_out: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.timed_out = timed_out


class SandboxMcpBackend(IsolationBackend):
    """Isolation backend that delegates one exec to the jai_sandbox
    MCP boundary.

    Deny-by-default like every backend in this package: an ungranted spec
    is denied and the server is never spawned; a spec carrying fields the
    boundary cannot honour (network, resource limits, cwd, env) is denied
    instead of silently dropped; and the only ``ok`` comes from a complete,
    well-formed success result from the boundary. Host support is pure
    detection (``describe``): the ``JAI_SANDBOX_MCP_BIN`` binary must exist
    and be executable, and ``msb`` must be on PATH — otherwise the backend
    reports unavailable and never runs.
    """

    name = "jai-sandbox-mcp"

    def __init__(
        self,
        binary_env: str = DEFAULT_BINARY_ENV,
        msb_command: str = DEFAULT_MSB_COMMAND,
        session_margin_seconds: float = 30.0,
        max_session_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        exit_grace_seconds: float = DEFAULT_EXIT_GRACE_SECONDS,
    ):
        self.binary_env = binary_env
        self.msb_command = msb_command
        self.session_margin_seconds = float(session_margin_seconds)
        self.max_session_seconds = float(max_session_seconds)
        self.exit_grace_seconds = float(exit_grace_seconds)

    # ------------------------------------------------------------------
    # Host detection (pure; no side effects)
    # ------------------------------------------------------------------

    def _resolve_binary(self) -> tuple[str | None, str | None]:
        """The configured server binary path, or (None, reason)."""
        path = os.environ.get(self.binary_env, "")
        if not path:
            return None, (
                f"{self.binary_env} is not set (the shared convention: "
                "absolute path to the built MCP server binary)"
            )
        if not os.path.isabs(path):
            return None, f"{self.binary_env} must be an absolute path: {path!r}"
        if not os.path.isfile(path):
            return None, f"the MCP server binary does not exist: {path}"
        if not os.access(path, os.X_OK):
            return None, f"the MCP server binary is not executable: {path}"
        return path, None

    def describe(self) -> dict:
        binary, binary_reason = self._resolve_binary()
        msb = shutil.which(self.msb_command)
        available = binary is not None and msb is not None
        if available:
            reason = None
        elif binary is None:
            reason = binary_reason
        else:
            reason = (
                f"the microsandbox runtime {self.msb_command!r} is not on "
                "PATH (the boundary's runtime dependency)"
            )
        return {
            "name": self.name,
            "available": available,
            "default": False,
            "stub": False,
            "integrates": True,
            "binary_env": self.binary_env,
            "binary": binary,
            "msb": msb,
            "protocol_version": PROTOCOL_VERSION,
            "reason": reason,
            "enforces": {
                "deny_by_default": True,
                "requires_explicit_grant": True,
                "network": (
                    "denied: the boundary derives the egress policy "
                    "server-side from the allow list only, and this "
                    "backend sends an empty allow-list (no egress)"
                ),
                "client_policy": (
                    "never sent: a client-supplied policy is a bypass and "
                    "the server rejects it with -32602"
                ),
                "fail_closed": (
                    "deny result / JSON-RPC error / timeout / transport "
                    "loss / unexpected EOF / unexpected shape -> denied; "
                    "missing binary or msb -> unavailable; only a complete, "
                    "well-formed success result is ok"
                ),
            },
        }

    # ------------------------------------------------------------------
    # Run
    # ------------------------------------------------------------------

    def run(self, spec: RunSpec) -> RunResult:
        if not isinstance(spec, RunSpec):
            return self._denied(f"not a RunSpec: {spec!r}")
        if not spec.granted:
            return self._denied(
                "deny-by-default: spec is not explicitly granted; no "
                "backend may execute external code outside an explicit "
                "granted spec"
            )
        if not spec.argv:
            return self._denied("empty argv")
        for entry in spec.argv:
            if not isinstance(entry, str) or not entry:
                return self._denied(
                    f"argv entries must be non-empty strings: {entry!r}"
                )
        if spec.timeout is not None and (
            isinstance(spec.timeout, bool)
            or not isinstance(spec.timeout, (int, float))
            or not math.isfinite(spec.timeout)
            or spec.timeout <= 0
        ):
            return self._denied(
                "timeout must be a positive finite number or None: "
                f"{spec.timeout!r}"
            )
        if spec.timeout is not None and (
            spec.timeout + self.session_margin_seconds
            > self.max_session_seconds
        ):
            # Reconcile the spec timeout with the session budget: accepting
            # it would mean abandoning the session before the guest timeout
            # elapses, so deny at validation (fail closed) instead.
            return self._denied(
                "spec timeout exceeds the session budget: timeout "
                f"{spec.timeout}s + session margin "
                f"{self.session_margin_seconds}s would exceed "
                f"max_session_seconds {self.max_session_seconds}s; the "
                "session would be abandoned before the guest timeout "
                "(fail closed)"
            )
        if spec.network:
            return self._denied(
                "network access cannot be expressed through the boundary: "
                "sandbox_exec derives the egress policy server-side from "
                "the allow list only, and this backend sends no egress "
                "(empty allow-list)"
            )
        if spec.limits:
            return self._denied(
                "resource limits cannot be expressed through sandbox_exec: "
                f"{dict(spec.limits)!r}; the boundary enforces its own "
                "isolation and accepts no limit parameters"
            )
        if spec.cwd is not None:
            return self._denied(
                "cwd cannot be expressed through sandbox_exec: "
                f"{spec.cwd!r}; the boundary runs the guest in its own "
                "working directory"
            )
        if spec.env:
            return self._denied(
                "env cannot be expressed through sandbox_exec: the "
                "boundary runs the guest with its own environment; a "
                "caller-supplied env would be silently dropped"
            )

        binary, binary_reason = self._resolve_binary()
        if binary is None:
            return self._unavailable(binary_reason)
        msb = shutil.which(self.msb_command)
        if msb is None:
            return self._unavailable(
                f"the microsandbox runtime {self.msb_command!r} is not on "
                "PATH (the boundary's runtime dependency)"
            )

        # sandbox_exec params: command + allow only (plus the optional
        # guest timeout). The allow list is always empty (no egress) and a
        # client-supplied policy is NEVER sent — the boundary derives the
        # egress policy server-side from `allow` alone.
        params = {"command": list(spec.argv), "allow": []}
        if spec.timeout is not None:
            params["timeoutMs"] = int(math.ceil(spec.timeout * 1000))
        return self._session(binary, params, spec)

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _session_timeout(self, spec: RunSpec) -> float:
        if spec.timeout is not None:
            return min(
                self.max_session_seconds,
                spec.timeout + self.session_margin_seconds,
            )
        return self.max_session_seconds

    def _session(self, binary: str, params: dict, spec: RunSpec) -> RunResult:
        budget = self._session_timeout(spec)
        deadline = time.monotonic() + budget
        try:
            proc = subprocess.Popen(
                [binary],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            return self._denied(
                f"failed to spawn the MCP server binary: "
                f"{type(exc).__name__}: {exc}"
            )
        server_stderr: list[str] = []
        stderr_thread = threading.Thread(
            target=self._drain_stderr,
            args=(proc.stderr, server_stderr),
            daemon=True,
        )
        stderr_thread.start()
        try:
            # 1. initialize handshake (protocolVersion 2025-06-18).
            self._send(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {},
                        "clientInfo": dict(CLIENT_INFO),
                    },
                },
            )
            response = self._receive(proc, deadline, budget)
            if not isinstance(response, dict) or response.get("id") != 1:
                return self._denied(
                    "unexpected initialize response: "
                    f"{response!r}",
                    server_stderr=server_stderr,
                )
            if "error" in response:
                return self._denied(
                    f"the boundary rejected the initialize handshake: "
                    f"{response['error']!r}",
                    server_stderr=server_stderr,
                )
            result = response.get("result")
            if (
                not isinstance(result, dict)
                or result.get("protocolVersion") != PROTOCOL_VERSION
            ):
                return self._denied(
                    "initialize failed: protocolVersion mismatch or "
                    f"missing result: {result!r}",
                    server_stderr=server_stderr,
                )

            # 2. Complete the MCP handshake: the notifications/initialized
            # notification (no id) is emitted after the successful
            # initialize response and before tools/call.
            self._send(
                proc,
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
            )

            # 3. tools/call: MCP-spec-compliant envelope — the tool name
            # is flat on params, the tool arguments are nested under
            # `arguments` (the server contract; see the module docstring).
            self._send(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": TOOL_NAME, "arguments": params},
                },
            )
            response = self._receive(proc, deadline, budget)
            return self._map_exec_response(response, params, server_stderr)
        except _SessionFailure as failure:
            details = {"server_stderr": "".join(server_stderr)}
            if failure.timed_out:
                details["timed_out"] = True
            return self._denied(failure.reason, **details)
        finally:
            self._shutdown(proc, stderr_thread)

    def _send(self, proc: subprocess.Popen, message: dict) -> None:
        try:
            proc.stdin.write(json.dumps(message) + "\n")
            proc.stdin.flush()
        except (OSError, ValueError) as exc:
            raise _SessionFailure(
                f"transport loss while writing to the MCP server: "
                f"{type(exc).__name__}: {exc}"
            ) from exc

    def _receive(
        self, proc: subprocess.Popen, deadline: float, budget: float
    ):
        """Read one response line within the deadline.

        The read is deadline-bounded: the stdout fd is polled with
        ``selectors`` and read in chunks with ``os.read`` (never an
        unbounded ``readline``), so a partial line followed by a stall or
        a server kill terminates with ``_SessionFailure`` at or before the
        deadline, and the buffered partial line is capped at
        ``MAX_RESPONSE_LINE_BYTES``. Raises ``_SessionFailure`` for a
        timeout, an unexpected EOF (transport loss), an oversized line or
        a non-JSON-RPC line; only a complete, well-formed JSON line is
        returned.
        """
        fd = proc.stdout.fileno()
        selector = selectors.DefaultSelector()
        selector.register(fd, selectors.EVENT_READ)
        buffer = b""
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise _SessionFailure(
                        f"MCP session timed out after {budget:.1f}s "
                        "waiting for a response",
                        timed_out=True,
                    )
                chunk = os.read(fd, READ_CHUNK_BYTES)
                if not chunk:
                    raise _SessionFailure(
                        "the MCP server ended the session without a "
                        "complete response (transport loss / unexpected "
                        "EOF)"
                    )
                buffer += chunk
                if len(buffer) > MAX_RESPONSE_LINE_BYTES:
                    raise _SessionFailure(
                        f"the MCP server response line exceeds "
                        f"{MAX_RESPONSE_LINE_BYTES} bytes (fail-closed: "
                        "never accumulated without bound)"
                    )
                newline = buffer.find(b"\n")
                if newline != -1:
                    line = buffer[:newline]
                    try:
                        return json.loads(line)
                    except ValueError:
                        raise _SessionFailure(
                            f"stdout carried a non-JSON-RPC line: "
                            f"{line[:200]!r}"
                        ) from None
        finally:
            selector.close()

    def _map_exec_response(self, response, params: dict, server_stderr) -> RunResult:
        details = {"params": dict(params), "server_stderr": "".join(server_stderr)}
        if not isinstance(response, dict):
            return self._denied(
                "unexpected tools/call response: not a JSON object", **details
            )
        if response.get("id") != 2:
            return self._denied(
                f"unexpected tools/call response id: {response.get('id')!r}",
                **details,
            )
        if "error" in response:
            error = response.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            message = error.get("message") if isinstance(error, dict) else None
            return self._denied(
                f"the boundary rejected the request (JSON-RPC error "
                f"{code}: {message})",
                **details,
            )
        result = response.get("result")
        if not isinstance(result, dict):
            return self._denied(
                "unexpected tools/call response: no result object", **details
            )
        if result.get("isError") is True:
            return self._denied(
                f"the boundary denied the run: {result.get('denied')}",
                **details,
            )
        exit_code = result.get("exitCode")
        signal = result.get("signal")
        if exit_code is None and signal is None:
            # Neither exitCode nor signal: the outcome is unknown, so it
            # is never ok (fail-closed).
            return self._denied(
                "unexpected tools/call result: neither exitCode nor "
                "signal (fail-closed: never ok)",
                **details,
            )
        if exit_code is None:
            # Signal-only outcome (exitCode null with a non-null signal,
            # e.g. the guest killed by SIGKILL/OOM): the run did not
            # complete normally, so it is never ok (fail-closed).
            return self._denied(
                f"the guest process ended by signal {signal!r} "
                "(signal-only outcome: never ok)",
                **details,
            )
        if exit_code is not None and (
            isinstance(exit_code, bool) or not isinstance(exit_code, int)
        ):
            return self._denied(
                f"unexpected tools/call result: exitCode is not an "
                f"integer: {exit_code!r}",
                **details,
            )
        stdout = result.get("stdout")
        stderr = result.get("stderr")
        if stdout is None:
            stdout = ""
        if stderr is None:
            stderr = ""
        if not isinstance(stdout, str) or not isinstance(stderr, str):
            return self._denied(
                "unexpected tools/call result: stdout/stderr must be "
                "strings",
                **details,
            )
        return RunResult(
            status=STATUS_OK,
            backend=self.name,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            details={**details, "signal": signal},
        )

    @staticmethod
    def _drain_stderr(stream, sink: list) -> None:
        try:
            for line in stream:
                sink.append(line)
        except (OSError, ValueError):
            pass

    def _shutdown(self, proc: subprocess.Popen, stderr_thread) -> None:
        try:
            proc.stdin.close()
        except (OSError, ValueError):
            pass
        try:
            proc.wait(timeout=self.exit_grace_seconds)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=self.exit_grace_seconds)
            except subprocess.TimeoutExpired:
                pass
        stderr_thread.join(timeout=self.exit_grace_seconds)
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    def _denied(self, reason: str, **details) -> RunResult:
        return RunResult(
            status=STATUS_DENIED, backend=self.name, reason=reason, details=details
        )

    def _unavailable(self, reason: str, **details) -> RunResult:
        return RunResult(
            status=STATUS_UNAVAILABLE,
            backend=self.name,
            reason=reason,
            details=details,
        )