"""Operator-granted VM isolation backends (W5 T5.1: Firecracker / gVisor).

``OperatorVmBackend`` replaces the firecracker/gvisor deny-by-default
stubs with a real integration that is still fail-closed and never
vendors or auto-installs anything:

- the operator supplies the isolation runtime binary through an env var
  naming an absolute executable path (``JAI_FIRECRACKER_BIN`` /
  ``JAI_GVISOR_BIN``) and the required runtime asset through another
  env var (``JAI_FIRECRACKER_RUNTIME`` / ``JAI_GVISOR_RUNTIME``). The
  backend never builds, vendors, downloads or installs a runtime;
- ``describe()`` is pure detection (no process spawn): it resolves the
  absolute executable path, the executable bit and the runtime asset,
  and reports availability honestly — on a host without operator
  binaries it reports ``available: False`` and never claims otherwise;
- ``run()`` is deny-by-default and fail-closed, matching
  ``SandboxMcpBackend``: an ungranted spec is denied and the runtime is
  never spawned; empty argv, invalid timeout, ``network=True``, resource
  limits, ``cwd`` and ``env`` are denied rather than silently dropped;
  a missing binary/runtime asset is ``unavailable`` and never executes;
- the granted command runs as separate argv (``shell=False``, no shell
  string is ever built) in its own process group
  (``start_new_session=True``), with stdout/stderr bounded at
  ``MAX_OUTPUT_BYTES`` and a deadline that SIGKILLs the whole process
  group (``os.killpg``) and reaps the child, so descendants never
  survive a timeout;
- only a complete, well-formed success (exit code 0, bounded output)
  yields ``ok``; a timeout, an ``OSError``, a non-zero exit or oversized
  output yields ``denied``/``error`` — never ``ok`` on failure. A
  ``BaseException`` (e.g. ``KeyboardInterrupt``) propagates (after the
  process group is cleaned up).

Honesty rule (network): ``describe()["enforces"]["network"]`` never
carries the enforcing marker ``"empty allow-list (no egress)"`` unless
the operator-supplied config (``config_env``) explicitly declares
network isolation in the strictly validated schema below; otherwise the
claim states clearly that network enforcement depends on the operator's
runtime config and is not asserted by this adapter.

Strictly validated network-isolation config schema (JSON object):

    {"network_isolation": {"egress": "deny", "allow_list": []}}

Any deviation (unknown keys, ``egress != "deny"``, a non-empty
allow-list, non-JSON content) fails closed: no enforcement claim is
made. The declaration is the operator's assertion about their own
runtime configuration; this adapter validates the declaration, it does
not enforce the network itself.

The package is stdlib-only and imports no network module.
"""

from __future__ import annotations

import json
import math
import os
import selectors
import subprocess
import time

from harness.isolation.backend import (
    DEFAULT_TIMEOUT_SECONDS,
    STATUS_DENIED,
    STATUS_ERROR,
    STATUS_OK,
    STATUS_UNAVAILABLE,
    IsolationBackend,
    IsolationError,
    LocalUnprivilegedBackend,
    RunResult,
    RunSpec,
)

# The only VM backend names this adapter implements.
VM_BACKEND_NAMES = frozenset({"firecracker", "gvisor"})

# Default operator-convention env var names (the registry passes these
# explicitly; they are documented here as the shared convention).
DEFAULT_BINARY_ENVS = {
    "firecracker": "JAI_FIRECRACKER_BIN",
    "gvisor": "JAI_GVISOR_BIN",
}
DEFAULT_RUNTIME_ENVS = {
    "firecracker": "JAI_FIRECRACKER_RUNTIME",
    "gvisor": "JAI_GVISOR_RUNTIME",
}
DEFAULT_CONFIG_ENVS = {
    "firecracker": "JAI_FIRECRACKER_CONFIG",
    "gvisor": "JAI_GVISOR_CONFIG",
}

# Bound on each of stdout and stderr: a runaway runtime must never grow
# the buffer without bound (fail-closed: oversized output is denied and
# the process group is killed, never accumulated forever).
MAX_OUTPUT_BYTES = 1024 * 1024

# Chunk size for the deadline-bounded reads.
READ_CHUNK_BYTES = 65536

# The strictly validated network-isolation config schema (see the module
# docstring): a JSON object whose ONLY key is ``network_isolation``,
# whose value declares exactly ``{"egress": "deny", "allow_list": []}``.
_CONFIG_NETWORK_KEY = "network_isolation"
_CONFIG_EGRESS_KEY = "egress"
_CONFIG_ALLOW_LIST_KEY = "allow_list"
_CONFIG_DECLARED_EGRESS = "deny"


class _VmRunTimeout(Exception):
    """The run deadline elapsed before the runtime finished."""


class _VmOutputOverflow(Exception):
    """The runtime produced more output than the bound allows."""


class OperatorVmBackend(IsolationBackend):
    """An operator-granted VM isolation backend (Firecracker or gVisor).

    The operator supplies the runtime binary and runtime asset through
    env vars (absolute paths); nothing is vendored or auto-installed.
    The backend is deny-by-default and fail-closed: see the module
    docstring for the full contract. ``runner`` is an injectable
    subprocess seam for tests (default: ``subprocess.Popen``, resolved
    lazily at spawn time so ``shell=False`` always holds).
    """

    def __init__(
        self,
        name: str,
        binary_env: str,
        runtime_env: str | None = None,
        config_env: str | None = None,
        *,
        runner=None,
    ):
        if name not in VM_BACKEND_NAMES:
            raise IsolationError(
                f"unsupported VM backend name: {name!r} (expected one of "
                f"{sorted(VM_BACKEND_NAMES)})"
            )
        if not isinstance(binary_env, str) or not binary_env:
            raise IsolationError(
                f"binary_env must be a non-empty string: {binary_env!r}"
            )
        for label, value in (("runtime_env", runtime_env), ("config_env", config_env)):
            if value is not None and (not isinstance(value, str) or not value):
                raise IsolationError(f"{label} must be a non-empty string or None: {value!r}")
        self.name = name
        self.binary_env = binary_env
        self.runtime_env = runtime_env
        self.config_env = config_env
        # Resolved lazily at spawn time (never captured at construction)
        # so the default seam stays ``subprocess.Popen`` and tests can
        # patch it; an injected runner is used verbatim.
        self._runner = runner

    # ------------------------------------------------------------------
    # Host detection (pure; no side effects, no process spawn)
    # ------------------------------------------------------------------

    def _resolve_binary(self) -> tuple[str | None, str | None]:
        """The operator-supplied runtime binary path, or (None, reason)."""
        path = os.environ.get(self.binary_env, "")
        if not path:
            return None, (
                f"{self.binary_env} is not set (operator-granted convention: "
                "absolute path to the isolation runtime binary; nothing is "
                "vendored or auto-installed)"
            )
        if not os.path.isabs(path):
            return None, f"{self.binary_env} must be an absolute path: {path!r}"
        if not os.path.isfile(path):
            return None, f"the isolation runtime binary does not exist: {path}"
        if not os.access(path, os.X_OK):
            return None, f"the isolation runtime binary is not executable: {path}"
        return path, None

    def _resolve_runtime(self) -> tuple[str | None, str | None]:
        """The operator-supplied runtime asset path, or (None, reason)."""
        if self.runtime_env is None:
            return None, None
        path = os.environ.get(self.runtime_env, "")
        if not path:
            return None, (
                f"{self.runtime_env} is not set (operator-supplied runtime "
                f"asset required by the {self.name} runtime)"
            )
        if not os.path.isabs(path):
            return None, f"{self.runtime_env} must be an absolute path: {path!r}"
        if not os.path.exists(path):
            return None, f"the operator-supplied runtime asset does not exist: {path}"
        return path, None

    def _resolve_config(self) -> tuple[str | None, bool, str | None]:
        """The operator config state: (path, zero-egress declared, reason).

        Pure file read: the config is only ever a declaration about the
        operator's own runtime configuration. Anything that is not the
        strictly validated zero-egress schema fails closed: no
        enforcement claim is made.
        """
        if self.config_env is None:
            return None, False, None
        path = os.environ.get(self.config_env, "")
        if not path:
            return None, False, (
                f"{self.config_env} is not set (no operator network-"
                "isolation declaration)"
            )
        if not os.path.isabs(path):
            return None, False, f"{self.config_env} must be an absolute path: {path!r}"
        if not os.path.isfile(path):
            return None, False, f"the operator config file does not exist: {path}"
        try:
            with open(path, "r", encoding="utf-8") as handle:
                config = json.load(handle)
        except (OSError, ValueError) as exc:
            return path, False, f"the operator config is not valid JSON: {exc}"
        declared = self._config_declares_zero_egress(config)
        reason = None if declared else (
            "the operator config does not declare network isolation in the "
            "strictly validated schema "
            '{"network_isolation": {"egress": "deny", "allow_list": []}}'
        )
        return path, declared, reason

    @staticmethod
    def _config_declares_zero_egress(config) -> bool:
        """Strict schema validation: only the exact zero-egress shape passes.

        The config must be a JSON object whose only key is
        ``network_isolation``, whose value is an object with exactly the
        keys ``egress`` (the string ``"deny"``) and ``allow_list`` (an
        empty list). Every deviation fails closed.
        """
        if not isinstance(config, dict):
            return False
        if set(config) != {_CONFIG_NETWORK_KEY}:
            return False
        network = config[_CONFIG_NETWORK_KEY]
        if not isinstance(network, dict):
            return False
        if set(network) != {_CONFIG_EGRESS_KEY, _CONFIG_ALLOW_LIST_KEY}:
            return False
        if network[_CONFIG_EGRESS_KEY] != _CONFIG_DECLARED_EGRESS:
            return False
        allow_list = network[_CONFIG_ALLOW_LIST_KEY]
        if not isinstance(allow_list, list) or len(allow_list) != 0:
            return False
        return True

    def describe(self) -> dict:
        """Pure detection: what this backend is and whether the host
        supports it. No process is ever spawned.

        The network claim follows the honesty rule: the enforcing marker
        appears only when the operator-supplied config explicitly
        declares network isolation in the strictly validated schema;
        otherwise the claim states that network enforcement depends on
        the operator's runtime config and is not asserted by this
        adapter.
        """
        binary, binary_reason = self._resolve_binary()
        runtime, runtime_reason = self._resolve_runtime()
        config_path, zero_egress_declared, config_reason = self._resolve_config()
        available = binary is not None and runtime_reason is None
        if available:
            reason = None
        elif binary is None:
            reason = binary_reason
        else:
            reason = runtime_reason
        if zero_egress_declared:
            # Function-level import: the marker is owned by the registry
            # (single source of truth); a module-level import would be
            # circular (the registry imports this module).
            from harness.isolation.registry import ENFORCING_NETWORK_MARKER

            network_claim = (
                "denied: the operator-supplied config explicitly declares "
                "network isolation — " + ENFORCING_NETWORK_MARKER
            )
        else:
            network_claim = (
                "not asserted by this adapter: network enforcement depends "
                "on the operator's runtime config; this adapter denies "
                "network requests in policy but never claims OS-enforced "
                "zero egress"
            )
        return {
            "name": self.name,
            "available": available,
            "default": False,
            "stub": False,
            "integrates": True,
            "binary_env": self.binary_env,
            "binary": binary,
            "runtime_env": self.runtime_env,
            "runtime": runtime,
            "config_env": self.config_env,
            "config": config_path,
            "reason": reason,
            "enforces": {
                "deny_by_default": True,
                "requires_explicit_grant": True,
                "network": network_claim,
                "config_reason": config_reason,
                "env": "scrubbed (empty) child environment",
                "fail_closed": (
                    "ungranted / empty argv / invalid timeout / network / "
                    "limits / cwd / env -> denied; missing binary or "
                    "runtime asset -> unavailable; timeout / OSError / "
                    "non-zero exit / oversized output -> denied or error; "
                    "only a complete, well-formed success (exit 0, bounded "
                    "output) is ok"
                ),
                "default_timeout_seconds": DEFAULT_TIMEOUT_SECONDS,
            },
        }

    # ------------------------------------------------------------------
    # Run
    # ------------------------------------------------------------------

    def run(self, spec: RunSpec) -> RunResult:
        """Run the granted spec through the operator runtime, or
        deny/unavailable it. Never raises for a denial; a BaseException
        (e.g. ``KeyboardInterrupt``) propagates after cleanup."""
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
        if spec.network:
            return self._denied(
                "network access cannot be expressed through this adapter: "
                "the operator runtime's network policy is the operator's "
                "responsibility and this adapter sends no network request "
                "(fail closed)"
            )
        if spec.limits:
            return self._denied(
                "resource limits cannot be expressed through this adapter: "
                f"{dict(spec.limits)!r}; the isolation runtime enforces its "
                "own limits and accepts no limit parameters (fail closed "
                "rather than silently dropping them)"
            )
        if spec.cwd is not None:
            return self._denied(
                "cwd cannot be expressed through this adapter: "
                f"{spec.cwd!r}; the isolation runtime runs the guest in its "
                "own working directory (fail closed rather than silently "
                "dropping it)"
            )
        if spec.env:
            return self._denied(
                "env cannot be expressed through this adapter: the child "
                "runs with a scrubbed (empty) environment; a caller-supplied "
                "env would be silently dropped (fail closed)"
            )

        binary, binary_reason = self._resolve_binary()
        if binary is None:
            return self._unavailable(binary_reason)
        runtime, runtime_reason = self._resolve_runtime()
        if runtime_reason is not None:
            return self._unavailable(runtime_reason)

        timeout = DEFAULT_TIMEOUT_SECONDS if spec.timeout is None else spec.timeout
        return self._execute(binary, spec, timeout)

    def _execute(self, binary: str, spec: RunSpec, timeout: float) -> RunResult:
        # Separate argv: the operator binary first, then each spec argv
        # entry as its own argument. No shell string is ever built
        # (shell=False); the child leads its own process group so the
        # deadline kill reaches every descendant.
        argv = [binary, *spec.argv]
        runner = self._runner if self._runner is not None else subprocess.Popen
        try:
            proc = runner(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={},
                shell=False,
                start_new_session=True,
            )
        except OSError as exc:
            return RunResult(
                status=STATUS_ERROR,
                backend=self.name,
                reason=f"execution failed: {type(exc).__name__}: {exc}",
            )
        deadline = time.monotonic() + timeout
        try:
            stdout, stderr = self._read_bounded(proc, deadline)
        except _VmRunTimeout:
            self._kill_process_group(proc)
            return RunResult(
                status=STATUS_ERROR,
                backend=self.name,
                reason=f"timed out after {timeout}s",
                details={"timed_out": True},
            )
        except _VmOutputOverflow:
            self._kill_process_group(proc)
            return self._denied(
                f"the isolation runtime output exceeded the "
                f"{MAX_OUTPUT_BYTES} byte bound (fail-closed: never "
                "accumulated without bound)"
            )
        except BaseException:
            # Propagate (e.g. KeyboardInterrupt) but never leave the
            # process group running.
            self._kill_process_group(proc)
            raise
        remaining = deadline - time.monotonic()
        try:
            exit_code = proc.wait(timeout=max(remaining, 0.0))
        except subprocess.TimeoutExpired:
            self._kill_process_group(proc)
            return RunResult(
                status=STATUS_ERROR,
                backend=self.name,
                reason=f"timed out after {timeout}s",
                details={"timed_out": True},
            )
        except BaseException:
            self._kill_process_group(proc)
            raise
        if exit_code != 0:
            # A non-zero exit is a failure: never ok (fail closed).
            return RunResult(
                status=STATUS_ERROR,
                backend=self.name,
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                reason=(
                    f"the isolation runtime exited with code {exit_code} "
                    "(never ok on failure)"
                ),
            )
        return RunResult(
            status=STATUS_OK,
            backend=self.name,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            details={"binary": binary},
        )

    def _read_bounded(self, proc, deadline: float) -> tuple[str, str]:
        """Read stdout/stderr with a deadline and a per-stream bound.

        The fds are polled with ``selectors`` and read in chunks with
        ``os.read`` (never an unbounded read): a stall or a runtime that
        never finishes terminates with ``_VmRunTimeout`` at or before the
        deadline, and a stream exceeding ``MAX_OUTPUT_BYTES`` raises
        ``_VmOutputOverflow`` instead of growing the buffer without bound.
        """
        selector = selectors.DefaultSelector()
        buffers = {"stdout": b"", "stderr": b""}
        open_fds: set[int] = set()
        try:
            for name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr)):
                fd = stream.fileno()
                selector.register(fd, selectors.EVENT_READ, data=name)
                open_fds.add(fd)
            while open_fds:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise _VmRunTimeout()
                events = selector.select(remaining)
                if not events:
                    raise _VmRunTimeout()
                for key, _mask in events:
                    name = key.data
                    chunk = os.read(key.fd, READ_CHUNK_BYTES)
                    if not chunk:
                        selector.unregister(key.fd)
                        open_fds.discard(key.fd)
                        continue
                    buffers[name] += chunk
                    if len(buffers[name]) > MAX_OUTPUT_BYTES:
                        raise _VmOutputOverflow()
        finally:
            selector.close()
        return (
            buffers["stdout"].decode("utf-8", "replace"),
            buffers["stderr"].decode("utf-8", "replace"),
        )

    @staticmethod
    def _kill_process_group(process) -> None:
        """SIGKILL the whole process group of a timed-out/oversized child.

        Reuses the local backend's proven implementation: the child was
        launched with ``start_new_session=True``, so its pid is the
        process-group id and ``os.killpg`` reaches every descendant.
        """
        LocalUnprivilegedBackend._kill_process_group(process)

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