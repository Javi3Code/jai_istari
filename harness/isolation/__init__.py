"""Isolation backend abstraction for Level-2 execution (B5 spike).

Public interface:

- ``IsolationBackend`` — the interface (``run(spec) -> RunResult``,
  ``describe()``).
- ``LocalUnprivilegedBackend`` — the deny-by-default local backend.
- ``SandboxMcpBackend`` — the jai_sandbox MCP boundary backend: one
  isolated exec through the shared ``JAI_SANDBOX_MCP_BIN`` convention,
  fail-closed (consumer-integration T1, S2-S4).
- ``StubBackend`` — the deny-by-default stub for host-dependent runtimes
  (firecracker/gvisor/runc): reports availability, never executes.
- ``RunSpec`` / ``RunResult`` — the request/outcome contracts.
- ``registry`` — name resolution (``resolve_backend``, ``default_backend``,
  ``backend_names``, ``register_backend``, ``unregister_backend``) and the
  isolated ``BackendRegistry`` class.

The package is stdlib-only, imports no network module, and never imports
``istari``.
"""

from harness.isolation.backend import (
    ALLOWED_LIMITS,
    STATUS_DENIED,
    STATUS_ERROR,
    STATUS_OK,
    STATUS_UNAVAILABLE,
    IsolationBackend,
    IsolationError,
    LocalUnprivilegedBackend,
    RunResult,
    RunSpec,
    StubBackend,
)
from harness.isolation.mcp_backend import (
    PROTOCOL_VERSION,
    SandboxMcpBackend,
)
from harness.isolation.registry import (
    DEFAULT_BACKEND_NAME,
    BackendRegistry,
    backend_names,
    default_backend,
    register_backend,
    resolve_backend,
    unregister_backend,
)

__all__ = [
    "ALLOWED_LIMITS",
    "DEFAULT_BACKEND_NAME",
    "PROTOCOL_VERSION",
    "BackendRegistry",
    "STATUS_DENIED",
    "STATUS_ERROR",
    "STATUS_OK",
    "STATUS_UNAVAILABLE",
    "IsolationBackend",
    "IsolationError",
    "LocalUnprivilegedBackend",
    "RunResult",
    "RunSpec",
    "SandboxMcpBackend",
    "StubBackend",
    "backend_names",
    "default_backend",
    "register_backend",
    "resolve_backend",
    "unregister_backend",
]