"""Name registry for isolation backends (B5 spike, S1).

Resolves a backend by name. The registry is fail-closed:

- an unknown name raises ``IsolationError`` (it never falls back to a
  weaker or unisolated backend);
- ``register`` refuses to replace an already-registered backend
  (R4-ISOLATION-REGISTRY-GLOBAL-MUTATION): a registration can never
  silently replace the deny-by-default default backend — unregister it
  first;
- ``BackendRegistry`` instances are isolated from each other and from
  the process-wide default registry (R3-I), so tests can exercise
  registration without order coupling.

The default backend is the deny-by-default ``LocalUnprivilegedBackend``.

Built-in registrations (process-wide default registry):

- ``local-unprivileged`` — the default, deny-by-default local backend.
- ``jai-sandbox-mcp`` — the jai_sandbox MCP boundary backend: one isolated
  exec through the shared ``JAI_SANDBOX_MCP_BIN`` convention, fail-closed
  (consumer-integration T1, S2-S4).
- ``firecracker`` / ``gvisor`` / ``runc`` — deny-by-default stubs that
  report host availability and never execute (S2/S3).
"""

from __future__ import annotations

from harness.isolation.backend import (
    IsolationBackend,
    IsolationError,
    LocalUnprivilegedBackend,
    StubBackend,
)
from harness.isolation.mcp_backend import SandboxMcpBackend

DEFAULT_BACKEND_NAME = "local-unprivileged"


class BackendRegistry:
    """An isolated backend name registry (fail-closed).

    Each instance owns its own name table, so a fresh registry can be
    exercised through the public interface without mutating the
    process-wide default registry (R3-I).
    """

    def __init__(self, backends=()):
        self._backends: dict[str, IsolationBackend] = {}
        for backend in backends:
            self.register(backend)

    def register(self, backend: IsolationBackend) -> None:
        """Register a backend under its name; never replaces an existing one.

        Validation is fail-closed: anything that is not an
        ``IsolationBackend`` with a non-empty string name is rejected with
        ``IsolationError``, and a name that is already registered is
        rejected too (unregister it first), so a registration can never
        silently replace the deny-by-default backend
        (R4-ISOLATION-REGISTRY-GLOBAL-MUTATION).
        """
        if not isinstance(backend, IsolationBackend):
            raise IsolationError(f"not an IsolationBackend: {backend!r}")
        name = backend.name
        if not isinstance(name, str) or not name:
            raise IsolationError(f"backend name must be a non-empty string: {name!r}")
        if name in self._backends:
            raise IsolationError(
                f"backend already registered: {name!r} (unregister it "
                "first; registering never silently replaces a backend)"
            )
        self._backends[name] = backend

    def resolve(self, name: str) -> IsolationBackend:
        """The registered backend with this name.

        Raises ``IsolationError`` for unknown names (an unhashable name is
        unknown, not a ``TypeError``): the registry never falls back to
        another backend, so a request can never silently run somewhere
        else.
        """
        try:
            backend = self._backends.get(name)
        except TypeError:
            backend = None
        if backend is None:
            raise IsolationError(f"unknown isolation backend: {name!r}")
        return backend

    def unregister(self, name: str) -> IsolationBackend:
        """Remove a backend from the registry; raises for unknown names.

        An unhashable name is unknown, not a ``TypeError`` (same guard as
        ``resolve``).
        """
        try:
            backend = self._backends.pop(name)
        except (KeyError, TypeError):
            raise IsolationError(f"unknown isolation backend: {name!r}") from None
        return backend

    def names(self) -> list[str]:
        """Registered backend names, sorted."""
        return sorted(self._backends)

    def default(self) -> IsolationBackend:
        """The default backend: the deny-by-default local backend."""
        return self.resolve(DEFAULT_BACKEND_NAME)


def _builtin_backends() -> list[IsolationBackend]:
    return [
        LocalUnprivilegedBackend(),
        SandboxMcpBackend(),
        StubBackend(
            name="firecracker",
            binary="firecracker",
            description=(
                "Firecracker micro-VM isolation: deny-by-default stub, no "
                "real integration ships in this spike"
            ),
        ),
        StubBackend(
            name="gvisor",
            binary="runsc",
            description=(
                "gVisor (runsc) userspace-kernel isolation: deny-by-default "
                "stub, no real integration ships in this spike"
            ),
        ),
        StubBackend(
            name="runc",
            binary="runc",
            description=(
                "runc OCI container isolation: deny-by-default stub, no "
                "real integration ships in this spike"
            ),
        ),
    ]


# The process-wide default registry, populated with the built-ins at import.
_DEFAULT_REGISTRY = BackendRegistry(_builtin_backends())


def register_backend(backend: IsolationBackend) -> None:
    """Register a backend in the process-wide default registry."""
    _DEFAULT_REGISTRY.register(backend)


def resolve_backend(name: str) -> IsolationBackend:
    """Resolve a backend in the process-wide default registry."""
    return _DEFAULT_REGISTRY.resolve(name)


def unregister_backend(name: str) -> IsolationBackend:
    """Remove a backend from the process-wide default registry."""
    return _DEFAULT_REGISTRY.unregister(name)


def backend_names() -> list[str]:
    """Registered backend names in the default registry, sorted."""
    return _DEFAULT_REGISTRY.names()


def default_backend() -> IsolationBackend:
    """The default backend: the deny-by-default local unprivileged backend."""
    return _DEFAULT_REGISTRY.default()