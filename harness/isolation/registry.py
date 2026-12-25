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
  exec through the shared ``JAI_SANDBOX_MCP_BIN`` convention; it is the
  only built-in backend whose ``describe()`` reports OS-enforced zero
  egress (an empty allow-list, no egress).
- ``firecracker`` / ``gvisor`` — operator-granted VM isolation backends
  (W5 T5.1): the operator supplies the runtime binary and runtime asset
  through env vars (nothing is vendored or auto-installed); they are
  deny-by-default and fail-closed, and by default their network claim is
  declarative — the enforcing marker appears only when the operator-supplied
  config explicitly declares network isolation in the strictly validated
  schema (see ``harness/isolation/vm_backend.py``).
- ``runc`` — deny-by-default stub that reports host availability and never
  executes (S2/S3).

Two honesty classes of backends:

- *declarative* — ``local-unprivileged``, the stubs, and the VM backends
  (``firecracker``/``gvisor``) without an operator zero-egress
  declaration: they deny network requests in policy, but the stdlib
  cannot enforce network isolation and the adapter does not assert the
  operator's runtime network policy; their ``describe()`` network claim
  is a policy statement, not an OS-enforced boundary;
- *enforcing* — ``jai-sandbox-mcp``: the boundary derives the egress
  policy server-side from the allow list only, and the backend sends an
  empty allow-list (no egress), so zero egress is OS-enforced. A VM
  backend can also become an enforcing candidate, but only when the
  operator supplies a config that explicitly declares network isolation
  in the strictly validated schema (and the runtime is available).

``resolve_enforcing_backend`` is the fail-closed routing helper for
callers that require OS-enforced zero egress: it returns a backend only
when its ``describe()`` reports the honest enforcement marker and host
availability, and raises ``IsolationError`` otherwise — it never falls
back to the declarative-only default backend.
"""

from __future__ import annotations

from harness.isolation.backend import (
    IsolationBackend,
    IsolationError,
    LocalUnprivilegedBackend,
    StubBackend,
)
from harness.isolation.mcp_backend import SandboxMcpBackend
from harness.isolation.vm_backend import OperatorVmBackend

DEFAULT_BACKEND_NAME = "local-unprivileged"

# The backend callers should route zero-egress work to by default: the
# only built-in backend whose boundary enforces an empty allow-list
# (no egress) at the OS level.
ENFORCING_BACKEND_NAME = "jai-sandbox-mcp"

# The honest enforcement marker: a backend's
# ``describe()["enforces"]["network"]`` must carry this marker for the
# routing helper to treat it as OS-enforcing. Declarative strings (the
# local backend's policy denial) never carry it, so they are never
# mistaken for enforcement.
ENFORCING_NETWORK_MARKER = "empty allow-list (no egress)"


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
        OperatorVmBackend(
            name="firecracker",
            binary_env="JAI_FIRECRACKER_BIN",
            runtime_env="JAI_FIRECRACKER_RUNTIME",
            config_env="JAI_FIRECRACKER_CONFIG",
        ),
        OperatorVmBackend(
            name="gvisor",
            binary_env="JAI_GVISOR_BIN",
            runtime_env="JAI_GVISOR_RUNTIME",
            config_env="JAI_GVISOR_CONFIG",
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


def resolve_enforcing_backend(name=None, *, required_enforcement="network"):
    """Resolve a backend that actually enforces the requested isolation.

    Fail-closed routing helper for callers that require OS-enforced zero
    egress (roadmap W1 T1.4): it never silently falls back to the
    declarative-only ``local-unprivileged`` backend.

    With ``name=None`` the candidate is ``ENFORCING_BACKEND_NAME``
    (``jai-sandbox-mcp``); otherwise the named backend is inspected.
    The candidate is returned only when its ``describe()`` reports host
    availability AND an honest OS-enforcement marker for the requested
    dimension (``describe()["enforces"]["network"]`` carrying
    ``ENFORCING_NETWORK_MARKER``). Declarative backends (the local
    backend and all stubs) never carry the marker, so they are never
    treated as enforcing, regardless of their ``available`` flag; a
    backend flagged as a stub is never enforcing either.

    Otherwise raises ``IsolationError`` naming the backend and stating
    that zero-egress enforcement is unavailable — fail closed, never a
    weaker substitute. ``describe()`` is pure detection: nothing is
    spawned and no spec is ever executed.
    """
    if required_enforcement != "network":
        raise IsolationError(
            f"unsupported required enforcement: {required_enforcement!r} "
            "(only 'network' zero-egress enforcement is defined)"
        )
    target = ENFORCING_BACKEND_NAME if name is None else name
    backend = resolve_backend(target)
    described = backend.describe()
    if not isinstance(described, dict):
        raise IsolationError(
            f"backend {target!r} returned a malformed describe() result; "
            "zero-egress enforcement cannot be verified, so the request "
            "fails closed (no fallback)"
        )
    enforces = described.get("enforces")
    network = enforces.get("network") if isinstance(enforces, dict) else None
    enforcing = (
        described.get("stub") is not True
        and isinstance(network, str)
        and ENFORCING_NETWORK_MARKER in network
    )
    available = described.get("available") is True
    if enforcing and available:
        return backend
    reason = described.get("reason")
    detail = f" ({reason})" if reason else ""
    state = "not enforcing" if not enforcing else "not available"
    raise IsolationError(
        f"zero-egress enforcement is unavailable: backend {target!r} is "
        f"{state}{detail}; the helper never falls back to the "
        f"declarative-only {DEFAULT_BACKEND_NAME!r} backend"
    )
