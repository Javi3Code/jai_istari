"""Name registry for isolation backends (B5 spike, S1).

Resolves a backend by name. The registry is fail-closed: an unknown name
raises ``IsolationError`` (it never falls back to a weaker or unisolated
backend), and the default backend is the deny-by-default
``LocalUnprivilegedBackend``.

Built-in registrations:

- ``local-unprivileged`` — the default, deny-by-default local backend.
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

DEFAULT_BACKEND_NAME = "local-unprivileged"

_BACKENDS: dict[str, IsolationBackend] = {}


def register_backend(backend: IsolationBackend) -> None:
    """Register (or replace) a backend under its name.

    Validation is fail-closed: anything that is not an ``IsolationBackend``
    with a non-empty string name is rejected with ``IsolationError``.
    """
    if not isinstance(backend, IsolationBackend):
        raise IsolationError(f"not an IsolationBackend: {backend!r}")
    name = backend.name
    if not isinstance(name, str) or not name:
        raise IsolationError(f"backend name must be a non-empty string: {name!r}")
    _BACKENDS[name] = backend


def resolve_backend(name: str) -> IsolationBackend:
    """The registered backend with this name.

    Raises ``IsolationError`` for unknown names (an unhashable name is
    unknown, not a ``TypeError``): the registry never falls back to another
    backend, so a request can never silently run somewhere else.
    """
    try:
        backend = _BACKENDS.get(name)
    except TypeError:
        backend = None
    if backend is None:
        raise IsolationError(f"unknown isolation backend: {name!r}")
    return backend


def unregister_backend(name: str) -> IsolationBackend:
    """Remove a backend from the registry; raises for unknown names.

    An unhashable name is unknown, not a ``TypeError`` (same guard as
    ``resolve_backend``).
    """
    try:
        backend = _BACKENDS.pop(name)
    except (KeyError, TypeError):
        raise IsolationError(f"unknown isolation backend: {name!r}") from None
    return backend


def backend_names() -> list[str]:
    """Registered backend names, sorted."""
    return sorted(_BACKENDS)


def default_backend() -> IsolationBackend:
    """The default backend: the deny-by-default local unprivileged backend."""
    return resolve_backend(DEFAULT_BACKEND_NAME)


def _builtin_backends() -> list[IsolationBackend]:
    return [
        LocalUnprivilegedBackend(),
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


for _backend in _builtin_backends():
    register_backend(_backend)