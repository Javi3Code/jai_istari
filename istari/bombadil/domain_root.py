"""Tom Bombadil — sovereign root of the domain: designed, inert, deny-only.

This module is the designed anchor for the canon's sovereign root:
master of his land, untouched by untrusted content, holding only the
standing grants declared in configuration an agent cannot write. It is
intentionally inert and pure:

- no I/O, no network, no execution, no file reads at import time;
- ``evaluate_grant_request`` is a deny-only, fail-closed grant check: it
  reports ``in_domain``, ``widens`` and ``human_authorization_required``
  and never an allow/deny security verdict — the deterministic gate stays
  the only allow/deny authority;
- it never widens standing grants: the root and its grants are frozen
  dataclasses and no function adds or mutates grants; any widening stays
  a human scope decision;
- unknown capabilities fail closed: anything not declared in a standing
  grant is refused as a widening and flagged for human authorization.

Before this module existed, no Bombadil role existed anywhere in the
repository; the role and its contract are fixed by the canon decision.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = [
    "DomainRootError",
    "StandingGrant",
    "DomainRoot",
    "evaluate_grant_request",
    "describe",
]


class DomainRootError(ValueError):
    """Raised when a domain-root input violates the design contract."""


@dataclass(frozen=True)
class StandingGrant:
    """One standing grant declared in configuration the agent cannot write.

    Validation rules:
    - ``domain`` must be a non-empty relative string without ``..``.
    - ``capabilities`` must be a tuple of unique, non-empty strings.
    """

    domain: str
    capabilities: tuple[str, ...] = field(default=())

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> "StandingGrant":
        if not isinstance(self.domain, str) or not self.domain.strip():
            raise DomainRootError("domain must be a non-empty string")
        if self.domain.startswith("/"):
            raise DomainRootError(
                f"standing grant domain must be relative: {self.domain!r}"
            )
        if ".." in self.domain.split("/"):
            raise DomainRootError(
                f"standing grant domain must not contain '..': {self.domain!r}"
            )
        if not isinstance(self.capabilities, tuple):
            raise DomainRootError("capabilities must be a tuple")
        for capability in self.capabilities:
            if not isinstance(capability, str) or not capability.strip():
                raise DomainRootError(
                    "capabilities entries must be non-empty strings"
                )
        if len(set(self.capabilities)) != len(self.capabilities):
            raise DomainRootError("capabilities must be unique")
        return self


@dataclass(frozen=True)
class DomainRoot:
    """The sovereign root of the domain, holding only declared standing grants.

    Validation rules:
    - ``name`` must be a non-empty string.
    - ``grants`` must be a tuple of ``StandingGrant`` with unique domains.
      An empty tuple is valid and denies everything (fail closed).
    """

    name: str = "bombadil"
    grants: tuple[StandingGrant, ...] = field(default=())

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> "DomainRoot":
        if not isinstance(self.name, str) or not self.name.strip():
            raise DomainRootError("name must be a non-empty string")
        if not isinstance(self.grants, tuple):
            raise DomainRootError("grants must be a tuple")
        for grant in self.grants:
            if not isinstance(grant, StandingGrant):
                raise DomainRootError("grants entries must be StandingGrant")
            grant.validate()
        domains = [grant.domain for grant in self.grants]
        if len(set(domains)) != len(domains):
            raise DomainRootError("standing grant domains must be unique")
        return self


def evaluate_grant_request(root: DomainRoot, domain: str, capability: str) -> dict:
    """Deny-only, fail-closed grant check for one request.

    Reports the relation between the request and the declared standing
    grants — ``in_domain``, ``widens`` and ``human_authorization_required``
    — and never an allow/deny security verdict: the deterministic gate
    stays the only allow/deny authority. Anything not declared in a
    standing grant fails closed: the request is flagged as a widening
    that only a human scope decision can authorize. This check never
    grants, never denies, and never mutates the root.
    """
    if not isinstance(root, DomainRoot):
        raise DomainRootError("root must be a DomainRoot")
    root.validate()
    if not isinstance(domain, str) or not domain.strip():
        raise DomainRootError("domain must be a non-empty string")
    if domain.startswith("/"):
        raise DomainRootError(f"domain must be relative: {domain!r}")
    if ".." in domain.split("/"):
        raise DomainRootError(f"domain must not contain '..': {domain!r}")
    if not isinstance(capability, str) or not capability.strip():
        raise DomainRootError("capability must be a non-empty string")

    declared = _find_declared_grant(root.grants, domain)
    if declared is None:
        # Unknown domain fails closed.
        return _result(in_domain=False, widens=True, domain=domain, capability=capability)
    if capability not in declared.capabilities:
        # Unknown capability fails closed: it widens the declared grants.
        return _result(in_domain=True, widens=True, domain=domain, capability=capability)
    return _result(in_domain=True, widens=False, domain=domain, capability=capability)


def _find_declared_grant(
    grants: tuple[StandingGrant, ...], domain: str
) -> StandingGrant | None:
    normalized = domain.strip("/")
    for grant in grants:
        root = grant.domain.strip("/")
        if normalized == root or normalized.startswith(root + "/"):
            return grant
    return None


def _result(
    *,
    in_domain: bool,
    widens: bool,
    domain: str,
    capability: str,
) -> dict:
    return {
        "role": "bombadil",
        "trust_level": "research",
        "status": "designed",
        "authority": "none",
        "in_domain": in_domain,
        "widens": widens,
        "human_authorization_required": widens,
        "domain": domain,
        "capability": capability,
    }


def describe() -> dict:
    """Truthful description of what this module is and is not."""
    return {
        "role": "bombadil",
        "trust_level": "research",
        "status": "designed",
        "authority": "none",
        "summary": (
            "Designed, inert sovereign root of the domain: master of his "
            "land, untouched by untrusted content, holding only the "
            "standing grants declared in configuration an agent cannot "
            "write. The grant check is deny-only and fail-closed: it "
            "reports in_domain, widens and human_authorization_required "
            "and never an allow/deny security verdict — the deterministic "
            "gate stays the only allow/deny authority — and it never "
            "widens standing grants; any widening is a human scope "
            "decision."
        ),
    }