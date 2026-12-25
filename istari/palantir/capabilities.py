"""Shared capability-grant policy for the Istari wizards.

A deterministic, fail-closed allowlist of what each wizard may do, grounded
in the OWASP AI Agent Security guidance: minimum tools, per-tool permission
scoping, explicit authorization for sensitive operations, and permissions
that may only be widened through operator configuration the agent cannot
write. Project/workspace config may narrow permissions but never widen them.

This module only decides. It performs no execution side effects: no
subprocesses, no network, no filesystem writes. ``evaluate`` returns a
:class:`Decision`; acting on it is the caller's responsibility.

When a :class:`~istari.bombadil.domain_root.DomainRoot` is configured on a
policy, the deny-only Bombadil standing-grant check composes on top of the
policy decision: a capability request that widens beyond the declared
standing grants adds a blocking reason and denies at this policy layer,
while an in-domain request adds nothing. The check can only ADD blocking;
it never relaxes an allow and never carries an allow/deny verdict of its
own — the deterministic gate stays the only allow/deny authority. With no
root configured, decisions are exactly the policy decisions.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import IntEnum
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from istari.bombadil.domain_root import (
    DomainRoot,
    DomainRootError,
    StandingGrant,
    evaluate_grant_request,
)

__all__ = [
    "Capability",
    "CapabilityPolicy",
    "CapabilityPolicyError",
    "Decision",
    "RiskLevel",
    "load_policy",
    "narrow",
]

_RISK_BY_NAME = {"low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}
_GRANT_KEYS = frozenset(
    {"name", "risk", "read_only", "resource_pattern", "needs_approval"}
)
_POLICY_REQUIRED_KEYS = frozenset({"version", "wizards"})
_POLICY_OPTIONAL_KEYS = frozenset({"approval_validator", "domain_root"})
_POLICY_KEYS = _POLICY_REQUIRED_KEYS | _POLICY_OPTIONAL_KEYS
_POLICY_VERSION = 1
_DOMAIN_ROOT_KEYS = frozenset({"name", "grants"})
_STANDING_GRANT_KEYS = frozenset({"domain", "capabilities"})


class CapabilityPolicyError(ValueError):
    """Raised when a policy file or narrowing config is invalid."""


class RiskLevel(IntEnum):
    """Severity of a capability, ordered from least to most dangerous."""

    LOW = 0
    MEDIUM = 1
    HIGH = 2
    CRITICAL = 3


def _parse_risk(value: Any) -> RiskLevel:
    if not isinstance(value, str):
        raise CapabilityPolicyError(f"risk must be a string, got {type(value).__name__}")
    name = _RISK_BY_NAME.get(value)
    if name is None:
        raise CapabilityPolicyError(f"unknown risk level: {value!r}")
    return RiskLevel[name]


@dataclass(frozen=True)
class Capability:
    """One granted tool for one wizard.

    ``read_only`` marks capabilities that only observe; ``resource_pattern``
    scopes the resources the tool may touch; ``needs_approval`` forces an
    explicit approval token even below HIGH risk.
    """

    name: str
    wizard: str
    risk: RiskLevel
    read_only: bool
    resource_pattern: str
    needs_approval: bool


@dataclass(frozen=True)
class Decision:
    """The outcome of one ``evaluate`` call.

    ``needs_approval`` is True when the decision was denied because an
    approval token was required and not supplied.
    """

    allowed: bool
    reason: str
    needs_approval: bool = False


def _repository_root() -> Path | None:
    """Return the repository working tree root, or None if not in one.

    Discovered by walking up from this module looking for ``.git``. Used to
    reject policy files the agent could write.
    """
    here = Path(__file__).resolve().parent
    for candidate in (here, *here.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def _reject_json_constant(value: str) -> Any:
    raise CapabilityPolicyError(f"invalid JSON constant in policy file: {value}")


def _validate_grant(entry: Any, wizard: str, index: int) -> Capability:
    where = f"wizard {wizard!r} grant #{index}"
    if not isinstance(entry, dict):
        raise CapabilityPolicyError(f"{where} must be an object")
    keys = frozenset(entry)
    if keys != _GRANT_KEYS:
        unknown = sorted(keys - _GRANT_KEYS)
        missing = sorted(_GRANT_KEYS - keys)
        detail = []
        if unknown:
            detail.append(f"unknown keys {unknown}")
        if missing:
            detail.append(f"missing keys {missing}")
        raise CapabilityPolicyError(f"{where}: {'; '.join(detail)}")
    name = entry["name"]
    if not isinstance(name, str) or not name:
        raise CapabilityPolicyError(f"{where}: name must be a non-empty string")
    for bool_key in ("read_only", "needs_approval"):
        if not isinstance(entry[bool_key], bool):
            raise CapabilityPolicyError(
                f"{where}: {bool_key} must be a boolean, "
                f"got {type(entry[bool_key]).__name__}"
            )
    pattern = entry["resource_pattern"]
    if not isinstance(pattern, str):
        raise CapabilityPolicyError(
            f"{where}: resource_pattern must be a string, "
            f"got {type(pattern).__name__}"
        )
    if not pattern:
        raise CapabilityPolicyError(
            f"{where}: resource_pattern must be a non-empty string"
        )
    return Capability(
        name=name,
        wizard=wizard,
        risk=_parse_risk(entry["risk"]),
        read_only=entry["read_only"],
        resource_pattern=pattern,
        needs_approval=entry["needs_approval"],
    )


def _validate_domain_root(block: Any) -> DomainRoot:
    """Validate the optional ``domain_root`` policy block.

    The block declares the Bombadil standing grants — configuration the
    agent cannot write, living outside the repository working tree. It is
    an object with an optional ``name`` (string, default ``"bombadil"``)
    and an optional ``grants`` list of ``{"domain": str,
    "capabilities": [str, ...]}`` entries; an empty (or absent) grants
    list is valid and denies everything (fail closed). Unknown keys, wrong
    types, blank or non-string capabilities, duplicate domains and
    invalid/absolute/``..`` domains raise :class:`CapabilityPolicyError`;
    any :class:`DomainRootError` from the underlying construction is
    mapped to it, so loading fails closed.
    """
    if not isinstance(block, dict):
        raise CapabilityPolicyError(
            "policy 'domain_root' must be an object, "
            f"got {type(block).__name__}"
        )
    keys = frozenset(block)
    unknown = sorted(keys - _DOMAIN_ROOT_KEYS)
    if unknown:
        raise CapabilityPolicyError(
            f"policy 'domain_root': unknown keys {unknown}"
        )
    name = block.get("name", "bombadil")
    if not isinstance(name, str) or not name.strip():
        raise CapabilityPolicyError(
            "policy 'domain_root': name must be a non-empty string, "
            f"got {type(name).__name__}"
        )
    entries = block.get("grants", [])
    if not isinstance(entries, list):
        raise CapabilityPolicyError(
            "policy 'domain_root': grants must be a list, "
            f"got {type(entries).__name__}"
        )
    grants: list[StandingGrant] = []
    seen_domains: set[str] = set()
    for index, entry in enumerate(entries):
        where = f"policy 'domain_root' grant #{index}"
        if not isinstance(entry, dict):
            raise CapabilityPolicyError(f"{where} must be an object")
        entry_keys = frozenset(entry)
        if entry_keys != _STANDING_GRANT_KEYS:
            unknown_keys = sorted(entry_keys - _STANDING_GRANT_KEYS)
            missing_keys = sorted(_STANDING_GRANT_KEYS - entry_keys)
            detail = []
            if unknown_keys:
                detail.append(f"unknown keys {unknown_keys}")
            if missing_keys:
                detail.append(f"missing keys {missing_keys}")
            raise CapabilityPolicyError(f"{where}: {'; '.join(detail)}")
        domain = entry["domain"]
        if not isinstance(domain, str) or not domain.strip():
            raise CapabilityPolicyError(
                f"{where}: domain must be a non-empty string, "
                f"got {type(domain).__name__}"
            )
        capabilities = entry["capabilities"]
        if not isinstance(capabilities, list):
            raise CapabilityPolicyError(
                f"{where}: capabilities must be a list, "
                f"got {type(capabilities).__name__}"
            )
        for capability in capabilities:
            if not isinstance(capability, str) or not capability.strip():
                raise CapabilityPolicyError(
                    f"{where}: capabilities entries must be non-empty strings"
                )
        if domain in seen_domains:
            raise CapabilityPolicyError(
                f"{where}: duplicate standing grant domain {domain!r}"
            )
        seen_domains.add(domain)
        try:
            grants.append(
                StandingGrant(domain=domain, capabilities=tuple(capabilities))
            )
        except DomainRootError as exc:
            # Absolute domains, '..' segments and duplicate capabilities
            # are rejected by the root's own validation; map fail closed.
            raise CapabilityPolicyError(f"{where}: {exc}") from exc
    try:
        return DomainRoot(name=name, grants=tuple(grants))
    except DomainRootError as exc:
        raise CapabilityPolicyError(
            f"invalid policy 'domain_root': {exc}"
        ) from exc


def _validate_policy_document(
    document: Any,
) -> tuple[dict[str, tuple[Capability, ...]], bool, DomainRoot | None]:
    """Validate the policy document.

    Returns the per-wizard grants, whether the document declares
    ``approval_validator: true`` (meaning the operator must bind a
    validator callable at load time), and the optional ``domain_root``
    standing-grant root (``None`` when the document omits the block).
    """
    if not isinstance(document, dict):
        raise CapabilityPolicyError("policy document must be a JSON object")
    keys = frozenset(document)
    unknown = sorted(keys - _POLICY_KEYS)
    missing = sorted(_POLICY_REQUIRED_KEYS - keys)
    if unknown or missing:
        detail = []
        if unknown:
            detail.append(f"unknown keys {unknown}")
        if missing:
            detail.append(f"missing keys {missing}")
        raise CapabilityPolicyError(f"invalid policy document: {'; '.join(detail)}")
    requires_validator = False
    if "approval_validator" in document:
        flag = document["approval_validator"]
        if not isinstance(flag, bool):
            raise CapabilityPolicyError(
                "policy 'approval_validator' must be a boolean, "
                f"got {type(flag).__name__}"
            )
        requires_validator = flag
    version = document["version"]
    if not isinstance(version, int) or isinstance(version, bool):
        raise CapabilityPolicyError("policy version must be an integer")
    if version != _POLICY_VERSION:
        raise CapabilityPolicyError(f"unsupported policy version: {version!r}")
    wizards = document["wizards"]
    if not isinstance(wizards, dict):
        raise CapabilityPolicyError("policy 'wizards' must be an object")
    result: dict[str, tuple[Capability, ...]] = {}
    for wizard, entries in wizards.items():
        if not isinstance(wizard, str) or not wizard:
            raise CapabilityPolicyError("wizard names must be non-empty strings")
        if not isinstance(entries, list):
            raise CapabilityPolicyError(
                f"grants for wizard {wizard!r} must be a list"
            )
        grants: list[Capability] = []
        seen: set[str] = set()
        for index, entry in enumerate(entries):
            grant = _validate_grant(entry, wizard, index)
            if grant.name in seen:
                raise CapabilityPolicyError(
                    f"duplicate grant {grant.name!r} for wizard {wizard!r}"
                )
            seen.add(grant.name)
            grants.append(grant)
        result[wizard] = tuple(grants)
    domain_root = None
    if "domain_root" in document:
        domain_root = _validate_domain_root(document["domain_root"])
    return result, requires_validator, domain_root


def load_policy(
    path: str | Path,
    *,
    allow_in_repo: bool = False,
    approval_validator: Callable[[str, str, str], bool] | None = None,
) -> CapabilityPolicy:
    """Load an operator-provided policy JSON file.

    The policy must live outside the repository working tree unless the
    operator explicitly sets ``allow_in_repo=True``: the agent can write
    inside the tree, so an in-tree policy file is not a trusted source.
    When the repository root cannot be discovered the guarantee cannot be
    checked, so loading fails closed unless ``allow_in_repo=True``.

    ``approval_validator`` binds the callable that checks approval tokens
    against the exact action. A policy document declaring
    ``"approval_validator": true`` requires one to be bound here; loading
    without it raises :class:`CapabilityPolicyError`.

    A policy document may declare the optional ``domain_root`` block: the
    Bombadil standing grants (an object with an optional ``name``, default
    ``"bombadil"``, and a ``grants`` list of ``{"domain": str,
    "capabilities": [str, ...]}`` entries). The block activates the
    deny-only standing-grant check on the loaded policy; it can only ADD
    blocking and never widens grants. An empty grants list denies
    everything. Any deviation raises :class:`CapabilityPolicyError`.

    The schema is validated strictly; any deviation raises
    :class:`CapabilityPolicyError`.
    """
    if not isinstance(path, (str, bytes, os.PathLike)):
        raise CapabilityPolicyError(
            f"policy path must be a string or path-like, "
            f"got {type(path).__name__}"
        )
    try:
        resolved = Path(path).resolve()
    except (TypeError, ValueError, OSError) as exc:
        raise CapabilityPolicyError(f"invalid policy path: {path!r}") from exc
    if not allow_in_repo:
        root = _repository_root()
        if root is None:
            raise CapabilityPolicyError(
                "cannot discover the repository working tree root; refusing "
                "to load the policy fail-open (pass allow_in_repo=True to "
                "override explicitly)"
            )
        root = Path(root).resolve()
        if resolved == root or root in resolved.parents:
            raise CapabilityPolicyError(
                f"policy file inside the repository working tree is not an "
                f"agent-writable source: {resolved}"
            )
    if not resolved.is_file():
        raise CapabilityPolicyError(f"policy file not found: {resolved}")
    try:
        text = resolved.read_text(encoding="utf-8")
    except OSError as exc:
        raise CapabilityPolicyError(f"cannot read policy file: {exc}") from exc
    try:
        document = json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, CapabilityPolicyError) as exc:
        raise CapabilityPolicyError(f"invalid policy JSON: {exc}") from exc
    if approval_validator is not None and not callable(approval_validator):
        raise CapabilityPolicyError("approval_validator must be callable")
    grants, requires_validator, domain_root = _validate_policy_document(document)
    if requires_validator and approval_validator is None:
        raise CapabilityPolicyError(
            "policy declares 'approval_validator': true but no validator was "
            "bound at load time; refusing to load (fail closed)"
        )
    return CapabilityPolicy(
        grants,
        approval_validator=approval_validator,
        domain_root=domain_root,
    )


def narrow(
    policy: CapabilityPolicy, config: Mapping[str, Sequence[str]]
) -> CapabilityPolicy:
    """Return the intersection of ``policy`` and an untrusted config.

    ``config`` maps wizard names to the tool names the project/workspace
    config allows. The result keeps only grants present in both sources;
    it never adds a grant, never raises a risk level, and never clears an
    approval requirement. A configured standing-grant check is carried over
    unchanged: narrowing never drops a deny-only constraint. Wizards absent
    from the config lose all grants.
    """
    if not isinstance(config, Mapping):
        raise CapabilityPolicyError("narrowing config must be a mapping")
    grants: dict[str, tuple[Capability, ...]] = {}
    for wizard, tools in config.items():
        if not isinstance(wizard, str) or not wizard:
            raise CapabilityPolicyError(
                "narrowing config wizard names must be non-empty strings"
            )
        if wizard not in policy.wizards:
            raise CapabilityPolicyError(
                f"narrowing config references wizard {wizard!r} which is "
                f"absent from the policy; refusing to create empty grants"
            )
        if isinstance(tools, str) or not isinstance(tools, Sequence):
            raise CapabilityPolicyError(
                f"narrowing config for wizard {wizard!r} must be a list of tool names"
            )
        allowed: set[str] = set()
        for tool in tools:
            if not isinstance(tool, str) or not tool:
                raise CapabilityPolicyError(
                    f"narrowing config tool names for wizard {wizard!r} "
                    f"must be non-empty strings"
                )
            allowed.add(tool)
        existing = policy.wizards.get(wizard, ())
        grants[wizard] = tuple(
            grant for grant in existing if grant.name in allowed
        )
    return CapabilityPolicy(
        grants,
        approval_validator=policy.approval_validator,
        domain_root=policy.domain_root,
    )


@dataclass(frozen=True)
class CapabilityPolicy:
    """An explicit per-wizard allowlist. Fail closed on everything else.

    Unknown wizards, unknown tools and missing grants are all denied.
    HIGH/CRITICAL capabilities and any grant with ``needs_approval`` require
    an ``approval_token`` at evaluation time; without one the decision is a
    denial. The ``approval_validator`` callable binds tokens to the exact
    action: ``validator(token, wizard, tool) -> bool``. When no validator is
    bound, an approval-required grant is denied even with a token: the
    policy fails closed instead of trusting an unverified token.

    When ``domain_root`` is configured, the deny-only Bombadil
    standing-grant check (``istari/bombadil/domain_root.py``) composes on
    top of every decision: the request's ``resource`` is the domain and its
    ``tool`` the capability. A request that widens beyond the declared
    standing grants is denied at this policy layer; an in-domain request
    adds nothing; a request with no resource domain fails closed. The check
    can only ADD blocking — it never relaxes an allow and never carries an
    allow/deny verdict of its own. The root is inert and pure: it is never
    mutated and never widens.
    """

    wizards: Mapping[str, Sequence[Capability]] = field(default_factory=dict)
    approval_validator: Callable[[str, str, str], bool] | None = None
    domain_root: DomainRoot | None = None

    def grants(self, wizard: str) -> tuple[Capability, ...]:
        """Return the grants for ``wizard`` (empty when unknown)."""
        return tuple(self.wizards.get(wizard, ()))

    def _grant(self, wizard: str, tool: str) -> Capability | None:
        for grant in self.wizards.get(wizard, ()):
            if grant.name == tool:
                return grant
        return None

    def evaluate(
        self,
        wizard: str,
        tool: str,
        approval_token: str | None = None,
        resource: str | None = None,
    ) -> Decision:
        """Decide whether ``wizard`` may invoke ``tool`` on ``resource``.

        Pure decision. When ``resource`` is given it must match the grant's
        ``resource_pattern``; a grant with an empty pattern fails closed.

        When a ``domain_root`` is configured, the deny-only standing-grant
        check composes on top: a widening request denies at this policy
        layer, an in-domain request adds nothing, and an already-denied
        decision is never relaxed. With no root configured the decision is
        exactly the policy decision.
        """
        decision = self._evaluate_policy(wizard, tool, approval_token, resource)
        if self.domain_root is None:
            return decision
        return self._apply_standing_grant_check(decision, tool, resource)

    def _evaluate_policy(
        self,
        wizard: str,
        tool: str,
        approval_token: str | None,
        resource: str | None,
    ) -> Decision:
        """The per-wizard allowlist decision, before any grant check."""
        if wizard not in self.wizards:
            return Decision(
                allowed=False, reason=f"unknown wizard: {wizard}"
            )
        grant = self._grant(wizard, tool)
        if grant is None:
            return Decision(
                allowed=False,
                reason=f"unknown tool: {tool} (no grant for wizard {wizard})",
            )
        approval_required = (
            grant.risk >= RiskLevel.HIGH or grant.needs_approval
        )
        if approval_required:
            if self.approval_validator is None:
                return Decision(
                    allowed=False,
                    reason=(
                        f"approval required for {wizard}/{tool} but no "
                        f"approval validator is bound; denying fail closed"
                    ),
                    needs_approval=True,
                )
            if not approval_token:
                return Decision(
                    allowed=False,
                    reason=(
                        f"approval required for {wizard}/{tool} "
                        f"(risk {grant.risk.name.lower()}"
                        f"{', needs_approval' if grant.needs_approval else ''})"
                    ),
                    needs_approval=True,
                )
            if not self.approval_validator(
                approval_token, wizard, tool
            ):
                return Decision(
                    allowed=False,
                    reason=f"approval token rejected for {wizard}/{tool}",
                    needs_approval=True,
                )
        if resource is not None:
            if not isinstance(resource, str):
                return Decision(
                    allowed=False,
                    reason=(
                        f"resource must be a string, got "
                        f"{type(resource).__name__}"
                    ),
                )
            if not grant.resource_pattern:
                return Decision(
                    allowed=False,
                    reason=(
                        f"grant {wizard}/{tool} has an empty "
                        f"resource_pattern; denying fail closed"
                    ),
                )
            if not fnmatchcase(resource, grant.resource_pattern):
                return Decision(
                    allowed=False,
                    reason=(
                        f"resource {resource!r} does not match pattern "
                        f"{grant.resource_pattern!r} for {wizard}/{tool}"
                    ),
                )
        return Decision(allowed=True, reason="granted")

    def _apply_standing_grant_check(
        self, decision: Decision, tool: str, resource: object
    ) -> Decision:
        """Deny-only composition of the Bombadil standing-grant check.

        Can only ADD blocking: an already-denied decision is returned
        unchanged, an in-domain allowed decision is returned unchanged, and
        only a widening (or unverifiable) request becomes a denial. Never
        mutates the root and never carries an allow verdict of its own.
        """
        if not decision.allowed:
            # Already blocked: the check can only add blocking, never relax.
            return decision
        if not isinstance(resource, str) or not resource.strip():
            # No domain to check against: fail closed.
            return Decision(
                allowed=False,
                reason=(
                    "standing grant check: request carries no resource "
                    "domain; denying fail closed"
                ),
            )
        try:
            result = evaluate_grant_request(self.domain_root, resource, tool)
        except Exception as exc:
            # Malformed root, hostile domain shape, or any arbitrary
            # exception the deny-only check raises: fail closed. The check
            # can only ADD blocking, so an unexpected exception never
            # relaxes an allow and never escapes as a crash.
            # Deliberately ``Exception``, not ``BaseException``: a
            # ``KeyboardInterrupt`` (or any other non-Exception base
            # exception) must propagate, never be swallowed into a
            # fail-closed decision.
            return Decision(
                allowed=False,
                reason=f"standing grant check failed closed: {exc}",
            )
        if result["widens"]:
            return Decision(
                allowed=False,
                reason=(
                    f"standing grant check: capability {tool!r} on domain "
                    f"{resource!r} widens beyond the declared standing "
                    "grants; human authorization required"
                ),
            )
        # In-domain request: the grant check adds nothing.
        return decision
