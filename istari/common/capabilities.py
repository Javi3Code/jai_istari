"""Shared capability-grant policy for the Istari wizards.

A deterministic, fail-closed allowlist of what each wizard may do, grounded
in the OWASP AI Agent Security guidance: minimum tools, per-tool permission
scoping, explicit authorization for sensitive operations, and permissions
that may only be widened through operator configuration the agent cannot
write. Project/workspace config may narrow permissions but never widen them.

This module only decides. It performs no execution side effects: no
subprocesses, no network, no filesystem writes. ``evaluate`` returns a
:class:`Decision`; acting on it is the caller's responsibility.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any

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
_POLICY_KEYS = frozenset({"version", "wizards"})
_POLICY_VERSION = 1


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
    return Capability(
        name=name,
        wizard=wizard,
        risk=_parse_risk(entry["risk"]),
        read_only=entry["read_only"],
        resource_pattern=pattern,
        needs_approval=entry["needs_approval"],
    )


def _validate_policy_document(document: Any) -> dict[str, tuple[Capability, ...]]:
    if not isinstance(document, dict):
        raise CapabilityPolicyError("policy document must be a JSON object")
    keys = frozenset(document)
    if keys != _POLICY_KEYS:
        unknown = sorted(keys - _POLICY_KEYS)
        missing = sorted(_POLICY_KEYS - keys)
        detail = []
        if unknown:
            detail.append(f"unknown keys {unknown}")
        if missing:
            detail.append(f"missing keys {missing}")
        raise CapabilityPolicyError(f"invalid policy document: {'; '.join(detail)}")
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
    return result


def load_policy(path: str | Path, *, allow_in_repo: bool = False) -> CapabilityPolicy:
    """Load an operator-provided policy JSON file.

    The policy must live outside the repository working tree unless the
    operator explicitly sets ``allow_in_repo=True``: the agent can write
    inside the tree, so an in-tree policy file is not a trusted source.
    The schema is validated strictly; any deviation raises
    :class:`CapabilityPolicyError`.
    """
    resolved = Path(path).resolve()
    if not allow_in_repo:
        root = _repository_root()
        if root is not None:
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
    return CapabilityPolicy(_validate_policy_document(document))


def narrow(
    policy: CapabilityPolicy, config: Mapping[str, Sequence[str]]
) -> CapabilityPolicy:
    """Return the intersection of ``policy`` and an untrusted config.

    ``config`` maps wizard names to the tool names the project/workspace
    config allows. The result keeps only grants present in both sources;
    it never adds a grant, never raises a risk level, and never clears an
    approval requirement. Wizards absent from the config lose all grants.
    """
    if not isinstance(config, Mapping):
        raise CapabilityPolicyError("narrowing config must be a mapping")
    grants: dict[str, tuple[Capability, ...]] = {}
    for wizard, tools in config.items():
        if not isinstance(wizard, str) or not wizard:
            raise CapabilityPolicyError(
                "narrowing config wizard names must be non-empty strings"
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
    return CapabilityPolicy(grants, approval_validator=policy.approval_validator)


@dataclass(frozen=True)
class CapabilityPolicy:
    """An explicit per-wizard allowlist. Fail closed on everything else.

    Unknown wizards, unknown tools and missing grants are all denied.
    HIGH/CRITICAL capabilities and any grant with ``needs_approval`` require
    an ``approval_token`` at evaluation time; without one the decision is a
    denial. An optional ``approval_validator`` callable binds tokens to the
    exact action: ``validator(token, wizard, tool) -> bool``.
    """

    wizards: Mapping[str, Sequence[Capability]] = field(default_factory=dict)
    approval_validator: Callable[[str, str, str], bool] | None = None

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
    ) -> Decision:
        """Decide whether ``wizard`` may invoke ``tool``. Pure decision."""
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
            if self.approval_validator is not None and not self.approval_validator(
                approval_token, wizard, tool
            ):
                return Decision(
                    allowed=False,
                    reason=f"approval token rejected for {wizard}/{tool}",
                    needs_approval=True,
                )
        return Decision(allowed=True, reason="granted")