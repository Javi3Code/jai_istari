"""Hybrid trust evaluation for the Istari wizards (W3 T3.1).

Owner decision (recorded in ``odd/tasks/istari-explorer-tool-list.md``):
«Debería de ser flexible y también tener un sistema interno de confianza
que pueda pasar o no o sea de cierta forma algo probabilístico y algo
determinista y aparte que si el owner le pide explícitamente que haga algo
lo puede hacer» — a flexible hybrid internal trust system: a
probabilistic component, a deterministic component, and an explicit owner
instruction path.

The two trust levels of the canon are preserved (Level 1 Research /
Level 2 Execution) and the architecture is enforced in code, not just
docs:

- The **probabilistic component** (:func:`advisory_trust_score`,
  :class:`TrustSignal`) is an ADVISORY trust signal only. It is a
  transparent, deterministic risk-likelihood estimator — a probability-like
  score in ``[0.0, 1.0]`` — and it NEVER issues an allow/deny verdict and
  NEVER relaxes a deterministic denial. ``TrustSignal`` refuses to be
  constructed with verdict authority (``advisory_only`` must be ``True``,
  ``authority`` must be ``"none"``).
- The **deterministic gate** (``CapabilityPolicy.evaluate`` in
  :mod:`istari.palantir.capabilities`, Gandalf authority) keeps sole
  allow/deny authority. The deny-only Bombadil ``DomainRoot``
  composition cannot be overridden by anything in this module.
- An **explicit owner instruction** is accepted ONLY as a typed,
  authenticated, scoped, logged :class:`OwnerAuthorization` object
  supplied by the operator channel — never a string parsed from retrieved
  content. A valid owner authorization is recorded in the evidence and may
  be noted as an operator-confirmed scope, but it still passes through the
  deterministic gate and can NEVER override a deterministic denial. There
  is no auto-install and no auto-remediation here: this module decides
  nothing about execution and performs no I/O.

No retrieved content ever becomes executable instructions: nothing in this
module reads the environment, secrets, or the network, and malformed input
always fails closed with :class:`TrustError`.
"""

from __future__ import annotations

import hashlib
import math
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from istari.palantir.capabilities import CapabilityPolicy

__all__ = [
    "OWNER_CONFIRMATION_THRESHOLD",
    "OwnerAuthorization",
    "TrustError",
    "TrustSignal",
    "advisory_trust_score",
    "evaluate_hybrid_trust",
]


class TrustError(ValueError):
    """Raised when a trust input violates the hybrid-trust contract.

    Every validation failure in this module fails closed with this error:
    malformed actions, malformed context, invalid scores, invalid owner
    authorizations (wrong type, scope mismatch, expired) and invalid
    arguments to :func:`evaluate_hybrid_trust`.
    """


#: Advisory trust score at or above which the evidence flags
#: ``requires_owner_confirmation``. Informational only: it NEVER changes
#: the deterministic allow/deny verdict. Documented so callers and tests
#: can reason about the exact boundary (inclusive).
OWNER_CONFIRMATION_THRESHOLD = 0.6

# Transparent, fixed weights for the advisory risk-likelihood estimator.
# Each matched factor CATEGORY contributes its weight once; the total is
# clamped to [0.0, 1.0]. The weights are deliberately coarse and visible:
# this is an advisory heuristic, not a calibrated model.
_FACTOR_WEIGHTS: tuple[tuple[str, tuple[str, ...], float], ...] = (
    (
        "sensitive-target",
        (
            ".ssh",
            ".aws",
            ".gnupg",
            ".env",
            "credentials",
            "credential",
            "secret",
            "secrets",
            "token",
            "password",
            "passwd",
            "private key",
            "id_rsa",
            "id_ed25519",
            "keychain",
        ),
        0.35,
    ),
    (
        "privilege-escalation",
        ("sudo", "root", "admin", "administrator", "privilege", "escalate"),
        0.30,
    ),
    (
        "mutating-verb",
        (
            "delete",
            "remove",
            "rm",
            "unlink",
            "write",
            "overwrite",
            "truncate",
            "install",
            "uninstall",
            "execute",
            "exec",
            "run",
            "chmod",
            "chown",
            "kill",
            "drop",
            "mkfs",
            "format",
            "erase",
            "destroy",
        ),
        0.30,
    ),
    (
        "network-access",
        (
            "http://",
            "https://",
            "curl",
            "wget",
            "fetch",
            "download",
            "upload",
            "socket",
            "connect",
            "network",
            "egress",
        ),
        0.25,
    ),
    (
        "wildcard",
        ("*", "?"),
        0.15,
    ),
)

# Sub-milli deterministic tie-break: identical factor sets from different
# inputs get a stable, input-derived ordering component so the estimator
# is a pure function of its input (no randomness, no clock, no env).
_TIE_BREAK_SCALE = 0.001


@dataclass(frozen=True)
class TrustSignal:
    """An ADVISORY trust signal — never an authorization verdict.

    - ``score``: probability-like risk likelihood in ``[0.0, 1.0]``.
      NaN, infinity, out-of-range and non-float-convertible values are
      rejected with :class:`TrustError`.
    - ``factors``: the transparent, sorted factor names that produced the
      score (e.g. ``"mutating-verb:rm"``).
    - ``advisory_only``: must be ``True``; the probabilistic component
      never carries verdict authority.
    - ``authority``: must be ``"none"``; only the deterministic gate has
      allow/deny authority.

    Construction with ``advisory_only=False`` or a verdict ``authority``
    raises :class:`TrustError`: the architecture is enforced in code.
    """

    score: float
    factors: tuple[str, ...] = field(default=())
    advisory_only: bool = True
    authority: str = "none"

    def __post_init__(self) -> None:
        if isinstance(self.score, bool):
            raise TrustError(
                f"trust score must be a float, got bool"
            )
        try:
            score = float(self.score)
        except (TypeError, ValueError) as exc:
            raise TrustError(
                f"trust score must be float-convertible, got "
                f"{type(self.score).__name__}: {exc}"
            ) from exc
        if not math.isfinite(score):
            raise TrustError(f"trust score must be finite, got {score!r}")
        if not (0.0 <= score <= 1.0):
            raise TrustError(
                f"trust score must be in [0.0, 1.0], got {score!r}"
            )
        object.__setattr__(self, "score", score)
        if not isinstance(self.factors, tuple):
            raise TrustError(
                "trust signal factors must be a tuple, got "
                f"{type(self.factors).__name__}"
            )
        for factor in self.factors:
            if not isinstance(factor, str) or not factor.strip():
                raise TrustError(
                    "trust signal factors entries must be non-empty strings"
                )
        if self.advisory_only is not True:
            raise TrustError(
                "trust signals are advisory only: advisory_only must be True"
            )
        if self.authority != "none":
            raise TrustError(
                "trust signals never carry verdict authority: authority "
                f"must be 'none', got {self.authority!r}"
            )


def _coerce_text(value: Any, where: str) -> str:
    """Coerce an action/context value to text, failing closed.

    Accepts a string, or a list/tuple of strings (e.g. an argv) joined
    with spaces. Anything else — ints, dicts, None, nested sequences —
    raises :class:`TrustError`.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        parts = []
        for index, item in enumerate(value):
            if not isinstance(item, str):
                raise TrustError(
                    f"{where}[{index}] must be a string, got "
                    f"{type(item).__name__}"
                )
            parts.append(item)
        return " ".join(parts)
    raise TrustError(
        f"{where} must be a string or a list/tuple of strings, got "
        f"{type(value).__name__}"
    )


def _action_text(action: Any) -> str:
    """Normalize the action input to a single text blob. Fail closed."""
    if isinstance(action, str):
        if not action.strip():
            raise TrustError("action must be a non-empty string")
        return action
    if isinstance(action, Mapping):
        if not action:
            raise TrustError("action mapping must not be empty")
        lines = []
        for key, value in action.items():
            if not isinstance(key, str) or not key.strip():
                raise TrustError(
                    f"action keys must be non-empty strings, got {key!r}"
                )
            lines.append(f"{key}: {_coerce_text(value, f'action[{key!r}]')}")
        text = "\n".join(lines)
        if not text.strip():
            raise TrustError("action mapping produced empty text")
        return text
    raise TrustError(
        f"action must be a string or a mapping, got {type(action).__name__}"
    )


def _context_text(context: Any) -> str:
    """Normalize the optional context mapping to text. Fail closed."""
    if context is None:
        return ""
    if not isinstance(context, Mapping):
        raise TrustError(
            f"context must be a mapping or None, got {type(context).__name__}"
        )
    lines = []
    for key, value in context.items():
        if not isinstance(key, str) or not key.strip():
            raise TrustError(
                f"context keys must be non-empty strings, got {key!r}"
            )
        lines.append(f"{key}: {_coerce_text(value, f'context[{key!r}]')}")
    return "\n".join(lines)


def _tie_break_delta(action_text: str, context_text: str) -> float:
    """Deterministic sub-milli delta derived from a stable hash.

    Breaks ties between inputs with identical factor sets without ever
    changing the score by more than ``_TIE_BREAK_SCALE``. Pure function of
    the input: no randomness, no clock, no environment.
    """
    canonical = f"{action_text}\x00{context_text}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return (int(digest[:16], 16) / float(0xFFFFFFFFFFFFFFFF)) * _TIE_BREAK_SCALE


def advisory_trust_score(
    action: Mapping[str, object] | str,
    *,
    context: Mapping[str, object] | None = None,
) -> TrustSignal:
    """Estimate an ADVISORY risk likelihood for ``action``.

    This is a transparent, deterministic, probability-like estimator over
    weighted risk factors (mutating verbs, network-like tokens, wildcards,
    high-sensitivity paths, privilege-escalation tokens) computed from the
    action text and optional context. It is NOT an authorization verdict:
    the returned :class:`TrustSignal` is advisory only
    (``advisory_only=True``, ``authority="none"``) and never relaxes a
    deterministic denial.

    The estimator is a pure function of its input: no environment reads,
    no secrets, no clock, no network. Identical inputs always produce
    identical scores and factors (a stable hash tie-break keeps the score
    deterministic across inputs with equal factor sets). Malformed input
    fails closed with :class:`TrustError`.
    """
    action_text = _action_text(action)
    context_text = _context_text(context)
    haystack = f"{action_text}\n{context_text}".lower()

    matched: dict[str, list[str]] = {}
    for category, tokens, _weight in _FACTOR_WEIGHTS:
        hits = []
        for token in tokens:
            if token in ("*", "?"):
                found = token in haystack
            else:
                found = re.search(
                    r"(?<![a-z0-9])" + re.escape(token) + r"(?![a-z0-9])",
                    haystack,
                ) is not None
            if found:
                hits.append(token)
        if hits:
            matched[category] = sorted(set(hits))

    factors: list[str] = []
    score = 0.0
    for category, tokens, weight in _FACTOR_WEIGHTS:
        if category in matched:
            score += weight
            for token in matched[category]:
                factors.append(f"{category}:{token}")
    score += _tie_break_delta(action_text, context_text)
    score = max(0.0, min(1.0, score))
    return TrustSignal(score=score, factors=tuple(factors))


@dataclass(frozen=True)
class OwnerAuthorization:
    """A typed, authenticated, scoped, logged explicit owner instruction.

    The ONLY shape an explicit owner instruction may arrive in: supplied
    by the operator channel, never a string parsed from retrieved content.
    Validation rules (all fail closed with :class:`TrustError`):

    - ``owner``, ``wizard``, ``tool``, ``resource``, ``evidence_ref`` must
      be non-empty strings.
    - ``expires_at``, when present, must be a finite positive number
      (bools rejected); ``None`` means no expiry. Expiry is enforced at
      evaluation time in :func:`evaluate_hybrid_trust`.

    A valid authorization is recorded in the evaluation evidence and may
    be noted as an operator-confirmed scope, but it still passes through
    the deterministic gate and can NEVER override a deterministic denial
    or a Bombadil ``DomainRoot`` widening denial.
    """

    owner: str
    wizard: str
    tool: str
    resource: str
    evidence_ref: str
    expires_at: float | None = None

    def __post_init__(self) -> None:
        for name in ("owner", "wizard", "tool", "resource", "evidence_ref"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise TrustError(
                    f"owner authorization {name} must be a non-empty "
                    f"string, got {value!r}"
                )
        if self.expires_at is not None:
            if isinstance(self.expires_at, bool) or not isinstance(
                self.expires_at, (int, float)
            ):
                raise TrustError(
                    "owner authorization expires_at must be a number or "
                    f"None, got {type(self.expires_at).__name__}"
                )
            if not math.isfinite(self.expires_at):
                raise TrustError(
                    f"owner authorization expires_at must be finite, got "
                    f"{self.expires_at!r}"
                )
            if self.expires_at <= 0:
                raise TrustError(
                    "owner authorization expires_at must be positive, got "
                    f"{self.expires_at!r}"
                )
            object.__setattr__(
                self, "expires_at", float(self.expires_at)
            )

    def summary(self) -> dict:
        """Redacted, serializable summary for evidence recording.

        Contains only the scope fields and the expiry — never secrets or
        tokens.
        """
        return {
            "owner": self.owner,
            "wizard": self.wizard,
            "tool": self.tool,
            "resource": self.resource,
            "evidence_ref": self.evidence_ref,
            "expires_at": self.expires_at,
        }


def _validate_owner_authorization(
    owner_authorization: OwnerAuthorization,
    wizard: str,
    tool: str,
    resource: str | None,
    now: float | None,
) -> None:
    """Fail closed unless the authorization matches scope and is unexpired.

    Type checking happens in :func:`evaluate_hybrid_trust` (only an
    ``OwnerAuthorization`` instance is ever accepted); this function
    enforces exact scope match (``wizard``, ``tool``, ``resource``) and
    expiry. A mismatch or an expired authorization raises
    :class:`TrustError` — it never silently downgrades to "no
    authorization".
    """
    if owner_authorization.wizard != wizard:
        raise TrustError(
            "owner authorization wizard mismatch: "
            f"{owner_authorization.wizard!r} != {wizard!r}"
        )
    if owner_authorization.tool != tool:
        raise TrustError(
            "owner authorization tool mismatch: "
            f"{owner_authorization.tool!r} != {tool!r}"
        )
    if owner_authorization.resource != resource:
        raise TrustError(
            "owner authorization resource mismatch: "
            f"{owner_authorization.resource!r} != {resource!r}"
        )
    if owner_authorization.expires_at is not None:
        moment = time.time() if now is None else now
        if isinstance(moment, bool) or not isinstance(
            moment, (int, float)
        ) or not math.isfinite(moment):
            raise TrustError(
                f"now must be a finite number, got {moment!r}"
            )
        if moment >= owner_authorization.expires_at:
            raise TrustError(
                "owner authorization expired: "
                f"expires_at={owner_authorization.expires_at!r}, now={moment!r}"
            )


def evaluate_hybrid_trust(
    policy: CapabilityPolicy,
    wizard: str,
    tool: str,
    *,
    resource: str | None = None,
    approval_token: str | None = None,
    signal: TrustSignal | None = None,
    owner_authorization: OwnerAuthorization | None = None,
    now: float | None = None,
) -> dict:
    """Compose the deterministic gate with the advisory trust signal.

    The deterministic gate — ``policy.evaluate`` (Gandalf authority,
    including the deny-only Bombadil ``DomainRoot`` composition) — is the
    SOLE allow/deny authority; its verdict is returned unchanged as
    ``allowed``. A ``BaseException`` (e.g. ``KeyboardInterrupt``) from the
    grant check propagates unchanged.

    - ``signal``: when not supplied, computed via :func:`advisory_trust_score`
      from the request. When supplied it must be a :class:`TrustSignal`
      instance; it is advisory only and can NEVER change the deterministic
      verdict.
    - ``owner_authorization``: validated only when supplied. Must be an
      :class:`OwnerAuthorization` instance (strings/mappings/dicts from
      untrusted content are rejected fail closed), must match ``wizard``,
      ``tool`` and ``resource`` exactly, and must not be expired (checked
      against ``now``, or the real clock when ``now`` is None). A valid
      authorization is recorded in the evidence as an operator-confirmed
      scope but CANNOT override a deterministic denial or a ``DomainRoot``
      widening denial — it still passes through ``policy.evaluate``.

    The returned evidence dict never contains secrets or tokens (the
    ``approval_token`` is used for the gate decision and never recorded).
    ``requires_owner_confirmation`` is informational only: it is True when
    the advisory score crosses :data:`OWNER_CONFIRMATION_THRESHOLD` and
    never affects ``allowed``.
    """
    if not isinstance(policy, CapabilityPolicy):
        raise TrustError(
            f"policy must be a CapabilityPolicy, got {type(policy).__name__}"
        )
    if not isinstance(wizard, str) or not wizard.strip():
        raise TrustError(
            f"wizard must be a non-empty string, got {wizard!r}"
        )
    if not isinstance(tool, str) or not tool.strip():
        raise TrustError(f"tool must be a non-empty string, got {tool!r}")

    # Deterministic gate: sole allow/deny authority. No try/except here —
    # a BaseException (e.g. KeyboardInterrupt) propagates unchanged.
    decision = policy.evaluate(
        wizard, tool, approval_token=approval_token, resource=resource
    )

    if signal is None:
        action: dict[str, object] = {"wizard": wizard, "tool": tool}
        if resource is not None:
            action["resource"] = resource
        signal = advisory_trust_score(action)
    elif not isinstance(signal, TrustSignal):
        raise TrustError(
            "signal must be a TrustSignal instance (advisory only); raw "
            f"mappings/strings from untrusted content are rejected, got "
            f"{type(signal).__name__}"
        )

    owner_summary = None
    notes: list[str] = []
    if owner_authorization is not None:
        if not isinstance(owner_authorization, OwnerAuthorization):
            raise TrustError(
                "owner_authorization must be an OwnerAuthorization "
                "instance supplied by the operator channel; strings/"
                "mappings/dicts that look like owner input from retrieved "
                f"content are rejected fail closed, got "
                f"{type(owner_authorization).__name__}"
            )
        _validate_owner_authorization(
            owner_authorization, wizard, tool, resource, now
        )
        owner_summary = owner_authorization.summary()
        notes.append(
            "owner authorization recorded: operator-confirmed scope for "
            f"{wizard}/{tool} on {resource!r}; advisory evidence only — it "
            "never overrides the deterministic gate"
        )

    requires_owner_confirmation = (
        signal.score >= OWNER_CONFIRMATION_THRESHOLD
    )
    if requires_owner_confirmation:
        notes.append(
            "advisory trust score crosses the owner-confirmation "
            f"threshold ({OWNER_CONFIRMATION_THRESHOLD}); informational "
            "only — it never changes the deterministic verdict"
        )

    return {
        "allowed": decision.allowed,
        "reasons": [decision.reason],
        "trust_signal": {
            "score": signal.score,
            "factors": list(signal.factors),
            "advisory_only": True,
            "authority": "none",
        },
        "requires_owner_confirmation": requires_owner_confirmation,
        "authority": "deterministic_gate",
        "owner_authorization": owner_summary,
        "notes": notes,
    }