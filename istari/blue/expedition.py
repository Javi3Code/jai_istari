"""Blue Wizards expedition policy — designed, inert, zero egress.

This module is the designed policy for a Blue Wizards expedition: a
bounded, human-approved, read-only search over explicitly declared roots.
It is intentionally inert:

- No scheduler, no network, no subprocess, no file writes, no side
  effects at import time.
- ``build_expedition_plan`` returns a deterministic plan dict with
  ``status='designed'`` and ``executed=False``; nothing runs.
- ``evaluate_request`` fails closed: only declared read actions inside
  the allowed roots are representable, and even those are only
  represented, never executed. Everything else is a denial with a reason.
- Grants and approvals live outside agent-writable configuration; this
  module cannot grant itself anything.

Before this module existed, the candidate-explorer workflow lived only as
bounded markdown briefs (``agents/briefs/candidate-explorer.md`` and
``workflows/level-1-research.md``); no Python entry point was implemented
before it, and no live expedition is run by it.
"""

from __future__ import annotations

# Declared read-only actions. Anything outside this set is denied.
READ_ACTIONS: tuple[str, ...] = ("read", "list", "inspect")

_MAX_FINDINGS_LIMIT = 200


class ExpeditionScope:
    """A bounded, validated scope for one expedition.

    Validation rules:
    - ``goal`` must be a non-empty string.
    - ``allowed_roots`` must be non-empty, relative, and free of ``..``.
    - ``max_findings`` must be an integer in 1..200.
    - ``egress`` must be exactly ``'none'``; no other value is accepted.
    """

    __slots__ = ("goal", "allowed_roots", "max_findings", "egress", "hitl")

    def __init__(
        self,
        goal: str,
        allowed_roots: tuple[str, ...],
        max_findings: int,
        egress: str = "none",
        hitl: bool = True,
    ) -> None:
        if not isinstance(goal, str) or not goal.strip():
            raise ValueError("goal must be a non-empty string")
        if not isinstance(allowed_roots, tuple) or len(allowed_roots) == 0:
            raise ValueError("allowed_roots must be a non-empty tuple")
        for root in allowed_roots:
            if not isinstance(root, str) or not root:
                raise ValueError("allowed_roots entries must be non-empty strings")
            if root.startswith("/"):
                raise ValueError(f"allowed root must be relative: {root!r}")
            if ".." in root.split("/"):
                raise ValueError(f"allowed root must not contain '..': {root!r}")
        if not isinstance(max_findings, int) or isinstance(max_findings, bool):
            raise ValueError("max_findings must be an integer")
        if not 1 <= max_findings <= _MAX_FINDINGS_LIMIT:
            raise ValueError(
                f"max_findings must be in 1..{_MAX_FINDINGS_LIMIT}, got {max_findings}"
            )
        if egress != "none":
            raise ValueError("egress must be 'none'; zero egress is the only policy")
        self.goal = goal
        self.allowed_roots = allowed_roots
        self.max_findings = max_findings
        self.egress = egress
        self.hitl = hitl


def build_expedition_plan(scope: ExpeditionScope) -> dict:
    """Return the deterministic, inert expedition plan for ``scope``.

    The plan is a design artifact only: ``executed`` is always False and
    ``approval`` is always ``'human'``. Nothing in this function runs,
    schedules, reads or writes anything.
    """
    if not isinstance(scope, ExpeditionScope):
        raise ValueError("scope must be an ExpeditionScope")
    return {
        "status": "designed",
        "executed": False,
        "egress": "none",
        "read_only": True,
        "approval": "human",
        "remediation": False,
        "goal": scope.goal,
        "findings_budget": scope.max_findings,
        "allowed_roots": scope.allowed_roots,
        "hitl": scope.hitl,
    }


def _is_inside_allowed_roots(resource: str, allowed_roots: tuple[str, ...]) -> bool:
    if not isinstance(resource, str) or not resource:
        return False
    if resource.startswith("/"):
        return False
    parts = resource.split("/")
    if ".." in parts:
        return False
    normalized = resource.strip("/")
    for root in allowed_roots:
        root_normalized = root.strip("/")
        if normalized == root_normalized or normalized.startswith(root_normalized + "/"):
            return True
    return False


def evaluate_request(plan: dict, action: str, resource: str) -> dict:
    """Fail-closed evaluation of one candidate request against ``plan``.

    Only declared read actions (``READ_ACTIONS``) whose resource lies
    inside an allowed root are representable, and even those are only
    represented: ``executed`` is always False. Every other request
    returns a denial with a reason. Nothing is ever run.
    """
    if not isinstance(plan, dict) or plan.get("status") != "designed":
        return _denial("plan_not_designed")
    allowed_roots = plan.get("allowed_roots", ())
    if action not in READ_ACTIONS:
        return _denial("action_not_declared_read")
    if not _is_inside_allowed_roots(resource, allowed_roots):
        return _denial("resource_outside_allowed_roots")
    return {
        "allowed": True,
        "executed": False,
        "reason": None,
        "action": action,
        "resource": resource,
    }


def _denial(reason: str) -> dict:
    return {
        "allowed": False,
        "executed": False,
        "reason": reason,
    }


def describe() -> dict:
    """Truthful description of what this module is and is not."""
    return {
        "summary": (
            "Designed, inert expedition policy for the Blue Wizards. Before "
            "this module no Python entry point was implemented; the "
            "candidate-explorer workflow exists only as markdown briefs. No "
            "live expedition is run by this module: plans are design "
            "artifacts with executed=False and human approval. Grants and "
            "approvals live outside agent-writable config, so this module "
            "cannot grant itself anything."
        ),
        "executed": False,
        "egress": "none",
        "read_only": True,
        "approval": "human",
        "read_actions": READ_ACTIONS,
    }


__all__ = [
    "READ_ACTIONS",
    "ExpeditionScope",
    "build_expedition_plan",
    "describe",
    "evaluate_request",
]