"""Deny-only capability check helper for the deterministic gate path.

A capability evaluator can only ADD blocking reasons; it never relaxes a gate
decision. Any denial, missing evaluator, exception, or malformed decision fails
closed with ``allow=False`` and a non-empty blocking reason.
"""

from __future__ import annotations

from harness.probabilistic.interfaces import CapabilityEvaluator, GateDecision


def _deny(reason: str) -> GateDecision:
    return GateDecision(allow=False, reasons=(reason,))


def check_capability(
    evaluator: CapabilityEvaluator | None,
    wizard: str,
    tool: str,
    *,
    resource: object = None,
    approval_token: object = None,
) -> GateDecision:
    """Return allow only when the evaluator's decision has truthy ``allowed``."""
    if evaluator is None:
        return _deny("capability: no evaluator configured")
    try:
        decision = evaluator.evaluate(
            wizard,
            tool,
            approval_token=approval_token,
            resource=resource,
        )
    except Exception as exc:  # noqa: BLE001 - fail closed on any evaluator failure
        return _deny(f"capability: evaluator failed: {type(exc).__name__}")
    try:
        allowed = getattr(decision, "allowed")
    except Exception:  # noqa: BLE001 - malformed decision fails closed
        return _deny("capability: malformed decision (missing allowed)")
    if allowed:
        return GateDecision(allow=True, reasons=())
    try:
        reason = getattr(decision, "reason", "")
    except Exception:  # noqa: BLE001 - unreadable reason fails closed
        reason = ""
    if isinstance(reason, str) and reason.strip():
        return _deny(reason)
    return _deny(f"capability: denied for {wizard}/{tool} without reason")
