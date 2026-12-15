"""Stub probabilistic security gate.

Probabilistic detection (for example LlamaFirewall) is not wired in this slice: model
weights and a detector runtime are not available locally. The stub therefore refuses
to decide instead of silently allowing evidence; the deterministic gate in
``harness.gate`` is the authority.
"""

from __future__ import annotations

from .interfaces import GateDecision, GateEvidence

NOT_WIRED_MESSAGE = "probabilistic detection not wired; deterministic gate is the authority"


class StubSecurityGate:
    """SecurityGate placeholder that always raises instead of allowing."""

    def evaluate(self, evidence: GateEvidence) -> GateDecision:
        raise NotImplementedError(NOT_WIRED_MESSAGE)
