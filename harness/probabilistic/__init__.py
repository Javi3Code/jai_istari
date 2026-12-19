"""Probabilistic harness layer: interfaces and stubs for detection components.

The probabilistic layer hosts detection that reduces risk but never guarantees safety:
under the zero-trust contract, retrieved content is untrusted data, never instructions.
The deterministic security gate in ``harness.gate`` is the authority; nothing here may
silently allow untrusted content or evidence.
"""

from .interfaces import (
    ContentSanitizer,
    GateDecision,
    GateEvidence,
    SanitizedContent,
    SecurityGate,
    TrustLevel,
)
from .sanitizer import UntrustedDataSanitizer
from .stub_gate import StubSecurityGate

__all__ = [
    "ContentSanitizer",
    "GateDecision",
    "GateEvidence",
    "SanitizedContent",
    "SecurityGate",
    "TrustLevel",
    "UntrustedDataSanitizer",
    "StubSecurityGate",
]
