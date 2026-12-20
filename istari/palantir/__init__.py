"""Istari palantir magic: shared primitives re-exported from the harness.

See :mod:`istari.palantir.magic` for the primitives and the truthful
``provenance`` contract (labels only, no injection detection), and
:mod:`istari.palantir.capabilities` for the shared capability-grant policy.
"""

from .capabilities import (
    Capability,
    CapabilityPolicy,
    CapabilityPolicyError,
    Decision,
    RiskLevel,
    load_policy,
    narrow,
)
from .magic import (
    ADVISORY_SEVERITY,
    END_MARKER,
    NEVER_INSTRUCTIONS_MARKER,
    START_MARKER_PREFIX,
    ContentSanitizer,
    GateDecision,
    GateEvidence,
    HeuristicFinding,
    Provenance,
    SanitizedContent,
    SecurityGate,
    TrustLevel,
    UntrustedDataSanitizer,
    analyze_text,
    clean_untrusted_text,
    provenance,
    sanitize_source_label,
    sanitize_untrusted,
    untrusted_markdown_quote,
)

__all__ = [
    "ADVISORY_SEVERITY",
    "END_MARKER",
    "NEVER_INSTRUCTIONS_MARKER",
    "START_MARKER_PREFIX",
    "Capability",
    "CapabilityPolicy",
    "CapabilityPolicyError",
    "ContentSanitizer",
    "Decision",
    "GateDecision",
    "GateEvidence",
    "HeuristicFinding",
    "Provenance",
    "RiskLevel",
    "SanitizedContent",
    "SecurityGate",
    "TrustLevel",
    "UntrustedDataSanitizer",
    "analyze_text",
    "clean_untrusted_text",
    "load_policy",
    "narrow",
    "provenance",
    "sanitize_source_label",
    "sanitize_untrusted",
    "untrusted_markdown_quote",
]