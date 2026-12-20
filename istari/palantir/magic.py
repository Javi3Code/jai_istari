"""Shared magic: the common primitives every wizard module builds on.

Thin re-exports of the harness primitives — trust levels, the untrusted-data
markers and sanitizer entry points, and the advisory-only injection
heuristics — plus :func:`provenance`, which only labels data.

Truthful contract: nothing in this module performs prompt-injection
detection. The advisory heuristics from ``harness.gate.heuristics`` are
re-exported as-is and remain advisory metadata; the deterministic gate in
``harness.gate`` is the authority.
"""

from __future__ import annotations

from dataclasses import dataclass

from harness.gate.heuristics import (
    ADVISORY_SEVERITY,
    HeuristicFinding,
    analyze_text,
)
from harness.probabilistic.interfaces import (
    ContentSanitizer,
    GateDecision,
    GateEvidence,
    SanitizedContent,
    SecurityGate,
    TrustLevel,
)
from harness.probabilistic.sanitizer import (
    END_MARKER,
    NEVER_INSTRUCTIONS_MARKER,
    START_MARKER_PREFIX,
    UntrustedDataSanitizer,
    clean_untrusted_text,
    sanitize_source_label,
    sanitize_untrusted,
    untrusted_markdown_quote,
)


@dataclass(frozen=True)
class Provenance:
    """A provenance label for one source of data.

    Provenance only labels: it records where data came from and that the
    data stays untrusted. It performs no injection detection and makes no
    safety claim.
    """

    source: str
    trust_level: TrustLevel
    untrusted: bool = True
    instructions_allowed: bool = False
    detection: str = "none"


def provenance(source: str) -> Provenance:
    """Label ``source`` as untrusted data. Labels only — never detects.

    The source is reduced to the safe single-line attribute label used by
    the sanitizer. The result always carries ``untrusted=True``,
    ``instructions_allowed=False`` and ``detection="none"``: this helper
    performs no prompt-injection detection and claims no safety.
    """
    return Provenance(
        source=sanitize_source_label(source),
        trust_level=TrustLevel.RESEARCH,
    )


__all__ = [
    "ADVISORY_SEVERITY",
    "END_MARKER",
    "NEVER_INSTRUCTIONS_MARKER",
    "START_MARKER_PREFIX",
    "ContentSanitizer",
    "GateDecision",
    "GateEvidence",
    "HeuristicFinding",
    "Provenance",
    "SanitizedContent",
    "SecurityGate",
    "TrustLevel",
    "UntrustedDataSanitizer",
    "analyze_text",
    "clean_untrusted_text",
    "provenance",
    "sanitize_source_label",
    "sanitize_untrusted",
    "untrusted_markdown_quote",
]