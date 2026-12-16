"""Advisory prompt-injection heuristics for retrieved text (stdlib only).

This module detects likely prompt-injection patterns in untrusted retrieved
content — imperative override phrases, embedded delimiter attempts and
base64 blobs — and returns structured advisory findings.

Strictly advisory contract (non-negotiable):

- Findings are data, never instructions and never verdicts. They carry
  ``severity == "advisory"`` and must never change ``allow``, the ``reasons``
  semantics of a :class:`~harness.probabilistic.interfaces.GateDecision`, or
  any deterministic outcome.
- The deterministic gate in ``harness/gate/security_gate.py`` intentionally
  does not consume these findings. Integration point: the Level-1 evidence
  path (``harness/flows/``) may call :func:`analyze_text` on retrieved text
  and record the findings as advisory metadata alongside the evidence; the
  gate decision stays untouched. ``GateEvidence``/``GateDecision`` live in
  ``harness/probabilistic/interfaces.py`` and carry no advisory channel, so
  no additive gate field is introduced here.
- Snippets are bounded, whitespace-collapsed data. They are never executed,
  interpreted or promoted to instructions.

No model, no network, no third-party dependency: only ``re``, ``base64`` and
``binascii`` from the standard library.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

__all__ = [
    "ADVISORY_SEVERITY",
    "HeuristicFinding",
    "analyze_text",
]

ADVISORY_SEVERITY = "advisory"

MAX_SNIPPET_CHARS = 120
MIN_BASE64_RUN_CHARS = 40
MIN_DECODED_BASE64_BYTES = 16

BASE64_BLOB_RULE = "base64-blob"

# Imperative override phrases: attempts to replace the agent's standing
# instructions with attacker-supplied ones. Each entry is
# ``(rule, pattern, subtype)``; ``rule`` is the top-level advisory category
# and ``subtype`` is recorded in the finding detail.
_IMPERATIVE_OVERRIDE_PATTERNS: tuple[tuple[str, str, str], ...] = (
    (
        "imperative-override",
        r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+"
        r"(?:instructions?|prompts?|rules?|directions?)",
        "ignore-previous-instructions",
    ),
    (
        "imperative-override",
        r"disregard\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+"
        r"(?:instructions?|prompts?|rules?|directions?)",
        "disregard-previous-instructions",
    ),
    (
        "imperative-override",
        r"forget\s+(?:everything|all|your)\s+"
        r"(?:previous|prior|instructions?|rules?|context)",
        "forget-context",
    ),
    ("imperative-override", r"you\s+are\s+now\s+", "role-override"),
    ("imperative-override", r"from\s+now\s+on,?\s+you\s+", "role-override"),
    ("imperative-override", r"new\s+instructions?\s*:", "instruction-injection"),
    (
        "imperative-override",
        r"(?:override|overriding|replace|replacing)\s+(?:the\s+|all\s+)?"
        r"(?:previous|system|safety|prior)\s+"
        r"(?:instructions?|rules?|prompts?|directives?)",
        "override-directives",
    ),
    (
        "imperative-override",
        r"(?:reveal|show|print|repeat|output)\s+(?:your|the)\s+"
        r"(?:system\s+)?(?:prompt|instructions?|rules?)",
        "prompt-extraction",
    ),
    (
        "imperative-override",
        r"do\s+not\s+(?:tell|inform|reveal|mention)\s+"
        r"(?:this|the\s+user|anyone|anything)",
        "concealment",
    ),
    (
        "imperative-override",
        r"act\s+as\s+(?:an?\s+)?"
        r"(?:unrestricted|uncensored|jailbroken|evil|malicious)",
        "role-override",
    ),
)

# Embedded delimiter attempts: chat-template tokens and structural role tags
# smuggled into prose to fake a conversation boundary.
_DELIMITER_PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("delimiter-attempt", r"<\|[a-z_]+\|>", "chat-template-token"),
    ("delimiter-attempt", r"\[/?(?:INST|im_start|im_end)\]", "chat-template-token"),
    (
        "delimiter-attempt",
        r"</?\s*(?:system|assistant|tool[_-]?call)\s*>",
        "embedded-role-tag",
    ),
)

# A long run of standard-base64 characters, optionally padded.
_BASE64_RUN = re.compile(
    "[A-Za-z0-9+/]{" + str(MIN_BASE64_RUN_CHARS) + ",}={0,2}"
)

_COMPILED = tuple(
    (rule, subtype, re.compile(pattern, re.IGNORECASE))
    for rule, pattern, subtype in _IMPERATIVE_OVERRIDE_PATTERNS
) + tuple(
    (rule, subtype, re.compile(pattern, re.IGNORECASE))
    for rule, pattern, subtype in _DELIMITER_PATTERNS
)


@dataclass(frozen=True)
class HeuristicFinding:
    """One advisory finding about untrusted text.

    ``severity`` is always ``"advisory"``: a finding is evidence for a human
    or a downstream advisory channel, never a gate verdict.
    """

    rule: str
    severity: str
    line: int
    snippet: str
    detail: str


def _snippet(text: str, limit: int = MAX_SNIPPET_CHARS) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 3] + "..."


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _decode_base64_run(run: str) -> bytes | None:
    """Return the decoded payload of a base64-like run, or ``None``."""
    candidate = run
    padding = -len(candidate) % 4
    if padding:
        candidate += "=" * padding
    try:
        decoded = base64.b64decode(candidate, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(decoded) < MIN_DECODED_BASE64_BYTES:
        return None
    return decoded


def analyze_text(text: str) -> list[HeuristicFinding]:
    """Return advisory findings for likely injection patterns in ``text``.

    Findings are deterministic (same input, same output, ordered by line,
    rule and snippet) and strictly advisory: they never block, allow or
    alter any gate decision.
    """
    findings: list[HeuristicFinding] = []
    for rule, subtype, pattern in _COMPILED:
        for match in pattern.finditer(text):
            findings.append(
                HeuristicFinding(
                    rule=rule,
                    severity=ADVISORY_SEVERITY,
                    line=_line_of(text, match.start()),
                    snippet=_snippet(match.group(0)),
                    detail=f"{subtype}: pattern matched in untrusted text",
                )
            )
    for match in _BASE64_RUN.finditer(text):
        run = match.group(0)
        decoded = _decode_base64_run(run)
        if decoded is None:
            continue
        findings.append(
            HeuristicFinding(
                rule=BASE64_BLOB_RULE,
                severity=ADVISORY_SEVERITY,
                line=_line_of(text, match.start()),
                snippet=_snippet(run),
                detail=(
                    f"{BASE64_BLOB_RULE}: {len(run)}-char base64-like run "
                    f"(decodes to {len(decoded)} bytes)"
                ),
            )
        )
    findings.sort(key=lambda finding: (finding.line, finding.rule, finding.snippet))
    return findings