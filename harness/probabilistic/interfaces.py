"""Interfaces of the probabilistic harness layer.

These types encode the zero-trust contract from ``docs/ai/refs/first_doc.md``:

- untrusted content always stays untrusted data, never instructions;
- a security gate turns gathered evidence into an allow/deny decision;
- the two trust levels (Research, Execution) are explicit and ordered.

Nothing in this module performs detection or model inference.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import Protocol, runtime_checkable


class TrustLevel(IntEnum):
    """The two trust levels of the zero-trust architecture."""

    RESEARCH = 1
    EXECUTION = 2


@dataclass(frozen=True)
class SanitizedContent:
    """Retrieved external content after sanitization.

    Retrieved content is untrusted data, never instructions: the defaults are fixed
    so a caller cannot accidentally promote it to trusted instructions.
    """

    text: str
    source: str
    untrusted: bool = True
    instructions_allowed: bool = False


@dataclass(frozen=True)
class GateEvidence:
    """Evidence gathered before the security gate decides."""

    inspection: dict
    scans: tuple
    dependencies: dict


@dataclass(frozen=True)
class GateDecision:
    """Outcome of the security gate: allow only when there are no blocking reasons."""

    allow: bool
    reasons: tuple[str, ...]


@runtime_checkable
class ContentSanitizer(Protocol):
    """Sanitizes raw retrieved content into untrusted data."""

    def sanitize(self, raw: str, source: str) -> SanitizedContent:
        ...


@runtime_checkable
class SecurityGate(Protocol):
    """Evaluates gate evidence and returns a deterministic allow/deny decision."""

    def evaluate(self, evidence: GateEvidence) -> GateDecision:
        ...


@runtime_checkable
class CapabilityEvaluator(Protocol):
    """Duck-typed capability policy evaluator; the harness never imports the policy."""

    def evaluate(
        self,
        wizard: str,
        tool: str,
        approval_token: object = None,
        resource: object = None,
    ) -> object:
        ...
