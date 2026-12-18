"""Data models for the deterministic pipeline; every report is JSON-serializable."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def json_safe(value: Any) -> Any:
    """Convert arbitrary evidence values into JSON-serializable structures."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, (set, frozenset)):
        return [json_safe(item) for item in sorted(value, key=str)]
    if isinstance(value, (list, tuple)):
        return [json_safe(item) for item in value]
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return json_safe(to_dict())
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return json_safe(dataclasses.asdict(value))
    return str(value)


@dataclass
class Candidate:
    owner: str
    repo: str
    commit: str
    query: str = ""

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repo}"

    def to_dict(self) -> dict:
        return {
            "owner": self.owner,
            "repo": self.repo,
            "commit": self.commit,
            "query": self.query,
            "full_name": self.full_name,
        }


@dataclass
class PhaseResult:
    number: int
    name: str
    passed: bool
    condition: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "number": self.number,
            "name": self.name,
            "passed": self.passed,
            "condition": self.condition,
            "evidence": json_safe(self.evidence),
        }


@dataclass
class PipelineResult:
    candidate: Candidate
    phases: list[PhaseResult]
    passed: bool
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "candidate": self.candidate.to_dict(),
            "passed": self.passed,
            "phases": [phase.to_dict() for phase in self.phases],
            "evidence": json_safe(self.evidence),
        }


@dataclass
class CapabilityRequest:
    """Optional capability request evaluated by the deny-only capability check."""

    wizard: str
    tool: str
    resource: str | None = None
    approval_token: str | None = None


@dataclass
class PipelineContext:
    candidate: Candidate
    workdir: Path
    evidence: dict = field(default_factory=dict)
    capability_policy: object | None = None
    capability_request: CapabilityRequest | None = None
