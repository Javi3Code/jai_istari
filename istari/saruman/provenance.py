"""Saruman provenance gate: designed, inert contract.

This module is a DESIGN record for the planned Saruman provenance/SBOM gate
(Loop 3 of the self-improvement spec). It defines the shape of a provenance
record — artifact identity, SBOM presence, signature verification, SLSA
level — and a deterministic decision function, but it implements nothing
executable:

- no signing or signature verification is performed; no cosign, Syft,
  SLSA verifier or GUAC tool is installed or wired;
- no subprocess is spawned and no external tool is invoked;
- no network access of any kind;
- no file is read or written at import time;
- :func:`evaluate_provenance` only inspects the record it is given and
  returns a decision; it never executes anything.

Offline verification with real tooling is a planned extension, recorded in
the research log; see :func:`describe`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

__all__ = [
    "ProvenanceError",
    "Artifact",
    "ProvenanceRecord",
    "evaluate_provenance",
    "describe",
]

# SHA-256 digests are exactly 64 lowercase hex characters.
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")

MIN_SLSA_LEVEL = 0
MAX_SLSA_LEVEL = 4
# A record is allowed only at SLSA level 1 or above.
MIN_ALLOWED_SLSA_LEVEL = 1


class ProvenanceError(ValueError):
    """Raised when a provenance input violates the design contract."""


@dataclass(frozen=True)
class Artifact:
    """Identity of one artifact under provenance review. Inert: nothing is
    hashed, fetched or verified by this class; it only records the identity.
    """

    name: str
    sha256: str
    source: str

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> "Artifact":
        if not isinstance(self.name, str) or not self.name.strip():
            raise ProvenanceError("name must be a non-empty string")
        if not isinstance(self.source, str) or not self.source.strip():
            raise ProvenanceError("source must be a non-empty string")
        if not isinstance(self.sha256, str) or not _SHA256_PATTERN.match(
            self.sha256
        ):
            raise ProvenanceError(
                "sha256 must be exactly 64 lowercase hex characters"
            )
        return self


@dataclass(frozen=True)
class ProvenanceRecord:
    """One provenance record: an artifact plus its SBOM, signature and SLSA
    evidence. Inert: the flags are recorded claims, not results of any
    verification performed here.
    """

    artifact: Artifact
    sbom_present: bool
    signature_verified: bool
    slsa_level: int

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> "ProvenanceRecord":
        if not isinstance(self.artifact, Artifact):
            raise ProvenanceError("artifact must be an Artifact")
        self.artifact.validate()
        if not isinstance(self.sbom_present, bool):
            raise ProvenanceError("sbom_present must be a bool")
        if not isinstance(self.signature_verified, bool):
            raise ProvenanceError("signature_verified must be a bool")
        if not isinstance(self.slsa_level, int) or isinstance(
            self.slsa_level, bool
        ):
            raise ProvenanceError("slsa_level must be an int")
        if not MIN_SLSA_LEVEL <= self.slsa_level <= MAX_SLSA_LEVEL:
            raise ProvenanceError(
                f"slsa_level must be between {MIN_SLSA_LEVEL} "
                f"and {MAX_SLSA_LEVEL}"
            )
        if self.signature_verified and not self.sbom_present:
            raise ProvenanceError(
                "signature_verified=True requires sbom_present=True"
            )
        return self


def evaluate_provenance(record: ProvenanceRecord) -> dict[str, Any]:
    """Return a deterministic decision for one provenance record.

    The record is allowed only when the signature is verified, an SBOM is
    present and the SLSA level is at least 1; otherwise the decision is a
    deny carrying the reasons. Pure inspection: nothing is executed, no tool
    is invoked and no state is changed.
    """
    record.validate()
    reasons: list[str] = []
    if not record.signature_verified:
        reasons.append("signature_not_verified")
    if not record.sbom_present:
        reasons.append("sbom_missing")
    if record.slsa_level < MIN_ALLOWED_SLSA_LEVEL:
        reasons.append("slsa_level_below_1")
    return {
        "allowed": not reasons,
        "reasons": reasons,
        "slsa_level": record.slsa_level,
    }


def describe() -> dict[str, Any]:
    """Truthfully describe what this module is and is not."""
    return {
        "module": "istari.saruman.provenance",
        "status": "designed-inert",
        "wired_tools": [],
        "planned_tools": ["cosign", "syft", "slsa-verifier", "guac"],
        "notes": [
            "Cosign, Syft, SLSA verifier and GUAC tooling are not "
            "installed or wired; this is a designed contract only.",
            "evaluate_provenance inspects recorded claims and returns a "
            "decision; it never signs, verifies with external tools, spawns "
            "processes or touches the network.",
            "Offline verification with real provenance tooling is planned "
            "as a future extension and is not implemented here.",
        ],
    }