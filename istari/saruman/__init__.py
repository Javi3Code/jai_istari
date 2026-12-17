"""Saruman: the deterministic pipeline, integrity verification and report normalization.

Thin facade over three existing harness surfaces:

- ``harness.deterministic`` — the nine-phase ordered pipeline
  (``Pipeline``, ``PhaseAdapters``, models, ``PHASES``) and the sandboxed
  evaluation driver ``run_evaluation``;
- ``harness.gate.integrity`` — SHA-256 helpers and manifest verification;
- ``harness.flows.normalize_report`` — normalization of already-produced
  scanner JSON into one stable evidence document.

Planned, not wired: provenance and SBOM tooling (e.g. cosign signature
verification, Syft SBOM generation, GUAC graph) is recorded in the research
log as a planned extension; nothing here invokes or wires those tools. The
designed, inert provenance/SBOM gate contract lives in
:mod:`istari.saruman.provenance` and is re-exported below.
"""

from harness.deterministic.models import (
    Candidate,
    PhaseResult,
    PipelineContext,
    PipelineResult,
)
from harness.deterministic.phases import PHASES, PhaseSpec
from harness.deterministic.pipeline import ADAPTER_NAMES, PhaseAdapters, Pipeline
from harness.flows.evaluate_repo import run_evaluation
from harness.flows.normalize_report import (
    SCANNER_NAMES,
    RunnerResult,
    normalize_report,
    render_markdown,
)
from harness.gate.integrity import (
    sha256_bytes,
    sha256_file,
    sha256_tree,
    verify_manifest,
)
from istari.saruman.provenance import (
    Artifact,
    ProvenanceError,
    ProvenanceRecord,
    describe as describe_provenance,
    evaluate_provenance,
)

__all__ = [
    "ADAPTER_NAMES",
    "Artifact",
    "ProvenanceError",
    "ProvenanceRecord",
    "describe_provenance",
    "evaluate_provenance",
    "PHASES",
    "SCANNER_NAMES",
    "Candidate",
    "PhaseAdapters",
    "PhaseResult",
    "PhaseSpec",
    "Pipeline",
    "PipelineContext",
    "PipelineResult",
    "RunnerResult",
    "normalize_report",
    "render_markdown",
    "run_evaluation",
    "sha256_bytes",
    "sha256_file",
    "sha256_tree",
    "verify_manifest",
]