"""Saruman: the deterministic pipeline, integrity verification and report normalization.

Thin facade over three existing harness surfaces:

- ``harness.deterministic`` — the nine-phase ordered pipeline
  (``Pipeline``, ``PhaseAdapters``, models, ``PHASES``) and the sandboxed
  evaluation driver ``run_evaluation``;
- ``harness.gate.integrity`` — SHA-256 helpers and manifest verification;
- ``harness.flows.normalize_report`` — normalization of already-produced
  scanner JSON into one stable evidence document.

Local SBOM tooling is implemented: :mod:`istari.saruman.sbom` builds a
deterministic offline SBOM/manifest over regular files (sorted relative
paths, byte sizes, SHA-256 digests) with an operator CLI at
``python3 -m istari.saruman``. Additionally, :mod:`istari.saruman.cyclonedx`
builds an offline CycloneDX 1.5 JSON component/dependency SBOM from Python
ecosystem manifests (requirements.txt, pyproject.toml) with generation and
verification CLI modes (audit A8). Provenance verification is implemented
in :mod:`istari.saruman.provenance`, the consumption point: offline
SHA-256 digest verification against the Saruman SBOM manifest, offline
parsing of in-toto/SLSA attestations and cosign/Sigstore bundles
(structural checks only — cryptographic signature verification requires a
granted verifier), and external verifier tools (cosign, syft,
slsa-verifier, guac) that are never auto-installed, downloaded or
auto-run and execute only via explicit operator-granted invocations
carrying the tool path/command. Composition is deny-only (failed checks
only add blocking reasons) and fail-closed: a missing, unavailable or
timing-out verifier is reported, never silently passed. The record
contract (:class:`Artifact`, :class:`ProvenanceRecord`,
:func:`evaluate_provenance`) is re-exported below.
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
from istari.saruman.cyclonedx import (
    CycloneDxError,
    build_cyclonedx,
    describe_cyclonedx,
    load_cyclonedx,
    verify_cyclonedx,
    write_cyclonedx,
)
from istari.saruman.provenance import (
    Artifact,
    ProvenanceError,
    ProvenanceRecord,
    describe as describe_provenance,
    evaluate_provenance,
)
from istari.saruman.sbom import (
    SBOM_SCHEMA,
    SbomError,
    build_sbom,
    describe as describe_sbom,
    load_manifest,
    verify_root,
    write_manifest,
)

__all__ = [
    "ADAPTER_NAMES",
    "Artifact",
    "CycloneDxError",
    "ProvenanceError",
    "ProvenanceRecord",
    "SBOM_SCHEMA",
    "SbomError",
    "build_cyclonedx",
    "build_sbom",
    "describe_cyclonedx",
    "describe_provenance",
    "describe_sbom",
    "evaluate_provenance",
    "load_cyclonedx",
    "load_manifest",
    "verify_cyclonedx",
    "verify_root",
    "write_cyclonedx",
    "write_manifest",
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