"""Deterministic security gate: the first priority suite as an end-to-end gate.

Exports the phase-5 integration contract used by the pipeline and workflows:
``evaluate_gate(evidence) -> GateDecision``, ``DeterministicSecurityGate``,
``GateEvidence``, ``GateDecision``, the scanner wrappers and SHA-256 helpers.
"""

from harness.probabilistic.interfaces import GateDecision, GateEvidence

from .integrity import sha256_bytes, sha256_file, sha256_tree, verify_manifest
from .scanners import (
    ScanResult,
    parse_gitleaks_report,
    parse_semgrep_output,
    parse_trivy_output,
    run_all_scanners,
    run_gitleaks,
    run_semgrep,
    run_trivy,
)
from .security_gate import DeterministicSecurityGate, evaluate_gate

__all__ = [
    "DeterministicSecurityGate",
    "GateDecision",
    "GateEvidence",
    "ScanResult",
    "evaluate_gate",
    "parse_gitleaks_report",
    "parse_semgrep_output",
    "parse_trivy_output",
    "run_all_scanners",
    "run_gitleaks",
    "run_semgrep",
    "run_trivy",
    "sha256_bytes",
    "sha256_file",
    "sha256_tree",
    "verify_manifest",
]
