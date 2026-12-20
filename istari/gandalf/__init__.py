"""Gandalf: the deterministic security gate, scanners and advisory heuristics.

Thin facade over ``harness.gate``: the phase-5 integration contract
(``evaluate_gate`` / ``DeterministicSecurityGate``), the scanner wrappers
(semgrep, gitleaks, trivy) and the SHA-256 integrity helpers, plus the
advisory-only injection heuristics from ``harness.gate.heuristics``.

Every name here resolves to the same underlying harness callable; nothing
is reimplemented and no harness behavior changes. Heuristic findings stay
advisory metadata: they never change a gate decision or any exit code.
"""

from harness.gate import (
    DeterministicSecurityGate,
    GateDecision,
    GateEvidence,
    ScanResult,
    evaluate_gate,
    parse_gitleaks_report,
    parse_semgrep_output,
    parse_trivy_output,
    run_all_scanners,
    run_gitleaks,
    run_semgrep,
    run_trivy,
    sha256_bytes,
    sha256_file,
    sha256_tree,
    verify_manifest,
)
from harness.gate.heuristics import (
    ADVISORY_SEVERITY,
    HeuristicFinding,
    analyze_text,
)
from istari.gandalf.regression import (
    ADVERSARIAL_CATALOG,
    RegressionCaseResult,
    RegressionReport,
    render_markdown,
    run_adversarial_regression,
    run_local_regression,
)

__all__ = [
    "ADVERSARIAL_CATALOG",
    "ADVISORY_SEVERITY",
    "DeterministicSecurityGate",
    "GateDecision",
    "GateEvidence",
    "HeuristicFinding",
    "RegressionCaseResult",
    "RegressionReport",
    "ScanResult",
    "analyze_text",
    "evaluate_gate",
    "parse_gitleaks_report",
    "parse_semgrep_output",
    "parse_trivy_output",
    "render_markdown",
    "run_adversarial_regression",
    "run_all_scanners",
    "run_gitleaks",
    "run_local_regression",
    "run_semgrep",
    "run_trivy",
    "sha256_bytes",
    "sha256_file",
    "sha256_tree",
    "verify_manifest",
]