"""Deterministic security gate for phase 5 (static scan) of the acquisition protocol.

The gate is architecture-backed: it applies fixed, auditable policy rules to the
evidence gathered before execution. It never uses a model or a probabilistic
detector. No scanner or detector guarantees safety — these rules reduce risk and
the sandbox plus the trust boundary do the rest.

Blocking rules (any match denies; ``allow = not reasons``):

1. Inspection evidence (``GateEvidence.inspection`` mapping):
   - ``sha256_manifest`` must be a non-empty mapping of relative path -> sha256;
     a missing or empty manifest blocks.
   - ``install_scripts``, ``hooks``, ``binaries``, ``symlinks`` and
     ``path_traversal`` block when non-empty.
   - ``integrity_mismatches`` (from ``verify_manifest``) blocks when non-empty.
   - Malformed inspection evidence blocks rather than being treated as clean.
2. Scan results (``GateEvidence.scans``, typically ``list[ScanResult]``):
   - a scan with ``ok is False`` blocks;
   - a scan with ``available is False`` is a graceful skip and does not block;
   - secret findings (category ``secret``, or any finding from ``gitleaks``)
     block;
   - Semgrep findings with ERROR severity block;
   - Trivy vulnerability findings with HIGH or CRITICAL severity block;
   - malformed scan evidence blocks rather than being treated as clean.

Dependency evidence (``GateEvidence.dependencies``) is carried for the record;
vulnerability findings arrive through the Trivy scan result.
"""

from __future__ import annotations

from collections.abc import Mapping

from harness.probabilistic.interfaces import GateDecision, GateEvidence

INSPECTION_FLAGS = (
    "install_scripts",
    "hooks",
    "binaries",
    "symlinks",
    "path_traversal",
)
BLOCKING_VULN_SEVERITIES = frozenset({"high", "critical"})
MAX_PREVIEW_ITEMS = 5
MAX_ITEM_CHARS = 120


def _clean(value: object, limit: int = MAX_ITEM_CHARS) -> str:
    text = " ".join(str(value).split())
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _entries(value: object) -> list[str]:
    """Normalize an inspection flag value into a deterministic list of entries."""
    if value is None:
        return []
    if isinstance(value, bool):
        return ["flagged"] if value else []
    if isinstance(value, Mapping):
        return [
            f"{_clean(key)}={_clean(value[key])}"
            for key in sorted(value, key=str)
        ]
    if isinstance(value, str):
        return [_clean(value)] if value.strip() else []
    if isinstance(value, (set, frozenset)):
        return sorted(_clean(item) for item in value)
    if isinstance(value, (list, tuple)):
        return [_clean(item) for item in value]
    if isinstance(value, int) and value == 0:
        return []
    return [_clean(value)]


def _preview(items: list[str]) -> str:
    shown = ", ".join(items[:MAX_PREVIEW_ITEMS])
    extra = len(items) - MAX_PREVIEW_ITEMS
    if extra > 0:
        return f"{shown} (+{extra} more)"
    return shown


def _inspection_reasons(inspection: object) -> list[str]:
    if not isinstance(inspection, Mapping):
        return ["inspection: malformed inspection evidence (expected a mapping)"]
    reasons: list[str] = []
    manifest = inspection.get("sha256_manifest")
    if not isinstance(manifest, Mapping) or not manifest:
        reasons.append("inspection: SHA-256 manifest missing")
    for flag in INSPECTION_FLAGS:
        entries = _entries(inspection.get(flag))
        if entries:
            reasons.append(f"inspection: {flag} present: {_preview(entries)}")
    mismatches = _entries(inspection.get("integrity_mismatches"))
    if mismatches:
        reasons.append(f"inspection: integrity mismatches: {_preview(mismatches)}")
    return reasons


def _scan_reasons(scan: object) -> list[str]:
    name = getattr(scan, "name", None)
    available = getattr(scan, "available", None)
    ok = getattr(scan, "ok", None)
    findings = getattr(scan, "findings", None)
    summary = getattr(scan, "summary", "")
    label = name if isinstance(name, str) and name else "<unknown>"
    if (
        not isinstance(name, str)
        or not isinstance(available, bool)
        or not isinstance(ok, bool)
        or not isinstance(findings, (list, tuple))
    ):
        return [f"scan {label}: malformed scan evidence (never treated as clean)"]
    if not available:
        return []
    if not ok:
        detail = _clean(summary) or "no summary"
        return [f"scan {name}: failed: {detail}"]

    secrets: list[str] = []
    sast_errors: list[str] = []
    high_vulns: list[str] = []
    malformed = False
    for finding in findings:
        if not isinstance(finding, Mapping):
            malformed = True
            continue
        severity = str(finding.get("severity", "")).strip().lower()
        category = str(finding.get("category", "")).strip().lower()
        where = _clean(finding.get("where", "?")) or "?"
        if category == "secret" or name == "gitleaks":
            secrets.append(where)
        elif name == "trivy" and category == "vuln" and severity in BLOCKING_VULN_SEVERITIES:
            high_vulns.append(where)
        elif name == "semgrep" and severity == "error":
            sast_errors.append(where)

    reasons: list[str] = []
    if secrets:
        reasons.append(
            f"scan {name}: {len(secrets)} secret finding(s): {_preview(secrets)}"
        )
    if sast_errors:
        reasons.append(
            f"scan {name}: {len(sast_errors)} ERROR severity finding(s): "
            f"{_preview(sast_errors)}"
        )
    if high_vulns:
        reasons.append(
            f"scan {name}: {len(high_vulns)} HIGH/CRITICAL vulnerability finding(s): "
            f"{_preview(high_vulns)}"
        )
    if malformed:
        reasons.append(
            f"scan {name}: malformed finding entries present (never treated as clean)"
        )
    return reasons


def _scans_reasons(scans: object) -> list[str]:
    if scans is None:
        return ["scans: malformed scan evidence (expected a sequence of scan results)"]
    if not isinstance(scans, (list, tuple)):
        try:
            scans = tuple(scans)  # type: ignore[arg-type]
        except TypeError:
            return [
                "scans: malformed scan evidence (expected a sequence of scan results)"
            ]
    reasons: list[str] = []
    for scan in scans:
        reasons.extend(_scan_reasons(scan))
    return reasons


class DeterministicSecurityGate:
    """SecurityGate implementing the deterministic policy rules above."""

    def evaluate(self, evidence: GateEvidence) -> GateDecision:
        inspection = getattr(evidence, "inspection", None)
        scans = getattr(evidence, "scans", None)
        reasons = _inspection_reasons(inspection)
        reasons.extend(_scans_reasons(scans))
        return GateDecision(allow=not reasons, reasons=tuple(reasons))


def evaluate_gate(evidence: GateEvidence) -> GateDecision:
    """Evaluate gate evidence with the deterministic security gate."""
    return DeterministicSecurityGate().evaluate(evidence)
