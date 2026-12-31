"""Deterministic security gate for phase 5 (static scan) of the acquisition protocol.

The gate is architecture-backed: it applies fixed, auditable policy rules to the
evidence gathered before execution. It never uses a model or a probabilistic
detector. No scanner or detector guarantees safety — these rules reduce risk and
the sandbox plus the trust boundary do the rest.

Blocking rules (any match denies; ``allow`` is decided by the blocking reasons
alone — see the reasons contract below):

1. Inspection evidence (``GateEvidence.inspection`` mapping):
   - ``sha256_manifest`` must be a non-empty mapping of relative path -> sha256;
     a missing or empty manifest blocks.
   - ``install_scripts``, ``hooks``, ``binaries``, ``symlinks`` and
     ``path_traversal`` block when non-empty.
   - ``integrity_mismatches`` (from ``verify_manifest``) blocks when non-empty.
   - Malformed inspection evidence blocks rather than being treated as clean.
2. Scan results (``GateEvidence.scans``, typically ``list[ScanResult]``):
   - a scan with ``ok is False`` blocks;
   - a scan with ``available is False`` is a graceful skip and does not block,
     but the decision records an explicit non-blocking ``not scanned`` status
     note for it (for example a missing Trivy database), so a skipped scan is
     never represented as a clean/no-vulnerabilities result;
   - secret findings (category ``secret``, or any finding from ``gitleaks``)
     block;
   - Semgrep findings with ERROR severity block;
   - Trivy vulnerability findings with HIGH or CRITICAL severity block;
   - malformed scan evidence blocks rather than being treated as clean.

The decision's ``reasons`` carry blocking reasons first, then non-blocking
status notes; ``allow`` is decided by the blocking reasons alone.

Security profiles (``DeterministicSecurityGate(profile=...)``):

- ``normal`` (default): the historical behavior above, unchanged.
- ``strict``: every scan entry must have actually run; an empty or absent
  ``scans`` list blocks, any scan that did not run (``available is
  False``, or malformed) adds a blocking reason, and every scanner in
  ``REQUIRED_SCANNERS`` (semgrep, gitleaks, trivy) must appear exactly once:
  a missing or duplicated mandatory scanner adds a blocking reason, so an
  incomplete collection can never pass as a complete evaluation.
- ``exploratory``: incomplete results are permitted, but the decision carries
  an explicit marker that the evaluation is incomplete and must never be
  presented as a security validation.

Deny-only invariant: a profile can only ADD blocking reasons or evidence
notes; it never relaxes an allow (same invariant as capability wiring).

Dependency evidence (``GateEvidence.dependencies``) is carried for the record;
vulnerability findings arrive through the Trivy scan result.
"""

from __future__ import annotations

from collections.abc import Mapping

from harness.gate.scanner_registry import SCANNERS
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

GATE_PROFILES = ("strict", "normal", "exploratory")

# Mandatory scanners for the strict profile (audit H2): each must appear
# exactly once in a strict evaluation. The names derive from the single
# scanner registry (S4, harness/gate/scanner_registry.py) — the list is
# declared once and cannot drift; the wrappers it describes are
# run_semgrep / run_gitleaks / run_trivy in harness/gate/scanners.py.
REQUIRED_SCANNERS = frozenset(spec.name for spec in SCANNERS)

STRICT_EMPTY_SCANS_REASON = (
    "scans: strict profile requires scan results "
    "(empty or absent scans block)"
)
EXPLORATORY_INCOMPLETE_MARKER = (
    "profile exploratory: evaluation incomplete; not a security validation"
)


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


def _scan_outcome(scan: object) -> tuple[list[str], str | None]:
    """Return ``(blocking reasons, not-scanned note)`` for one scan result.

    A scan that is not available produces no blocking reason but an explicit
    ``not scanned`` status note, so the skip is durable evidence and is never
    mistaken for a clean result.
    """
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
        return ([f"scan {label}: malformed scan evidence (never treated as clean)"], None)
    if not available:
        detail = _clean(summary) or "no summary"
        return ([], f"scan {label}: not scanned: {detail}")
    if not ok:
        detail = _clean(summary) or "no summary"
        return ([f"scan {name}: failed: {detail}"], None)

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
    return (reasons, None)


def _scans_outcomes(scans: object) -> tuple[list[str], list[str]]:
    """Return ``(blocking reasons, not-scanned notes)`` across all scan results."""
    if scans is None:
        return (
            ["scans: malformed scan evidence (expected a sequence of scan results)"],
            [],
        )
    if not isinstance(scans, (list, tuple)):
        try:
            scans = tuple(scans)  # type: ignore[arg-type]
        except TypeError:
            return (
                [
                    "scans: malformed scan evidence "
                    "(expected a sequence of scan results)"
                ],
                [],
            )
    blocking: list[str] = []
    notes: list[str] = []
    for scan in scans:
        scan_blocking, note = _scan_outcome(scan)
        blocking.extend(scan_blocking)
        if note is not None:
            notes.append(note)
    return (blocking, notes)


def _scan_entries(scans: object) -> list[object] | None:
    """Return the scan entries as a list, or ``None`` when not a sequence."""
    if scans is None:
        return []
    if isinstance(scans, (list, tuple)):
        return list(scans)
    try:
        return list(scans)
    except TypeError:
        return None


def _strict_scan_reasons(scans: object) -> list[str]:
    """Blocking reasons the strict profile adds: every scan must have run.

    An empty or absent scans list blocks, and any scan entry that did not
    actually run (``available`` is not ``True``, including malformed entries)
    adds a blocking reason. Malformed evidence already blocks on its own.

    Coverage (audit H2): every scanner in ``REQUIRED_SCANNERS`` must appear
    exactly once; a missing or duplicated mandatory scanner adds a blocking
    reason so an incomplete collection is never a complete evaluation.
    """
    entries = _scan_entries(scans)
    if entries is None:
        return []  # malformed evidence already blocks; nothing to add.
    if not entries:
        return [STRICT_EMPTY_SCANS_REASON]
    reasons: list[str] = []
    counts: dict[str, int] = {}
    for scan in entries:
        if getattr(scan, "available", None) is not True:
            name = getattr(scan, "name", None)
            label = name if isinstance(name, str) and name else "<unknown>"
            reasons.append(
                f"scan {label}: strict profile: "
                "scanner did not run (not scanned)"
            )
        name = getattr(scan, "name", None)
        if isinstance(name, str):
            counts[name] = counts.get(name, 0) + 1
    for required in sorted(REQUIRED_SCANNERS):
        count = counts.get(required, 0)
        if count == 0:
            reasons.append(
                f"scans: strict profile: required scanner missing: {required}"
            )
        elif count > 1:
            reasons.append(
                f"scans: strict profile: required scanner duplicated "
                f"({count} entries): {required}"
            )
    return reasons


def _exploratory_incomplete(scans: object) -> bool:
    """True when the exploratory profile must mark the evaluation incomplete."""
    entries = _scan_entries(scans)
    if entries is None or not entries:
        return True
    return any(getattr(scan, "available", None) is not True for scan in entries)


class DeterministicSecurityGate:
    """SecurityGate implementing the deterministic policy rules above.

    ``profile`` selects the security profile (see the module docstring):
    ``strict``, ``normal`` (default, historical behavior) or ``exploratory``.
    An unknown profile is rejected at construction. A profile can only ADD
    blocking reasons or evidence notes; it never relaxes an allow.
    """

    def __init__(self, profile: str = "normal") -> None:
        if profile not in GATE_PROFILES:
            raise ValueError(
                f"unknown gate profile {profile!r}; "
                f"expected one of {GATE_PROFILES}"
            )
        self.profile = profile

    def evaluate(self, evidence: GateEvidence) -> GateDecision:
        inspection = getattr(evidence, "inspection", None)
        scans = getattr(evidence, "scans", None)
        reasons = _inspection_reasons(inspection)
        scan_blocking, scan_notes = _scans_outcomes(scans)
        reasons.extend(scan_blocking)
        if self.profile == "strict":
            reasons.extend(_strict_scan_reasons(scans))
        allow = not reasons
        notes = list(scan_notes)
        if self.profile == "exploratory" and _exploratory_incomplete(scans):
            notes.append(EXPLORATORY_INCOMPLETE_MARKER)
        return GateDecision(allow=allow, reasons=tuple(reasons + notes))


def evaluate_gate(evidence: GateEvidence) -> GateDecision:
    """Evaluate gate evidence with the deterministic security gate."""
    return DeterministicSecurityGate().evaluate(evidence)
