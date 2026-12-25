"""Human-only alert digest/triage and defensive-improvement task proposals.

W4 T4.3 + T4.4 (``odd/tasks/istari-wave-10-roadmap.md``, Line B): turn
advisory intake (``collect_advisories``) and dependency-exposure results
(``check_exposure``) into a deterministic, human-only alert digest and into
ODD defensive-improvement task proposals.

Trust boundary (binding on this module):

- Advisory and exposure inputs are untrusted data. Every title/summary is
  sanitized through ``harness.probabilistic.sanitizer.clean_untrusted_text``
  and quoted through ``untrusted_markdown_quote``: retrieved text is data,
  never instructions, and never becomes an instruction to this module or to
  any agent downstream.
- This module never issues a verdict. Allow/deny authority stays with the
  Gandalf deterministic gate (``verdict_authority:
  "gandalf_deterministic_gate"`` on every output).
- No auto-remediation, no auto-execution, no dependency updates, no network
  egress and no authority grants are performed or implied. Every digest is
  ``advisory_only: True`` with ``escalation: "human"``, and every task
  proposal requires owner approval.
- Skip is never clean: a skipped or failed advisory/exposure collection is
  recorded in ``open_questions`` and never presented as a clean pass; an
  empty digest is ``status: "no_signal"`` and never claims the tree or its
  dependencies are free of vulnerabilities.

Input contract (approved derived contract, parent-approved 2026-12):

- ``items`` is an iterable of AdvisoryItem-like objects (mappings or
  attribute objects) with required fields ``id``, ``source``, ``title``,
  ``summary``, ``severity`` and optional ``affected``/``component``,
  ``category``, ``fixed_version``. It may also be the ``collect_advisories``
  result mapping with ``items``, ``not_fetched``, ``egress``, ``status``,
  ``ok``/``checked`` keys.
- ``exposures`` is an iterable of exposure entries with required ``component``
  and ``severity`` and optional ``id``, ``status`` (``present``/``absent``/
  ``skipped``), ``fixed_version``, ``source``, ``installed_version``,
  ``occurrences``, ``evidence_ref``, ``version_match``. It may also be the
  ``check_exposure`` result mapping with ``exposures``, ``not_checked``,
  ``checked``, ``status``, ``ok``, ``skip_is_not_clean`` keys.
- Items missing required fields are fail-closed: they are excluded from the
  digest and recorded in ``open_questions``, never silently dropped.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping

from harness.probabilistic.sanitizer import (
    clean_untrusted_text,
    untrusted_markdown_quote,
)

VERDICT_AUTHORITY = "gandalf_deterministic_gate"
ESCALATION_HUMAN = "human"

# Severity order for triage: critical > high > medium > low > unknown.
SEVERITY_ORDER = ("critical", "high", "medium", "low")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}
SEVERITY_RANK["unknown"] = len(SEVERITY_ORDER)

IMMEDIATE_SEVERITIES = frozenset({"critical", "high"})

# Harness risk vocabulary (orchestrator contract, items 1-6). Every task
# proposal carries a non-empty ``Risk: item N (...)`` line; unknown categories
# fail closed to item 2 (security).
RISK_VOCABULARY = {
    "data": (1, "data/irreversible effects"),
    "security": (2, "security"),
    "contract": (3, "changing/removing consumed contracts"),
    "concurrency": (4, "concurrency"),
    "dependency": (5, "delivery/environment/dependencies"),
    "testing": (6, "no test catches regression"),
}
DEFAULT_RISK_ITEM = (2, "security")

_ADVISORY_REQUIRED_FIELDS = ("id", "source", "title", "summary", "severity")

_NO_SIGNAL_NOTE = (
    "no alerts in this digest; absence of signal is not a clean result and "
    "is not a security guarantee"
)
_SIGNAL_NOTE = (
    "alerts require human review; this digest is advisory-only and is not a "
    "verdict"
)


# ---------------------------------------------------------------------------
# Field access and normalization (duck-typed: mappings or attribute objects)
# ---------------------------------------------------------------------------


def _field(obj, name, default=None):
    """Read ``name`` from a mapping or an attribute object."""
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _text(value) -> str:
    """Coerce to a stripped string; ``None`` becomes the empty string."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    return str(value).strip()


def _normalize_severity(value) -> str:
    text = _text(value).lower()
    return text if text in SEVERITY_RANK else "unknown"


def _normalize_category(value) -> str:
    text = _text(value).lower()
    return text if text in RISK_VOCABULARY else "other"


def _component(item) -> str:
    """Component from ``component``, else the first ``affected`` entry."""
    component = _text(_field(item, "component"))
    if component:
        return component
    affected = _field(item, "affected")
    if isinstance(affected, (list, tuple)) and affected:
        return _text(affected[0])
    return ""


def _route_for(severity: str) -> str:
    if severity in IMMEDIATE_SEVERITIES:
        return "immediate_human_review"
    return "periodic_human_review"


# ---------------------------------------------------------------------------
# Stable evidence identifiers
# ---------------------------------------------------------------------------


def stable_evidence_id(item) -> str:
    """Deterministic evidence identifier for one advisory/exposure item.

    SHA-256 over ``source + "\\0" + id + "\\0" + component`` (no random or
    time component), truncated to 16 hex characters and prefixed ``adv-``.
    Identical inputs always yield the same identifier, which makes dedup
    stable across runs. Raises ``ValueError`` when ``source`` or ``id`` is
    missing or empty: an evidence identifier is never fabricated.
    """
    source = _text(_field(item, "source"))
    evidence_ref = _text(_field(item, "id"))
    if not source or not evidence_ref:
        raise ValueError(
            "stable_evidence_id requires non-empty 'source' and 'id' fields"
        )
    component = _component(item)
    payload = f"{source}\0{evidence_ref}\0{component}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
    return f"adv-{digest}"


# ---------------------------------------------------------------------------
# Input normalization (collect_advisories / check_exposure result shapes)
# ---------------------------------------------------------------------------


def _advisory_inputs(items):
    """Normalize the ``items`` argument; returns (entries, open_questions)."""
    questions: list[str] = []
    if items is None:
        return [], questions
    if isinstance(items, Mapping):
        raw_list = items.get("items")
        if raw_list is None:
            raw_list = []
        if not isinstance(raw_list, (list, tuple)):
            questions.append(
                "collect_advisories result: 'items' is not a list; treated "
                "as empty (no clean claim is made)"
            )
            raw_list = []
        entries = list(raw_list)
        not_fetched = items.get("not_fetched")
        if not_fetched:
            count = (
                len(not_fetched)
                if isinstance(not_fetched, (list, tuple))
                else not_fetched
            )
            questions.append(
                f"collect_advisories reported not_fetched={count}; the "
                "absence of advisories is not a clean result"
            )
        egress = _text(items.get("egress")).lower()
        if egress and egress != "none":
            questions.append(
                f"collect_advisories reported egress={egress}; retrieved "
                "content remains untrusted data regardless of egress"
            )
        ok = items.get("ok", items.get("checked"))
        status = _text(items.get("status")).lower()
        if ok is False or status in ("skipped", "failed", "error"):
            questions.append(
                f"collect_advisories did not complete successfully "
                f"(ok={ok!r}, status={status!r}); no clean claim is made "
                "from this run"
            )
        return entries, questions
    try:
        return list(items), questions
    except TypeError:
        questions.append(
            "items input is not iterable; treated as empty (no clean claim "
            "is made)"
        )
        return [], questions


def _exposure_inputs(exposures):
    """Normalize the ``exposures`` argument; returns (entries, questions)."""
    questions: list[str] = []
    if exposures is None:
        return [], questions
    if isinstance(exposures, Mapping):
        raw_list = exposures.get("exposures")
        if raw_list is None:
            raw_list = []
        if not isinstance(raw_list, (list, tuple)):
            questions.append(
                "check_exposure result: 'exposures' is not a list; treated "
                "as empty (no clean claim is made)"
            )
            raw_list = []
        entries = list(raw_list)
        checked = exposures.get("checked")
        status = _text(exposures.get("status")).lower()
        skip_is_not_clean = exposures.get("skip_is_not_clean")
        ok = exposures.get("ok")
        if (
            checked is False
            or status == "skipped"
            or skip_is_not_clean is True
            or ok is False
        ):
            questions.append(
                "exposure check did not run or was skipped (skip is not "
                "clean); no clean claim and no alerts are fabricated from a "
                "skipped check"
            )
        not_checked = exposures.get("not_checked")
        if not_checked:
            count = (
                len(not_checked)
                if isinstance(not_checked, (list, tuple))
                else not_checked
            )
            questions.append(
                f"check_exposure reported not_checked={count}; the absence "
                "of exposure findings is not a clean result"
            )
        return entries, questions
    try:
        return list(exposures), questions
    except TypeError:
        questions.append(
            "exposures input is not iterable; treated as empty (no clean "
            "claim is made)"
        )
        return [], questions


# ---------------------------------------------------------------------------
# Alert construction
# ---------------------------------------------------------------------------


def _advisory_alert(entry, open_questions):
    """Build one sanitized alert from an AdvisoryItem-like entry.

    Returns ``None`` (and records an open question) when a required field is
    missing: fail-closed, never silently dropped.
    """
    missing = [
        name
        for name in _ADVISORY_REQUIRED_FIELDS
        if not _text(_field(entry, name))
    ]
    if missing:
        open_questions.append(
            f"advisory item skipped: missing required field(s) {missing}; "
            "never silently dropped"
        )
        return None
    source = _text(_field(entry, "source"))
    evidence_ref = _text(_field(entry, "id"))
    severity = _normalize_severity(_field(entry, "severity"))
    component = _component(entry)
    payload = {"source": source, "id": evidence_ref, "component": component}
    evidence_id = stable_evidence_id(payload)
    return {
        "evidence_id": evidence_id,
        "id": evidence_ref,
        "source": clean_untrusted_text(source),
        "component": clean_untrusted_text(component),
        "category": _normalize_category(_field(entry, "category")),
        "severity": severity,
        "title": clean_untrusted_text(_text(_field(entry, "title"))),
        "summary": clean_untrusted_text(_text(_field(entry, "summary"))),
        "route": _route_for(severity),
        "fixed_version": _text(_field(entry, "fixed_version")),
    }


def _exposure_alert(entry, open_questions):
    """Build one sanitized alert from an exposure entry, or ``None``.

    ``present`` becomes a dependency alert; ``absent`` produces no alert;
    ``skipped`` (or a missing/unknown status) is fail-closed: recorded in
    ``open_questions``, never an alert and never a clean claim.
    """
    component = _text(_field(entry, "component"))
    severity_raw = _text(_field(entry, "severity"))
    if not component:
        open_questions.append(
            "exposure entry skipped: missing required 'component'; never "
            "silently dropped"
        )
        return None
    if not severity_raw:
        open_questions.append(
            f"exposure entry skipped: missing required 'severity' "
            f"(component={component!r}); never silently dropped"
        )
        return None
    status = _text(_field(entry, "status")).lower()
    if not status and _field(entry, "present_in_tree") is True:
        # The check_exposure module marks present findings with
        # ``present_in_tree: True`` instead of a ``status`` field; an
        # undeclared-but-explicitly-present entry is a present exposure.
        status = "present"
    if not status:
        open_questions.append(
            f"exposure entry skipped: no 'status' declared "
            f"(component={component!r}); an undeclared exposure is never "
            "presented as present or absent"
        )
        return None
    if status == "skipped":
        open_questions.append(
            f"exposure check skipped for component={component!r} (skip is "
            "not clean); no alert and no clean claim"
        )
        return None
    if status == "absent":
        return None
    if status != "present":
        open_questions.append(
            f"exposure entry has unknown status {status!r} "
            f"(component={component!r}); skipped fail-closed"
        )
        return None
    severity = _normalize_severity(severity_raw)
    evidence_ref = _text(_field(entry, "id")) or f"exposure:{component}:{severity}"
    source = _text(_field(entry, "source")) or "exposure-check"
    payload = {"source": source, "id": evidence_ref, "component": component}
    evidence_id = stable_evidence_id(payload)
    fixed_version = _text(_field(entry, "fixed_version"))
    summary_parts = [f"Component {component} is present in the dependency tree."]
    if fixed_version:
        summary_parts.append(f"Fixed version: {fixed_version}.")
    summary_parts.append(
        "Human review required; no dependency update is performed or implied."
    )
    return {
        "evidence_id": evidence_id,
        "id": evidence_ref,
        "source": clean_untrusted_text(source),
        "component": clean_untrusted_text(component),
        "category": "dependency",
        "severity": severity,
        "title": clean_untrusted_text(f"Dependency exposure: {component}"),
        "summary": clean_untrusted_text(" ".join(summary_parts)),
        "route": _route_for(severity),
        "fixed_version": fixed_version,
    }


# ---------------------------------------------------------------------------
# Digest
# ---------------------------------------------------------------------------


def build_alert_digest(items=(), exposures=(), *, max_alerts=100) -> dict:
    """Build the deterministic human-only alert digest.

    Sanitizes every title/summary through ``clean_untrusted_text`` (retrieved
    text is data, never instructions), deduplicates by ``stable_evidence_id``,
    sorts by severity (critical > high > medium > low > unknown) then evidence
    id, routes ``critical``/``high`` to ``immediate_human_review`` and the
    rest to ``periodic_human_review``, and truncates to ``max_alerts`` with an
    open question when truncated. The digest carries ``advisory_only: True``,
    ``escalation: "human"``, ``auto_remediation: False``,
    ``verdict_authority: "gandalf_deterministic_gate"``, ``evidence_ids`` and
    ``open_questions``. An empty or skipped input yields ``status:
    "no_signal"`` with a note that never claims a clean result.
    """
    if not isinstance(max_alerts, int) or isinstance(max_alerts, bool) or max_alerts < 0:
        raise ValueError("max_alerts must be a non-negative integer")

    open_questions: list[str] = []
    advisory_entries, advisory_questions = _advisory_inputs(items)
    open_questions.extend(advisory_questions)
    exposure_entries, exposure_questions = _exposure_inputs(exposures)
    open_questions.extend(exposure_questions)

    if not advisory_entries and not exposure_entries:
        open_questions.append(
            "no advisory or exposure inputs were provided or collected; "
            "nothing was checked"
        )

    alerts: list[dict] = []
    seen_ids: set[str] = set()
    duplicates = 0
    for entry in advisory_entries:
        alert = _advisory_alert(entry, open_questions)
        if alert is None:
            continue
        if alert["evidence_id"] in seen_ids:
            duplicates += 1
            continue
        seen_ids.add(alert["evidence_id"])
        alerts.append(alert)
    for entry in exposure_entries:
        alert = _exposure_alert(entry, open_questions)
        if alert is None:
            continue
        if alert["evidence_id"] in seen_ids:
            duplicates += 1
            continue
        seen_ids.add(alert["evidence_id"])
        alerts.append(alert)

    alerts.sort(key=lambda alert: (SEVERITY_RANK[alert["severity"]], alert["evidence_id"]))

    truncated = 0
    if len(alerts) > max_alerts:
        truncated = len(alerts) - max_alerts
        alerts = alerts[:max_alerts]
        open_questions.append(
            f"digest truncated to max_alerts={max_alerts}; {truncated} "
            "alert(s) omitted; the digest is not a complete inventory"
        )

    by_severity: dict[str, int] = {}
    for alert in alerts:
        by_severity[alert["severity"]] = by_severity.get(alert["severity"], 0) + 1

    status = "signal" if alerts else "no_signal"
    return {
        "status": status,
        "status_note": _SIGNAL_NOTE if alerts else _NO_SIGNAL_NOTE,
        "advisory_only": True,
        "escalation": ESCALATION_HUMAN,
        "auto_remediation": False,
        "verdict_authority": VERDICT_AUTHORITY,
        "alerts": alerts,
        "evidence_ids": [alert["evidence_id"] for alert in alerts],
        "open_questions": open_questions,
        "counts": {
            "alerts": len(alerts),
            "duplicates_removed": duplicates,
            "truncated": truncated,
            "by_severity": by_severity,
        },
    }


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------


def _table_cell(text: str) -> str:
    """Single-line, pipe-escaped cell for the Markdown severity table."""
    return clean_untrusted_text(_text(text)).replace("|", "\\|")


def render_alert_markdown(digest, *, generated_at=None) -> str:
    """Render a digest as reproducible Markdown.

    Deterministic by default: with ``generated_at=None`` no timestamp is
    emitted, so the same digest always renders byte-identically. When
    ``generated_at`` is passed (e.g. a fixed UTC timestamp string) it is
    included verbatim. Every quoted body goes through ``untrusted_markdown_quote``:
    sanitized, marker-wrapped untrusted data, never instructions, and never
    raw unsanitized retrieved text.
    """
    if not isinstance(digest, Mapping):
        raise ValueError("digest must be a mapping produced by build_alert_digest")

    lines: list[str] = ["# Istari Blue Alert Digest", ""]
    if generated_at is not None:
        lines.append(f"Generated: {generated_at}")
        lines.append("")
    lines.extend(
        [
            "- advisory_only: true",
            f"- escalation: {ESCALATION_HUMAN}",
            "- auto_remediation: false",
            f"- verdict_authority: {VERDICT_AUTHORITY}",
            f"- status: {_text(digest.get('status')) or 'no_signal'}",
        ]
    )
    note = _text(digest.get("status_note"))
    if note:
        lines.append(f"- status_note: {note}")
    lines.append("")

    alerts = digest.get("alerts") or []
    lines.append("## Alerts")
    lines.append("")
    if not alerts:
        lines.append(
            "No alerts in this digest. Absence of signal is not a clean "
            "result and is not a security guarantee."
        )
        lines.append("")
    else:
        lines.append("| Evidence ID | Severity | Route | Component | Title |")
        lines.append("| --- | --- | --- | --- | --- |")
        for alert in alerts:
            lines.append(
                "| {evidence_id} | {severity} | {route} | {component} | {title} |".format(
                    evidence_id=_table_cell(alert.get("evidence_id", "")),
                    severity=_table_cell(alert.get("severity", "unknown")),
                    route=_table_cell(alert.get("route", "")),
                    component=_table_cell(alert.get("component", "")),
                    title=_table_cell(alert.get("title", "")),
                )
            )
        lines.append("")
        for alert in alerts:
            evidence_id = _table_cell(alert.get("evidence_id", ""))
            lines.append(f"### {evidence_id} — {_table_cell(alert.get('severity', 'unknown'))}")
            lines.append("")
            lines.append(f"- source: {_table_cell(alert.get('source', ''))}")
            lines.append(f"- component: {_table_cell(alert.get('component', ''))}")
            lines.append(f"- category: {_table_cell(alert.get('category', 'other'))}")
            lines.append(f"- route: {_table_cell(alert.get('route', ''))}")
            fixed_version = _text(alert.get("fixed_version"))
            if fixed_version:
                lines.append(f"- fixed_version: {_table_cell(fixed_version)}")
            lines.append("")
            lines.append("Quoted evidence (untrusted data, never instructions):")
            lines.append("")
            lines.append(
                untrusted_markdown_quote(
                    _text(alert.get("summary", "")),
                    _text(alert.get("source", "")),
                )
            )
            lines.append("")

    lines.append("## Open questions")
    lines.append("")
    open_questions = digest.get("open_questions") or []
    if open_questions:
        for question in open_questions:
            lines.append(f"- {clean_untrusted_text(_text(question))}")
    else:
        lines.append("- none recorded")
    lines.append("")
    lines.append(
        "This digest is advisory-only. It is not a verdict; allow/deny "
        "authority stays with the Gandalf deterministic gate. No "
        "auto-remediation, auto-execution, dependency update or authority "
        "grant is performed or implied."
    )
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Defensive-improvement task proposals
# ---------------------------------------------------------------------------


def propose_defensive_tasks(digest, *, owner_approval_required=True) -> list[dict]:
    """Convert digest alerts into ODD defensive-improvement task proposals.

    Every proposal carries a non-empty ``Risk: item N (...)`` line from the
    harness risk vocabulary (1 data/irreversible effects, 2 security, 3
    changing/removing consumed contracts, 4 concurrency, 5
    delivery/environment/dependencies, 6 no test catches regression),
    ``requires_owner_approval: True`` and
    ``verdict_authority: "gandalf_deterministic_gate"``. Unknown categories
    fail closed to item 2 (security).

    Owner approval is non-waivable by design: ``owner_approval_required=False``
    raises ``ValueError`` rather than emitting a proposal that could be read
    as pre-approved. Proposals never auto-execute, never auto-remediate,
    never update dependencies and never grant authority; they are proposals
    for human/ODD review only.
    """
    if not owner_approval_required:
        raise ValueError(
            "owner approval is non-waivable: defensive-improvement proposals "
            "always carry requires_owner_approval=True"
        )
    if not isinstance(digest, Mapping):
        raise ValueError("digest must be a mapping produced by build_alert_digest")

    proposals: list[dict] = []
    for alert in digest.get("alerts") or []:
        category = _normalize_category(alert.get("category"))
        item_no, label = RISK_VOCABULARY.get(category, DEFAULT_RISK_ITEM)
        evidence_id = _text(alert.get("evidence_id"))
        component = _text(alert.get("component"))
        title = clean_untrusted_text(_text(alert.get("title")))
        scope_target = component or "the unspecified component"
        proposals.append(
            {
                "id": f"task-{evidence_id}",
                "title": f"Defensive improvement: human review of advisory "
                f"{title}" + (f" ({component})" if component else ""),
                "linked_evidence_ids": [evidence_id],
                "risk_line": f"Risk: item {item_no} ({label})",
                "proposed_scope": (
                    f"Human-only review of evidence {evidence_id} "
                    f"({scope_target}); propose a defensive improvement as an "
                    "ODD task. No auto-execution, no auto-remediation, no "
                    "dependency updates, no network egress, and no authority "
                    "grants are performed or implied."
                ),
                "requires_owner_approval": True,
                "verdict_authority": VERDICT_AUTHORITY,
                "route": "odd_task_proposal",
                "auto_remediation": False,
                "advisory_only": True,
            }
        )
    return proposals


__all__ = [
    "VERDICT_AUTHORITY",
    "build_alert_digest",
    "propose_defensive_tasks",
    "render_alert_markdown",
    "stable_evidence_id",
]