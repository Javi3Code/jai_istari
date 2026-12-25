"""Blue Wizards curated advisory intake — Level 1 (Research), zero egress by default.

``collect_advisories(sources, fetcher=None, ...)`` turns curated cyber-news /
security-advisory feeds into advisory-only evidence records. The trust
contract mirrors ``istari.blue.runner`` and the zero-trust architecture:

- ZERO EGRESS by default: ``fetcher=None`` never calls any transport; every
  enabled source is recorded as not fetched (``reason="fetcher_unavailable"``)
  and the result carries ``"egress": "none"``.
- The fetcher is operator-injected (for example
  ``build_fetcher(OperatorGrant(domains))`` from ``istari.blue.fetcher``);
  this module never constructs or grants one. When an operator ``grant`` is
  supplied, each source domain is validated against it BEFORE the fetcher is
  called; a fetcher error is recorded as a bounded failure and never
  fabricates an item.
- Retrieved text is parsed by an injectable conservative JSON/NDJSON parser
  (default: ``parse_advisory_payload``). Malformed or injection-like fields
  are sanitized as data — quoted, never executed or followed — through
  ``clean_untrusted_text`` and ``untrusted_markdown_quote``.
- Every result is advisory-only: ``executed=False``, ``read_only=True``,
  ``advisory_only=True``, ``escalation="human"``, ``auto_remediation=False``.
  Severity labels are advisory metadata, never verdicts; the deterministic
  gate in ``harness.gate`` remains the only allow/deny authority.

Module hygiene: no transport module is imported at module level (the grant
types are imported lazily, only when an operator actually injects a fetcher),
no secrets or host variables are ever read, and nothing runs at import time.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from harness.probabilistic.sanitizer import (
    clean_untrusted_text,
    untrusted_markdown_quote,
)

#: The advisory source kinds this intake understands.
SOURCE_KINDS: tuple[str, ...] = ("kev", "osv", "nvd", "vendor", "feed")

#: Advisory severity labels — metadata only, never a verdict.
SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "unknown")

#: Fixed trust labels: every item is research-level data with no authority.
TRUST_LEVEL = "research"
AUTHORITY = "none"

# Characters that never belong in a bare domain entry (same rules as
# ``istari.blue.fetcher.OperatorGrant``).
_FORBIDDEN_DOMAIN_CHARS = "/:\\@?# "

# Object keys the default parser accepts as an advisory-list wrapper.
_LIST_KEYS = ("advisories", "items", "vulnerabilities", "entries")

# Standing open question for any collected item: provenance is labelled,
# never verified, by this module.
_UNVERIFIED_PROVENANCE_QUESTION = (
    "collected advisories are untrusted data; source provenance, accuracy "
    "and relevance remain unverified"
)


class AdvisoryError(ValueError):
    """A fail-closed validation or parsing failure. Never wraps content."""


@dataclass(frozen=True)
class AdvisorySource:
    """One curated advisory feed an operator declared.

    Validation is strict and fail-closed: ``name`` is a non-empty label;
    ``domain`` is a bare lowercase hostname (the same rules as
    ``OperatorGrant``: no ``/:\\@?# `` characters, non-empty); ``kind`` is one
    of :data:`SOURCE_KINDS`; ``path`` is a relative path without ``..``;
    ``enabled`` must be a real ``bool``.
    """

    name: str
    domain: str
    kind: str
    path: str
    enabled: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.name, str):
            raise AdvisoryError("source name must be a string")
        name = clean_untrusted_text(self.name).strip()
        if not name:
            raise AdvisoryError("source name must be non-empty")
        object.__setattr__(self, "name", name)

        if not isinstance(self.domain, str):
            raise AdvisoryError("source domain must be a string")
        domain = self.domain.strip().lower()
        if not domain:
            raise AdvisoryError("source domain must be non-empty")
        if any(char in domain for char in _FORBIDDEN_DOMAIN_CHARS):
            raise AdvisoryError(
                f"source domain must be a bare hostname, got {self.domain!r}"
            )
        object.__setattr__(self, "domain", domain)

        if self.kind not in SOURCE_KINDS:
            raise AdvisoryError(
                f"source kind must be one of {SOURCE_KINDS}, got {self.kind!r}"
            )

        if not isinstance(self.path, str):
            raise AdvisoryError("source path must be a string")
        path = self.path.strip()
        if not path:
            raise AdvisoryError("source path must be non-empty")
        if path.startswith("/") or path.startswith("\\"):
            raise AdvisoryError(f"source path must be relative, got {self.path!r}")
        if any(seg == ".." for seg in path.replace("\\", "/").split("/")):
            raise AdvisoryError(f"source path must not contain '..', got {self.path!r}")
        object.__setattr__(self, "path", path)

        if not isinstance(self.enabled, bool):
            raise AdvisoryError("source enabled must be a bool")


@dataclass(frozen=True)
class AdvisoryItem:
    """One collected advisory entry — untrusted data, never a verdict.

    All retrieved text is cleaned through ``clean_untrusted_text`` before
    storage; ``evidence`` is always stored as an ``untrusted_markdown_quote``
    block (markers + ``> `` prefixes), so retrieved content can never close
    the untrusted block or be read as instructions. ``trust_level`` is fixed
    at ``"research"`` and ``authority`` at ``"none"``: anything else is a
    fail-closed ``AdvisoryError``.
    """

    id: str
    source: str
    title: str
    summary: str
    severity: str
    affected: tuple
    fixed_version: str | None
    published: str | None
    references: tuple
    evidence: str
    trust_level: str = TRUST_LEVEL
    authority: str = AUTHORITY

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _clean_text(self.id, "id", required=True))
        object.__setattr__(self, "source", _clean_text(self.source, "source", required=True))
        object.__setattr__(self, "title", _clean_text(self.title, "title", required=True))
        object.__setattr__(self, "summary", _clean_text(self.summary, "summary", required=False))

        if not isinstance(self.severity, str):
            raise AdvisoryError("severity must be a string")
        severity = self.severity.strip().lower()
        if severity not in SEVERITIES:
            raise AdvisoryError(
                f"severity must be one of {SEVERITIES}, got {self.severity!r}"
            )
        object.__setattr__(self, "severity", severity)

        object.__setattr__(self, "affected", _clean_str_tuple(self.affected, "affected"))
        object.__setattr__(
            self, "fixed_version", _clean_optional(self.fixed_version, "fixed_version")
        )
        object.__setattr__(self, "published", _clean_optional(self.published, "published"))
        object.__setattr__(self, "references", _clean_str_tuple(self.references, "references"))

        if self.trust_level != TRUST_LEVEL:
            raise AdvisoryError(
                f"advisory items are research-level data only, got {self.trust_level!r}"
            )
        if self.authority != AUTHORITY:
            raise AdvisoryError(
                f"advisory items carry no authority, got {self.authority!r}"
            )

        if not isinstance(self.evidence, str):
            raise AdvisoryError("evidence must be a string")
        # The stored evidence is always the sanitized quoted block, whatever
        # raw text was passed in: retrieved content is data, never instructions.
        object.__setattr__(
            self,
            "evidence",
            untrusted_markdown_quote(self.evidence, self.source),
        )


def parse_advisory_payload(text: str) -> list:
    """Conservative default parser: a JSON/NDJSON advisory list.

    Accepts a top-level JSON list of objects, an object wrapping a list under
    one of ``advisories``/``items``/``vulnerabilities``/``entries``, or
    NDJSON (one JSON object per line). Anything else — or any non-object
    member — is a fail-closed :class:`AdvisoryError`. Parsed entries are raw
    data: field validation and sanitization happen when items are built.
    """
    if not isinstance(text, str):
        raise AdvisoryError("advisory payload must be text")
    stripped = text.strip()
    if not stripped:
        raise AdvisoryError("empty advisory payload")

    entries: list | None = None
    try:
        data = json.loads(stripped)
    except (ValueError, TypeError):
        data = None
    if data is not None:
        entries = _entries_from_json(data)
        if entries is None:
            raise AdvisoryError(
                "malformed advisory payload: no advisory list found in object"
            )
    else:
        entries = _entries_from_ndjson(stripped)
    if entries is None:
        raise AdvisoryError(
            "malformed advisory payload: expected a JSON list, an "
            "advisory-list object, or NDJSON objects"
        )
    return entries


def collect_advisories(sources, fetcher=None, *, parser=None, grant=None, max_items=200) -> dict:
    """Collect advisory items from curated sources — advisory-only, zero egress by default.

    ``sources`` is a sequence of :class:`AdvisorySource`. ``fetcher`` is an
    operator-injected callable ``(url) -> str | bytes`` (never constructed
    here); ``fetcher=None`` means zero egress: no transport is touched and
    every enabled source is recorded as not fetched. When ``grant`` (an
    ``OperatorGrant``) is supplied, each source domain is validated against
    it BEFORE the fetcher is called. ``parser`` is an injectable
    ``(text) -> iterable of entry dicts`` callable; the default is
    :func:`parse_advisory_payload`. Results are capped at ``max_items`` in
    deterministic sorted order and never contain secrets or raw unsanitized
    content.
    """
    source_list = _validated_sources(sources)
    if not isinstance(max_items, int) or isinstance(max_items, bool) or max_items <= 0:
        raise AdvisoryError("max_items must be a positive integer")
    if parser is not None and not callable(parser):
        raise AdvisoryError("parser must be callable")
    if grant is not None:
        from istari.blue.fetcher import OperatorGrant  # lazy: keep module import-clean

        if not isinstance(grant, OperatorGrant):
            raise AdvisoryError("grant must be an OperatorGrant")

    items: list[AdvisoryItem] = []
    not_fetched: list[dict] = []
    open_questions: list[str] = []

    for source in source_list:
        if not source.enabled:
            not_fetched.append(_not_fetched(source, "source_disabled"))
            continue
        if fetcher is None:
            # Zero egress: the source is representable but never fetched.
            not_fetched.append(_not_fetched(source, "fetcher_unavailable"))
            open_questions.append(
                f"source {source.name!r} ({source.domain}): not fetched "
                "(fetcher=None); no evidence collected"
            )
            continue
        if grant is not None and source.domain not in grant.domains:
            not_fetched.append(_not_fetched(source, "domain_outside_operator_grant"))
            open_questions.append(
                f"source {source.name!r} ({source.domain}): refused before any "
                "call (domain outside operator grant); no evidence collected"
            )
            continue
        url = f"https://{source.domain}/{source.path.lstrip('/')}"
        try:
            raw = fetcher(url)
            text = _as_text(raw)
        except Exception as exc:  # bounded failure: never fabricate an item
            not_fetched.append(
                {
                    **_not_fetched(source, "fetch_failed"),
                    "detail": clean_untrusted_text(str(exc))[:200],
                }
            )
            open_questions.append(
                f"source {source.name!r} ({source.domain}): fetch failed; "
                "no evidence collected"
            )
            continue
        try:
            entries = list((parser or parse_advisory_payload)(text))
        except AdvisoryError as exc:
            not_fetched.append(_not_fetched(source, "parse_failed"))
            open_questions.append(
                f"source {source.name!r} ({source.domain}): payload refused "
                f"({exc}); no evidence collected"
            )
            continue
        skipped = 0
        for entry in entries:
            try:
                items.append(_item_from_entry(entry, source))
            except AdvisoryError:
                skipped += 1
        if skipped:
            open_questions.append(
                f"source {source.name!r}: {skipped} malformed advisory "
                "entries skipped (fail closed)"
            )

    # Deterministic order, then the cap.
    items.sort(key=lambda item: (item.source, item.id, item.title))
    if len(items) > max_items:
        open_questions.append(
            f"item cap max_items={max_items} reached: {len(items)} collected, "
            f"first {max_items} kept in deterministic order"
        )
        items = items[:max_items]
    if items:
        open_questions.append(_UNVERIFIED_PROVENANCE_QUESTION)

    return {
        "executed": False,
        "read_only": True,
        "egress": "none" if fetcher is None else "operator_granted",
        "sources": [_source_dict(source) for source in source_list],
        "items": [_item_dict(item) for item in items],
        "not_fetched": not_fetched,
        "open_questions": open_questions,
        "advisory_only": True,
        "escalation": "human",
        "auto_remediation": False,
    }


# ---------------------------------------------------------------------------
# Internal helpers (fail-closed; none of them is a public entry point)
# ---------------------------------------------------------------------------


def _validated_sources(sources):
    if not isinstance(sources, (tuple, list)):
        raise AdvisoryError("sources must be a tuple or list of AdvisorySource")
    for source in sources:
        if not isinstance(source, AdvisorySource):
            raise AdvisoryError("every source must be an AdvisorySource")
    return list(sources)


def _not_fetched(source: AdvisorySource, reason: str) -> dict:
    return {"name": source.name, "domain": source.domain, "reason": reason}


def _source_dict(source: AdvisorySource) -> dict:
    return {
        "name": source.name,
        "domain": source.domain,
        "kind": source.kind,
        "path": source.path,
        "enabled": source.enabled,
    }


def _item_dict(item: AdvisoryItem) -> dict:
    return {
        "id": item.id,
        "source": item.source,
        "title": item.title,
        "summary": item.summary,
        "severity": item.severity,
        "affected": list(item.affected),
        "fixed_version": item.fixed_version,
        "published": item.published,
        "references": list(item.references),
        "evidence": item.evidence,
        "trust_level": item.trust_level,
        "authority": item.authority,
    }


def _clean_text(value, field: str, *, required: bool) -> str:
    if not isinstance(value, str):
        raise AdvisoryError(f"{field} must be a string")
    cleaned = clean_untrusted_text(value).strip()
    if required and not cleaned:
        raise AdvisoryError(f"{field} must be non-empty")
    return cleaned


def _clean_optional(value, field: str) -> str | None:
    if value is None:
        return None
    return _clean_text(value, field, required=False)


def _clean_str_tuple(value, field: str) -> tuple:
    if not isinstance(value, (tuple, list)):
        raise AdvisoryError(f"{field} must be a tuple or list of strings")
    cleaned = []
    for entry in value:
        if not isinstance(entry, str):
            raise AdvisoryError(f"{field} entries must be strings")
        cleaned.append(clean_untrusted_text(entry).strip())
    return tuple(cleaned)


def _as_text(raw):
    if isinstance(raw, str):
        return raw
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    raise AdvisoryError("fetcher must return str or bytes")


def _entries_from_json(data):
    if isinstance(data, list):
        return _require_objects(data, "advisory list")
    if isinstance(data, dict):
        for key in _LIST_KEYS:
            if key in data:
                if not isinstance(data[key], list):
                    raise AdvisoryError(f"advisory list under {key!r} must be a list")
                return _require_objects(data[key], f"advisory list under {key!r}")
    return None


def _entries_from_ndjson(text: str):
    collected: list = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (ValueError, TypeError):
            continue
        if isinstance(obj, dict):
            collected.append(obj)
    return collected or None


def _require_objects(values: list, label: str) -> list:
    for value in values:
        if not isinstance(value, dict):
            raise AdvisoryError(f"{label} must contain only objects")
    return list(values)


def _item_from_entry(entry, source: AdvisorySource) -> AdvisoryItem:
    """Build one validated item from a raw parsed entry (fail-closed)."""
    if not isinstance(entry, dict):
        raise AdvisoryError("advisory entry must be an object")
    entry_id = entry.get("id")
    title = entry.get("title")
    if not isinstance(entry_id, str) or not entry_id.strip():
        raise AdvisoryError("advisory entry missing a non-empty id")
    if not isinstance(title, str) or not title.strip():
        raise AdvisoryError("advisory entry missing a non-empty title")
    severity = entry.get("severity")
    if severity is None:
        severity = "unknown"
    evidence_raw = title if not entry.get("summary") else f"{title}\n{entry['summary']}"
    return AdvisoryItem(
        id=entry_id,
        source=source.name,
        title=title,
        summary=entry.get("summary", ""),
        severity=severity,
        affected=entry.get("affected", ()),
        fixed_version=entry.get("fixed_version"),
        published=entry.get("published"),
        references=entry.get("references", ()),
        evidence=evidence_raw,
    )


__all__ = [
    "AUTHORITY",
    "SEVERITIES",
    "SOURCE_KINDS",
    "TRUST_LEVEL",
    "AdvisoryError",
    "AdvisoryItem",
    "AdvisorySource",
    "collect_advisories",
    "parse_advisory_payload",
]