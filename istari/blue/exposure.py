"""Blue Wizards dependency exposure checker (W4 T4.2).

Answers "do we have this dependency?" against a local CycloneDX SBOM
built offline from Python manifests (reusing :mod:`istari.saruman.cyclonedx`)
and an offline or operator-supplied advisory database.

The module is a pure evidence producer:

- no network access, no subprocess, no execution of manifest content —
  every requirement string is parsed as data by Saruman, never evaluated;
- never auto-installs, auto-updates or remediates anything
  (``auto_remediation: False``, ``no_auto_install: True``,
  ``no_auto_update: True``); every exposure escalates to a human;
- results are advisory-only evidence, never an allow/deny verdict;
- skip is never clean: with no advisory database supplied the check
  reports ``status: "skipped"`` and ``ok: False`` — it never claims a
  clean pass;
- malformed advisory databases fail closed with :class:`ExposureError`.

Advisory database format: a strict JSON list of advisory records, or a
JSON object carrying an ``"advisories"`` list. Each record is
``{id, component, affected_versions (or affected_range), fixed_version,
severity, summary}`` with non-empty required fields, unique IDs and
PEP 503-normalized component names. ``affected_versions`` is an exact
version or a comma-separated list (string or JSON list); an advisory
carrying only ``affected_range`` cannot be evaluated offline and its
matches are reported with ``version_match: "unknown"``.

Scope limitation: an empty result from :func:`component_occurrences`
means "not declared in the SBOM" — never a claim about the runtime
environment.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from istari.saruman.cyclonedx import build_cyclonedx

__all__ = [
    "ExposureError",
    "load_advisory_database",
    "component_occurrences",
    "check_exposure",
]

# PEP 503 name normalization: runs of -_. collapse to a single hyphen.
_NORMALIZE_PATTERN = re.compile(r"[-_.]+")

# Fields every advisory record must carry as non-empty strings.
_REQUIRED_RECORD_FIELDS = ("id", "component", "severity", "summary",
                           "fixed_version")


class ExposureError(ValueError):
    """Raised when an advisory database or SBOM input violates the contract."""


def _normalize_name(name: str) -> str:
    """Normalize a distribution name per the PEP 503 convention."""
    return _NORMALIZE_PATTERN.sub("-", name).lower()


def _require_name(component_name: Any, where: str) -> str:
    if not isinstance(component_name, str) or not component_name.strip():
        raise ExposureError(
            f"{where}: component name must be a non-empty string"
        )
    return component_name


def _validate_record(record: Any, index: int, source: str) -> None:
    """Strictly validate one raw advisory record; fail closed."""
    where = f"{source}: advisory record {index}"
    if not isinstance(record, dict):
        raise ExposureError(
            f"{where} must be an object, got {type(record).__name__}"
        )
    for field in _REQUIRED_RECORD_FIELDS:
        value = record.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ExposureError(
                f"{where}.{field} must be a non-empty string"
            )
    if "affected_versions" not in record and "affected_range" not in record:
        raise ExposureError(
            f"{where} must carry affected_versions or affected_range"
        )
    if "affected_versions" in record:
        affected = record["affected_versions"]
        if isinstance(affected, str):
            if not affected.strip():
                raise ExposureError(
                    f"{where}.affected_versions must not be empty"
                )
        elif isinstance(affected, list):
            if not affected or any(
                not isinstance(entry, str) or not entry.strip()
                for entry in affected
            ):
                raise ExposureError(
                    f"{where}.affected_versions must be a non-empty list "
                    "of non-empty strings"
                )
        else:
            raise ExposureError(
                f"{where}.affected_versions must be a string or a list"
            )
    if "affected_range" in record:
        affected_range = record["affected_range"]
        if not isinstance(affected_range, str) or not affected_range.strip():
            raise ExposureError(
                f"{where}.affected_range must be a non-empty string"
            )


def _validate_records(records: Any, source: str) -> list[dict[str, Any]]:
    """Validate a raw record list and normalize it deterministically."""
    if not isinstance(records, list):
        raise ExposureError(
            f"{source}: advisory records must be a list, got "
            f"{type(records).__name__}"
        )
    validated: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for index, record in enumerate(records):
        _validate_record(record, index, source)
        advisory_id = record["id"]
        if advisory_id in seen_ids:
            raise ExposureError(
                f"{source}: duplicate advisory id {advisory_id!r}"
            )
        seen_ids.add(advisory_id)
        affected: set[str] = set()
        raw_affected = record.get("affected_versions")
        if isinstance(raw_affected, str):
            affected = {
                entry.strip()
                for entry in raw_affected.split(",")
                if entry.strip()
            }
        elif isinstance(raw_affected, list):
            affected = {
                entry.strip() for entry in raw_affected if entry.strip()
            }
        validated.append(
            {
                "id": advisory_id,
                "component": _normalize_name(record["component"]),
                "affected_versions": sorted(affected),
                "affected_range": record.get("affected_range"),
                "fixed_version": record["fixed_version"],
                "severity": record["severity"],
                "summary": record["summary"],
            }
        )
    validated.sort(key=lambda entry: entry["id"])
    return validated


def load_advisory_database(path: str | os.PathLike[str]) -> list[dict[str, Any]]:
    """Load and strictly validate an offline advisory database file.

    Accepts a JSON list of advisory records or a JSON object carrying
    an ``"advisories"`` list. Raises :class:`ExposureError` (fail
    closed) when the file is missing, not valid JSON, or holds records
    of the wrong shape. Component names are PEP 503-normalized and the
    result is sorted by advisory id.
    """
    path = Path(path)
    if not path.is_file():
        raise ExposureError(f"advisory database not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ExposureError(
            f"advisory database is not valid JSON: {exc}"
        ) from exc
    source = str(path)
    if isinstance(data, dict):
        if "advisories" not in data:
            raise ExposureError(
                f"{source}: advisory database object must carry an "
                "'advisories' list"
            )
        records = data["advisories"]
    elif isinstance(data, list):
        records = data
    else:
        raise ExposureError(
            f"{source}: advisory database must be a JSON list or object"
        )
    return _validate_records(records, source)


def _validate_sbom(sbom: Any) -> None:
    """Validate a caller-supplied CycloneDX SBOM shape (fail closed)."""
    if not isinstance(sbom, dict):
        raise ExposureError(
            "sbom must be a CycloneDX SBOM object, got "
            f"{type(sbom).__name__}"
        )
    components = sbom.get("components")
    if not isinstance(components, list):
        raise ExposureError("sbom components must be a list")
    for index, entry in enumerate(components):
        if not isinstance(entry, dict):
            raise ExposureError(
                f"sbom components[{index}] must be an object"
            )
        for field in ("name", "purl"):
            value = entry.get(field)
            if not isinstance(value, str) or not value:
                raise ExposureError(
                    f"sbom components[{index}].{field} must be a "
                    "non-empty string"
                )
        version = entry.get("version")
        if version is not None and not isinstance(version, str):
            raise ExposureError(
                f"sbom components[{index}].version must be a string"
            )


def component_occurrences(
    sbom: dict[str, Any], component_name: str
) -> list[dict[str, Any]]:
    """Return the SBOM declarations of ``component_name`` (PEP 503).

    The name is normalized (``Flask``, ``FLASK`` and ``flask`` are the
    same distribution) and every matching SBOM component is returned as
    ``{name, purl, version, bom-ref}`` with ``version=None`` for an
    unpinned declaration. An empty list means the component is *not
    declared in the SBOM* — never a claim about the runtime
    environment.
    """
    _require_name(component_name, "component_occurrences")
    _validate_sbom(sbom)
    normalized = _normalize_name(component_name)
    matches: list[dict[str, Any]] = []
    for entry in sbom["components"]:
        if _normalize_name(entry["name"]) != normalized:
            continue
        matches.append(
            {
                "name": entry["name"],
                "purl": entry["purl"],
                "version": entry.get("version"),
                "bom-ref": entry.get("bom-ref"),
            }
        )
    return matches


def _match_occurrences(
    record: dict[str, Any], sbom: dict[str, Any]
) -> list[dict[str, Any]]:
    """Occurrences of one advisory's component that the advisory covers.

    Exact version matches (``affected_versions``) match exactly; an
    unpinned declaration (``version=None``) and a range-only advisory
    (``affected_range`` without ``affected_versions``) cannot be
    evaluated offline and are reported as exposure candidates with
    ``version_match: "unknown"`` — never silently clean.
    """
    matched: list[dict[str, Any]] = []
    for occurrence in component_occurrences(sbom, record["component"]):
        version = occurrence["version"]
        if version is None:
            matched.append(occurrence)
        elif record["affected_versions"] and version in record[
            "affected_versions"
        ]:
            matched.append(occurrence)
        elif not record["affected_versions"] and record["affected_range"]:
            matched.append(occurrence)
    return matched


def check_exposure(
    target: str | os.PathLike[str],
    *,
    database_path: str | os.PathLike[str] | None = None,
    advisories: Any = (),
    sbom: dict[str, Any] | None = None,
    max_findings: int = 200,
) -> dict[str, Any]:
    """Cross-reference the target's dependencies against advisory records.

    Builds the CycloneDX SBOM for ``target`` via Saruman (or accepts a
    prebuilt ``sbom``; ``target`` is then unused), loads the advisory
    database from ``database_path`` and/or the operator-supplied
    ``advisories`` iterable, and reports deterministic sorted
    ``exposures``.

    When no advisory database is supplied the check is **skipped, never
    clean**: ``{"checked": False, "status": "skipped", "ok": False,
    "skip_is_not_clean": True, ...}``. A completed check sets ``ok``
    True even when exposures are found — the result is advisory-only
    evidence, never an allow/deny verdict. Nothing is ever installed,
    updated, executed or remediated; every exposure escalates to a
    human.
    """
    if not isinstance(max_findings, int) or isinstance(max_findings, bool) \
            or max_findings <= 0:
        raise ExposureError(
            f"max_findings must be a positive integer, got {max_findings!r}"
        )
    if sbom is None:
        sbom = build_cyclonedx(target)
    else:
        _validate_sbom(sbom)

    records: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    if database_path is not None:
        database_records = load_advisory_database(database_path)
        records.extend(database_records)
        sources.append(
            {"kind": "database", "path": str(database_path),
             "advisory_count": len(database_records)}
        )
    inline_records = _validate_records(list(advisories),
                                       "operator-supplied advisories")
    if inline_records:
        database_ids = {record["id"] for record in records}
        for record in inline_records:
            if record["id"] in database_ids:
                raise ExposureError(
                    "operator-supplied advisories: duplicate advisory id "
                    f"{record['id']!r} across sources"
                )
        records.extend(inline_records)
        sources.append(
            {"kind": "operator", "advisory_count": len(inline_records)}
        )

    sbom_names = sorted(
        {_normalize_name(entry["name"]) for entry in sbom["components"]}
    )

    if not records:
        # Skip is never clean: no advisory coverage means every declared
        # component stays not_checked and ok is False.
        return {
            "checked": False,
            "status": "skipped",
            "reason": "no advisory database supplied",
            "skip_is_not_clean": True,
            "ok": False,
            "advisory_only": True,
            "escalation": "human",
            "auto_remediation": False,
            "no_auto_install": True,
            "no_auto_update": True,
            "exposures": [],
            "not_checked": sbom_names,
            "truncated": False,
            "database": {"advisory_count": 0, "sources": []},
        }

    covered: set[str] = set()
    exposures: list[dict[str, Any]] = []
    for record in records:
        covered.add(record["component"])
        matched = _match_occurrences(record, sbom)
        if not matched:
            continue
        versions = sorted(
            {
                occurrence["version"]
                for occurrence in matched
                if occurrence["version"] is not None
            }
        )
        unknown = any(
            occurrence["version"] is None for occurrence in matched
        )
        # A range-only advisory (affected_range without affected_versions)
        # cannot be evaluated offline: every match it produces is reported
        # with version_match "unknown", even when the declaration is pinned.
        range_only = (
            not record["affected_versions"] and bool(record["affected_range"])
        )
        exposures.append(
            {
                "id": record["id"],
                "component": record["component"],
                "installed_version": ",".join(versions) if versions else None,
                "version_match": "unknown" if (unknown or range_only) else "exact",
                "severity": record["severity"],
                "fixed_version": record["fixed_version"],
                "present_in_tree": True,
                "occurrences": matched,
                "evidence_ref": f"advisory:{record['id']}",
                "advisory_only": True,
                "escalation": "human",
            }
        )
    exposures.sort(key=lambda entry: (entry["id"], entry["component"]))
    truncated = len(exposures) > max_findings
    if truncated:
        exposures = exposures[:max_findings]

    return {
        "checked": True,
        "status": "completed",
        "ok": True,
        "advisory_only": True,
        "escalation": "human",
        "auto_remediation": False,
        "no_auto_install": True,
        "no_auto_update": True,
        "exposures": exposures,
        "not_checked": sorted(set(sbom_names) - covered),
        "truncated": truncated,
        "database": {
            "advisory_count": len(records),
            "sources": sources,
        },
    }