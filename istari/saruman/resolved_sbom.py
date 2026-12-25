"""Saruman resolved-dependency SBOM via operator-granted Syft (W5 T5.2).

This module extends the Saruman wizard beyond the manifest-derived
CycloneDX inventory (:mod:`istari.saruman.cyclonedx`, kept untouched) with
a *resolved* dependency SBOM produced by an external scanner (Syft) and
compared against the declared manifests:

- :func:`load_grants` strictly parses a JSON list of operator grants into
  real :class:`istari.saruman.provenance.VerifierGrant` objects — argv
  lists, never shell strings, reusing the provenance validation; nothing
  is ever installed, downloaded or auto-run;
- :func:`build_resolved_sbom` runs the granted scanners through the
  existing fail-closed :func:`istari.saruman.provenance.run_verifier`
  path (injectable for tests) and parses Syft JSON output into
  deterministic PEP 503-normalized components. A missing/empty grant set
  is ``unavailable`` and NEVER a clean pass (skip != clean);
  malformed/failed/timeout/unavailable output fails closed;
- :func:`compare_with_declared` diffs the declared (CycloneDX manifest)
  components against the resolved ones deterministically and skips —
  never passes — when the resolved SBOM is not verified.

Boundaries, stated honestly:

- advisory-only: results are evidence for a human, ``escalation`` is
  ``"human"`` and ``auto_remediation`` is always ``False``;
- no network access is performed by this module; a granted scanner
  command runs with the operator's own privileges and the module adds no
  network access to it;
- no file is read or written at import time, and no process is spawned at
  import time.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from istari.saruman.cyclonedx import (
    CycloneDxError,
    _normalize_name,
    build_cyclonedx,
)
from istari.saruman.provenance import (
    ProvenanceError,
    VerifierGrant,
    run_verifier,
)

__all__ = [
    "ResolvedSbomError",
    "MAX_RESOLVED_COMPONENTS",
    "MAX_RESOLVED_OUTPUT_BYTES",
    "DEFAULT_VERIFIER",
    "load_grants",
    "build_resolved_sbom",
    "compare_with_declared",
]


class ResolvedSbomError(ValueError):
    """Raised when a resolved-SBOM input violates the local contract."""


#: Upper bound on the number of resolved components accepted from a
#: scanner payload. Output beyond the bound fails closed: capture and
#: parsing are never unbounded.
MAX_RESOLVED_COMPONENTS = 10000

#: Upper bound (bytes) on the size of a scanner JSON output file read
#: from disk before parsing.
MAX_RESOLVED_OUTPUT_BYTES = 64 * 1024 * 1024

#: The default verifier invocation: the existing fail-closed
#: :func:`istari.saruman.provenance.run_verifier` path. Injectable for
#: tests; never replaced by an auto-installing fallback.
DEFAULT_VERIFIER = run_verifier

# argv flags whose following element is a JSON output file path.
_OUTPUT_FLAGS = ("-o", "--output")


def _advisory_fields() -> dict[str, Any]:
    """The fixed advisory-only posture shared by every result."""
    return {
        "advisory_only": True,
        "escalation": "human",
        "auto_remediation": False,
    }


def load_grants(grant_json_path: str | Path) -> list[VerifierGrant]:
    """Strictly parse a JSON grant file into :class:`VerifierGrant` objects.

    The document must be a JSON list; each entry an object with ``tool``
    (one of :data:`istari.saruman.provenance.VERIFIER_TOOLS`), ``command``
    (a list of argv strings — never a shell string) and optional
    ``timeout_seconds``. Validation is delegated to
    :class:`VerifierGrant`, so the provenance contract is reused exactly.
    Nothing is installed, downloaded or auto-run; an empty list is a
    valid parse (and makes :func:`build_resolved_sbom` unavailable,
    never clean).

    Raises :class:`ResolvedSbomError` naming the problem when the file is
    missing, not valid JSON, not a list, or holds an invalid grant.
    """
    path = Path(grant_json_path)
    if not path.is_file():
        raise ResolvedSbomError(f"grant file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ResolvedSbomError(
            f"grant file is not valid JSON: {path}: {exc}"
        ) from exc
    if not isinstance(data, list):
        raise ResolvedSbomError("grant JSON must be a list of grants")
    grants: list[VerifierGrant] = []
    for index, entry in enumerate(data):
        if not isinstance(entry, dict):
            raise ResolvedSbomError(f"grants[{index}] must be an object")
        for field in ("tool", "command"):
            if field not in entry:
                raise ResolvedSbomError(
                    f"grants[{index}] is missing required field {field!r}"
                )
        command = entry["command"]
        if isinstance(command, str) or not isinstance(command, list):
            raise ResolvedSbomError(
                f"grants[{index}].command must be a list of argv strings "
                "(never a shell string)"
            )
        kwargs: dict[str, Any] = {}
        if "timeout_seconds" in entry:
            kwargs["timeout_seconds"] = entry["timeout_seconds"]
        try:
            grants.append(
                VerifierGrant(
                    tool=entry["tool"], command=command, **kwargs
                )
            )
        except ProvenanceError as exc:
            raise ResolvedSbomError(f"grants[{index}]: {exc}") from exc
    return grants


def _find_output_path(grant: VerifierGrant) -> str | None:
    """Return the JSON output file path from the granted argv, if any."""
    argv = list(grant.command)
    for index, arg in enumerate(argv):
        if arg in _OUTPUT_FLAGS and index + 1 < len(argv):
            return argv[index + 1]
    return None


def _read_scanner_payload(
    grant: VerifierGrant, result: dict[str, Any], root: str | Path | None
) -> Any:
    """Extract the scanner JSON payload from a successful verifier result.

    Reads the ``-o``/``--output`` file when the granted argv emits to a
    file (relative paths resolve against ``root`` when given), else
    parses the captured stdout. Fail-closed: a missing/oversized file or
    malformed JSON raises :class:`ResolvedSbomError`.
    """
    output_path = _find_output_path(grant)
    if output_path is None:
        text = result.get("stdout", "")
        if not isinstance(text, str):
            raise ResolvedSbomError("verifier stdout is not text")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise ResolvedSbomError(
                f"scanner output is not valid JSON: {exc}"
            ) from exc
    path = Path(output_path)
    if not path.is_absolute() and root is not None:
        path = Path(root) / path
    if not path.is_file():
        raise ResolvedSbomError(f"scanner output file not found: {path}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ResolvedSbomError(
            f"cannot stat scanner output file {path}: {exc}"
        ) from exc
    if size > MAX_RESOLVED_OUTPUT_BYTES:
        raise ResolvedSbomError(
            f"scanner output file too large: {path} ({size} bytes)"
        )
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ResolvedSbomError(
            f"scanner output file is not valid JSON: {path}: {exc}"
        ) from exc
    return data


def _parse_scanner_components(payload: Any) -> list[dict[str, Any]]:
    """Normalize a Syft-style JSON payload into deterministic components.

    Accepts the Syft document form (``{"artifacts": [...]}``) or a bare
    list. Every artifact must carry non-empty string ``name``,
    ``version``, ``purl`` and ``type``; names are PEP 503-normalized,
    duplicates collapse, and the result is sorted deterministically.
    The component count is capped by :data:`MAX_RESOLVED_COMPONENTS`.

    Raises :class:`ResolvedSbomError` on any malformed or oversized
    payload — never a partial pass.
    """
    if isinstance(payload, dict):
        artifacts = payload.get("artifacts")
        if artifacts is None:
            raise ResolvedSbomError(
                "scanner JSON document has no 'artifacts' list"
            )
    elif isinstance(payload, list):
        artifacts = payload
    else:
        raise ResolvedSbomError(
            "scanner JSON must be an object with 'artifacts' or a list"
        )
    if not isinstance(artifacts, list):
        raise ResolvedSbomError("scanner 'artifacts' must be a list")
    components: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for index, entry in enumerate(artifacts):
        if not isinstance(entry, dict):
            raise ResolvedSbomError(
                f"scanner artifacts[{index}] must be an object"
            )
        values: dict[str, str] = {}
        for field in ("name", "version", "purl", "type"):
            value = entry.get(field)
            if not isinstance(value, str) or not value:
                raise ResolvedSbomError(
                    f"scanner artifacts[{index}].{field} must be a "
                    "non-empty string"
                )
            values[field] = value
        name = _normalize_name(values["name"])
        key = (name, values["version"], values["purl"], values["type"])
        if key not in components and len(components) >= (
            MAX_RESOLVED_COMPONENTS
        ):
            raise ResolvedSbomError(
                "scanner output exceeds MAX_RESOLVED_COMPONENTS: "
                f"{MAX_RESOLVED_COMPONENTS}"
            )
        components[key] = {
            "name": name,
            "version": values["version"],
            "purl": values["purl"],
            "type": values["type"],
        }
    return [
        components[key]
        for key in sorted(components)
    ]


def build_resolved_sbom(
    target: str | Path,
    *,
    grants: list[VerifierGrant],
    root: str | Path | None = None,
    verifier=DEFAULT_VERIFIER,
) -> dict[str, Any]:
    """Build the resolved-dependency SBOM for ``target`` via granted scanners.

    Requires at least one operator grant; a missing/empty grant set is
    ``unavailable`` with ``skip_is_not_clean=True`` and NEVER a clean
    pass. Every grant is executed through the fail-closed
    :data:`DEFAULT_VERIFIER` path (``istari.saruman.provenance.run_verifier``
    unless a test injects another callable); a non-``ok`` verifier result
    (unavailable/failed/timeout) fails closed. Syft grants contribute
    deterministic PEP 503-normalized components parsed from their JSON
    output (``-o``/``--output`` file or stdout); malformed output fails
    closed. Nothing is installed, downloaded or auto-run.
    """
    if not isinstance(grants, (list, tuple)) or any(
        not isinstance(grant, VerifierGrant) for grant in grants
    ):
        raise ResolvedSbomError(
            "grants must be a list of VerifierGrant objects"
        )
    grants = list(grants)
    if not grants:
        return {
            "status": "unavailable",
            "ok": False,
            "skip_is_not_clean": True,
            "reason": "no operator-verified SBOM grant supplied",
            "components": [],
            "tools": [],
            **_advisory_fields(),
        }
    if not any(grant.tool == "syft" for grant in grants):
        return {
            "status": "unavailable",
            "ok": False,
            "skip_is_not_clean": True,
            "reason": "no syft grant supplied",
            "components": [],
            "tools": [],
            **_advisory_fields(),
        }
    components: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    tools: list[str] = []
    for grant in grants:
        result = verifier(grant)
        if (
            not isinstance(result, dict)
            or not isinstance(result.get("status"), str)
        ):
            return {
                "status": "failed",
                "ok": False,
                "skip_is_not_clean": True,
                "reason": f"malformed verifier result for {grant.tool}",
                "components": [],
                "tools": [],
                **_advisory_fields(),
            }
        if result["status"] != "ok":
            status = (
                "unavailable" if result["status"] == "unavailable" else "failed"
            )
            return {
                "status": status,
                "ok": False,
                "skip_is_not_clean": True,
                "reason": (
                    f"verifier {result['status']}: {grant.tool}"
                ),
                "components": [],
                "tools": [],
                **_advisory_fields(),
            }
        tools.append(grant.tool)
        if grant.tool != "syft":
            # Advisory-only grants (e.g. future OSV-Scanner/Grype) are
            # recorded but contribute no components.
            continue
        try:
            payload = _read_scanner_payload(grant, result, root)
            parsed = _parse_scanner_components(payload)
        except ResolvedSbomError as exc:
            return {
                "status": "failed",
                "ok": False,
                "skip_is_not_clean": True,
                "reason": f"syft output malformed: {exc}",
                "components": [],
                "tools": [],
                **_advisory_fields(),
            }
        for component in parsed:
            key = (
                component["name"],
                component["version"],
                component["purl"],
                component["type"],
            )
            components.setdefault(key, component)
    sorted_components = [
        components[key] for key in sorted(components)
    ]
    return {
        "status": "verified",
        "ok": True,
        "skip_is_not_clean": False,
        "reason": "",
        "components": sorted_components,
        "tools": sorted(set(tools)),
        **_advisory_fields(),
    }


def compare_with_declared(
    target: str | Path,
    resolved: dict[str, Any],
    *,
    sbom: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Diff declared (CycloneDX manifest) vs resolved components.

    Uses :func:`istari.saruman.cyclonedx.build_cyclonedx` for the declared
    side when ``sbom`` is not given, and compares at the PEP 503-normalized
    name level, reporting ``missing_declared``, ``undeclared_resolved``
    and ``version_mismatches`` deterministically. When ``resolved`` is not
    verified (``ok`` is not ``True``) the comparison is skipped —
    ``checked=False``, ``skip_is_not_clean=True``, ``ok=False`` — and
    NEVER a clean pass. Advisory-only: escalation is human, no
    auto-remediation.
    """
    if not isinstance(resolved, dict) or resolved.get("ok") is not True:
        return {
            "checked": False,
            "status": "skipped",
            "skip_is_not_clean": True,
            "ok": False,
            "reason": "resolved SBOM not verified; comparison skipped",
            **_advisory_fields(),
        }
    if sbom is None:
        try:
            sbom = build_cyclonedx(target)
        except CycloneDxError as exc:
            raise ResolvedSbomError(f"declared SBOM unavailable: {exc}") from exc
    declared: dict[str, list[str]] = {}
    for entry in sbom.get("components", []):
        if not isinstance(entry, dict):
            raise ResolvedSbomError(
                "declared SBOM components must be objects"
            )
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            raise ResolvedSbomError(
                "declared SBOM components must carry a name"
            )
        version = entry.get("version")
        declared.setdefault(_normalize_name(name), []).append(
            version if isinstance(version, str) and version else ""
        )
    resolved_components = resolved.get("components", [])
    if not isinstance(resolved_components, list):
        raise ResolvedSbomError("resolved components must be a list")
    resolved_map: dict[str, list[str]] = {}
    for entry in resolved_components:
        if not isinstance(entry, dict):
            raise ResolvedSbomError(
                "resolved components must be objects"
            )
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            raise ResolvedSbomError(
                "resolved components must carry a name"
            )
        version = entry.get("version")
        resolved_map.setdefault(_normalize_name(name), []).append(
            version if isinstance(version, str) and version else ""
        )
    missing_declared = sorted(
        name for name in declared if name not in resolved_map
    )
    undeclared_resolved = sorted(
        name for name in resolved_map if name not in declared
    )
    version_mismatches: list[dict[str, Any]] = []
    for name in sorted(set(declared) & set(resolved_map)):
        declared_versions = sorted(set(declared[name]))
        resolved_versions = sorted(set(resolved_map[name]))
        if declared_versions != resolved_versions:
            version_mismatches.append(
                {
                    "name": name,
                    "declared_versions": [
                        v for v in declared_versions if v
                    ] or ["(none)"],
                    "resolved_versions": [
                        v for v in resolved_versions if v
                    ] or ["(none)"],
                }
            )
    return {
        "checked": True,
        "status": "compared",
        "skip_is_not_clean": False,
        "ok": not (missing_declared or undeclared_resolved or version_mismatches),
        "missing_declared": missing_declared,
        "undeclared_resolved": undeclared_resolved,
        "version_mismatches": version_mismatches,
        **_advisory_fields(),
    }