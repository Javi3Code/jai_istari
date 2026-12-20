"""Saruman offline CycloneDX component/dependency SBOM (audit A8).

This module extends the Saruman wizard beyond the deterministic SHA-256
file manifest (:mod:`istari.saruman.sbom`, kept untouched) with a
component/dependency inventory in CycloneDX 1.5 JSON format:

- parses Python ecosystem manifests offline: ``requirements.txt``
  (comments, blank lines, ``-r``/``--requirement`` includes resolved
  relative to the including file, extras and environment markers) and
  ``pyproject.toml`` (``[project] dependencies`` and
  ``[project.optional-dependencies]``);
- extracts PEP 508 requirement strings with a minimal stdlib-only
  name/version extractor — no ``packaging`` dependency;
- emits deterministic JSON: components sorted by name and version,
  stable serialization (``sort_keys``), an explicit spec version field,
  a UTC timestamp and tool metadata (generator name/version);
- verifies a target directory against a generated SBOM, reporting
  missing, extra and changed components;
- never touches the network, never spawns a process, never executes
  manifest content: every requirement string is parsed as data, never
  evaluated.

Scope limitation: only the root-level ``requirements.txt`` and
``pyproject.toml`` of the target directory are parsed (plus ``-r``
includes); this is a manifest-derived component inventory, not a
resolved dependency graph.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import tomllib
except ImportError:  # Python < 3.11: pyproject parsing degrades.
    tomllib = None  # type: ignore[assignment]

__all__ = [
    "CYCLONEDX_SPEC_VERSION",
    "GENERATOR",
    "GENERATOR_VERSION",
    "CycloneDxError",
    "build_cyclonedx",
    "describe_cyclonedx",
    "load_cyclonedx",
    "verify_cyclonedx",
    "write_cyclonedx",
]

#: CycloneDX specification version emitted by this module.
CYCLONEDX_SPEC_VERSION = "1.5"

#: Tool metadata recorded in ``metadata.tools``.
GENERATOR = "istari.saruman.cyclonedx"
GENERATOR_VERSION = "1.0.0"

_BOM_FORMAT = "CycloneDX"

_REQUIREMENTS_FILENAME = "requirements.txt"
_PYPROJECT_FILENAME = "pyproject.toml"

# A PEP 508 requirement name: alphanumerics, dots, underscores, hyphens.
_NAME_PATTERN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")

# A single PEP 508 version specifier, e.g. ``==1.2.3``, ``>=2.0,!=2.1``.
_SPECIFIER_PATTERN = re.compile(r"^(===|==|!=|~=|>=|<=|>|<)\s*(.+)$")

# ``-r``/``--requirement`` include lines in requirements.txt.
_INCLUDE_PATTERN = re.compile(r"^(?:-r|--requirement)(?:=|\s+)(\S.*)$")

# PEP 503 name normalization: runs of -_. collapse to a single hyphen.
_NORMALIZE_PATTERN = re.compile(r"[-_.]+")


class CycloneDxError(ValueError):
    """Raised when a CycloneDX SBOM input violates the local contract."""


def _normalize_name(name: str) -> str:
    """Normalize a distribution name per the PEP 503 convention."""
    return _NORMALIZE_PATTERN.sub("-", name).lower()


def _strip_comment_and_marker(requirement: str) -> str:
    """Cut a requirement string at the first ``#`` comment or ``;`` marker.

    Quotes are respected so a ``;`` inside a quoted marker value (e.g.
    ``python_version >= "3.9"``) does not truncate the string early.
    """
    kept: list[str] = []
    quote: str | None = None
    for char in requirement:
        if quote is not None:
            kept.append(char)
            if char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            kept.append(char)
            continue
        if char in ("#", ";"):
            break
        kept.append(char)
    return "".join(kept)


def parse_pep508(
    requirement: str,
) -> tuple[str, tuple[str, ...], str | None]:
    """Minimal stdlib-only PEP 508 extractor.

    Returns ``(name, extras, version)`` where ``name`` is the raw
    distribution name, ``extras`` the sorted extras from the bracket
    section and ``version`` the exactly pinned version (``==``/``===``)
    when a single distinct value is pinned, else ``None``. Direct URL
    references (``name @ url``) yield ``version=None``.

    Raises :class:`CycloneDxError` when the string cannot be parsed.
    """
    text = _strip_comment_and_marker(requirement).strip()
    if not text:
        raise CycloneDxError(
            f"empty PEP 508 requirement: {requirement!r}"
        )
    match = _NAME_PATTERN.match(text)
    if match is None:
        raise CycloneDxError(
            f"cannot parse PEP 508 requirement name: {requirement!r}"
        )
    name = match.group(1)
    rest = text[match.end():].strip()
    extras: tuple[str, ...] = ()
    if rest.startswith("["):
        end = rest.find("]")
        if end == -1:
            raise CycloneDxError(
                f"unterminated extras section in PEP 508 "
                f"requirement: {requirement!r}"
            )
        extras = tuple(
            sorted(
                extra.strip()
                for extra in rest[1:end].split(",")
                if extra.strip()
            )
        )
        rest = rest[end + 1:].strip()
    version: str | None = None
    if rest.startswith("@"):
        # Direct URL reference (``name @ https://...``): no version.
        pass
    elif rest:
        exact: set[str] = set()
        for specifier in rest.split(","):
            specifier = specifier.strip()
            if not specifier:
                continue
            spec_match = _SPECIFIER_PATTERN.match(specifier)
            if spec_match is None:
                raise CycloneDxError(
                    f"cannot parse version specifier {specifier!r} "
                    f"in PEP 508 requirement: {requirement!r}"
                )
            operator, value = spec_match.group(1), spec_match.group(2)
            value = value.strip().strip("\"'")
            if operator in ("==", "==="):
                exact.add(value)
        if len(exact) == 1:
            version = exact.pop()
    return name, extras, version


def _make_component(name: str, version: str | None) -> dict[str, Any]:
    """Build one deterministic CycloneDX library component."""
    normalized = _normalize_name(name)
    purl = f"pkg:pypi/{normalized}"
    if version is not None:
        purl = f"{purl}@{version}"
    component: dict[str, Any] = {
        "type": "library",
        "name": normalized,
        "purl": purl,
        "bom-ref": purl,
    }
    if version is not None:
        component["version"] = version
    return component


def _parse_requirements_file(
    path: Path, chain: tuple[Path, ...]
) -> list[tuple[str, str | None]]:
    """Parse one requirements.txt into ``(name, version)`` pairs.

    Comments and blank lines are ignored; ``-r``/``--requirement``
    includes are resolved relative to the including file and parsed
    recursively with per-branch tracking: only a true include cycle
    (a file reached again inside its own include chain) fails closed,
    while a diamond include — two branches reaching the same file —
    is not a cycle. Other option lines (``-e``, ``--index-url``, ...)
    are skipped.
    """
    resolved = Path(os.path.realpath(path))
    if resolved in chain:
        raise CycloneDxError(
            f"circular -r include detected: {path} appears again "
            "inside its own -r include chain"
        )
    chain = chain + (resolved,)
    requirements: list[tuple[str, str | None]] = []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CycloneDxError(f"cannot read {path}: {exc}") from exc
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        include_match = _INCLUDE_PATTERN.match(line)
        if include_match is not None:
            target = include_match.group(1).strip()
            if not target:
                raise CycloneDxError(
                    f"-r include without a target in {path}"
                )
            include_path = (path.parent / target).resolve()
            if not include_path.is_file():
                raise CycloneDxError(
                    f"-r include target not found: {include_path}"
                )
            requirements.extend(
                _parse_requirements_file(include_path, chain)
            )
            continue
        if line.startswith("-"):
            # Other option lines (-e, --index-url, --pre, ...): skipped.
            continue
        name, _extras, version = parse_pep508(line)
        requirements.append((name, version))
    return requirements


def _parse_pyproject(path: Path) -> list[tuple[str, str | None]]:
    """Parse ``[project] dependencies`` and optional dependencies."""
    if tomllib is None:
        raise CycloneDxError(
            f"cannot parse {path}: pyproject.toml parsing requires "
            "tomllib (Python 3.11+)"
        )
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise CycloneDxError(f"cannot parse {path}: {exc}") from exc
    project = data.get("project")
    if not isinstance(project, dict):
        return []
    raw_requirements: list[Any] = []
    dependencies = project.get("dependencies")
    if dependencies is not None:
        if not isinstance(dependencies, list):
            raise CycloneDxError(
                f"{path}: [project].dependencies must be a list"
            )
        raw_requirements.extend(dependencies)
    optional = project.get("optional-dependencies")
    if optional is not None:
        if not isinstance(optional, dict):
            raise CycloneDxError(
                f"{path}: [project.optional-dependencies] must be a table"
            )
        for extra, extra_requirements in optional.items():
            if not isinstance(extra_requirements, list):
                raise CycloneDxError(
                    f"{path}: optional-dependencies[{extra!r}] must be "
                    "a list"
                )
            raw_requirements.extend(extra_requirements)
    requirements: list[tuple[str, str | None]] = []
    for raw in raw_requirements:
        if not isinstance(raw, str):
            raise CycloneDxError(
                f"{path}: dependency entries must be strings, got "
                f"{type(raw).__name__}"
            )
        name, _extras, version = parse_pep508(raw)
        requirements.append((name, version))
    return requirements


#: CycloneDX property recording an extra unpinned declaration merged
#: into a component whose pinned version won (one component per
#: normalized name).
_UNPINNED_PROPERTY_NAME = "istari:saruman:also-declared-unpinned"


def _merge_declarations(
    declarations: list[tuple[str, str | None]],
) -> dict[str, dict[str, Any]]:
    """Merge declarations into components keyed by purl.

    When a distribution is declared both pinned and unpinned, the
    pinned version wins and the unpinned declaration is recorded in
    CycloneDX ``properties`` so one component per normalized name is
    emitted. Distinct pinned versions keep one component each.
    """
    by_name: dict[str, list[str | None]] = {}
    for name, version in declarations:
        by_name.setdefault(_normalize_name(name), []).append(version)
    components: dict[str, dict[str, Any]] = {}
    for normalized, versions in by_name.items():
        pinned = sorted({v for v in versions if v is not None})
        has_unpinned = any(v is None for v in versions)
        if len(pinned) == 1 and has_unpinned:
            component = _make_component(normalized, pinned[0])
            component["properties"] = [
                {"name": _UNPINNED_PROPERTY_NAME, "value": "true"}
            ]
            components[component["purl"]] = component
            continue
        for version in dict.fromkeys(versions):
            component = _make_component(normalized, version)
            components[component["purl"]] = component
    return components


def _collect_components(target: Path) -> dict[str, dict[str, Any]]:
    """Collect the component set for ``target`` keyed by purl."""
    if not target.is_dir():
        raise CycloneDxError(f"not a directory: {target}")
    declarations: list[tuple[str, str | None]] = []
    requirements_path = target / _REQUIREMENTS_FILENAME
    if requirements_path.is_file():
        declarations.extend(
            _parse_requirements_file(requirements_path, ())
        )
    pyproject_path = target / _PYPROJECT_FILENAME
    if pyproject_path.is_file():
        declarations.extend(_parse_pyproject(pyproject_path))
    return _merge_declarations(declarations)


def build_cyclonedx(
    target: str | os.PathLike[str],
    *,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Build the deterministic CycloneDX 1.5 SBOM dict for ``target``.

    Pure computation: reads the root-level ``requirements.txt`` and
    ``pyproject.toml`` manifests, writes nothing, spawns nothing. When
    ``timestamp`` is ``None`` the current UTC time is used; passing an
    explicit timestamp makes repeated runs byte-identical.
    """
    target_path = Path(target)
    if not target_path.is_dir():
        raise CycloneDxError(f"not a directory: {target_path}")
    if timestamp is None:
        timestamp = datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    components = _collect_components(target_path)
    sorted_components = sorted(
        components.values(),
        key=lambda entry: (entry["name"], entry.get("version", "")),
    )
    return {
        "bomFormat": _BOM_FORMAT,
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": GENERATOR,
                        "version": GENERATOR_VERSION,
                    }
                ]
            },
        },
        "components": sorted_components,
    }


def _sbom_bytes(sbom: dict[str, Any]) -> bytes:
    """Serialize an SBOM deterministically (sorted keys, UTF-8)."""
    text = json.dumps(sbom, indent=2, sort_keys=True, ensure_ascii=False)
    return (text + "\n").encode("utf-8")


def write_cyclonedx(
    target: str | os.PathLike[str],
    out: str | os.PathLike[str],
    *,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Build the SBOM for ``target`` and write it to ``out``.

    Refuses deterministically when ``out`` resolves inside the target
    directory: the SBOM never lands inside the tree it describes.
    """
    sbom = build_cyclonedx(target, timestamp=timestamp)
    target_real = Path(os.path.realpath(target))
    out_path = Path(out)
    out_resolved = Path(os.path.realpath(out_path))
    if out_resolved == target_real or target_real in out_resolved.parents:
        raise CycloneDxError(
            f"refusing to write the SBOM inside the target directory: "
            f"{out_path}"
        )
    out_path.write_bytes(_sbom_bytes(sbom))
    return sbom


def load_cyclonedx(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Load and validate a CycloneDX SBOM file.

    Raises :class:`CycloneDxError` naming the problem when the file is
    missing, not valid JSON, not a CycloneDX 1.5 document, or holds
    components of the wrong shape.
    """
    path = Path(path)
    if not path.is_file():
        raise CycloneDxError(f"SBOM not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CycloneDxError(f"SBOM is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise CycloneDxError("SBOM must be a JSON object")
    if data.get("bomFormat") != _BOM_FORMAT:
        raise CycloneDxError(
            f"SBOM bomFormat must be {_BOM_FORMAT!r}, got "
            f"{data.get('bomFormat')!r}"
        )
    if data.get("specVersion") != CYCLONEDX_SPEC_VERSION:
        raise CycloneDxError(
            f"SBOM specVersion must be {CYCLONEDX_SPEC_VERSION!r}, got "
            f"{data.get('specVersion')!r}"
        )
    components = data.get("components")
    if not isinstance(components, list):
        raise CycloneDxError("SBOM components must be a list")
    for index, entry in enumerate(components):
        if not isinstance(entry, dict):
            raise CycloneDxError(f"SBOM components[{index}] must be an object")
        for field in ("type", "name", "purl", "bom-ref"):
            value = entry.get(field)
            if not isinstance(value, str) or not value:
                raise CycloneDxError(
                    f"SBOM components[{index}].{field} must be a "
                    "non-empty string"
                )
        version = entry.get("version")
        if version is not None and not isinstance(version, str):
            raise CycloneDxError(
                f"SBOM components[{index}].version must be a string"
            )
    return data


def verify_cyclonedx(
    target: str | os.PathLike[str], sbom: dict[str, Any]
) -> dict[str, Any]:
    """Recompute the component set from ``target`` and compare with ``sbom``.

    Returns a report dict with ``ok`` plus sorted ``missing``, ``extra``
    and ``changed``. ``missing``/``extra`` diff at the component *name*
    level: a declared purl is ``missing`` when its component name is
    absent from the recomputed manifests, and a recomputed purl is
    ``extra`` when its component name is absent from the SBOM — a name
    present on both sides never lands in ``missing``/``extra`` even
    when the purls differ. ``changed`` holds one entry per component
    name present on both sides whose sorted version lists differ
    (``sbom_versions`` vs ``actual_versions``, ``"(none)"`` standing
    for an unpinned declaration). Purely read-only.
    """
    if not isinstance(sbom, dict) or sbom.get("bomFormat") != _BOM_FORMAT:
        raise CycloneDxError(
            "verify_cyclonedx requires a loaded CycloneDX SBOM object"
        )
    declared_components = sbom.get("components", [])
    if not isinstance(declared_components, list):
        raise CycloneDxError("SBOM components must be a list")
    for index, entry in enumerate(declared_components):
        if not isinstance(entry, dict):
            raise CycloneDxError(
                f"SBOM components[{index}] must be an object"
            )
        for field in ("name", "purl"):
            value = entry.get(field)
            if not isinstance(value, str) or not value:
                raise CycloneDxError(
                    f"SBOM components[{index}].{field} must be a "
                    "non-empty string"
                )
        version = entry.get("version")
        if version is not None and not isinstance(version, str):
            raise CycloneDxError(
                f"SBOM components[{index}].version must be a string"
            )
    target_path = Path(target)
    actual = _collect_components(target_path)
    declared: dict[str, dict[str, list[str]]] = {}
    for entry in declared_components:
        name = entry["name"]
        bucket = declared.setdefault(name, {"purls": [], "versions": []})
        bucket["purls"].append(entry["purl"])
        bucket["versions"].append(entry.get("version") or "")
    actual_by_name: dict[str, list[str]] = {}
    for purl, entry in actual.items():
        actual_by_name.setdefault(entry["name"], []).append(
            entry.get("version") or ""
        )
    missing: list[str] = []
    changed: list[dict[str, Any]] = []
    for name in sorted(declared):
        if name not in actual_by_name:
            missing.extend(sorted(declared[name]["purls"]))
            continue
        declared_versions = sorted(declared[name]["versions"])
        actual_versions = sorted(actual_by_name[name])
        if declared_versions != actual_versions:
            changed.append(
                {
                    "name": name,
                    "sbom_versions": [
                        v for v in declared_versions if v
                    ] or ["(none)"],
                    "actual_versions": [
                        v for v in actual_versions if v
                    ] or ["(none)"],
                }
            )
    extra: list[str] = []
    for purl, entry in sorted(actual.items()):
        if entry["name"] not in declared:
            extra.append(purl)
    return {
        "ok": not (missing or extra or changed),
        "missing": sorted(missing),
        "extra": sorted(extra),
        "changed": changed,
    }


def describe_cyclonedx() -> dict[str, Any]:
    """Truthfully describe what this module is and is not."""
    return {
        "module": "istari.saruman.cyclonedx",
        "status": "implemented",
        "spec_version": CYCLONEDX_SPEC_VERSION,
        "generator": GENERATOR,
        "generator_version": GENERATOR_VERSION,
        "wired_tools": [],
        "planned_tools": ["syft", "grype", "osv-scanner"],
        "notes": [
            "Offline CycloneDX 1.5 JSON component/dependency SBOM "
            "generated from Python ecosystem manifests "
            "(requirements.txt, pyproject.toml) with the Python "
            "standard library only.",
            "PEP 508 requirement strings are parsed with a minimal "
            "stdlib-only name/version extractor; no packaging "
            "dependency and no evaluation of manifest content.",
            "Scope limitation: only the root-level requirements.txt "
            "and pyproject.toml of the target directory are parsed "
            "(plus -r includes); this is a manifest-derived component "
            "inventory, not a resolved dependency graph.",
            "No network access occurs, no subprocess is spawned, and "
            "the target directory is never written to.",
        ],
    }
