"""Saruman offline SBOM: deterministic local manifest over regular files.

This module implements the local, stdlib-only SBOM/manifest capability of
the Saruman wizard (istari-pantheon T3):

- walks a directory and records every regular file as sorted relative
  path, byte size and lowercase-hex SHA-256 digest;
- emits deterministic JSON with an explicit schema/version field: two runs
  over the same unchanged tree produce byte-identical manifests;
- never spawns a process, never touches the network and never executes
  anything; cosign, Syft, SLSA verifiers and GUAC are never invoked — they
  remain planned external extensions;
- never writes into the verified tree: ``verify`` is read-only and
  ``write_manifest`` refuses an output path inside the root;
- traversal fails closed: traversal or stat failures raise ``SbomError``.

Symlinks (files and directories) are excluded deterministically, and any
path resolving outside the resolved root is excluded as well.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

__all__ = [
    "SBOM_SCHEMA",
    "SbomError",
    "build_sbom",
    "describe",
    "load_manifest",
    "verify_root",
    "write_manifest",
]

#: Explicit schema/version identifier carried by every manifest.
SBOM_SCHEMA = "istari.saruman.sbom/v1"

# SHA-256 digests are exactly 64 lowercase hex characters.
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")

_CHUNK_SIZE = 1024 * 1024


class SbomError(ValueError):
    """Raised when an SBOM input violates the local contract."""


def _walk_error(err):
    raise SbomError(f"directory traversal failed for {err.filename!r}: {err}")


def _iter_regular_files(root: Path):
    """Yield ``(relative posix path, absolute path)`` for regular files.

    Deterministic order: directories walked sorted, files within each
    directory sorted. Symlinks are excluded, and so is anything whose real
    path escapes the resolved root.
    """
    root_real = Path(os.path.realpath(root))
    for directory, dirnames, filenames in os.walk(
        root, followlinks=False, onerror=_walk_error
    ):
        dirnames.sort()
        for name in sorted(filenames):
            full = Path(directory) / name
            try:
                mode = os.lstat(full).st_mode
            except OSError as exc:
                raise SbomError(f"cannot stat {full}: {exc}") from exc
            if not stat.S_ISREG(mode):
                continue
            if full.is_symlink():
                continue
            if not Path(os.path.realpath(full)).is_relative_to(root_real):
                continue
            relative = full.relative_to(root).as_posix()
            yield relative, full


def _hash_file(path: Path) -> tuple[int, str]:
    """Return ``(size in bytes, lowercase hex SHA-256)`` of one file."""
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
    return size, digest.hexdigest()


def build_sbom(root: str | os.PathLike[str]) -> dict[str, Any]:
    """Build the deterministic manifest dict for ``root``.

    Pure computation: reads regular files, writes nothing, spawns nothing.
    """
    root_path = Path(root)
    if not root_path.is_dir():
        raise SbomError(f"not a directory: {root_path}")
    files: list[dict[str, Any]] = []
    for relative, full in _iter_regular_files(root_path):
        size, sha256 = _hash_file(full)
        files.append({"path": relative, "size": size, "sha256": sha256})
    files.sort(key=lambda entry: entry["path"])
    return {
        "schema": SBOM_SCHEMA,
        "tool": "istari.saruman.sbom",
        "file_count": len(files),
        "files": files,
    }


def _manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """Serialize a manifest deterministically (sorted keys, UTF-8)."""
    text = json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False)
    return (text + "\n").encode("utf-8")


def write_manifest(
    root: str | os.PathLike[str], out: str | os.PathLike[str]
) -> dict[str, Any]:
    """Build the manifest for ``root`` and write it to ``out``.

    Refuses deterministically when ``out`` resolves inside the verified
    tree: the manifest never lands inside the tree it describes.
    """
    manifest = build_sbom(root)
    root_real = Path(os.path.realpath(root))
    out_path = Path(out)
    out_resolved = Path(os.path.realpath(out_path))
    if out_resolved == root_real or root_real in out_resolved.parents:
        raise SbomError(
            f"refusing to write the manifest inside the verified tree: {out_path}"
        )
    out_path.write_bytes(_manifest_bytes(manifest))
    return manifest


def load_manifest(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Load and validate a manifest file.

    Raises :class:`SbomError` naming the problem when the file is missing,
    not valid JSON, carries an unknown schema, or holds entries of the wrong
    shape.
    """
    path = Path(path)
    if not path.is_file():
        raise SbomError(f"manifest not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SbomError(f"manifest is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise SbomError("manifest must be a JSON object")
    schema = data.get("schema")
    if not isinstance(schema, str) or not schema:
        raise SbomError("manifest is missing the schema field")
    if schema != SBOM_SCHEMA:
        raise SbomError(
            f"unsupported manifest schema {schema!r} "
            f"(expected {SBOM_SCHEMA!r})"
        )
    files = data.get("files")
    if not isinstance(files, list):
        raise SbomError("manifest files must be a list")
    for index, entry in enumerate(files):
        if not isinstance(entry, dict):
            raise SbomError(f"manifest files[{index}] must be an object")
        relative = entry.get("path")
        if not isinstance(relative, str) or not relative:
            raise SbomError(
                f"manifest files[{index}].path must be a non-empty string"
            )
        size = entry.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise SbomError(
                f"manifest files[{index}].size must be a non-negative integer"
            )
        sha256 = entry.get("sha256")
        if not isinstance(sha256, str) or not _SHA256_PATTERN.match(sha256):
            raise SbomError(
                f"manifest files[{index}].sha256 must be exactly 64 "
                "lowercase hex characters"
            )
    file_count = data.get("file_count")
    if not isinstance(file_count, int) or isinstance(file_count, bool):
        raise SbomError("manifest file_count must be an integer")
    if file_count != len(files):
        raise SbomError(
            f"manifest file_count {file_count} does not match "
            f"{len(files)} file entries"
        )
    return data


def verify_root(
    root: str | os.PathLike[str], manifest: dict[str, Any]
) -> list[str]:
    """Compare ``root`` against a loaded manifest.

    Returns the sorted list of mismatched relative paths: declared files
    whose content changed or are missing, plus files present in the tree
    but absent from the manifest. An empty list means an exact match.
    Purely read-only: the verified tree is never modified.
    """
    if not isinstance(manifest, dict) or not isinstance(
        manifest.get("files"), list
    ):
        raise SbomError("verify_root requires a loaded SBOM manifest object")
    root_path = Path(root)
    if not root_path.is_dir():
        raise SbomError(f"not a directory: {root_path}")
    expected: dict[str, tuple[int, str]] = {}
    for entry in manifest["files"]:
        expected[entry["path"]] = (entry["size"], entry["sha256"])
    actual: dict[str, tuple[int, str]] = {}
    for relative, full in _iter_regular_files(root_path):
        actual[relative] = _hash_file(full)
    mismatches: set[str] = set()
    for relative, record in expected.items():
        if actual.get(relative) != record:
            mismatches.add(relative)
    for relative in actual:
        if relative not in expected:
            mismatches.add(relative)
    return sorted(mismatches)


def describe() -> dict[str, Any]:
    """Truthfully describe what this module is and is not."""
    return {
        "module": "istari.saruman.sbom",
        "status": "implemented",
        "schema": SBOM_SCHEMA,
        "wired_tools": [],
        "planned_tools": ["cosign", "syft", "slsa-verifier", "guac"],
        "notes": [
            "Local SHA-256 SBOM/manifest tooling is implemented with the "
            "Python standard library only: sorted relative paths, byte "
            "sizes and SHA-256 digests, deterministic JSON output.",
            "Scope limitation: this is a deterministic SHA-256 file "
            "manifest, not a component or dependency SBOM. It does not "
            "identify the software components or dependencies of the tree "
            "and is not a CycloneDX or SPDX substitute.",
            "Cosign, Syft, SLSA verifier and GUAC tooling are not "
            "installed or wired; they remain planned external extensions.",
            "No subprocess is spawned, no network access occurs, and the "
            "verified tree is never written to by verify.",
        ],
    }