"""SHA-256 integrity helpers for downloaded repository trees."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Mapping

_CHUNK_SIZE = 1024 * 1024


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | os.PathLike[str]) -> str:
    """Return the lowercase hex SHA-256 digest of the file at ``path``."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_tree(root: str | os.PathLike[str]) -> dict[str, str]:
    """Hash every file under ``root``.

    Returns a mapping of POSIX-style relative path -> lowercase hex SHA-256, ordered
    by sorted relative path.
    """
    root_path = Path(root)
    digests: dict[str, str] = {}
    for directory, _dirnames, filenames in os.walk(root_path):
        for filename in filenames:
            full_path = Path(directory) / filename
            relative = full_path.relative_to(root_path).as_posix()
            digests[relative] = sha256_file(full_path)
    return {relative: digests[relative] for relative in sorted(digests)}


def verify_manifest(
    root: str | os.PathLike[str], manifest: Mapping[str, str]
) -> list[str]:
    """Verify ``root`` against a ``relative path -> sha256`` manifest.

    Returns a deterministic list of human-readable mismatches: altered or missing
    files declared by the manifest, then files present in the tree but absent from
    the manifest. An empty list means the tree matches the manifest exactly.
    """
    tree = sha256_tree(root)
    expected_map = {
        Path(relative).as_posix(): str(digest).strip().lower()
        for relative, digest in manifest.items()
    }
    mismatches: list[str] = []
    for relative in sorted(expected_map):
        expected = expected_map[relative]
        actual = tree.get(relative)
        if actual is None:
            mismatches.append(f"{relative}: missing (expected {expected})")
        elif actual != expected:
            mismatches.append(
                f"{relative}: hash mismatch (expected {expected}, got {actual})"
            )
    for relative in sorted(set(tree) - set(expected_map)):
        mismatches.append(f"{relative}: unexpected file not in manifest")
    return mismatches
