"""Operator CLI for the Saruman SBOM tooling.

Usage:

    python3 -m istari.saruman sbom <directory> --out <manifest.json>
    python3 -m istari.saruman verify <directory> --manifest <manifest.json>

The CLI is stdlib-only and offline: no external tool (cosign, Syft, GUAC)
is ever invoked, no network access occurs, and ``verify`` never writes into
the verified tree.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any

from istari.saruman.sbom import (
    SbomError,
    load_manifest,
    verify_root,
    write_manifest,
)

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_MISMATCH = 5


def _cmd_sbom(args: argparse.Namespace) -> int:
    try:
        manifest = write_manifest(args.directory, args.out)
    except (SbomError, OSError) as exc:
        print(f"sbom error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(f"sbom ok: {manifest['file_count']} files")
    return EXIT_OK


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        manifest = load_manifest(args.manifest)
    except (SbomError, OSError) as exc:
        print(f"verify error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        mismatches = verify_root(args.directory, manifest)
    except (SbomError, OSError) as exc:
        print(f"verify error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if not mismatches:
        print(f"verify ok: {manifest['file_count']} files")
        return EXIT_OK
    print(f"verify failed: {len(mismatches)} mismatched", file=sys.stderr)
    for relative in mismatches:
        print(relative, file=sys.stderr)
    return EXIT_MISMATCH


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m istari.saruman",
        description=(
            "Saruman offline supply-chain tooling: deterministic local "
            "SBOM manifests over regular files (SHA-256, stdlib only, no "
            "external tools)."
        ),
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    sbom_parser = subcommands.add_parser(
        "sbom",
        help="build a deterministic local SBOM manifest for a directory",
    )
    sbom_parser.add_argument("directory", help="directory to inventory")
    sbom_parser.add_argument(
        "--out", required=True, help="manifest JSON output path"
    )
    sbom_parser.set_defaults(handler=_cmd_sbom)

    verify_parser = subcommands.add_parser(
        "verify",
        help="verify a directory against an SBOM manifest (read-only)",
    )
    verify_parser.add_argument("directory", help="directory to verify")
    verify_parser.add_argument(
        "--manifest", required=True, help="SBOM manifest JSON path"
    )
    verify_parser.set_defaults(handler=_cmd_verify)

    args = parser.parse_args(argv)
    result: Any = args.handler(args)
    return int(result)


if __name__ == "__main__":
    sys.exit(main())