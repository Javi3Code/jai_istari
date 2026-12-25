"""Operator CLI for the Saruman SBOM tooling.

Usage:

    python3 -m istari.saruman sbom <directory> --out <manifest.json>
    python3 -m istari.saruman verify <directory> --manifest <manifest.json>
    python3 -m istari.saruman cyclonedx <target-dir> [-o sbom.json] [--timestamp TS]
    python3 -m istari.saruman cyclonedx-verify <target-dir> <sbom.json>
    python3 -m istari.saruman resolved-sbom --target <dir> --grant-json <grants.json> [--out <path>]

The CLI is stdlib-only and offline: no external tool (cosign, Syft, GUAC)
is ever invoked by the built-in commands, no network access occurs, and
``verify`` never writes into the verified tree. The ``resolved-sbom``
subcommand runs ONLY operator-granted scanner commands (never installs
anything) through the fail-closed provenance verifier path.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from istari.saruman.cyclonedx import (
    CycloneDxError,
    build_cyclonedx,
    load_cyclonedx,
    verify_cyclonedx,
    write_cyclonedx,
)
from istari.saruman.resolved_sbom import (
    ResolvedSbomError,
    build_resolved_sbom,
    compare_with_declared,
    load_grants,
)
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


def _cmd_cyclonedx(args: argparse.Namespace) -> int:
    try:
        if args.out is None:
            sbom = _build_cyclonedx_to_stdout(args.target, args.timestamp)
        else:
            sbom = write_cyclonedx(
                args.target, args.out, timestamp=args.timestamp
            )
    except (CycloneDxError, OSError) as exc:
        print(f"cyclonedx error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.out is not None:
        print(f"cyclonedx ok: {len(sbom['components'])} components")
    return EXIT_OK


def _build_cyclonedx_to_stdout(
    target: str, timestamp: str | None = None
) -> dict[str, Any]:
    sbom = build_cyclonedx(target, timestamp=timestamp)
    print(json.dumps(sbom, indent=2, sort_keys=True, ensure_ascii=False))
    return sbom


def _cmd_cyclonedx_verify(args: argparse.Namespace) -> int:
    try:
        sbom = load_cyclonedx(args.sbom)
    except (CycloneDxError, OSError) as exc:
        print(f"cyclonedx-verify error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        report = verify_cyclonedx(args.target, sbom)
    except (CycloneDxError, OSError) as exc:
        print(f"cyclonedx-verify error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if report["ok"]:
        print(
            f"cyclonedx-verify ok: {len(sbom['components'])} components"
        )
        return EXIT_OK
    total = (
        len(report["missing"])
        + len(report["extra"])
        + len(report["changed"])
    )
    print(
        f"cyclonedx-verify failed: {total} mismatches",
        file=sys.stderr,
    )
    for purl in report["missing"]:
        print(f"missing: {purl}", file=sys.stderr)
    for purl in report["extra"]:
        print(f"extra: {purl}", file=sys.stderr)
    for change in report["changed"]:
        print(
            f"changed: {change['name']} "
            f"{','.join(change['sbom_versions'])} -> "
            f"{','.join(change['actual_versions'])}",
            file=sys.stderr,
        )
    return EXIT_MISMATCH


def _cmd_resolved_sbom(args: argparse.Namespace) -> int:
    try:
        grants = load_grants(args.grant_json)
    except ResolvedSbomError as exc:
        print(f"resolved-sbom error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        resolved = build_resolved_sbom(args.target, grants=grants)
        comparison = compare_with_declared(args.target, resolved)
    except (ResolvedSbomError, CycloneDxError, OSError) as exc:
        print(f"resolved-sbom error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    report = {"resolved": resolved, "comparison": comparison}
    text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False)
    if args.out is not None:
        try:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"resolved-sbom error: {exc}", file=sys.stderr)
            return EXIT_USAGE
    else:
        print(text)
    if resolved["ok"]:
        if args.out is not None:
            print(
                f"resolved-sbom ok: "
                f"{len(resolved['components'])} components"
            )
        return EXIT_OK
    print(
        f"resolved-sbom {resolved['status']}: {resolved['reason']}",
        file=sys.stderr,
    )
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

    cyclonedx_parser = subcommands.add_parser(
        "cyclonedx",
        help=(
            "build an offline CycloneDX 1.5 component/dependency SBOM "
            "from Python ecosystem manifests"
        ),
    )
    cyclonedx_parser.add_argument(
        "target", help="target directory holding requirements.txt / "
        "pyproject.toml"
    )
    cyclonedx_parser.add_argument(
        "-o",
        dest="out",
        default=None,
        help="SBOM JSON output path (default: print to stdout)",
    )
    cyclonedx_parser.add_argument(
        "--timestamp",
        default=None,
        help="fixed UTC timestamp for byte-identical reproducible "
        "output (default: current UTC time)",
    )
    cyclonedx_parser.set_defaults(handler=_cmd_cyclonedx)

    cyclonedx_verify_parser = subcommands.add_parser(
        "cyclonedx-verify",
        help=(
            "verify a target directory against a CycloneDX SBOM "
            "(read-only)"
        ),
    )
    cyclonedx_verify_parser.add_argument(
        "target", help="target directory to verify"
    )
    cyclonedx_verify_parser.add_argument(
        "sbom", help="CycloneDX SBOM JSON path"
    )
    cyclonedx_verify_parser.set_defaults(handler=_cmd_cyclonedx_verify)

    resolved_sbom_parser = subcommands.add_parser(
        "resolved-sbom",
        help=(
            "build a resolved-dependency SBOM via operator-granted "
            "scanners and compare it with the declared manifests "
            "(advisory-only, fail-closed)"
        ),
    )
    resolved_sbom_parser.add_argument(
        "--target", required=True, help="target directory to resolve"
    )
    resolved_sbom_parser.add_argument(
        "--grant-json",
        required=True,
        help="JSON file with the operator-granted verifier commands",
    )
    resolved_sbom_parser.add_argument(
        "--out",
        default=None,
        help="report JSON output path (default: print to stdout)",
    )
    resolved_sbom_parser.set_defaults(handler=_cmd_resolved_sbom)

    args = parser.parse_args(argv)
    result: Any = args.handler(args)
    return int(result)


if __name__ == "__main__":
    sys.exit(main())