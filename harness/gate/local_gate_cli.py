"""Local-tree security gate CLI (W3 T3.2).

One command over a local directory: run the first-priority scanner suite
(Semgrep, Gitleaks, Trivy via ``run_all_scanners``) and the deterministic
security gate (``evaluate_gate`` / ``DeterministicSecurityGate``), then emit
a deterministic JSON decision with an exit code:

    python3 -m harness.gate.local_gate_cli <dir> \
        [--profile strict|normal|exploratory] [--timeout <seconds>] \
        [--out <path>]

Local-only contract (zero-trust, Level 1 research):

- The target is a local directory. There is no ``owner``/``repo``/``commit``
  fact, no GitHub API call and no network module import anywhere in this
  module: the inspection evidence is computed locally (SHA-256 manifest of
  the regular files, observed symlinks) and marked ``local_only``.
- A skipped scanner is never a clean pass: the gate's ``not scanned`` status
  notes are preserved verbatim in ``reasons`` and the payload always carries
  ``skip_is_not_clean: true``. On the ``strict`` profile a missing or
  non-running required scanner adds a blocking reason, so an incomplete
  collection can never be laundered into a clean pass.

Exit codes: 0 when the gate allows, 1 when denied, 2 on usage/IO error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from harness.gate.scanners import ScanResult, run_all_scanners
from harness.gate.security_gate import (
    GATE_PROFILES,
    DeterministicSecurityGate,
    evaluate_gate,
)
from harness.probabilistic.interfaces import GateEvidence

EXIT_ALLOW = 0
EXIT_DENIED = 1
EXIT_USAGE = 2

DEFAULT_TIMEOUT_SECONDS = 120

# Inspection flags this CLI does not assess for a local tree. They are
# declared unassessed rather than silently reported as empty/clean.
UNASSESSED_INSPECTION_FLAGS = (
    "install_scripts",
    "hooks",
    "binaries",
    "path_traversal",
)


def _local_inspection(root: Path) -> dict[str, Any]:
    """Build a truthful local-only inspection payload for ``root``.

    Only observed facts are recorded: a SHA-256 manifest of the regular
    files (sorted, deterministic) and the symlinks present in the tree.
    No owner/repo/commit facts exist for a local tree, and the flags this
    CLI does not assess are declared unassessed instead of being invented.
    """
    manifest: dict[str, str] = {}
    symlinks: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                symlinks.append(rel)
                continue
            if not full.is_file():
                continue
            manifest[rel] = hashlib.sha256(full.read_bytes()).hexdigest()
    return {
        "sha256_manifest": manifest,
        "symlinks": symlinks,
        "unassessed_flags": list(UNASSESSED_INSPECTION_FLAGS),
        "local_only": True,
        "scope": "local-tree",
    }


def _scan_payload(scan: ScanResult) -> dict[str, Any]:
    """Deterministic, additive evidence view of one scan result."""
    return {
        "name": scan.name,
        "available": scan.available,
        "ok": scan.ok,
        "summary": scan.summary,
        "failure": scan.failure,
        "degradations": scan.degradations,
        "findings_count": len(scan.findings),
    }


def _decide(evidence: GateEvidence, profile: str):
    """Evaluate the evidence with the requested gate profile.

    ``evaluate_gate`` is the normal-profile entry point; the strict and
    exploratory profiles select the same deterministic engine with the
    profile applied (a profile can only ADD blocking reasons or notes).
    """
    if profile == "normal":
        return evaluate_gate(evidence)
    return DeterministicSecurityGate(profile=profile).evaluate(evidence)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m harness.gate.local_gate_cli",
        description=(
            "Deterministic security gate over a local directory: runs the "
            "first-priority scanner suite (Semgrep, Gitleaks, Trivy) and "
            "the gate, and prints a JSON decision. Local-only: no GitHub "
            "API, no network; a skipped scanner is never a clean pass."
        ),
    )
    parser.add_argument(
        "directory",
        help="local directory to gate (read-only scan; must exist)",
    )
    parser.add_argument(
        "--profile",
        choices=GATE_PROFILES,
        default="normal",
        help=(
            "gate profile: strict (every required scanner must run), "
            "normal (default), or exploratory (incomplete results marked)"
        ),
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=(
            "per-scanner wall-clock timeout in seconds "
            f"(default: {DEFAULT_TIMEOUT_SECONDS})"
        ),
    )
    parser.add_argument(
        "--out",
        default=None,
        help="write the JSON decision to this path instead of stdout",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        print(
            f"error: --timeout must be a positive integer, got {args.timeout}",
            file=sys.stderr,
        )
        return EXIT_USAGE

    root = Path(args.directory)
    if not root.exists():
        print(f"error: target directory does not exist: {args.directory}",
              file=sys.stderr)
        return EXIT_USAGE
    if not root.is_dir():
        print(f"error: target is not a directory: {args.directory}",
              file=sys.stderr)
        return EXIT_USAGE

    try:
        scans = run_all_scanners(root, timeout=args.timeout)
    except OSError as exc:
        print(f"error: scanner run failed: {exc}", file=sys.stderr)
        return EXIT_USAGE

    inspection = _local_inspection(root)
    evidence = GateEvidence(
        inspection=inspection,
        scans=tuple(scans),
        dependencies={"local_only": True, "scope": "local-tree"},
    )
    decision = _decide(evidence, args.profile)

    payload: dict[str, Any] = {
        "schema": "harness.gate.local_gate_cli/v1",
        "allow": decision.allow,
        "profile": args.profile,
        "reasons": list(decision.reasons),
        "scans": [_scan_payload(scan) for scan in scans],
        # Durable marker: a skipped scan is evidence of a gap, never a
        # clean/no-vulnerabilities result.
        "skip_is_not_clean": True,
        "local_only": True,
        "target": str(root),
        "inspection": {
            "local_only": True,
            "scope": "local-tree",
            "sha256_manifest": inspection["sha256_manifest"],
            "symlinks": inspection["symlinks"],
            "unassessed_flags": inspection["unassessed_flags"],
        },
    }
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"

    if args.out is not None:
        try:
            Path(args.out).write_text(text, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write --out path {args.out}: {exc}",
                  file=sys.stderr)
            return EXIT_USAGE
    else:
        sys.stdout.write(text)

    return EXIT_ALLOW if decision.allow else EXIT_DENIED


if __name__ == "__main__":
    sys.exit(main())