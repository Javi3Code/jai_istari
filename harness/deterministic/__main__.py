"""CLI: python3 -m harness.deterministic --owner O --repo R --commit SHA.

Runs the nine-phase deterministic pipeline with the real adapters in a system-temp
workdir, prints the JSON report (and writes it with --report), destroys the
disposable sandbox scratch, and exits 0 only when all nine phases pass.
The phase-5 security gate profile is operator-selectable with --gate-profile
(S4): strict (default), normal or exploratory.

Capability governance (S1/S5): the optional capability policy is supplied
only through the explicit --capability-policy PATH argument, which must
point at an operator-provided file OUTSIDE the repository working tree (an
in-tree policy is rejected: the agent can write inside the tree). No policy
is ever loaded automatically, and the CLI never writes or modifies the
policy. A policy without a --capability-wizard/--capability-tool request
denies the run fail closed before any phase; a capability request without a
policy is a usage error.

The JSON report records the command line with the capability-approval-token
value scrubbed through the single shared scrub helper (W4 S1), so the token
never appears in the durable report.

Phase-9 provenance (opt-in): the optional --provenance-manifest PATH flag
wires the existing phase-9 digest check through
default_adapters(provenance={'manifest_path': ...}) — no override root, no
grants, no signature claims and no external tooling. A trusted independent
Saruman SHA-256 manifest checks integrity only at phase 9: not authenticity
and never a pre-execution guarantee. The check is fail-closed — a missing,
malformed or mismatched manifest denies phase 9 (skip is never clean) — and
an explicit empty value is a usage error, never a silent skip.

Exit status: 0 only when all nine phases pass, 1 when the pipeline failed,
2 for a usage error or when the --report output cannot be written (mkdir or
write OSError / encoding failure): one concise action-specific stderr line,
never a traceback, and the report is then not printed to stdout — a failed
output is never presented as a successful one.
"""

from __future__ import annotations

import argparse
import json
import shlex
import shutil
import sys
import tempfile
from pathlib import Path

from .adapters import (
    DEFAULT_GATE_PROFILE,
    GATE_PROFILES,
    default_adapters,
    normalize_commit,
)
from .capability_governance import (
    add_capability_arguments,
    resolve_capability_governance,
    scrub_capability_approval_token,
)
from .models import Candidate
from .pipeline import Pipeline


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="harness.deterministic",
        description=(
            "Run the 9-phase deterministic repository-acquisition pipeline: "
            "search, verify, download, inspect, scan, dependency review, "
            "build sandbox, run tests, verify results."
        ),
    )
    parser.add_argument("--owner", required=True, help="GitHub owner")
    parser.add_argument("--repo", required=True, help="GitHub repository name")
    parser.add_argument(
        "--commit", required=True, help="40-hex commit SHA to pin (mandatory)"
    )
    parser.add_argument("--query", default="", help="Original search query")
    parser.add_argument(
        "--gate-profile",
        default=DEFAULT_GATE_PROFILE,
        choices=GATE_PROFILES,
        help=(
            "Security gate profile for the phase-5 static scan: strict "
            "(default; an incomplete scan set blocks, so it can never be "
            "presented as a successful security validation), normal "
            "(historical behavior) or exploratory (incomplete results are "
            "marked and never presented as a security validation)."
        ),
    )
    parser.add_argument(
        "--report",
        default=None,
        help=(
            "Optional path to write the JSON report (exit 2 if the write "
            "fails)"
        ),
    )
    parser.add_argument(
        "--provenance-manifest",
        default=None,
        metavar="PATH",
        help=(
            "Optional path to a Saruman SHA-256 SBOM manifest: phase 9 "
            "verifies the acquired tree against it (integrity only — not "
            "authenticity, never a pre-execution guarantee; no override "
            "root, grants or external tooling). Missing, malformed or "
            "mismatched manifests deny phase 9 closed; an empty value is "
            "a usage error (exit 2), never a silent skip."
        ),
    )
    add_capability_arguments(parser)
    return parser


def _command_line(argv: list[str] | None) -> str:
    """Builds the recorded command line with the approval token scrubbed.

    Uses the single shared scrub helper from the capability-governance
    module (W4 S1), so the token never appears in the recorded evidence and
    the flag spelling cannot drift between the entry points.
    """
    parts = ["python3", "-m", "harness.deterministic"]
    parts.extend(sys.argv[1:] if argv is None else argv)
    return " ".join(
        shlex.quote(part) for part in scrub_capability_approval_token(parts)
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        commit = normalize_commit(args.commit)
    except ValueError as exc:
        parser.error(f"--commit must be a 40-hex commit SHA: {exc}")

    capability_policy, capability_request = resolve_capability_governance(
        args, parser
    )

    # Opt-in phase-9 provenance: an explicit empty value is a usage error,
    # never a silent skip of the check.
    provenance = None
    if args.provenance_manifest is not None:
        if not args.provenance_manifest.strip():
            parser.error(
                "--provenance-manifest must not be empty; omit the flag to "
                "skip provenance verification"
            )
        provenance = {"manifest_path": args.provenance_manifest}

    candidate = Candidate(
        owner=args.owner, repo=args.repo, commit=commit, query=args.query
    )
    workdir = Path(tempfile.mkdtemp(prefix="gandalf-run-"))
    result = None
    try:
        if provenance is None:
            adapters = default_adapters(gate_profile=args.gate_profile)
        else:
            adapters = default_adapters(
                gate_profile=args.gate_profile, provenance=provenance
            )
        result = Pipeline(adapters).run(
            candidate,
            workdir=workdir,
            capability_policy=capability_policy,
            capability_request=capability_request,
        )
        report = result.to_dict()
        # W4 S1: the recorded command line carries the scrubbed approval
        # token, so the token never appears in the durable report.
        report["command"] = _command_line(argv)
        text = json.dumps(report, indent=2, sort_keys=True)
        if args.report:
            path = Path(args.report)
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text + "\n", encoding="utf-8")
            except (OSError, UnicodeEncodeError) as exc:
                print(
                    f"error: could not write report to {path}: {exc}",
                    file=sys.stderr,
                )
                return 2
        print(text)
        return 0 if result.passed else 1
    finally:
        sandbox = None
        if result is not None:
            sandbox = (result.evidence.get("build_sandbox") or {}).get("sandbox")
        if sandbox is not None and hasattr(sandbox, "destroy"):
            sandbox.destroy()
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
