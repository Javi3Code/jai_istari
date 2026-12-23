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
"""

from __future__ import annotations

import argparse
import json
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
from .models import Candidate, CapabilityRequest
from .pipeline import Pipeline


def _capability_governance_from_args(
    args: argparse.Namespace, parser: argparse.ArgumentParser
) -> tuple[object | None, CapabilityRequest | None]:
    """Resolve the optional capability policy/request from CLI arguments.

    Fail closed and explicit-only (S1/S5): the policy is loaded ONLY from the
    ``--capability-policy`` argument (never auto-loaded), an empty or
    whitespace-only value is a usage error (never a silent ungoverned run),
    and the file must live outside the repository working tree
    (``load_policy`` rejects in-tree files and symlinks resolving into the
    tree, which are agent-writable); a capability request requires a policy
    and a complete wizard/tool pair. Any invalid combination is a usage
    error (exit 2) before the run starts.
    """
    policy = None
    if args.capability_policy is not None:
        if not args.capability_policy.strip():
            parser.error(
                "--capability-policy must not be empty or whitespace-only; "
                "omit the argument to run without a policy"
            )
        from istari.palantir.capabilities import (
            CapabilityPolicyError,
            load_policy,
        )

        try:
            policy = load_policy(args.capability_policy)
        except CapabilityPolicyError as exc:
            parser.error(f"--capability-policy: {exc}")
    request = None
    if (
        args.capability_wizard
        or args.capability_tool
        or args.capability_resource
        or args.capability_approval_token
    ):
        if not args.capability_wizard or not args.capability_tool:
            parser.error(
                "a capability request requires both --capability-wizard and "
                "--capability-tool"
            )
        if policy is None:
            parser.error(
                "a capability request requires --capability-policy; no "
                "policy is loaded automatically"
            )
        request = CapabilityRequest(
            wizard=args.capability_wizard,
            tool=args.capability_tool,
            resource=args.capability_resource,
            approval_token=args.capability_approval_token,
        )
    return policy, request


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
        "--report", default=None, help="Optional path to write the JSON report"
    )
    parser.add_argument(
        "--capability-policy",
        default=None,
        metavar="PATH",
        help=(
            "Optional path to an operator-provided capability policy JSON "
            "file. The file must live OUTSIDE the repository working tree: "
            "an in-tree policy is rejected because the agent can write "
            "inside the tree. No policy is ever loaded automatically and "
            "the CLI never writes or modifies the policy. A policy without "
            "a capability request denies the run fail closed before any "
            "phase."
        ),
    )
    parser.add_argument(
        "--capability-wizard",
        default=None,
        metavar="WIZARD",
        help=(
            "Wizard name for the capability request; requires "
            "--capability-tool and --capability-policy."
        ),
    )
    parser.add_argument(
        "--capability-tool",
        default=None,
        metavar="TOOL",
        help=(
            "Tool name for the capability request; requires "
            "--capability-wizard and --capability-policy."
        ),
    )
    parser.add_argument(
        "--capability-resource",
        default=None,
        metavar="RESOURCE",
        help="Optional resource the capability request targets.",
    )
    parser.add_argument(
        "--capability-approval-token",
        default=None,
        metavar="TOKEN",
        help=(
            "Optional approval token for the capability request; its value "
            "is scrubbed from the recorded evidence."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        commit = normalize_commit(args.commit)
    except ValueError as exc:
        parser.error(f"--commit must be a 40-hex commit SHA: {exc}")

    capability_policy, capability_request = _capability_governance_from_args(
        args, parser
    )

    candidate = Candidate(
        owner=args.owner, repo=args.repo, commit=commit, query=args.query
    )
    workdir = Path(tempfile.mkdtemp(prefix="gandalf-run-"))
    result = None
    try:
        result = Pipeline(
            default_adapters(gate_profile=args.gate_profile)
        ).run(
            candidate,
            workdir=workdir,
            capability_policy=capability_policy,
            capability_request=capability_request,
        )
        report = result.to_dict()
        text = json.dumps(report, indent=2, sort_keys=True)
        if args.report:
            path = Path(args.report)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text + "\n", encoding="utf-8")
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
