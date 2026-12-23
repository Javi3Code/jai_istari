"""Shared fail-closed capability-governance resolver for the CLI entry points.

Both CLI entry points (``harness.deterministic.__main__`` and
``harness.flows.evaluate_repo``) expose the same five capability arguments
and resolve them through the single resolver defined here, so a deny-rule
change can never be applied one-sided: the resolver body exists only in this
module.

The resolution is fail closed and explicit-only (S1/S5): the policy is
loaded ONLY from the ``--capability-policy`` argument (never auto-loaded),
an empty or whitespace-only value is a usage error (never a silent
ungoverned run), the file must live outside the repository working tree
(``load_policy`` rejects in-tree files and symlinks resolving into the
tree, which are agent-writable), ANY failure while loading the operator
policy path becomes the documented exit-2 usage error (fail closed), an
explicitly empty request field is a usage error instead of being silently
dropped, and a capability request requires a policy and a complete
wizard/tool pair. Any invalid combination is a usage error (exit 2) before
the run starts.
"""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING

from .models import CapabilityRequest

if TYPE_CHECKING:
    # Concrete type of the loaded policy (S9); imported for typing only so
    # the runtime dependency stays lazy (see resolve_capability_governance).
    from istari.palantir.capabilities import CapabilityPolicy


def add_capability_arguments(parser: argparse.ArgumentParser) -> None:
    """Adds the five capability-governance arguments to ``parser``.

    Shared verbatim by every CLI entry point so the argument surface (and
    its help text) can never drift between CLIs.
    """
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


def resolve_capability_governance(
    args: argparse.Namespace, parser: argparse.ArgumentParser
) -> tuple[CapabilityPolicy | None, CapabilityRequest | None]:
    """Resolve the optional capability policy/request from CLI arguments.

    Fail closed and explicit-only (S1/S5): the policy is loaded ONLY from
    the ``--capability-policy`` argument (never auto-loaded), an empty or
    whitespace-only value is a usage error (never a silent ungoverned run),
    and the file must live outside the repository working tree
    (``load_policy`` rejects in-tree files and symlinks resolving into the
    tree, which are agent-writable). ANY failure raised while loading the
    operator policy path — malformed JSON, unreadable file, non-policy
    content — becomes the documented exit-2 usage error, fail closed (S7).
    An explicitly empty ``--capability-wizard``, ``--capability-tool`` or
    ``--capability-resource`` value is a usage error (exit 2), consistent
    with the empty-policy check, instead of falling through to a governance
    denial (S8). A capability request requires a policy and a complete
    wizard/tool pair. Any invalid combination is a usage error (exit 2)
    before the run starts.
    """
    policy = None
    if args.capability_policy is not None:
        if not args.capability_policy.strip():
            parser.error(
                "--capability-policy must not be empty or whitespace-only; "
                "omit the argument to run without a policy"
            )
        # Deliberate dependency-boundary decision (S10): the policy loader
        # is imported function-locally so the deterministic harness stays
        # importable without the istari wizard package; the loader is only
        # touched when the operator explicitly supplies --capability-policy.
        from istari.palantir.capabilities import load_policy

        try:
            policy = load_policy(args.capability_policy)
        except Exception as exc:
            # S7: ANY load failure is the documented exit-2 usage error,
            # fail closed — not only CapabilityPolicyError.
            parser.error(f"--capability-policy: {exc}")
    for flag, value in (
        ("--capability-wizard", args.capability_wizard),
        ("--capability-tool", args.capability_tool),
        ("--capability-resource", args.capability_resource),
    ):
        # S8: an explicitly empty (or whitespace-only) request field is a
        # usage error, consistent with the empty-policy check; it is never
        # silently dropped.
        if value is not None and not value.strip():
            parser.error(
                f"{flag} must not be empty or whitespace-only; omit the "
                "argument to leave the field unset"
            )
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