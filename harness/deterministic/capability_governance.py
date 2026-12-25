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

W4 hardening (S2/S3/S4): an explicitly empty or whitespace-only
``--capability-approval-token`` is a usage error rejected fail closed
before any governance evaluation; every policy-load failure is classified
into a distinct exception class — governance denial vs loader defect vs
unavailable governance path — so a loader defect is never conflated with a
denial (all fail closed); and the istari import lives inside the
fail-closed try, so a missing istari package yields a clean fail-closed
error instead of a raw ModuleNotFoundError traceback.
"""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING

from .models import CapabilityRequest

if TYPE_CHECKING:
    # Concrete type of the loaded policy (S9); imported for typing only so
    # the runtime dependency stays lazy (see resolve_capability_governance).
    from istari.palantir.capabilities import CapabilityPolicy

# The single literal spelling of the approval-token flag (W4 S1): every
# scrub path derives from this constant, so the flag spelling exists in
# exactly one place and can never drift between the entry points that
# share the scrub.
CAPABILITY_APPROVAL_TOKEN_FLAG = "--capability-approval-token"

# Placeholder that replaces the approval token value in recorded command
# lines, so the token never appears in durable evidence, matching the
# --capability-approval-token help-text claim.
TOKEN_REDACTED = "[REDACTED]"


class CapabilityPolicyLoadError(Exception):
    """Base class: loading the operator policy failed; always fail closed.

    The governance resolver never lets a policy-load failure escape as an
    unhandled exception: every failure is classified into one of the
    distinct subclasses below and reported as a fail-closed usage error.
    """


class CapabilityPolicyDenial(CapabilityPolicyLoadError):
    """Governance denial: the operator policy content is invalid or denied.

    Raised when the istari policy loader rejects the operator-supplied
    policy (malformed JSON, unreadable file, in-tree path, unsupported
    version, ...). The run fails closed with the documented exit-2 usage
    error carrying the loader's own message.
    """


class CapabilityPolicyLoaderDefect(CapabilityPolicyLoadError):
    """Loader defect: the policy loader itself failed.

    Raised when loading fails for a reason that is NOT invalid operator
    content — a bug or unexpected error inside the loader. Reported as a
    loader defect, never conflated with a governance denial, and the run
    still fails closed.
    """


class CapabilityGovernanceUnavailable(CapabilityPolicyLoadError):
    """The istari package the governance path needs is unavailable.

    Raised when the function-local istari import fails because the package
    is missing (W4 S4): the import lives inside the fail-closed try, so a
    missing istari yields a clean fail-closed error instead of a raw
    ModuleNotFoundError traceback (exit 1).
    """


def scrub_capability_approval_token(parts: list[str]) -> list[str]:
    """Replaces every approval-token value in ``parts`` with a placeholder.

    The single shared scrub helper (W4 S1) used by BOTH CLI entry points
    (``harness.deterministic.__main__`` and ``harness.flows.evaluate_repo``)
    so the token-scrub logic exists in exactly one place. It matches the
    token value for the full flag spelling AND for any argparse-acceptable
    abbreviation of it — argparse accepts unambiguous long-option
    abbreviations, so a part is treated as the approval-token flag when it
    starts with ``--``, is not the bare end-of-options marker ``--``, and
    is a prefix of :data:`CAPABILITY_APPROVAL_TOKEN_FLAG` (the only place
    the literal flag spelling exists). Both forms are handled: the
    space-separated ``PREFIX VALUE`` form redacts the following value, and
    the inline ``PREFIX=VALUE`` form splits on the first ``=`` and redacts
    the value. The token is never echoed: every matched value is replaced
    by :data:`TOKEN_REDACTED`. Every other part — including values of the
    other capability flags and any non-capability argument — is kept
    verbatim.
    """
    flag = CAPABILITY_APPROVAL_TOKEN_FLAG
    scrubbed: list[str] = []
    index = 0
    while index < len(parts):
        part = parts[index]
        # Split on the first '=' so both the space-separated form (no '=')
        # and the inline PREFIX=VALUE form are handled from one check.
        name, sep, _ = part.partition("=")
        if (
            name.startswith("--")
            and name != "--"  # the bare end-of-options marker is not a flag
            and flag.startswith(name)
        ):
            if sep:
                # Inline form: PREFIX=VALUE -> redact the value.
                scrubbed.append(name + "=" + TOKEN_REDACTED)
            else:
                # Space-separated form: PREFIX VALUE -> redact the value.
                scrubbed.append(part)
                if index + 1 < len(parts):
                    scrubbed.append(TOKEN_REDACTED)
                    index += 1
        else:
            scrubbed.append(part)
        index += 1
    return scrubbed


def _load_operator_policy(path: str) -> CapabilityPolicy:
    """Loads the operator policy from ``path``, classifying every failure.

    Fail closed and never conflated (W4 S3/S4):

    - :class:`CapabilityPolicyDenial` — the istari policy loader rejected
      the operator policy content (a governance denial);
    - :class:`CapabilityPolicyLoaderDefect` — the loader itself failed for
      a reason that is not invalid operator content (a loader defect),
      including a loader-side missing transitive dependency (R3-E /
      R4-POLICY-CLASSIFIER-MISATTRIBUTES-LOADER-IMPORT-FAILURE);
    - :class:`CapabilityGovernanceUnavailable` — the istari package the
      governance path needs is unavailable (the import lives inside the
      fail-closed try, so a missing istari yields a clean fail-closed
      error instead of a raw ModuleNotFoundError traceback).

    The istari import is function-local (deliberate dependency-boundary
    decision, S10) AND inside the fail-closed try (W4 S4): the
    deterministic harness stays importable without the istari wizard
    package, and a missing package never escapes as an unhandled
    exception. The ``ModuleNotFoundError`` handler wraps ONLY the import
    (R3-E / R4): a ``ModuleNotFoundError`` raised by ``load_policy``
    itself — a loader-side missing transitive dependency — is a loader
    defect, never mislabelled as an unavailable governance path.
    """
    try:
        from istari.palantir.capabilities import (
            CapabilityPolicyError,
            load_policy,
        )
    except ModuleNotFoundError as exc:
        # W4 S4: the istari package is unavailable — clean fail-closed
        # error instead of a raw ModuleNotFoundError traceback. This
        # handler wraps ONLY the import (R3-E / R4), never the
        # load_policy call below.
        raise CapabilityGovernanceUnavailable(
            f"the istari package is required to load a capability policy: {exc}"
        ) from exc
    except Exception as exc:  # noqa: BLE001 - a broken istari package
        # W4 S3: any other failure of the governance import itself is a
        # loader defect, never conflated with a governance denial. Still
        # fail closed.
        raise CapabilityPolicyLoaderDefect(
            f"{type(exc).__name__}: {exc}"
        ) from exc

    try:
        return load_policy(path)
    except CapabilityPolicyError as exc:
        # W4 S3: governance denial — the loader rejected the operator
        # policy content. Fail closed, reported as a denial.
        raise CapabilityPolicyDenial(str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - anything else is a loader defect
        # W4 S3: a loader defect — a failure of the loader itself (R3-E /
        # R4: including a loader-side missing transitive dependency),
        # never conflated with a governance denial. Still fail closed.
        raise CapabilityPolicyLoaderDefect(
            f"{type(exc).__name__}: {exc}"
        ) from exc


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
            "inside the tree. The policy may declare an optional "
            "'domain_root' standing-grant block (Bombadil deny-only "
            "grants: an object with an optional 'name' and a 'grants' list "
            "of {'domain', 'capabilities'} entries); the block only adds "
            "blocking and never widens grants. No policy is ever loaded "
            "automatically and the CLI never writes or modifies the "
            "policy. A policy without a capability request denies the run "
            "fail closed before any phase."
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
        CAPABILITY_APPROVAL_TOKEN_FLAG,
        default=None,
        metavar="TOKEN",
        help=(
            "Optional approval token for the capability request; its value "
            "is scrubbed from the recorded evidence and an empty value is "
            "rejected fail closed."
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

    W4 hardening: an explicitly empty or whitespace-only
    ``--capability-approval-token`` is a usage error (exit 2) rejected
    before any governance evaluation — the token check takes precedence
    over the policy load and every other check (S2 error precedence,
    review-15a49d9); every policy-load failure is classified into a
    distinct exception class — governance denial vs loader defect vs
    unavailable governance path — so a loader defect is never conflated
    with a denial and all three fail closed (S3/S4).
    """
    # S2 (review-15a49d9 error precedence): an explicitly empty (or
    # whitespace-only) approval token is a usage error, rejected fail
    # closed BEFORE any governance evaluation — the policy load and every
    # other check come after this one. Never silently accepted.
    if (
        args.capability_approval_token is not None
        and not args.capability_approval_token.strip()
    ):
        parser.error(
            f"{CAPABILITY_APPROVAL_TOKEN_FLAG} must not be empty or "
            "whitespace-only; omit the argument to leave the field unset"
        )

    policy = None
    if args.capability_policy is not None:
        if not args.capability_policy.strip():
            parser.error(
                "--capability-policy must not be empty or whitespace-only; "
                "omit the argument to run without a policy"
            )
        # Deliberate dependency-boundary decision (S10): the policy loader
        # is imported function-locally inside _load_operator_policy so the
        # deterministic harness stays importable without the istari wizard
        # package; the loader is only touched when the operator explicitly
        # supplies --capability-policy. W4 S3/S4: every load failure is
        # classified into a distinct exception class — governance denial vs
        # loader defect vs unavailable governance path — so a loader defect
        # is never conflated with a denial; all three fail closed as the
        # documented exit-2 usage error.
        try:
            policy = _load_operator_policy(args.capability_policy)
        except CapabilityPolicyDenial as exc:
            # S3: governance denial — the operator policy content is
            # invalid; fail closed with the loader's own message.
            parser.error(f"--capability-policy: {exc}")
        except CapabilityPolicyLoaderDefect as exc:
            # S3: a loader defect is reported as such — never conflated
            # with a governance denial — and still fails closed.
            parser.error(
                f"--capability-policy: capability policy loader defect: {exc}"
            )
        except CapabilityGovernanceUnavailable as exc:
            # S4: the istari package is unavailable; clean fail-closed
            # error instead of a raw ModuleNotFoundError traceback.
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