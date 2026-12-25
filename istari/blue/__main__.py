"""Operator CLI for the Blue Wizards.

Subcommands (every result is advisory-only evidence: nothing is ever
executed, installed, updated or remediated, and every result escalates
to a human; allow/deny authority stays with the Gandalf deterministic
gate):

- ``plan --scope <scope.json>``: print the inert, deterministic
  expedition plan. Zero egress, zero execution.
- ``advisories --sources <sources.json> [--out <path>]
  [--grant-domains host1,host2]``: collect advisory-only evidence from
  curated sources. ZERO EGRESS by default: without ``--grant-domains``
  no fetcher is constructed and every enabled source is recorded as not
  fetched (``egress: "none"``, reason ``fetcher_unavailable``). Only an
  explicit operator grant constructs the grant-checked fetcher
  (``istari.blue.fetcher``); source domains are never silently widened,
  redirects are never followed, and retrieved content is data, never
  instructions.
- ``exposure --target <dir> --db <advisories.json> [--out <path>]``:
  cross-reference the target's declared dependencies against an offline
  advisory database. Skip is never clean: a skipped or failed check
  exits 5, never a clean 0. No auto-install, no auto-update.
- ``digest --advisories <collect.json> --exposure <exposure.json>
  [--out <path>] [--proposals <path>]``: render the deterministic
  human-only alert digest as Markdown and optionally write defensive
  task proposals (each carrying a ``Risk: item N`` line and requiring
  owner approval). ``auto_remediation: false`` always.

Exit codes:
- 0: the command completed and produced its advisory-only record.
- 2: missing/unknown arguments (argparse) or malformed input files.
- 5: refusal (unreadable/invalid scope, out-of-grant domain, fetcher
  error, skipped or failed exposure check — skip is never clean).
"""

from __future__ import annotations

import argparse
import json
import sys

from istari.blue.advisory import AdvisoryError, AdvisorySource, collect_advisories
from istari.blue.alert import (
    build_alert_digest,
    propose_defensive_tasks,
    render_alert_markdown,
)
from istari.blue.exposure import ExposureError, check_exposure
from istari.blue.expedition import ExpeditionScope, build_expedition_plan
from istari.blue.fetcher import OperatorGrant, build_fetcher
from istari.saruman.cyclonedx import CycloneDxError

# Bounded transport budget for the operator-granted fetcher. These are
# only ever used when the operator explicitly supplies --grant-domains;
# the zero-egress default never constructs a fetcher at all.
_FETCH_TIMEOUT_SECONDS = 30.0
_FETCH_MAX_BYTES = 1_048_576

# The only fields an advisory source definition may carry (fail closed).
_SOURCE_FIELDS = frozenset({"name", "domain", "kind", "path", "enabled"})


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m istari.blue",
        description=(
            "Blue Wizards operator CLI: advisory-only evidence commands. "
            "Zero egress by default, zero execution, no auto-install, no "
            "auto-update and no auto-remediation; every result escalates "
            "to a human."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    plan_parser = subparsers.add_parser(
        "plan", help="print the inert deterministic expedition plan"
    )
    plan_parser.add_argument(
        "--scope",
        required=True,
        help="path to a scope JSON file (goal, allowed_roots, max_findings)",
    )

    advisories_parser = subparsers.add_parser(
        "advisories",
        help=(
            "collect advisory-only evidence from curated sources "
            "(zero egress without --grant-domains)"
        ),
    )
    advisories_parser.add_argument(
        "--sources",
        required=True,
        help="path to a JSON list of advisory source definitions",
    )
    advisories_parser.add_argument(
        "--out",
        help="write the JSON record to this path instead of stdout",
    )
    advisories_parser.add_argument(
        "--grant-domains",
        help=(
            "comma-separated operator-granted domains; omitting this keeps "
            "zero egress (no fetcher is constructed)"
        ),
    )

    exposure_parser = subparsers.add_parser(
        "exposure",
        help=(
            "cross-reference target dependencies against an offline "
            "advisory database (skip is never clean)"
        ),
    )
    exposure_parser.add_argument(
        "--target",
        required=True,
        help="directory whose manifests declare the dependencies",
    )
    exposure_parser.add_argument(
        "--db",
        required=True,
        help="path to the offline advisory database JSON",
    )
    exposure_parser.add_argument(
        "--out",
        help="write the JSON record to this path instead of stdout",
    )

    digest_parser = subparsers.add_parser(
        "digest",
        help=(
            "render the human-only alert digest "
            "(advisory-only, auto_remediation: false)"
        ),
    )
    digest_parser.add_argument(
        "--advisories",
        required=True,
        help="path to an advisories JSON record (advisories subcommand)",
    )
    digest_parser.add_argument(
        "--exposure",
        required=True,
        help="path to an exposure JSON record (exposure subcommand)",
    )
    digest_parser.add_argument(
        "--out",
        help="write the Markdown digest to this path instead of stdout",
    )
    digest_parser.add_argument(
        "--proposals",
        help="write defensive task proposals JSON to this path",
    )

    args = parser.parse_args(argv)
    if args.command == "plan":
        return _run_plan(args.scope)
    if args.command == "advisories":
        return _run_advisories(args)
    if args.command == "exposure":
        return _run_exposure(args)
    if args.command == "digest":
        return _run_digest(args)
    return 2


def _run_plan(scope_path: str) -> int:
    try:
        with open(scope_path, encoding="utf-8") as handle:
            raw = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"plan refused: cannot read scope file: {exc}", file=sys.stderr)
        return 5
    if not isinstance(raw, dict):
        print("plan refused: scope file must contain a JSON object", file=sys.stderr)
        return 5
    try:
        scope = ExpeditionScope(
            goal=raw.get("goal"),
            allowed_roots=tuple(raw.get("allowed_roots", ())),
            max_findings=raw.get("max_findings"),
            egress=raw.get("egress", "none"),
            hitl=raw.get("hitl", True),
        )
    except (TypeError, ValueError) as exc:
        print(f"plan refused: invalid scope: {exc}", file=sys.stderr)
        return 5
    plan = build_expedition_plan(scope)
    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


def _run_advisories(args) -> int:
    try:
        with open(args.sources, encoding="utf-8") as handle:
            raw = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"advisories refused: cannot read sources file: {exc}", file=sys.stderr)
        return 2
    if not isinstance(raw, list):
        print(
            "advisories refused: sources file must contain a JSON list of "
            "source definitions",
            file=sys.stderr,
        )
        return 2
    try:
        sources = [
            _source_from_raw(entry, index) for index, entry in enumerate(raw)
        ]
    except AdvisoryError as exc:
        print(f"advisories refused: invalid source definition: {exc}", file=sys.stderr)
        return 2

    # Zero egress by default: a fetcher exists only when the operator
    # explicitly grants domains. The grant is never widened here.
    grant = None
    fetcher = None
    if args.grant_domains is not None:
        domains = [entry.strip() for entry in args.grant_domains.split(",")]
        try:
            grant = OperatorGrant(domains)
        except ValueError as exc:
            print(
                f"advisories refused: invalid --grant-domains: {exc}",
                file=sys.stderr,
            )
            return 2
        outside = sorted(
            f"{source.name} ({source.domain})"
            for source in sources
            if source.enabled and source.domain not in grant.domains
        )
        if outside:
            print(
                "advisories refused: source domain(s) outside the operator "
                f"grant: {', '.join(outside)}; no fetch was attempted",
                file=sys.stderr,
            )
            return 5
        fetcher = build_fetcher(
            grant, timeout=_FETCH_TIMEOUT_SECONDS, max_bytes=_FETCH_MAX_BYTES
        )

    try:
        result = collect_advisories(sources, fetcher, grant=grant)
    except AdvisoryError as exc:
        print(f"advisories refused: {exc}", file=sys.stderr)
        return 2

    # Refusal (exit 5): an out-of-grant source or a fetcher error. The
    # bounded per-source failures recorded by collect_advisories are
    # never presented as a completed record.
    refused = [
        entry
        for entry in result["not_fetched"]
        if entry["reason"] in ("domain_outside_operator_grant", "fetch_failed")
    ]
    if refused:
        details = "; ".join(
            f"{entry['name']} ({entry['domain']}): {entry['reason']}"
            + (f" ({entry['detail']})" if entry.get("detail") else "")
            for entry in refused
        )
        print(
            "advisories refused: out-of-grant source or fetcher error: "
            f"{details}",
            file=sys.stderr,
        )
        return 5

    payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
    return _emit(payload, args.out, "advisories")


def _source_from_raw(entry, index: int) -> AdvisorySource:
    """Build one validated AdvisorySource from a raw JSON entry (fail closed)."""
    where = f"sources[{index}]"
    if not isinstance(entry, dict):
        raise AdvisoryError(f"{where} must be an object")
    unknown = sorted(set(entry) - _SOURCE_FIELDS)
    if unknown:
        raise AdvisoryError(f"{where} has unknown field(s): {', '.join(unknown)}")
    try:
        return AdvisorySource(
            name=entry.get("name"),
            domain=entry.get("domain"),
            kind=entry.get("kind"),
            path=entry.get("path"),
            enabled=entry.get("enabled", True),
        )
    except AdvisoryError as exc:
        raise AdvisoryError(f"{where}: {exc}") from exc


def _run_exposure(args) -> int:
    try:
        result = check_exposure(args.target, database_path=args.db)
    except (ExposureError, CycloneDxError) as exc:
        print(f"exposure refused: {exc}", file=sys.stderr)
        return 5
    payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
    emit_code = _emit(payload, args.out, "exposure")
    if emit_code != 0:
        return emit_code
    if not (result.get("checked") is True and result.get("ok") is True):
        # Skip is never clean: a skipped or failed check is a refusal,
        # never a clean 0. The emitted record states why.
        print(
            "exposure refused: check skipped or failed (skip is not clean)",
            file=sys.stderr,
        )
        return 5
    return 0


def _run_digest(args) -> int:
    try:
        advisories = _load_record(args.advisories, "advisories")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"digest refused: cannot read advisories record: {exc}", file=sys.stderr)
        return 2
    try:
        exposure = _load_record(args.exposure, "exposure")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"digest refused: cannot read exposure record: {exc}", file=sys.stderr)
        return 2
    try:
        digest = build_alert_digest(advisories, exposure)
        markdown = render_alert_markdown(digest)
        payload = markdown if markdown.endswith("\n") else markdown + "\n"
        emit_code = _emit(payload, args.out, "digest")
        if emit_code != 0:
            return emit_code
        if args.proposals is not None:
            proposals = propose_defensive_tasks(digest)
            proposals_payload = (
                json.dumps(proposals, indent=2, sort_keys=True) + "\n"
            )
            emit_code = _emit(proposals_payload, args.proposals, "digest")
            if emit_code != 0:
                return emit_code
    except (ValueError, TypeError) as exc:
        print(f"digest refused: {exc}", file=sys.stderr)
        return 2
    return 0


def _load_record(path: str, label: str) -> dict:
    """Load one JSON record file; fail closed on anything but an object."""
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{label} record must be a JSON object")
    return data


def _emit(payload: str, out_path: str | None, command: str) -> int:
    """Write deterministic payload text to stdout or an --out file."""
    if out_path is None:
        sys.stdout.write(payload)
        return 0
    try:
        with open(out_path, "w", encoding="utf-8") as handle:
            handle.write(payload)
    except OSError as exc:
        print(f"{command} refused: cannot write output file: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())