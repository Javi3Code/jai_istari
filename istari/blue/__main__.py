"""Operator CLI for the Blue Wizards: ``python3 -m istari.blue plan --scope <scope.json>``.

The ``plan`` subcommand loads an operator-declared scope JSON file, validates
it through ``istari.blue.expedition.ExpeditionScope`` and prints the inert,
deterministic expedition plan as JSON. Nothing is fetched, nothing is
executed: the plan is a design artifact with ``executed=False`` and human
approval.

Exit codes:
- 0: the plan was printed.
- 2: missing/unknown arguments (argparse).
- 5: the scope file is unreadable, malformed or invalid (refusal).
"""

from __future__ import annotations

import argparse
import json
import sys

from istari.blue.expedition import ExpeditionScope, build_expedition_plan


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m istari.blue",
        description=(
            "Blue Wizards operator CLI: print the inert deterministic "
            "expedition plan. Zero egress, zero execution."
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
    args = parser.parse_args(argv)
    if args.command == "plan":
        return _run_plan(args.scope)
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


if __name__ == "__main__":
    sys.exit(main())