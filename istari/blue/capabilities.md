---
name: blue-capabilities
description: "Blue Wizards capability section of the Istari canon — verbatim section body from the canonical manifest, with refs to the istari/blue/ code anchors. Canonical manifest: istari/CAPABILITIES.md."
role: reference
read_only: true
trust_level: research
status_vocabulary:
  - implemented
  - planned
  - designed
---

## blue — Blue Wizards, exploratory research

- trust_level: research (Level 1; strictly read-only)
- allowed_tools: bounded markdown briefs
  (`agents/briefs/candidate-explorer.md`, `workflows/level-1-research.md`) plus the
  evidence-only expedition runner (`istari/blue/runner.py`) and the
  operator-granted fetcher builders (`istari/blue/fetcher.py`), exposed as
  `python3 -m istari.blue plan` — inert by default: `fetcher=None` means zero
  egress and the runner never executes (`executed=False`) — plus the operator
  subcommands `python3 -m istari.blue advisories|exposure|digest` for the
  advisory intake, the dependency exposure checker and the human-only alert
  digest (all advisory-only, zero egress by default)
- denied_by_default: network beyond what the workflow explicitly authorizes
  (default: none); writes; execution; commits; exploring a second candidate;
  returning verdicts or recommendations
- approval_required: any side effect outside the sandbox (publication,
  notification, persistent write) — HITL; any fetch beyond workflow scope
- evidence_path: sanitized evidence with source paths and open questions,
  returned to the parent; never a verdict
- status:
  - implemented: read-only markers, bounded markdown briefs and the
    evidence-only expedition runner with operator-injected fetcher and zero
    egress by default (`istari/blue/runner.py`, `istari/blue/fetcher.py`, CLI
    `python3 -m istari.blue plan`, `tests/test_istari_blue_runner.py`)
  - implemented: Level 1 curated advisory intake (`istari/blue/advisory.py`,
    `tests/test_istari_blue_advisory.py`): `collect_advisories` turns curated
    cyber-news/security-advisory feeds into advisory-only evidence records —
    zero egress by default (`fetcher=None` records every enabled source as not
    fetched, `egress: "none"`), operator-granted domains validated before any
    fetch, retrieved text sanitized and stored as quoted untrusted data
    (never instructions), `advisory_only: True`, `escalation: "human"`,
    `auto_remediation: False`; severity labels are metadata, never verdicts
  - implemented: dependency exposure checker (`istari/blue/exposure.py`,
    `tests/test_istari_blue_exposure.py`): answers "do we have this
    dependency?" by cross-referencing the target's CycloneDX SBOM (built
    offline via Saruman, `istari/saruman/cyclonedx.py`) against an offline or
    operator-supplied advisory database with PEP 503-normalized names;
    skip is never clean (no database → `status: "skipped"`, `ok: False`),
    malformed databases fail closed, and nothing is ever installed, updated
    or remediated (`no_auto_install`/`no_auto_update: True`)
  - implemented: human-only alert digest and defensive-improvement proposals
    (`istari/blue/alert.py`, `tests/test_istari_blue_alert.py`):
    `build_alert_digest` sanitizes every title/summary, deduplicates by
    stable evidence IDs (deterministic SHA-256), sorts by severity and routes
    critical/high to immediate human review; `propose_defensive_tasks` emits
    ODD task proposals each carrying a `Risk: item N (...)` line and
    `requires_owner_approval: True` (non-waivable); every output carries
    `verdict_authority: "gandalf_deterministic_gate"` — the Gandalf gate
    remains the only allow/deny authority
  - designed: `istari/blue/expedition.py` — inert zero-egress expedition policy
  - planned: live network expeditions beyond operator-granted domains,
    preloaded local OSV database, HITL policy enforcement

## refs — code anchors

- `istari/blue/runner.py` — the evidence-only expedition runner cited above.
- `istari/blue/fetcher.py` — the operator-granted fetcher builders cited
  above.
- `istari/blue/expedition.py` — the inert zero-egress expedition policy cited
  above.
- `istari/blue/advisory.py` — the Level 1 curated advisory intake cited above.
- `istari/blue/exposure.py` — the dependency exposure checker cited above.
- `istari/blue/alert.py` — the human-only alert digest and
  defensive-improvement proposals cited above.
- `istari/blue/__init__.py` — package entry.
- CLI: `python3 -m istari.blue advisories|exposure|digest` — the operator
  subcommands for the three modules above (`istari/blue/__main__.py`,
  `tests/test_istari_blue_cli.py`); a skipped or failed exposure check exits
  5, never a clean 0.
- Tests: `tests/test_istari_blue_runner.py`,
  `tests/test_istari_blue_advisory.py`, `tests/test_istari_blue_exposure.py`,
  `tests/test_istari_blue_alert.py`, `tests/test_istari_blue_cli.py`.
