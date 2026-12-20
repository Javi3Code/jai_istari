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
  egress and the runner never executes (`executed=False`)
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
  - designed: `istari/blue/expedition.py` — inert zero-egress expedition policy
  - planned: live network expeditions beyond operator-granted domains,
    preloaded local OSV database, HITL policy enforcement

## refs — code anchors

- `istari/blue/runner.py` — the evidence-only expedition runner cited above.
- `istari/blue/fetcher.py` — the operator-granted fetcher builders cited
  above.
- `istari/blue/expedition.py` — the inert zero-egress expedition policy cited
  above.
- `istari/blue/__init__.py` — package entry.
- Tests: `tests/test_istari_blue_runner.py`.
