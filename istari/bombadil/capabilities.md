---
name: bombadil-capabilities
description: "Bombadil capability section of the Istari canon — verbatim section body from the canonical manifest, with refs to the istari/bombadil/ code anchors. Canonical manifest: istari/CAPABILITIES.md."
role: reference
read_only: true
trust_level: research
status_vocabulary:
  - implemented
  - planned
  - designed
---

## bombadil — the master of the domain

- trust_level: research (sovereign root; untouched by untrusted content)
- allowed_tools: none — holds only the standing grants declared in
  configuration an agent cannot write
  (`istari/bombadil/domain_root.py`, designed-inert); never issues an
  allow/deny verdict and never widens its own grants
- denied_by_default: allow/deny security verdicts (the deterministic gate
  stays the only allow/deny authority); grant widening; network;
  execution; any authority over the other wizards
- approval_required: any widening of standing grants is a human scope
  decision; any change to the declared grant configuration
- evidence_path: `istari/bombadil/domain_root.py` — designed-inert
  deny-only grant check reporting `in_domain`, `widens` and
  `human_authorization_required` (`tests/test_istari_bombadil.py`);
  never an allow/deny verdict
- status:
  - designed: `istari/bombadil/domain_root.py` — inert, pure deny-only
    grant check; now has a wired consumer: the deny-only standing-grant
    check in `istari/palantir/capabilities.py` (phase-5 consumption
    point, `CapabilityPolicy.domain_root` composed in `evaluate`). The
    check is activatable from the operator's JSON capability policy: the
    optional `domain_root` block of the `--capability-policy` file, which
    must live outside the repository work tree, is validated fail closed
    at load time (`load_policy`) and composes on top of every decision.
    The module itself stays inert and pure — no root is configured by
    default (inert when the block is omitted), it never widens grants,
    never issues an allow/deny verdict, and the deterministic gate keeps
    verdict authority

## refs — code anchors

- `istari/bombadil/domain_root.py` — the designed-inert deny-only grant
  check cited above.
- `istari/bombadil/__init__.py` — package entry.
- Tests: `tests/test_istari_bombadil.py`.
