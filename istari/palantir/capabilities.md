---
name: palantir-capabilities
description: "Palantir (shared magic) capability section of the Istari canon — verbatim section body from the canonical manifest, with refs to the istari/palantir/ code anchors. Canonical manifest: istari/CAPABILITIES.md."
role: reference
read_only: true
trust_level: research
status_vocabulary:
  - implemented
  - planned
  - designed
---

## palantir — shared magic

- trust_level: research (labels only; no authority)
- allowed_tools: none of its own — re-exports harness primitives
  (`istari/palantir/magic.py`: `TrustLevel`, `UntrustedDataSanitizer`,
  `sanitize_untrusted`, `clean_untrusted_text`, `untrusted_markdown_quote`,
  advisory `analyze_text`, `provenance`)
- denied_by_default: injection detection claims; safety claims about content;
  allow/deny decisions; runtime grant widening
- approval_required: any change to the capability-grant policy (outside
  agent-writable config)
- evidence_path: provenance labels and sanitized-content markers only
- status:
  - implemented: primitives re-exported by `istari/palantir/`
  - designed: `istari/palantir/capabilities.py` — existing and tested
    (`tests/test_istari_capabilities.py`, 39 test methods); deny-only wiring
    point, no policy loaded by default
  - planned: activation by an operator-configured policy. Exact activation
    path (documented, not activated): the operator loads the policy with
    `load_policy` in `istari/palantir/capabilities.py` from a JSON file that
    must live outside the repository working tree (fail-closed inside it
    unless `allow_in_repo=True` is set explicitly), optionally binding an
    `approval_validator` at load time. The harness consumes the policy at
    two deny-only, fail-closed points: the pipeline entry point
    (`harness/deterministic/pipeline.py`, `Pipeline.run` accepts
    `capability_policy`/`capability_request`, evaluates them through
    `harness/gate/capability_check.py` and records the governance outcome
    in evidence) and the Gandalf adapter (`harness/deterministic/adapters.py`,
    `_capability_outcome`). No shipped caller supplies a policy by default:
    governance is recorded inactive in evidence unless the operator supplies
    one. Activation is an operator decision; the harness never loads policy
    files itself, and auto-loading would violate the repository invariant
    that capability grants live outside agent-writable configuration

## refs — code anchors

- `istari/palantir/magic.py` — the shared primitives re-exported above.
- `istari/palantir/capabilities.py` — the deny-only grant wiring point cited
  above.
- `istari/palantir/__init__.py` — package entry.
- Tests: `tests/test_istari_capabilities.py`.
