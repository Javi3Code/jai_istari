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
    (`tests/test_istari_capabilities.py`, 45 test methods); deny-only wiring
    point, no policy loaded by default
  - designed: `istari/palantir/trust.py` — hybrid trust evaluation, existing
    and tested (`tests/test_istari_palantir_trust.py`, 37 test methods) with
    no wired runtime consumer yet: the advisory-only `TrustSignal`
    (`advisory_only=True`, `authority="none"`) never grants or relaxes
    authority, the typed `OwnerAuthorization` is the only shape an explicit
    owner instruction may take (operator channel, scoped, logged, expiry
    enforced fail closed), and `evaluate_hybrid_trust` composes the
    deterministic gate deny-only — the gate's verdict is returned unchanged,
    a valid owner authorization is recorded as operator-confirmed evidence
    but never overrides a deterministic denial, and malformed input fails
    closed with `TrustError`. No auto-install, no auto-remediation, no I/O.
  - implemented: activation by an operator-configured policy. The operator
    loads the policy with `load_policy` in `istari/palantir/capabilities.py`
    from a `--capability-policy` JSON file that must live outside the
    repository working tree (fail-closed inside it unless
    `allow_in_repo=True` is set explicitly), optionally binding an
    `approval_validator` at load time; the shared resolver
    `harness/deterministic/capability_governance.py` performs the load and
    both CLI entry points (`python3 -m harness.deterministic` and
    `python3 -m harness.flows.evaluate_repo`) accept the flag. The JSON
    schema also accepts an optional `domain_root` block (implemented and
    validated at load time,
    inert when omitted): an object with an optional `name` (string, default
    `"bombadil"`) and a `grants` list of `{"domain": str, "capabilities":
    [str, ...]}` entries — the Bombadil standing grants, declared in
    configuration the agent cannot write and validated outside the work
    tree. The block is validated strictly and fail closed: unknown keys,
    wrong types, blank or non-string capabilities, duplicate domains and
    invalid/absolute/`..` domains raise `CapabilityPolicyError`. When
    present, the deny-only standing-grant check composes on top of every
    decision: a request that widens beyond the declared standing grants
    denies at the policy layer, an in-domain request adds nothing, an empty
    grants list denies everything, and the check never relaxes an allow and
    never widens grants. The harness consumes the policy at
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
- `istari/palantir/trust.py` — the hybrid trust evaluation cited above.
- `istari/palantir/__init__.py` — package entry.
- Tests: `tests/test_istari_capabilities.py`,
  `tests/test_istari_palantir_trust.py`.
