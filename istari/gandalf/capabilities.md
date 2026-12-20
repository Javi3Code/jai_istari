---
name: gandalf-capabilities
description: "Gandalf capability section of the Istari canon — verbatim section bodies (Gandalf plus the designed connector, a Gandalf component) from the canonical manifest, with refs to the istari/gandalf/ and istari/silmaril/ code anchors. Canonical manifest: istari/CAPABILITIES.md."
role: reference
read_only: true
trust_level: execution
status_vocabulary:
  - implemented
  - planned
  - designed
---

## gandalf — the trust gate

- trust_level: execution (owns the gate decision; analysis itself is read-only)
- allowed_tools: deterministic gate with strict/normal/exploratory profiles
  (deny-only; `normal` is the library default) (`harness/gate/security_gate.py`,
  `evaluate_gate`); the deterministic pipeline and its CLIs select the profile
  with `--gate-profile` and default to `strict` for security verdicts
  (`harness/deterministic/adapters.py`); scanners Semgrep/Gitleaks/Trivy
  (`harness/gate/scanners.py`, local rules in `harness/gate/rules/`); SHA-256
  integrity (`harness/gate/integrity.py`); jq/yq report normalization
  (`harness/flows/normalize_report.py`); advisory heuristics
  (`harness/gate/heuristics.py`); govulncheck advisory bridge (operator-configured,
  offline, never blocking)
- denied_by_default: model-based or probabilistic verdicts; advisory findings
  changing allow/deny; network at the gate; writing to evaluated code
- approval_required: any policy-blocking change; any new scanner or detector
  integration
- evidence_path: `harness/evidence/` (gate evidence, end-to-end flow records)
- status:
  - implemented: deterministic gate with strict/normal/exploratory profiles
    (deny-only; `normal` default), scanners, integrity, advisory heuristics;
    hardened scanner process execution (resource limits, process-group kill on
    timeout, result provenance, failure classification, never clean); local
    adversarial regression battery (`ADVERSARIAL_CATALOG` /
    `run_adversarial_regression` in `istari/gandalf/regression.py`,
    `tests/test_adversarial_battery.py`)
  - designed: abliterated-LLM reasoning-support connector (see below)
  - planned: LlamaFirewall, NeMo Guardrails, Lakera Guard, Prompt Shields,
    external red-team suite (AgentDojo/Garak/promptfoo/PyRIT)

## designed connector — abliterated LLM (Gandalf reasoning support only)

The Silmaril — the jewel that holds light supporting reasoning — is the
package (`istari/silmaril/`); this connector is its designed, inert piece.

- trust_level: research (data only; no authority)
- code anchor: `istari/silmaril/abliterated.py` (designed module, no runtime
  consumer; `tests/test_istari_silmaril_llm.py`)
- allowed_tools: none — operator-provided callable only; the connector never
  loads models and never makes network calls by itself
- denied_by_default: tool authority; verdict influence; self-activation;
  exposure to Radagast, Saruman or the Blue Wizards
- approval_required: explicit operator activation; every invocation is audited
- evidence_path: audit record of each invocation; output sanitized and marked
  as untrusted data before any use
- status:
  - designed: disabled by default; the only status this connector may hold
  - risk basis (third-party claims, not locally verified): trigger-activated
    backdoors reported in modified open-weight models (CSA research note,
    2026-10-21); defense is architectural (trust boundary), not detector-based

## refs — code anchors

- `istari/gandalf/__init__.py` — the deterministic gate facade cited above.
- `istari/gandalf/regression.py` — the local adversarial regression battery
  (`ADVERSARIAL_CATALOG`, `run_adversarial_regression`) cited above.
- Designed connector: `istari/silmaril/abliterated.py` — the designed, inert
  connector module cited above (the Silmaril package has no section of its
  own; the connector section lives in this file as the manifest attributes
  it).
- Tests: `tests/test_adversarial_battery.py`, `tests/test_istari_silmaril_llm.py`.
