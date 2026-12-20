---
name: saruman-capabilities
description: "Saruman capability section of the Istari canon — verbatim section body from the canonical manifest, with refs to the istari/saruman/ code anchors. Canonical manifest: istari/CAPABILITIES.md."
role: reference
read_only: true
trust_level: execution
status_vocabulary:
  - implemented
  - planned
  - designed
---

## saruman — acquisition and supply chain

- trust_level: execution (acquisition and sandboxed evaluation only)
- allowed_tools: nine-phase deterministic pipeline
  (`harness/deterministic/`), sandboxed evaluation driver
  (`harness/flows/evaluate_repo.py`), integrity verification
  (`harness/gate/integrity.py`), report normalization
  (`harness/flows/normalize_report.py`), local offline SHA-256 SBOM
  generation and verification (`istari/saruman/sbom.py`, operator CLI
  `python3 -m istari.saruman sbom|verify`) — a deterministic SHA-256 file
  manifest, not a component or dependency SBOM, and not a CycloneDX or SPDX
  substitute
- denied_by_default: network beyond `api.github.com`/`codeload.github.com`
  HTTPS in acquisition phases; credentials; writes outside sandbox scratch;
  execution outside the disposable sandbox; auto-running install scripts,
  build scripts or Git hooks of unknown repositories
- approval_required: any installation; any network widening; any provenance or
  SBOM tooling integration (evidence first, never blocking without it)
- evidence_path: per-phase `PhaseResult` evidence, pipeline JSON/Markdown
  reports, SHA-256 integrity manifests
- status:
  - implemented: nine-phase pipeline, sandbox, integrity, normalization;
    local offline SHA-256 SBOM generation and verification
    (`istari/saruman/sbom.py`, CLI `python3 -m istari.saruman sbom|verify`,
    `tests/test_istari_saruman_sbom.py`); adversarially validated sandbox
    (validation battery `tests/test_sandbox_adversarial.py`; per-launch
    unique Seatbelt profile with SHA-256 integrity verification before,
    during and after launch, fail-closed on poison detection). Residual
    boundary, stated honestly: a same-user parent-side compromise during
    execution is not something the sandbox can prevent, and a poison
    restored between two 10 ms polls of the integrity watcher is a
    theoretical detection window; this is not full privilege separation
    and the race is not claimed to be physically impossible
  - designed: `istari/saruman/provenance.py` — inert provenance gate contract,
    no cosign/Syft/GUAC wired
  - planned: gVisor default with Firecracker/Kata escalation, cosign offline
    signature verification, SLSA, Syft SBOM, OSV-Scanner `--offline`, GUAC;
    GRYPE offline and SLSA v1.2 details unconfirmed

## refs — code anchors

- `istari/saruman/sbom.py` — the offline SHA-256 SBOM cited above.
- `istari/saruman/provenance.py` — the inert provenance gate contract cited
  above.
- `istari/saruman/__init__.py` — package entry.
- Tests: `tests/test_istari_saruman_sbom.py`.
