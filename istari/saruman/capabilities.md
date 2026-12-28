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
  manifest; plus the offline CycloneDX 1.5 component/dependency SBOM
  (`istari/saruman/cyclonedx.py`, operator CLI
  `python3 -m istari.saruman cyclonedx|cyclonedx-verify`), parsed offline
  from Python ecosystem manifests (`requirements.txt`, `pyproject.toml`);
  plus the resolved-dependency SBOM (`istari/saruman/resolved_sbom.py`,
  operator CLI `python3 -m istari.saruman resolved-sbom`), built only
  through operator-granted Syft verifiers; SPDX remains not implemented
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
    `tests/test_istari_saruman_sbom.py`); offline CycloneDX 1.5
    component/dependency SBOM generation and verification
    (`istari/saruman/cyclonedx.py`, CLI
    `python3 -m istari.saruman cyclonedx|cyclonedx-verify`,
    `tests/test_istari_saruman_cyclonedx.py`) — a manifest-derived
    component inventory, not a resolved dependency graph; limitation, stated
    honestly: SBOM generation and verification walk the tree and read files,
    and the manifest is not a transactional snapshot of the tree;
    adversarially validated sandbox (validation battery
    `tests/test_sandbox_adversarial.py`; per-launch unique Seatbelt profile
    with SHA-256 integrity hashes anchored on the execution window —
    before launch, immediately before exec, immediately after the child
    exits and a final read at the decision point — plus an adaptive-cadence
    watcher (10 ms tight window, doubling up to a 250 ms cap), fail-closed
    on any observed mismatch). Residual boundary, stated honestly: a
    same-user parent-side compromise during execution is not something the
    sandbox can prevent, and a poison that lands and is fully reverted
    between two watcher polls, outside the anchored hash points, can go
    unobserved — the undetected window is bounded by one poll interval (at
    most 250 ms once the backoff has grown, 10 ms during the tight window);
    this is not full privilege separation and the race is not claimed to be
    physically impossible
  - implemented: detection-only higher-level isolation tier registry
    (`harness/deterministic/isolation.py`) — probes stronger tiers
    (container, microvm) but wires no launch adapter, so requesting an
    unavailable tier fails closed with recorded evidence; the default
    Seatbelt path is unchanged and no new hard dependency is introduced
  - implemented: provenance verification (`istari/saruman/provenance.py`,
    `tests/test_istari_saruman_provenance.py`) — offline SHA-256 digest
    verification against the Saruman SBOM manifest and offline
    in-toto/SLSA + cosign/Sigstore structural parsing, standard library
    only; external verifiers (cosign, syft, slsa-verifier, guac) run only
    through an explicit operator-granted `VerifierGrant` and are never
    installed, downloaded or auto-run; deny-only composition, fail-closed
    (a missing or unavailable tool is reported as unavailable, never
    silently passed); cosign bundle checks are structural only —
    cryptographic signature verification requires an operator-granted
    verifier invocation. Integrated into phase 9 of the nine-phase
    acquisition flow as an opt-in, fail-closed check
    (`harness/deterministic/adapters.py`: `_phase9_provenance`,
    `ProvenancePhaseAdapters`, `default_adapters(provenance=...)`; tests
    `harness/deterministic/tests/test_provenance_phase9.py`): with no
    provenance config phase 9 is unchanged; when configured, a denied or
    unavailable check fails phase 9 closed (skip is never clean); the
    istari import is function-local; structural cosign recognition is not
    cryptographic signature verification; both acquisition CLIs expose the
    opt-in check as `--provenance-manifest PATH` (a trusted independent
    Saruman SHA-256 manifest checks integrity only at phase 9, never
    authenticity and never a pre-execution guarantee; missing, malformed or
    mismatched manifests deny phase 9 closed and an explicit empty value is
    a usage error, never a silent skip)
  - implemented: resolved-dependency SBOM via operator-granted Syft
    (`istari/saruman/resolved_sbom.py`, CLI
    `python3 -m istari.saruman resolved-sbom --target <dir> --grant-json
    <grants.json> [--out <path>]`,
    `tests/test_istari_saruman_resolved_sbom.py`) — grants are strictly
    parsed JSON argv lists (never shell strings) reusing the provenance
    `VerifierGrant` validation; scanners run only through the fail-closed
    `provenance.run_verifier` path and are never installed, downloaded or
    auto-run; Syft JSON output is parsed into deterministic PEP 503-
    normalized components and diffed against the declared CycloneDX
    manifest (`missing_declared`, `undeclared_resolved`,
    `version_mismatches`); advisory-only (`advisory_only: true`,
    `escalation: "human"`, no auto-remediation); a missing/empty grant set
    or an unverified resolved SBOM is `unavailable`/skipped with
    `skip_is_not_clean=True` — never a clean pass
  - planned: gVisor default with Firecracker/Kata escalation, cosign offline
    signature verification, SLSA, SPDX SBOM, OSV-Scanner
    `--offline`, GUAC; GRYPE offline and SLSA v1.2 details unconfirmed

## refs — code anchors

- `istari/saruman/sbom.py` — the offline SHA-256 SBOM cited above.
- `istari/saruman/cyclonedx.py` — the offline CycloneDX SBOM cited above.
- `istari/saruman/provenance.py` — the implemented provenance verification
  cited above.
- `istari/saruman/resolved_sbom.py` — the resolved-dependency SBOM cited
  above.
- `istari/saruman/__init__.py` — package entry.
- Tests: `tests/test_istari_saruman_sbom.py`,
  `tests/test_istari_saruman_cyclonedx.py`,
  `tests/test_istari_saruman_provenance.py`,
  `tests/test_istari_saruman_resolved_sbom.py`.
