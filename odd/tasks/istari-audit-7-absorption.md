# ODD backlog — external audit #7 absorption

Triage of the external static audit "Auditoría #7 — ISTARI" (received 2026-12-22,
branch `main` of Javi3Code/jai_istari). Backlog record; absorbed items become their own
feature documents when authorized. Predecessor: `odd/tasks/istari-audit-6-absorption.md`.

## Audit source

External static inspection of public `main` (121 commits reported, SHA/date unverified).
No tests, pipeline, scanners or sandbox executed. Findings are engineering priorities.

## Triage — claim verification (parent state checks, local main == origin/main)

| ID | Audit claim | Verdict | Evidence |
| --- | --- | --- | --- |
| A7-01 | `Pipeline.run()` capability-policy integration fixed (policy evaluated before phases; policy-without-request denies; evaluation failure fails closed) | CONFIRMED | Matches audit-6 I01 verdict; `harness/deterministic/pipeline.py` accepts both args and records `evidence["capability_governance"]`. Closes audit #6's main integration defect. |
| A7-02 | CLI entry points do not expose `capability_policy`/`capability_request` (`harness/deterministic/__main__.py`, `run_evaluation()` in `harness/flows/evaluate_repo.py`) | VERIFIED | Residual of audit-6 I01; backlog B1. |
| A7-03 | `istari/README.md` still lists `common/` and `llm/` and old role references | VERIFIED | `istari/README.md:18-19,42-43`; actual dirs are `palantir/`, `silmaril/`. Audit-6 I04 / backlog B3. |
| A7-04 | CHANGELOG CycloneDX 1.5 claim not backed by `istari/saruman/sbom.py` | REFUTED as stated | `istari/saruman/cyclonedx.py` implements the offline CycloneDX 1.5 component/dependency SBOM (audit-6 I10); the auditor inspected only `sbom.py`. RESIDUAL: the changelog/README must link the module and document its scope so the claim is discoverable. |
| A7-05 | README watcher-cadence claim (10 ms) stale vs adaptive cadence | VERIFIED | `README.md:46`; same stale claim at `docs/gandalf-funcionalidad.md:161,261` and `docs/istari-herramientas.md:67`. Audit-6 I05 / backlog B3. |
| A7-06 | SBOM generation/verification is not an atomic snapshot | RESIDUAL (document) | Correct technical observation; keep the limitation explicit in the Saruman docs. |
| A7-07 | Release workflow presence ≠ verified execution; checksum ≠ author authentication | RESIDUAL (document) | Honest-wording constraint only; no code action. |
| A7-08 | Remaining table (adapters, Bombadil inert, provenance inert, Blue live expeditions, Radagast daemon) | VERIFIED (planned) | Unchanged from audit-6 backlog B2/B4/B5/B6. |

## Backlog actions authorized now (user: «Sigue con trabajo pte» + audit priorities)

- **W1 (= B1, audit A7-02). Capability governance at the CLI entry points.** Feature
  document: `odd/tasks/istari-capability-cli-governance.md`. High risk (item 2, security):
  independent verifier + native review assess when implemented.
- **W2 (= B3 + A7-04 + A7-06). Documentation truth pass.** Feature document:
  `odd/tasks/istari-audit7-docs-truth.md`. Low risk: docs only.

Still in backlog, not authorized this wave: B2 (Bombadil grants consumer), B4 (real
provenance verification), B5 (superior isolation backend), B6 (Radagast resident daemon).

## Log

L1 (user, verbatim, 2026-12-22): «Sigue con trabajo pte» plus the full text of
"Auditoría #7 — ISTARI".
L2 (evidence, parent state checks): local `main` == `origin/main`; A7-04 refuted via
`istari/saruman/cyclonedx.py` (audit-6 I10); A7-03 verified at `istari/README.md:18-19`;
A7-05 verified at `README.md:46`, `docs/gandalf-funcionalidad.md:161,261`,
`docs/istari-herramientas.md:67`; A7-02 verified — no `capability` references in
`harness/deterministic/__main__.py` or `harness/flows/evaluate_repo.py`.