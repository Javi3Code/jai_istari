# ODD backlog — external audit #6 absorption

Triage of the external static audit "ISTARI — Auditoría técnica #6" (received 2026-12-22,
branch `main` of Javi3Code/jai_istari). Backlog record, not an implementation spec; each
absorbed item becomes its own feature document when authorized. Predecessor:
`odd/tasks/istari-external-audit-absorption.md` (2026-06 audit).

## Audit source

External inspection of public `main`: models, pipeline, adapters, capability manifests,
Bombadil and provenance. Static only; no execution, no test-suite run, no pen test.
Findings are engineering priorities, not confirmed exploitable vulnerabilities.

## Triage — claim verification (parent state checks, local main == origin/main)

| ID | Audit claim | Verdict | Evidence |
| --- | --- | --- | --- |
| I01 | `Pipeline.run()` does not accept `capability_policy`/`capability_request`; documented activation path unavailable | PARTIALLY REFUTED (stale) | `harness/deterministic/pipeline.py:85-116` already accepts both and records `evidence["capability_governance"]` via `_capability_governance` (commit `4085484`, 2026-12-20, "activate capability governance at the production entry point"; follow-ups `2219013`, `f2db46c`). The auditor likely inspected a pre-`4085484` snapshot. RESIDUAL: CLI entry points do not expose the parameters (`harness/deterministic/__main__.py`, `harness/flows/evaluate_repo.py` have no `capability` references) and entry-point end-to-end authorization/denial tests are unproven. |
| I02 | Bombadil has no operational consumer | VERIFIED | `istari/bombadil/domain_root.py` designed-inert (`authority: none`); wiring tracked in `odd/tasks/istari-capability-wiring.md` and `istari-pantheon.md`. |
| I03 | Provenance evaluates records but performs no cryptographic verification | VERIFIED | `istari/saruman/provenance.py` is designed-inert; planned tools cosign/syft/slsa-verifier/guac per `istari/saruman/capabilities.md`. |
| I04 | `istari/README.md` stale package table (`common/`, `llm/`) | VERIFIED | `istari/README.md:18-19` still lists `common/` and `llm/`; actual dirs are `istari/palantir/` and `istari/silmaril/` (no `common/`/`llm/` on disk). |
| I05 | README watcher cadence claim (10 ms) contradicts adaptive cadence | VERIFIED | `README.md:46` says "every 10 ms"; `harness/deterministic/sandbox.py:57-69` documents adaptive cadence up to `WATCH_POLL_INTERVAL_MAX` (250 ms), 10 ms only in the tight launch window. |
| I06 | dlopen / dynamic-dependency read limits | RESIDUAL (documented) | Known sandbox limitation; no action beyond keeping it documented. |
| I07 | Profile manipulation/restoration window between checks | RESIDUAL (documented) | Known theoretical limitation; no action. |
| I08 | No adapter for a superior isolation backend | VERIFIED (planned) | Firecracker/gVisor escalation planned; merges with predecessor audit item A2 (`istari-external-audit-absorption.md`). |
| I09 | Radagast continuous monitoring missing | PARTIALLY REFUTED (stale) | Interval scheduler implemented (`istari/radagast/scheduler.py`, CLI `run-scheduled`/`emit-launchd`; plist printed, never installed). RESIDUAL: resident daemon / continuous monitoring only. NOTE: `AGENTS.md` still says "scheduler and daemon planned" — contract text needs the same doc fix as I04. |
| I10 | Component/dependency SBOM pending | REFUTED (stale) | `istari/saruman/cyclonedx.py` implemented (offline CycloneDX 1.5 component/dependency SBOM, CLI `cyclonedx`/`cyclonedx-verify` per the master skill map). |

## Backlog — absorbed items

Priority order follows the audit's P0-P3, re-grounded in verified state.

- **B1 (P0, audit I01 residual + P0 tests). Capability governance at the CLI entry points.**
  Expose `capability_policy`/`capability_request` through the public CLI entry points
  (`harness/deterministic/__main__.py`, `harness/flows/evaluate_repo.py`) with external
  configuration, explicit evidence of policy active/inactive, and end-to-end tests proving:
  an unauthorized request blocks the security phase, and an evaluator exception never
  becomes an authorization. High risk (item 2, security): independent verifier + native
  review assess when implemented. Distinction kept per the audit: no-governance execution
  stays distinct from governed execution; no automatic empty policy.
- **B2 (P1, audit I02 + P1). Bombadil grants consumer.** Wire `domain_root.py` into the
  capability/grant mechanism as a deny-only check; Gandalf keeps verdict authority. High
  risk (item 2): independent verifier. Builds on `istari-capability-wiring.md`.
- **B3 (P1, audit I04 + I05 + I09 doc residue). Documentation truth pass.** Fix
  `istari/README.md` package table (`palantir/`, `silmaril/`), the README watcher-cadence
  claim (adaptive, max 250 ms), and the `AGENTS.md` Radagast scheduler status line. Low
  risk: docs only.
- **B4 (P2, audit I03). Real provenance verification.** Cryptographic verification behind
  controlled execution (cosign, syft, slsa-verifier, guac), offline where possible; never
  auto-installed. High risk when implemented (item 5, delivery/environment): verifier.
- **B5 (P2, audit I08). Superior isolation backend evaluation.** Firecracker/gVisor
  adapter spike; merges with predecessor item A2 scope. High risk (item 5).
- **B6 (P3, audit I09 residual). Radagast resident daemon.** Continuous monitoring beyond
  the interval scheduler; respects the existing kill-switch + lock gate before any field
  pilot (`istari-hardening-verification.md` S8).

Residual, no backlog action: I06, I07 (documented sandbox limitations).

## Log

L1 (user, verbatim, 2026-12-22): «Te dejo auditoría externa / deja las task creadas» plus
the full text of "ISTARI — Auditoría técnica #6".
L2 (evidence, parent state checks): local `main` == `origin/main` (0/0); I01 stale via
`4085484` (2026-12-20); I04, I05 verified at `istari/README.md:18-19`, `README.md:46`,
`harness/deterministic/sandbox.py:57-69`; I10 stale via `istari/saruman/cyclonedx.py`;
I09 partially stale via `istari/radagast/scheduler.py`; CLI entries expose no capability
parameters. Kanvas board skill (`.agents/skills/kanvas/SKILL.md`) absent from the
workspace; tracked via this document and the session todo instead.
L3 (user decision, 2026-12-22): «debe quedar en main» — this record must be tracked in Git.
`odd/` is gitignored (`.gitignore:3`), so the file is committed with `git add -f`; the
ignore rule stays for the rest of `odd/` unless the user changes it.