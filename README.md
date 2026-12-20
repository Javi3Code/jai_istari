# Istari

A zero-trust defensive-security agent system: a deterministic security gate, a
nine-phase repository-acquisition pipeline, local monitoring, exploratory research,
and evidence-backed verdicts.

## The canon

One sovereign, four voices, one conductor. Statuses are truthful to the repository:
nothing marked `designed` or `planned` is installed, active or wired.

| Role | Job | Status |
| --- | --- | --- |
| Bombadil | Sovereign root of the domain; deny-only grant check, never an allow/deny verdict | designed, inert |
| Gandalf | The trust gate: deterministic security gate with strict/normal/exploratory profiles (deny-only), hardened scanners, SHA-256 integrity, advisory heuristics, local adversarial regression battery | implemented |
| Radagast | Monitoring: Level-1 sanitize-and-record flow; one-pass local watch with kill switch and lock | implemented; scheduler/daemon planned |
| Saruman | Acquisition and supply chain: nine-phase pipeline, adversarially validated sandbox, offline SHA-256 SBOM | implemented; provenance tooling designed/planned |
| Blue Wizards | Exploratory research: evidence-only expedition runner, zero egress by default | implemented; live expeditions planned |
| common | Shared magic: sanitizer, provenance labels, capability-grant policy | implemented; policy activation planned |
| abliterated LLM connector | Gandalf reasoning support only | designed, disabled |

The canonical capability manifest is [agents/wizard-capabilities.md](agents/wizard-capabilities.md).

## Quick start

Operator entry points (stdlib-only Python 3, no installs):

```bash
# Radagast: one-pass local watch (read-only signals, kill switch, single-instance lock)
python3 -m istari.radagast watch --plan <plan.json> --evidence <file.md> --lock <lock-file> --kill-switch <file>

# Saruman: offline SHA-256 SBOM generation and verification
python3 -m istari.saruman sbom <directory> --out <manifest.json>
python3 -m istari.saruman verify <directory> --manifest <manifest.json>

# Blue Wizards: evidence-only expedition plan (inert without an operator-granted fetcher)
python3 -m istari.blue plan --scope <scope.json>
```

## Repository layout

| Path | What it is |
| --- | --- |
| [istari/](istari/README.md) | Wizard facade package: one module per wizard over the harness |
| [harness/](harness/README.md) | Deterministic and probabilistic harness: pipeline, gate, flows, evidence |
| [workflows/](workflows/README.md) | Loadable workflow definitions (Level 1 Research, Level 2 Execution) |
| [agents/](agents/README.md) | Bounded agent/subagent task briefs and the capability manifest |
| [tests/](tests/README.md) | Package test suite |

## Tests

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -t tests -v
python3 -m unittest discover -s harness -t . -v
```