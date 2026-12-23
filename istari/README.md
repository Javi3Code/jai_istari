# istari/ — wizard facade package

Thin, importable facade layer over the [harness](../harness/README.md): one submodule per
wizard resolving to the same underlying harness callables, changing no harness behavior.
Statuses are truthful to the repository; the canonical manifest is
[istari/CAPABILITIES.md](CAPABILITIES.md) and the per-wizard capability docs
live next to their code at `istari/<wizard>/capabilities.md`.

## Package map

| Module | Public surface | Status |
| --- | --- | --- |
| `bombadil/` | `domain_root.py` — deny-only grant check (`in_domain`, `widens`, `human_authorization_required`) | designed, inert |
| `gandalf/` | Gate facade: `evaluate_gate`, `DeterministicSecurityGate`, scanner wrappers, SHA-256 helpers, advisory heuristics, local regression | implemented |
| `radagast/` | Sanitize-and-record facade; `watch.py` one-pass local watch; `scheduler.py` interval scheduler; `monitor_plan.py` inert schedule plan | watch and interval scheduler implemented; monitor plan designed; resident daemon planned |
| `saruman/` | Pipeline/integrity/normalization facade; `sbom.py` offline SHA-256 SBOM; `cyclonedx.py` offline CycloneDX 1.5 SBOM; `provenance.py` inert gate contract | SHA-256 SBOM and CycloneDX SBOM implemented; provenance designed |
| `blue/` | `runner.py` evidence-only expedition runner; `fetcher.py` operator-granted fetchers; `expedition.py` inert policy | runner/fetcher implemented; expedition policy designed |
| `palantir/` | `magic.py` shared primitives (sanitizer, provenance labels); `capabilities.py` deny-only grant wiring point | implemented; capability policy has no default loader |
| `silmaril/` | `abliterated.py` connector design (Gandalf reasoning support only) | designed, disabled by default |

## Operator entry points

```bash
python3 -m istari.radagast watch --plan <plan.json> --evidence <file.md> --lock <lock-file> --kill-switch <file>
python3 -m istari.radagast run-scheduled --interval <seconds> --paths <signal-path>
python3 -m istari.radagast emit-launchd --interval <seconds> --paths <signal-path>
python3 -m istari.saruman sbom <directory> --out <manifest.json>
python3 -m istari.saruman verify <directory> --manifest <manifest.json>
python3 -m istari.saruman cyclonedx <directory> -o <sbom.json>
python3 -m istari.saruman cyclonedx-verify <directory> <sbom.json>
python3 -m istari.blue plan --scope <scope.json>
```

## Trust boundary per role

- **Bombadil** — sovereign root: holds standing grants declared in configuration an agent
  cannot write; never issues an allow/deny verdict and never widens his own grants.
- **Gandalf** — the only allow/deny authority: the deterministic gate; heuristics and model
  output stay advisory data and never change a decision.
- **Radagast** — Level 1 only: reads and marks local signal files, never fetches, executes
  or remediates.
- **Saruman** — acquisition inside the deterministic pipeline and disposable sandbox; never
  auto-runs installers, build scripts or Git hooks of unknown repositories.
- **Blue Wizards** — strictly read-only exploration: returns evidence and open questions,
  never a verdict; zero egress unless an operator injects a grant-checked fetcher.
- **Palantir** — shared magic: labels and sanitization only; no authority, no
  injection-detection claims.
- **Silmaril connector** — data only: never loads models, never calls the network, requires
  explicit operator activation.