# Istari

![Python 3](https://img.shields.io/badge/python-3-blue)
![Stdlib only, no dependencies](https://img.shields.io/badge/deps-stdlib_only-lightgrey)
[![License: Apache 2.0-NC](https://img.shields.io/badge/license-Apache_2.0--NC-lightgrey)](LICENSE.md)

Istari is a zero-trust defensive-security agent system: a deterministic security gate, a nine-phase repository-acquisition pipeline with sandboxed execution, offline SBOM and provenance verification, local monitoring with a kill switch, evidence-only exploratory research, and evidence-backed verdicts — stdlib-only Python 3, no dependencies.

## Contents

- [Roles](#roles)
- [Isolation boundaries](#isolation-boundaries)
- [Quick start](#quick-start)
- [Install and release](#install-and-release)
- [Layout](#layout)
- [Testing](#testing)
- [Further reading](#further-reading)

## Roles

One sovereign, four voices, one conductor. Statuses are truthful to [istari/CAPABILITIES.md](istari/CAPABILITIES.md): nothing marked `designed` or `planned` is installed, active or wired. Per-wizard capability docs live at `istari/<wizard>/capabilities.md`.

Each wizard maps to a capability of the defensive-security agent: Gandalf is the trust gate — the only allow/deny authority — with hardened static-analysis scanners and SHA-256 integrity; the probabilistic layer adds prompt-injection defense so untrusted content stays data, never instructions; Radagast provides local monitoring with a kill switch; Saruman owns repository acquisition, offline SBOM generation and provenance verification; the Blue Wizards run evidence-only expeditions with zero egress by default.

Status vocabulary: `implemented` — exists and is wired in this repository; `planned` — registered future extension, not installed or active; `designed` — design fixed by decision but inert by default.

| Role | Status | Key mechanisms |
| --- | --- | --- |
| [Bombadil](istari/bombadil/capabilities.md) | designed, inert by default | Sovereign root of the domain; deny-only standing-grant check (`DomainRoot`) composed into the capability policy, activatable from the operator JSON `--capability-policy` (`domain_root` block, outside the work tree); never an allow/deny verdict |
| [Gandalf](istari/gandalf/capabilities.md) | implemented | The trust gate: deterministic security gate with strict/normal/exploratory profiles (deny-only), hardened scanners, SHA-256 integrity, local adversarial regression battery, local-tree gate CLI (`harness.gate.local_gate_cli`) |
| [Radagast](istari/radagast/capabilities.md) | implemented | One-pass local watch with kill switch and lock; interval scheduler (`run-scheduled`/`emit-launchd`, plist printed never installed); resident daemon (explicit only, never auto-starts, never installs a service); opt-in read-only local defense audit (`--local-audit`, fail closed as "not observed") |
| [Saruman](istari/saruman/capabilities.md) | implemented; external provenance tooling planned | Nine-phase pipeline, adversarially validated sandbox, offline SHA-256 SBOM, offline CycloneDX 1.5 SBOM, resolved-dependency SBOM via operator-granted Syft (advisory-only, skip is never clean); phase-9 provenance verification is opt-in and fail-closed (structural cosign recognition is not cryptographic signature verification; both acquisition CLIs expose the check as the optional `--provenance-manifest PATH` — integrity only at phase 9, never authenticity or a pre-execution guarantee) |
| [Blue Wizards](istari/blue/capabilities.md) | implemented; live expeditions planned | Evidence-only expedition runner, Level 1 advisory intake, dependency exposure checker, human-only alert digest; zero egress by default, no auto-install/auto-update/auto-remediation |
| [palantir](istari/palantir/capabilities.md) | implemented | Shared magic: sanitizer, provenance labels, capability-grant policy connected at both CLI entry points (`harness.deterministic`, `harness.flows.evaluate_repo`); the optional JSON `domain_root` block activates the deny-only standing-grant check |
| [silmaril](istari/gandalf/capabilities.md) | designed, disabled | Gandalf reasoning support only (abliterated LLM connector) |

Migration note: `istari/common` → `istari/palantir` and `istari/llm` → `istari/silmaril` — a clean break with no compatibility shims, pinned by `tests/test_istari_package.py`.

Honest boundaries: the sandbox writes a unique per-launch profile in a parent-owned directory outside the child's write scope and re-verifies it by SHA-256 before, during and after each launch, failing closed — but a same-user parent-side compromise during execution is outside what it can prevent; the offline SBOMs are deterministic and manifest-derived, not transactional snapshots of the tree; capability-policy activation is an operator decision — the harness never loads policy files itself.

## Isolation boundaries

Five distinct isolation controls — not equivalent, never conflated:

- **`LocalUnprivilegedBackend`** (`local-unprivileged`) — execution control for granted runs: deny-by-default, explicit grants, rlimits, bounded timeout. `network=False` is declarative-only (the stdlib cannot enforce network isolation); `strict_env=True` by default scrubs an unspecified child environment so parent credentials never leak; on timeout the child's own process group is killed (`os.killpg` SIGKILL), descendants included.
- **macOS Seatbelt** (`/usr/bin/sandbox-exec`) — OS-enforced filesystem/process sandbox for the acquisition pipeline: deny-default profile, explicit read allowlist, writes only to disposable scratch. Darwin only.
- **`SandboxMcpBackend`** (`jai-sandbox-mcp`) — one isolated exec through the jai_sandbox MCP boundary with an empty `allow` list (no egress), fail-closed; requires a prebuilt `$JAI_SANDBOX_MCP_BIN` server binary plus the `msb` CLI, never built or vendored in this repository.
- **`OperatorVmBackend`** (`firecracker`, `gvisor`) — operator-granted VM isolation: the operator supplies the runtime binary and config through env vars; nothing vendored or auto-installed; network enforcement is the operator's runtime config, never asserted by the adapter.
- **`StubBackend`** (`runc`) — designed deny-by-default stub that always reports unavailable and never executes a spec.

These are distinct controls: the local backend's network posture is declarative, Seatbelt is OS-enforced but Darwin-only, the MCP boundary depends on an external prebuilt binary, the VM backends depend on operator-granted binaries/config, and the `runc` stub enforces nothing.

## Quick start

Operator entry points (stdlib-only Python 3, no installs):

```bash
# Radagast: one-pass local watch (add --local-audit for the opt-in read-only defense audit)
python3 -m istari.radagast watch --plan <plan.json> --evidence <file.md> --lock <lock-file> --kill-switch <file> [--local-audit]
# Radagast: interval scheduler (plist printed, never installed) and resident daemon
# (explicit only; --plan/--evidence/--lock/--kill-switch/--interval are all required)
python3 -m istari.radagast run-scheduled --interval <seconds> --paths <signal-path>
python3 -m istari.radagast emit-launchd --interval <seconds> --paths <signal-path>
python3 -m istari.radagast daemon --plan <plan.json> --evidence <evidence.md> --lock <lock-file> --kill-switch <kill-switch-file> --interval <seconds>
# Gandalf: local-tree security gate (read-only; a skipped scanner is never a clean pass)
python3 -m harness.gate.local_gate_cli <dir> [--profile strict|normal|exploratory]
# Saruman: offline SBOMs (SHA-256 manifest, CycloneDX 1.5, resolved via operator-granted Syft)
python3 -m istari.saruman sbom <directory> --out <manifest.json>
python3 -m istari.saruman verify <directory> --manifest <manifest.json>
python3 -m istari.saruman cyclonedx <directory> -o <sbom.json>
python3 -m istari.saruman cyclonedx-verify <directory> <sbom.json>
python3 -m istari.saruman resolved-sbom --target <dir> --grant-json <grants.json> [--out <report.json>]
# Saruman: nine-phase pipeline (strict by default). Omit the last option to skip the digest check.
python3 -m harness.deterministic --owner OWNER --repo REPO --commit SHA --provenance-manifest manifest.json
# Blue Wizards: evidence-only plan, advisory intake, exposure check, alert digest
# (advisories --out writes the collected record; exposure --db is the offline
# advisory database it checks against — an input, not the collected record;
# digest consumes the collected record and the exposure record)
python3 -m istari.blue plan --scope <scope.json>
python3 -m istari.blue advisories --sources <sources.json> [--grant-domains host1,host2] [--out <collect.json>]
python3 -m istari.blue exposure --target <dir> --db <advisory-db.json> [--out <exposure.json>]
python3 -m istari.blue digest --advisories <collect.json> --exposure <exposure.json> [--proposals <path>]
```

Use a Saruman SHA-256 manifest generated independently from a trusted copy of the same file tree. Keep the manifest outside that tree. Both acquisition commands accept `--provenance-manifest PATH`. A missing, malformed or mismatched manifest fails phase 9. This checks file integrity **after** sandbox execution; it does not authenticate the publisher.

The standalone local gate uses `--profile` and defaults to `normal`. The acquisition pipeline uses a different default.

The phase-5 gate profile is operator-selectable with `--gate-profile {strict,normal,exploratory}` on both acquisition CLIs (`python3 -m harness.deterministic` and `python3 -m harness.flows.evaluate_repo`). The flag is optional; when omitted, both default to `strict`: an incomplete scan set blocks, so an incomplete evaluation can never be presented as a successful security validation. A repository without tests is reported as `NOT APPLICABLE` (phase 8) and never as verified test execution.

### Exit codes

- Acquisition CLIs (`python3 -m harness.deterministic`, `python3 -m harness.flows.evaluate_repo`): `0` all nine phases passed; `1` the pipeline failed; `2` a usage error, or the `--report`/`--evidence` output could not be written (one concise stderr line, never a traceback).
- `python3 -m harness.gate.local_gate_cli`: `0` allowed; `1` denied; `2` usage or output error.
- `python3 -m istari.saruman`: `0` OK; `2` usage or I/O error; `5` verification mismatch or unsuccessful resolved-dependency check.
- `python3 -m istari.radagast`: `0` OK; watch refusals `2` usage, `3` kill switch, `4` lock, `5` malformed input; scheduler and daemon `6` invalid interval, `7` state-file error; daemon `8` refused input, `9` last pass errored.
- `python3 -m istari.blue`: `0` record rendered; `2` usage or input refusal; `5` scope or fetch refusal, or a skipped or failed exposure check. Check the collection record for sources that were not fetched.

## Install and release

Istari is stdlib-only Python 3: there are no dependencies to install. Run it straight from a checkout of this repository:

```bash
PYTHONPATH=. python3 -m harness.deterministic --owner OWNER --repo REPO --commit SHA
PYTHONPATH=. python3 -m istari.radagast watch --plan <plan.json> --evidence <file.md> --lock <lock-file> --kill-switch <file>
```

Pushing a `v*` tag runs the release workflow ([.github/workflows/release.yml](.github/workflows/release.yml)), which publishes a source archive built from tracked files plus a `SHA-256SUMS` checksum file as a GitHub release. Homebrew remains unsupported: there is no Homebrew formula or tap, and none is planned. The supported run method is the from-source `PYTHONPATH=. python3 -m ...` command above.

Use a Git checkout for `--capability-policy` and the full test suite. The source archive has no `.git` metadata, so policy loading refuses to proceed when it cannot identify the working tree. Keep the operator policy outside that tree.

## Layout

| Path | What it is |
| --- | --- |
| [istari/](istari/README.md) | Wizard facade package: one module per wizard over the harness |
| [harness/](harness/README.md) | Deterministic and probabilistic harness: pipeline, gate, flows, evidence |
| [workflows/](workflows/README.md) | Loadable workflow definitions (Level 1 Research, Level 2 Execution, AI-agent audit) |
| [agents/](agents/README.md) | Bounded agent/subagent task briefs under `briefs/` and their index |
| [tests/](tests/README.md) | Package test suite |

## Testing

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -t tests -v
python3 -m unittest discover -s harness -t . -v
```

The `-t tests` form is required because `tests/` has no `__init__.py`; use `-t .` for `harness/`.

## Further reading

- [istari/CAPABILITIES.md](istari/CAPABILITIES.md) — canonical capability manifest: canon order, status vocabulary and the shared grant rule
- [workflows/](workflows/README.md) — loadable workflow definitions (Level 1 Research, Level 2 Execution, AI-agent audit)
- [agents/](agents/README.md) — bounded agent/subagent task briefs