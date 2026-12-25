# Istari

![Python 3](https://img.shields.io/badge/python-3-blue)
![Stdlib only, no dependencies](https://img.shields.io/badge/deps-stdlib_only-lightgrey)
[![License: Apache 2.0-NC](https://img.shields.io/badge/license-Apache_2.0--NC-lightgrey)](LICENSE.md)

Istari is a zero-trust defensive-security agent system for AI agent security: a
deterministic security gate with static-analysis scanners and prompt-injection
defense, a nine-phase repository-acquisition pipeline with sandboxed execution,
offline SBOM (CycloneDX 1.5) generation and provenance verification, local
monitoring with a kill switch, evidence-only exploratory research, and
evidence-backed verdicts — stdlib-only Python 3, no dependencies.

## Contents

- [The wizard roles (zero-trust canon)](#the-wizard-roles-zero-trust-canon)
- [Migration note — Tolkien module rename (clean break)](#migration-note--tolkien-module-rename-clean-break)
- [Isolation boundaries](#isolation-boundaries)
- [Quick start — run the Istari security agent](#quick-start--run-the-istari-security-agent)
- [Install from source (stdlib-only Python 3)](#install-from-source-stdlib-only-python-3)
- [Repository layout](#repository-layout)
- [Testing](#testing)
- [Further reading](#further-reading)

## The wizard roles (zero-trust canon)

One sovereign, four voices, one conductor. Statuses are truthful to the repository:
nothing marked `designed` or `planned` is installed, active or wired.

Each wizard maps to a capability of the defensive-security agent: Gandalf is the
trust gate — the only allow/deny authority — with hardened static-analysis
scanners and SHA-256 integrity; the probabilistic layer adds prompt-injection
defense so untrusted content stays data, never instructions; Radagast provides
local monitoring with a kill switch; Saruman owns repository acquisition, offline
SBOM (CycloneDX 1.5) generation and provenance verification; the Blue Wizards run
evidence-only expeditions with zero egress by default.

| Role | Job | Status |
| --- | --- | --- |
| Bombadil | Sovereign root of the domain; deny-only standing-grant check (`DomainRoot`) composed into the capability policy (`istari/palantir/capabilities.py`), activatable from the operator JSON `--capability-policy` (`domain_root` block, outside the work tree), inert by default, never an allow/deny verdict | designed, inert by default |
| Gandalf | The trust gate: deterministic security gate with strict/normal/exploratory profiles (deny-only), hardened scanners, SHA-256 integrity, advisory heuristics, local adversarial regression battery, local-tree gate CLI (`harness.gate.local_gate_cli`) | implemented |
| Radagast | Monitoring: Level-1 sanitize-and-record flow; one-pass local watch with kill switch and lock; interval scheduler (`run-scheduled`/`emit-launchd`, plist printed never installed); resident daemon (`daemon`, explicit only, never auto-starts, never installs a service); opt-in read-only local observer and local defense audit (`--local-audit`, fail closed as "not observed", no remediation) | implemented |
| Saruman | Acquisition and supply chain: nine-phase pipeline, adversarially validated sandbox, offline SHA-256 file-manifest SBOM, offline CycloneDX 1.5 component/dependency SBOM, and resolved-dependency SBOM via operator-granted Syft (`resolved-sbom`, advisory-only, skip is never clean); offline provenance verification (SHA-256 manifest checks, structural attestation parsing, operator-granted external verifiers — structural cosign recognition is not cryptographic signature verification), integrated into phase 9 of the nine-phase pipeline as an opt-in, fail-closed check (skip is never clean; the CLI does not yet expose a provenance flag) | implemented; external provenance tooling integration planned |
| Blue Wizards | Exploratory research: evidence-only expedition runner, Level 1 advisory intake, dependency exposure checker (offline/operator advisory DB; skip is never clean), human-only alert digest and defensive-improvement proposals; zero egress by default, no auto-install/auto-update/auto-remediation | implemented; live expeditions beyond operator-granted domains planned |
| palantir | Shared magic: sanitizer, provenance labels, capability-grant policy connected at both CLI entry points (`harness.deterministic`, `harness.flows.evaluate_repo`) | implemented; the optional JSON `domain_root` block activates the deny-only standing-grant check |
| silmaril (abliterated LLM connector) | Gandalf reasoning support only | designed, disabled |

The canonical capability manifest is [istari/CAPABILITIES.md](istari/CAPABILITIES.md); the per-wizard capability docs live next to their code at `istari/<wizard>/capabilities.md`.

## Migration note — Tolkien module rename (clean break)

The two non-wizard packages were renamed to the Tolkien metaphor already used
by the wizard roles. This is an intentional contract change with **no
compatibility window and no compatibility shims**: the old names are removed,
not aliased.

| Removed public name | Replacement |
| --- | --- |
| `istari/common/` (package directory) | `istari/palantir/` — the seeing-stone: shared vision across agents |
| `istari/llm/` (package directory) | `istari/silmaril/` — the jewel that holds light: reasoning support |
| `istari.common` | `istari.palantir` |
| `istari.llm` | `istari.silmaril` |
| `istari.COMMON` (`"common"`) | `istari.PALANTIR` (`"palantir"`) |

Module filenames inside the packages (`magic.py`, `capabilities.py`,
`abliterated.py`) were kept. Importing any removed path raises
`ModuleNotFoundError`; `tests/test_istari_package.py` pins this clean break.

Honest boundaries (third external audit, hardening pass): the sandbox writes a
unique per-launch profile (`sandbox-<uuid>.sb`, O_EXCL, mode 0444) in a
parent-owned directory outside the child's write scope and re-verifies it by
SHA-256 before, during (adaptive watcher cadence: 10 ms only in the tight
launch window, then doubling up to `WATCH_POLL_INTERVAL_MAX` = 250 ms) and
after each launch, failing closed — but a same-user parent-side compromise
during execution is outside what the sandbox can prevent, and a poison
restored between two polls is a theoretical detection window; this is not full
privilege separation. The offline SBOMs are deterministic and local: a
SHA-256 file manifest (`istari/saruman/sbom.py`) and an offline CycloneDX 1.5
component/dependency SBOM (`istari/saruman/cyclonedx.py`, CLI
`cyclonedx`/`cyclonedx-verify`, a manifest-derived component inventory, not a
resolved dependency graph); SPDX remains not implemented. Generation and
verification walk the tree and read files: the manifest is not a
transactional snapshot of the tree.
Capability-policy activation is an operator decision: the harness never loads
policy files itself.

## Isolation boundaries

Five distinct isolation controls live in this repository. They are not
equivalent and must not be conflated:

- **`LocalUnprivilegedBackend`** (`harness/isolation/backend.py`,
  `local-unprivileged`) — execution control for granted runs: deny-by-default,
  explicit grants, rlimits and a bounded timeout. `network=False` is a
  declarative request, NOT OS-enforced zero egress (the stdlib cannot enforce
  network isolation); `strict_env=True` by default: an unspecified (empty)
  child environment is scrubbed so parent credentials never leak (an explicit
  `strict_env=False` is the operator opt-out that keeps parent-environment
  inheritance); on timeout the child's own process group is terminated
  (`start_new_session=True` + `os.killpg` SIGKILL), including every
  descendant it spawned.
- **macOS Seatbelt sandbox** (`harness/deterministic/sandbox.py`,
  `/usr/bin/sandbox-exec`) — the filesystem/process sandbox used by Saruman's
  acquisition pipeline: deny-default profile, explicit read allowlist, writes
  only to disposable scratch. Darwin only.
- **`SandboxMcpBackend`** (`harness/isolation/mcp_backend.py`,
  `jai-sandbox-mcp`) — one isolated exec through the jai_sandbox MCP
  boundary: JSON-RPC `sandbox_exec` with an empty `allow` list (no egress),
  fail-closed. It requires a prebuilt `$JAI_SANDBOX_MCP_BIN` server binary
  plus the `msb` CLI; the server is never built or vendored in this
  repository, and without them the backend reports unavailable and never runs.
- **`OperatorVmBackend`** (`harness/isolation/vm_backend.py`,
  `firecracker`, `gvisor`) — operator-granted VM isolation backends: the
  operator supplies the runtime binary and runtime asset through env vars
  (`JAI_FIRECRACKER_BIN`/`JAI_FIRECRACKER_RUNTIME`/`JAI_FIRECRACKER_CONFIG`,
  `JAI_GVISOR_BIN`/`JAI_GVISOR_RUNTIME`/`JAI_GVISOR_CONFIG`); nothing is
  vendored or auto-installed, and without the operator binaries the backends
  report unavailable and never run. They are deny-by-default and fail-closed,
  and the enforcing zero-egress marker appears only when the operator config
  explicitly declares network isolation in the strictly validated schema.
- **`StubBackend`** (`harness/isolation/backend.py`) for `runc` — designed
  deny-by-default stub that always returns `unavailable` and never executes a
  spec.

These are distinct controls: the local backend's network posture is
declarative, the Seatbelt sandbox is OS-enforced but Darwin-only, the MCP
boundary depends on an external prebuilt binary, the VM backends depend on
operator-granted binaries/config (their network enforcement is the operator's
runtime config, never asserted by the adapter), and the `runc` stub enforces
nothing.

## Quick start — run the Istari security agent

Operator entry points (stdlib-only Python 3, no installs):

```bash
# Radagast: one-pass local watch (read-only signals, kill switch, single-instance lock)
python3 -m istari.radagast watch --plan <plan.json> --evidence <file.md> --lock <lock-file> --kill-switch <file>

# Radagast: one-pass local watch with the opt-in read-only local defense audit
python3 -m istari.radagast watch --plan <plan.json> --evidence <file.md> --lock <lock-file> --kill-switch <file> --local-audit

# Gandalf: local-tree security gate (read-only; a skipped scanner is never a clean pass)
python3 -m harness.gate.local_gate_cli <dir> [--profile strict|normal|exploratory]

# Radagast: interval scheduler (launchd plist is printed, never installed)
python3 -m istari.radagast run-scheduled --interval <seconds> --paths <signal-path>
python3 -m istari.radagast emit-launchd --interval <seconds> --paths <signal-path>

# Radagast: resident daemon (explicit only; never auto-starts, never installs a service)
python3 -m istari.radagast daemon

# Saruman: offline SHA-256 SBOM generation and verification
python3 -m istari.saruman sbom <directory> --out <manifest.json>
python3 -m istari.saruman verify <directory> --manifest <manifest.json>

# Saruman: offline CycloneDX 1.5 component/dependency SBOM
python3 -m istari.saruman cyclonedx <directory> -o <sbom.json>
python3 -m istari.saruman cyclonedx-verify <directory> <sbom.json>

# Saruman: resolved-dependency SBOM via operator-granted Syft (advisory-only; skip is never clean)
python3 -m istari.saruman resolved-sbom --target <dir> --grant-json <grants.json> [--out <report.json>]

# Blue Wizards: evidence-only expedition plan (inert without an operator-granted fetcher)
python3 -m istari.blue plan --scope <scope.json>

# Blue Wizards: Level 1 advisory intake (zero egress without --grant-domains)
python3 -m istari.blue advisories --sources <sources.json> [--grant-domains host1,host2]

# Blue Wizards: dependency exposure check against an offline advisory database (skip is never clean)
python3 -m istari.blue exposure --target <dir> --db <advisories.json>

# Blue Wizards: human-only alert digest + defensive-improvement proposals (advisory-only)
python3 -m istari.blue digest --advisories <collect.json> --exposure <exposure.json> [--proposals <path>]

# Saruman: nine-phase deterministic pipeline (gate profile is operator-selectable)
python3 -m harness.deterministic --owner OWNER --repo REPO --commit SHA --gate-profile strict
```

The phase-5 security gate profile is operator-selectable with
`--gate-profile {strict,normal,exploratory}` (also on
`python3 -m harness.flows.evaluate_repo`). The default is `strict` for
security verdicts: an incomplete scan set blocks, so an incomplete evaluation
can never be presented as a successful security validation. `normal`
(historical behavior) and `exploratory` (incomplete results are marked, never
presented as a security validation) remain available.

A repository without tests is reported as `NOT APPLICABLE` (phase 8) and is
never presented as verified test execution; tests that ran and passed, a
repository without tests, and tests not executed because of a problem stay
distinguishable in the evidence.

## Install from source (stdlib-only Python 3)

Istari is stdlib-only Python 3: there are no dependencies to install. Run it
straight from a checkout of this repository:

```bash
PYTHONPATH=. python3 -m harness.deterministic --owner OWNER --repo REPO --commit SHA
PYTHONPATH=. python3 -m istari.radagast watch --plan <plan.json> --evidence <file.md> --lock <lock-file> --kill-switch <file>
```

Pushing a `v*` tag runs the release workflow
([.github/workflows/release.yml](.github/workflows/release.yml)), which
publishes a source archive built from tracked files plus a `SHA-256SUMS`
checksum file as a GitHub release. Homebrew remains unsupported: there is no
Homebrew formula or tap, and none is planned. The supported run method is the
from-source `PYTHONPATH=. python3 -m ...` command above.

## Repository layout

| Path | What it is |
| --- | --- |
| [istari/](istari/README.md) | Wizard facade package: one module per wizard over the harness |
| [harness/](harness/README.md) | Deterministic and probabilistic harness: pipeline, gate, flows, evidence |
| [workflows/](workflows/README.md) | Loadable workflow definitions (Level 1 Research, Level 2 Execution) |
| [agents/](agents/README.md) | Bounded agent/subagent task briefs under `briefs/` and their index |
| [tests/](tests/README.md) | Package test suite |

## Testing

```bash
PYTHONPATH=. python3 -m unittest discover -s tests -t tests -v
python3 -m unittest discover -s harness -t . -v
```

The `-t tests` form is required because `tests/` has no `__init__.py`; use
`-t .` for `harness/`.

## Further reading

- [istari/CAPABILITIES.md](istari/CAPABILITIES.md) — canonical capability manifest: canon order, status vocabulary and the shared grant rule
- [workflows/](workflows/README.md) — loadable workflow definitions (Level 1 Research, Level 2 Execution)
- [agents/](agents/README.md) — bounded agent/subagent task briefs
