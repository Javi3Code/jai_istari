# Istari

One sovereign, four voices, one conductor.

A zero-trust defensive-security agent system: a deterministic security gate, a
nine-phase repository-acquisition pipeline, local monitoring, exploratory research,
and evidence-backed verdicts.

## Contents

| Release | Date | One-liner |
| --- | --- | --- |
| [Unreleased](#unreleased) | — | No merged-but-untagged work. |
| [1.6.1](#161---2026-12-31) | 2026-12-31 | The symlink-loop follow-up: a real ELOOP in a Radagast state or lock path refuses fail-closed (exit 10, clear stderr, no traceback, nothing created) instead of an unhandled OSError. |
| [1.6.0](#160---2026-12-31) | 2026-12-31 | The follow-up wave: Radagast state moves outside the repository and is refused fail-closed inside a Git worktree or the watched tree — before any directory is created and on symlink loops — one scanner registry feeds every scanner list and the evidence network class, both acquisition CLIs share one argument definition with early manifest validation, an interruption terminates a child's whole process group, the release workflow pins its actions, the `evaluate_repo` evidence gains a coverage ledger, an AI-agent audit workflow joins the roster, and `normalize_report` is runnable as a direct script again. |
| [1.5.0](#150---2026-12-28) | 2026-12-28 | The manifest-verification wave: acquired trees can be checked against an independent Saruman manifest in phase 9, report and evidence write failures return 2 without a traceback and identify a report saved first, explorer handoffs separate observations from inferences, and the docs make the manifest quick start directly parseable and explain the checkout requirement. |
| [1.4.0](#140---2026-12-25) | 2026-12-25 | The isolation truth and enforcement wave: the `jai_sandbox` MCP backend with fail-closed enforcing routing and honest local-backend claims, operator-granted Firecracker/gVisor VM backends, DomainRoot governance activation, opt-in phase-9 provenance verification, hybrid trust evaluation, the local-tree gate CLI and read-only observer, the Blue Wizards advisory and dependency line, and the operator-granted resolved-dependency SBOM. |
| [1.3.0](#130---2026-12-23) | 2026-12-23 | The follow-up wave 2: fail-closed numeric guards on the Saruman provenance verifier, the restored Mapping contract for isolation resource limits, the Radagast error-exit re-export with a CLI-level pin, the governance import invariant, and durable verifier-proposed regression probes. |
| [1.2.0](#120---2026-12-23) | 2026-12-23 | The advisory hardening wave and its follow-up: the isolation backend, the Radagast resident daemon, the capability-governance CLI path, the Bombadil grants consumer, and the Saruman provenance verifier are hardened against their audit advisories, and the follow-up wave closes the remaining items — opt-in strict-env isolation, a non-zero daemon exit on error, non-finite verifier deadline refusal, and pinned propagation contracts. |
| [1.1.0](#110---2026-12-23) | 2026-12-23 | The audit absorption and backlog waves: capability governance exposed at the CLI entry points, its resolver deduplicated and hardened, the secondary docs aligned with the implemented state, and the wave-2 wizard capabilities — Bombadil grants consumer, Saruman provenance verification, isolation backend spike, Radagast resident daemon, and governance hardening. |
| [1.0.0](#100---2026-12-22) | 2026-12-22 | The founding body of work: zero-trust architecture, trust gate, nine-phase pipeline, sandbox, wizard capabilities, and release tooling. |

## [Unreleased]

No merged-but-untagged work.

---

## [1.6.1] - 2026-12-31

The symlink-loop follow-up to the v1.6.0 wave: a real `ELOOP` from ancestor
symlink cycles in a Radagast state or lock path is now the same controlled
placement refusal as a resolution-time loop — fail-closed, never an unhandled
traceback.

> **Highlight** — the symlink-loop follow-up: a real `ELOOP` from ancestor symlink
cycles in the Radagast lock or evidence path now maps to the controlled
`StatePlacementError` refusal — exit 10, clear stderr, no traceback, nothing
created — instead of escaping as an unhandled `OSError` traceback, with normal
lock acquisition, evidence behavior and the exit codes of the other cases
unchanged (`c4e3120`).

### Fixed

- **Radagast state and lock path symlink loops refuse fail-closed** — a real `ELOOP` from ancestor symlink cycles in the lock or evidence path maps to the controlled `StatePlacementError` refusal — exit 10, clear stderr, no traceback, nothing created — instead of escaping as an unhandled `OSError`; normal lock acquisition, evidence behavior and the exit codes for the other cases are unchanged (`c4e3120`).

### Tests

- **Symlink-loop regression coverage** — two regression tests pin the refusal through the public interface: a real symlink loop in the lock path and a real symlink loop hit while opening the evidence file, each asserted as the controlled exit-10 refusal with no traceback and nothing created (`c4e3120`).

---

## [1.6.0] - 2026-12-31

The follow-up wave: Radagast monitoring state moves outside the repository and is refused
fail-closed inside a Git worktree or the watched tree — including before any directory is
created and on symlink loops — one scanner registry feeds every scanner list and the evidence
network class, both acquisition CLIs share one argument definition with early manifest
validation, an interruption terminates a child's whole process group, the release workflow
pins its actions to commit SHAs, the `evaluate_repo` evidence gains a coverage ledger, an
AI-agent audit workflow joins the roster, and `normalize_report` is runnable as a direct
script again.

> **Highlight** — the fail-closed Radagast state placement: every resolved state, plan,
> evidence, lock and kill-switch path that falls inside a Git worktree or the watched tree is
> refused with exit 10 before any state is read or written — the default state directory
> resolves outside the repository, a descendant path inside a watched tree that does not exist
> yet is refused before any directory is created, and a symlink loop becomes a controlled
> refusal instead of an unhandled traceback (`aed3d60`, `b79e32e`, `68a2e71`).

### Added

- **Radagast out-of-repo state directory** — Every Radagast entry point (watch, run-scheduled, daemon) gains a per-user state directory default resolved outside the repository and a `--state-dir` override, so monitoring state no longer lands in the working directory by default (`aed3d60`).
- **Coverage ledger** — The `evaluate_repo` Markdown evidence lists every pipeline phase with its condition and an explicit verdict (`passed`, `failed`, `not executed`, `not examined`) and every required scanner with its status and declared network class, plus totals; a phase or scanner without a recorded result is listed as `not examined` instead of being omitted, so the evidence can never silently under-report coverage (`b47ce80`).
- **AI-agent audit workflow and finding-evidence convention** — `workflows/ai-agent-audit.md` is a checklist for auditing AI-agent surfaces (an instruction in a system prompt is not a control, tool with excess rights, confused deputy, action not bound to approval, memory or context poisoning, context shared between users, tool peer trusted), and an execution finding now needs a reproducible failing-then-passing test artifact or is marked unproven, so findings carry proof instead of claims; the README workflow list names it (`519ac99`, `2074f7c`).

### Changed

- **Shared acquisition arguments** — Both acquisition CLIs take their common options from one shared definition and resolve and validate `--provenance-manifest` early through one shared helper, so the argument surface can no longer drift between the two entry points and the manifest check runs before any pipeline phase (`276e4a3`).
- **Release workflow pinning** — `actions/checkout` and `actions/setup-python` are pinned to full commit SHAs, with the version kept in a comment, and a manual dispatch from a ref that is not a `v*` tag is refused, so the release pipeline can never run a mutable tag or publish a branch-named release (`e8a5d2e`).
- **Scanner lists derive from one registry** — `harness/gate/scanner_registry.py` declares the three scanners once — name, binary, network class `none` and the offline guarantee — and the gate, flow and `normalize_report` scanner lists derive from it, so no scanner list can drift between call sites; the Markdown evidence scanner rows carry the additive `Network` column (`c3b3568`, `08cad54`).

### Fixed

- **Scanner process-group termination** — The deterministic harness terminates the scanner's whole process group on any interruption, not only on timeout, reaps the child within a bounded deadline, closes the pipes and re-raises the interrupt unchanged, so no orphan child survives (`27e7452`).
- **Isolation backend process-group termination** — The local isolation backend terminates its child's whole process group on any interruption with a bounded reap, closes the pipes and re-raises the interrupt unchanged, closing the same orphan shape on the local backend path (`cff9d86`).
- **Radagast state placement refused inside a Git worktree** — Every resolved state, plan, evidence, lock and kill-switch path that falls inside a Git worktree or the watched tree is refused fail-closed with exit 10 before any state is read or written; the default state directory is created lazily only when explicit paths are given, and existing behavior, plan schema and exit codes for outside paths stay unchanged (`aed3d60`, `b79e32e`).
- **Radagast case-insensitive containment** — The state-placement checks detect case-insensitive filesystems with matching case variants and probe case folding on the watched volume, so a path differing only in case can no longer slip past the worktree and watched-tree refusals (`eac8f6a`, `48b670d`).
- **Radagast watched-tree containment before creation and on symlink loops** — Watched-tree containment is decided on freshly resolved paths without requiring the watched directory to exist, so a state, plan, evidence, lock or kill-switch path inside a watched tree that does not exist yet is refused fail-closed with exit 10 before any directory or file is created, and a symlink loop in any validated path becomes a controlled refusal instead of an unhandled traceback; outside paths whose watched tree does not exist yet keep working (`68a2e71`).
- **normalize_report direct-script invocation** — `python3 harness/flows/normalize_report.py --help` runs again as a direct script from a fresh checkout without the repository root on `sys.path` — the repository root is bootstrapped onto `sys.path` only when the package import fails in direct-file mode — while `SCANNER_NAMES` still derives from the scanner registry with no literal list, so the single-registry guarantee holds (`6f44716`).

### Tests

- **Public-interface and interrupt pins** — The approval-token scrub is proven through the public CLI output for the full flag, the inline `--flag=VALUE` form and an argparse abbreviation, the release workflow guards are pinned by dedicated tests, and both interrupt cleanups are pinned against a real child process group (`276e4a3`, `e8a5d2e`, `27e7452`, `cff9d86`).
- **State placement, registry and ledger coverage** — New regression tests pin the Radagast state-placement refusals (including the lazy default directory and the case-variant probes), the registry-derived scanner lists and the additive `Network` evidence column, and the coverage ledger through the public interfaces (`aed3d60`, `b79e32e`, `eac8f6a`, `48b670d`, `c3b3568`, `08cad54`, `b47ce80`, `519ac99`).
- **Follow-up fix coverage** — New regression tests pin the watched-tree containment before directory creation and the symlink-loop refusal in the Radagast watch (`tests/test_istari_radagast_watch.py`) and the direct-script invocation with registry-derived scanner names (`harness/flows/tests/test_normalize_report.py`) (`68a2e71`, `6f44716`).

---

## [1.5.0] - 2026-12-28

The manifest-verification and honest-reporting wave: both acquisition CLIs check acquired trees
against an independent Saruman manifest in phase 9, report and evidence write failures return 2
without a traceback and identify a report saved first, explorer handoffs separate observations
from inferences and cite their source, and the docs make the manifest quick start directly
parseable and explain the checkout requirement.

> **Highlight** — the phase-9 manifest check: both acquisition commands accept
> `--provenance-manifest PATH`, and a missing, malformed or mismatched Saruman manifest fails
> phase 9 when requested; the check verifies file integrity after sandbox tests, not publisher
> identity or pre-execution safety (`4c35fc5`).

### Added

- **Manifest verification** — A missing, malformed or mismatched Saruman manifest fails phase 9 when requested (`4c35fc5`).

### Changed

- **Explorer evidence** — `istari-explorer` separates observations from inferences, names missing evidence and cites the source revision when known (`db445bd`).

### Fixed

- **Output failures** — Report and evidence write errors return 2 without a traceback. If the report was saved first, the error identifies it (`72e5a52`, `fc39533`).

### Docs

- **Operator examples** — The quick start supplies the daemon arguments, distinguishes gate defaults and shows the manifest option (`72e5a52`, `902729e`).
- **Git checkout** — The README explains why policy loading and the full suite need a checkout rather than the source archive (`4149625`).

### Tests

- **Regression coverage** — The suites check CLI output failures, manifest handling, README examples and the explorer handoff (`72e5a52`, `4c35fc5`, `fc39533`, `db445bd`).

---

## [1.4.0] - 2026-12-25

The isolation truth and enforcement wave: isolated execs run through the `jai_sandbox` MCP boundary
with a deny-by-default empty allow-list and a fail-closed result mapping, enforcing routing never
falls back to a declarative-only backend, the local backend is honest about its network claim and
strict by default, and operator-granted Firecracker/gVisor VM backends replace the deny-by-default
stubs. Governance and provenance gain the operator `domain_root` standing-grant block and opt-in
fail-closed phase-9 verification; hybrid trust evaluation, the local-tree gate CLI and the read-only
observer harden local security; the Blue Wizards line adds zero-egress advisory intake, the
dependency exposure checker, the alert digest and CLI subcommands; and Saruman gains the
operator-granted resolved-dependency SBOM.

> **Highlight** — the isolation enforcement spine: `SandboxMcpBackend` runs one isolated exec
> through the `jai_sandbox` MCP boundary over the spec-compliant `{name, arguments}` envelope with
> an empty `allow` list (the server derives the egress policy with no egress) and maps every
> non-success outcome to denied or unavailable — never ok; `resolve_enforcing_backend()` refuses any
> backend without the honest OS-enforcement marker instead of falling back; and the operator-granted
> Firecracker/gVisor `OperatorVmBackend` replaces the deny-by-default stubs, surfacing the enforcing
> zero-egress marker only when the operator config strictly declares network isolation
> (`47c1e89`, `a81d39e`, `62922c2`).

### Added

- **MCP isolation backend** — `SandboxMcpBackend` (`jai-sandbox-mcp`) runs isolated execs through the `jai_sandbox` MCP boundary over the spec-compliant `{name, arguments}` envelope: it spawns `$JAI_SANDBOX_MCP_BIN`, performs the `initialize` handshake, calls `tools/call sandbox_exec` with `allow:[]` (deny-by-default; a client-supplied policy is never sent), maps every non-success outcome to denied or unavailable — never ok — and is registered in the default isolation registry (`47c1e89`).
- **Fail-closed enforcing-backend routing** — `resolve_enforcing_backend()` in `harness/isolation/registry.py` returns a backend only when its `describe()` reports host availability and the honest OS-enforcement marker for zero egress, and raises `IsolationError` otherwise — never a fallback to the declarative-only default backend (`a81d39e`).
- **`domain_root` standing-grant block** — the operator JSON capability policy (`--capability-policy`, outside the work tree) may declare the optional `domain_root` block: Bombadil deny-only standing grants, validated fail closed at load time; the check only adds blocking, never widens grants, and is inert when the block is omitted (`de5c8d3`).
- **Phase-9 provenance check** — opt-in, fail-closed provenance verification in phase 9 of the nine-phase pipeline (`default_adapters(provenance=...)`): a denied or unavailable check fails phase 9 closed (skip is never clean); operator-granted verifiers only, never auto-installed (`28341bb`).
- **Hybrid trust evaluation** — `istari/palantir/trust.py` composes the deterministic gate with an advisory-only probabilistic signal: `TrustSignal` never grants or relaxes authority, an explicit owner instruction is accepted only as a typed, scoped, logged `OwnerAuthorization`, and `evaluate_hybrid_trust` is deny-only — the gate's verdict is returned unchanged (`4566820`).
- **Local-tree gate CLI** — `python3 -m harness.gate.local_gate_cli <dir>` runs the first-priority scanner suite and the deterministic gate over a local directory and emits a JSON decision (exit 0 allow / 1 deny / 2 usage); local-only, no network, and a skipped scanner is never a clean pass (`ebb80b3`).
- **Opt-in read-only observer and local defense audit** — `python3 -m istari.radagast watch --local-audit` appends advisory-only read-only observer snapshots and macOS local defense checks (firewall, FileVault, SIP, Time Machine) to the evidence file; fail closed as "not observed", no root, no installs, no remediation (`a2cc0fa`).
- **Level 1 advisory intake** — `istari/blue/advisory.py` collects curated cyber-news/security-advisory feeds into advisory-only evidence: zero egress by default, operator-granted domains only, sanitized quoted evidence, never a verdict (`f781957`).
- **Dependency exposure checker** — `istari/blue/exposure.py` answers "do we have this dependency?" against a local CycloneDX SBOM (Saruman) and an offline or operator-supplied advisory database (PEP 503 names); skip is never clean, no auto-install or auto-update (`e9bb9d2`).
- **Human-only alert digest and defensive proposals** — `istari/blue/alert.py` builds a deterministic digest with stable evidence IDs and severity routing, and defensive-improvement task proposals carrying `Risk: item N` lines; owner approval is non-waivable and verdict authority stays with the Gandalf gate (`a81c3b8`).
- **Blue Wizards CLI subcommands** — `python3 -m istari.blue advisories|exposure|digest`: advisory-only evidence commands; a skipped or failed exposure check exits 5, never a clean 0 (`e0feac6`).
- **Operator-granted Firecracker/gVisor VM backends** — `OperatorVmBackend` (`harness/isolation/vm_backend.py`) replaces the firecracker/gvisor deny-by-default stubs: the operator supplies the runtime binary and runtime asset through env vars (`JAI_FIRECRACKER_BIN`/`RUNTIME`/`CONFIG`, `JAI_GVISOR_BIN`/`RUNTIME`/`CONFIG`); nothing is vendored or auto-installed, missing binaries fail closed as unavailable, and the enforcing zero-egress marker appears only when the operator config strictly declares network isolation (`62922c2`).
- **Resolved-dependency SBOM** — `istari/saruman/resolved_sbom.py` builds a resolved dependency SBOM through operator-granted Syft grants only (fail-closed `provenance.run_verifier` path, deterministic PEP 503-normalized components) and diffs it against the declared CycloneDX manifest; advisory-only, escalation human, and a skipped or unverified resolved SBOM is never a clean pass; the CLI `python3 -m istari.saruman resolved-sbom --target <dir> --grant-json <grants.json> [--out <path>]` runs the operator-granted scanners and emits the resolved-vs-declared report, never installing anything (`8d13aff`).

### Changed

- **Honest local backend, strict-env default and process-group timeout** — `LocalUnprivilegedBackend` scrubs an unspecified child environment by default (`strict_env=True`; an explicit `strict_env=False` is the operator opt-out), documents `network=False` as declarative-only — the stdlib cannot enforce network isolation, so it never claims OS-enforced zero egress — and on timeout terminates the child's own process group (`os.killpg` SIGKILL), including every descendant it spawned (`d87b5a3`).
- **MCP backend response-read and handshake hardening** — response reads are deadline-bounded with a 1 MiB line cap (an oversized or stalled line is denied, never accumulated), the `notifications/initialized` handshake notification is emitted, a signal-only outcome is denied, and an oversized spec timeout is denied at validation before the server is spawned (`a81d39e`).

### Docs

- **Capability manifest entry** — `istari/CAPABILITIES.md` records `jai-sandbox-mcp` as implemented, with its runtime requirement (the prebuilt server binary plus the `msb` CLI) and its honest limitations (`47c1e89`).
- **Docs canon reconciliation** — the README gains discoverability keywords and links (`d33dc85`), and the README, changelog, Blue Wizards, isolation-backend and resolved-SBOM canon are reconciled with the implemented wave (`c670134`, `6a27c8f`, `5f3eb2d`).

### Tests

- **MCP backend and isolation probes** — 25 tests cover the backend through the public interface, including a real-boundary gate that proves one isolated exec over MCP; durable regression probes pin the limits-wrapper descendant kill on timeout, no fd leak across timed-out runs, and the oversized MCP response line denial (`47c1e89`, `a81d39e`).
- **Governance, provenance, trust and local-security coverage** — 21 tests cover the `domain_root` block through `load_policy`, the CLI governance path and the policy-layer composition; 12 cover the opt-in phase-9 provenance check (`harness/deterministic/tests/test_provenance_phase9.py`); and 37 + 22 + 23 cover the hybrid trust evaluation (`tests/test_istari_palantir_trust.py`), the local-tree gate CLI (`tests/test_local_gate_cli.py`) and the read-only observer with local defense audit (`tests/test_istari_radagast_observer.py`) (`de5c8d3`, `28341bb`, `4566820`, `ebb80b3`, `a2cc0fa`).
- **Blue Wizards and VM/SBOM coverage** — 40 + 20 + 39 + 33 tests cover the advisory intake (`tests/test_istari_blue_advisory.py`), the dependency exposure checker (`tests/test_istari_blue_exposure.py`), the alert digest and defensive proposals (`tests/test_istari_blue_alert.py`) and the CLI subcommands (`tests/test_istari_blue_cli.py`); 38 cover the operator-granted Firecracker/gVisor VM backends (`tests/test_istari_isolation_vm_backend.py`) and 44 the resolved-dependency SBOM and its CLI (`tests/test_istari_saruman_resolved_sbom.py`) (`f781957`, `e9bb9d2`, `a81c3b8`, `e0feac6`, `62922c2`, `8d13aff`).

---

## [1.3.0] - 2026-12-23

The follow-up wave 2: the Saruman provenance verifier gains fail-closed numeric guards, the
isolation backend restores its duck-typed Mapping contract for resource limits, Radagast
re-exports its error exit code with a CLI-level pin, and the governance import invariant is
enforced by an AST test — every closed item proved by durable verifier-proposed probes.

> **Highlight** — the fail-closed numeric guards and the restored Mapping limits contract: the
> Saruman verifier rejects non-finite (inf/NaN) timeouts and huge integers without leaking
> `OverflowError`, and the isolation backend accepts any `Mapping` for resource limits again —
> both proved by durable regression probes (`0a062e7`, `ecbd681`, `9c83c2d`, `281c113`).

### Added

- **Radagast error-exit re-export** — `EXIT_PASS_ERROR` is re-exported from the Radagast package, and a CLI-level probe pins return code 9 for an all-error bounded run (`e09fe28`).

### Fixed

- **Saruman non-finite timeout guards** — the provenance verifier rejects non-finite (inf/NaN) verifier timeouts and huge integers that leaked `OverflowError` through `math.isfinite`; both numeric guards now fail closed with `ProvenanceError` through an overflow-safe finiteness check (`0a062e7`).
- **Isolation limits Mapping contract** — the local backend accepts any `Mapping` for resource limits again, restoring the baseline duck-typed shape; non-Mapping limits still fail closed and per-key validation is unchanged (`ecbd681`).

### Tests

- **Governance import invariant** — an AST-based test enforces that `harness/` never imports `istari/` at module level, with a non-vacuity detector and a walker self-check over more than 50 files (`3c18ce0`).
- **Saruman timeout-guard probes** — durable verifier-proposed regression probes pin the exact non-finite timeout message, the unchanged type/sign rejection messages, rejection of `10**400` without `OverflowError`, and no-loosening acceptance (`9c83c2d`).
- **Isolation limits probes** — durable probes recast as unittest cover Mapping/MappingProxyType/empty acceptance, non-Mapping denial, per-key validation through a Mapping, and strict-env scrub on the limits-wrapper path with a non-strict control (`281c113`).

---

## [1.2.0] - 2026-12-23

The advisory hardening wave and its follow-up: five fixes since 1.1.0 close the audit advisories
on the already-shipped capabilities — the isolation backend, the Radagast resident daemon, the
capability-governance CLI path, the Bombadil grants consumer, and the Saruman provenance verifier —
each with new regression coverage through the public interfaces, and the follow-up wave closes the
remaining hardening items with pinned propagation contracts.

> **Highlight** — the isolation backend is hardened before execution: a limit above the hard limit
> is refused before anything runs, resource limits are applied through a thread-safe exec wrapper
> instead of the thread-unsafe `preexec_fn`, and a follow-up adds an opt-in strict-env mode that
> fails closed on non-dict limits (`9a5fed9`, `f94aef4`).

### Fixed

- **Isolation backend hardening** — the local unprivileged backend now validates its spec fields and refuses a limit above the hard limit before execution, applies rlimits via a thread-safe exec wrapper instead of the thread-unsafe `preexec_fn`, bounds a missing timeout, inherits the parent environment on empty env, guards the Unix resource import so a non-Unix platform reports unavailable, isolates registry instances, and refuses duplicate or replacing backend registration (`9a5fed9`).
- **Radagast resident daemon hardening** — the daemon refuses `max_passes < 1` before any state access, records a final state on the top-of-loop stop, restores process signal handlers for library callers, contains a pass exception so the loop survives, backs off and throttles skip state writes, makes state writes best-effort so a write failure does not abort the loop, and maps a non-interval `SchedulerError` to exit 8 (`fad31fb`).
- **Capability-governance CLI hardening** — the approval-token flag is derived from the single constant, an empty token is rejected before any governance evaluation, and a loader-side `ModuleNotFoundError` is classified as a loader defect rather than `CapabilityGovernanceUnavailable`; the base-only flow-CLI token exposure is verified already fixed and pinned (`4e4ac91`).
- **Bombadil grants consumer fail-closed** — the grants-consumer catch is widened from `DomainRootError` to `Exception`, so a hostile shape fails closed with the deny-only behaviour preserved; the missing trailing newlines are added (`32a1326`).
- **Saruman provenance verifier hardening** — the verifier process group is killed on timeout while partial output is kept, an aggregate verifier deadline bounds sequential grants, and verifier output capture is bounded (`04fe3ac`).
- **Isolation strict-env mode** — the local unprivileged backend gains an opt-in strict-env mode and fails closed on non-dict limit values (`f94aef4`).
- **Radagast daemon error exit** — the daemon exits non-zero when a pass errors, and SystemExit propagation is pinned (`0c6c962`).
- **Saruman non-finite deadline refusal** — the provenance verifier rejects non-finite (NaN/inf) verifier deadlines (`1cd7860`).

### Tests

- **Advisory hardening coverage** — new regression tests pin every fix through the public interfaces and CLI: isolation backend 37, Radagast daemon 40, capability governance 73, Bombadil grants consumer 19, and Saruman provenance 58, each focused suite passing (`9a5fed9`, `fad31fb`, `4e4ac91`, `32a1326`, `04fe3ac`).
- **Follow-up wave coverage** — the Bombadil grants consumer pins KeyboardInterrupt propagation (`ecff2b3`), and the governance test_pipeline test module no longer imports istari at module level (`49fd9c5`).

---

## [1.1.0] - 2026-12-23

The audit absorption wave: capability governance is exposed at the CLI entry points, its
resolver is deduplicated and hardened, and the secondary docs are aligned with the implemented
state. The backlog wave completes the wizard capabilities: the Bombadil standing-grant check
gains a deny-only consumer, Saruman provenance verification is implemented, the isolation
backend abstraction lands deny-by-default, the Radagast resident daemon joins the monitoring
toolkit, and capability-governance token handling is hardened.

> **Highlight** — the fail-closed capability governance is now exposed at the public CLI entry
> points: an operator-supplied policy outside the repository tree gates the run before any
> phase, a policy without a request denies fail closed, and no policy is ever loaded
> automatically (`fda069f`, `bf0d623`).

### Added

- **CLI capability governance** — the fail-closed capability policy is now exposed at the public entry points (`harness.deterministic` CLI and `run_evaluation()`): governance acts before any phase, and no policy is ever loaded automatically (`fda069f`).
- **Bombadil grants consumer** — the deny-only standing-grant check is wired as a consumer in the Palantir capability path: a request that widens beyond the declared standing grants adds a blocking reason and denies at the policy layer; the check can only add blocking, never relaxes an allow, and the deterministic gate keeps verdict authority (`55a83d2`).
- **Saruman provenance verification** — deny-only offline verification of SHA-256 digests against the SBOM manifest plus structural parsing of in-toto/SLSA and cosign/Sigstore attestations, with a fail-closed shell-free verifier that runs operator-granted tools only through an explicit grant and never installs or auto-runs anything (`a5bfb3a`).
- **Isolation backend spike** — `harness/isolation/` adds an `IsolationBackend` interface with a deny-by-default unprivileged local backend, a name registry, and deny-by-default stubs for firecracker/gvisor/runc; Firecracker is the recommended backend for the next phase (`55a24cd`).
- **Radagast resident daemon** — a gated resident watch loop (`istari/radagast/daemon.py`, CLI `python3 -m istari.radagast daemon`) that reuses the one-pass watch, checks the kill-switch and lock gates before every pass, enforces a 60-second interval floor, shuts down cleanly on SIGINT/SIGTERM, and is explicit-only: never auto-starts, never installs a service (`b668a9f`).

### Changed

- **Governance resolver deduplicated and hardened** — the fail-closed resolver moves to `harness/deterministic/capability_governance.py`, shared by both CLIs so a deny-rule change can never be applied one-sided; policy-load failures and empty request values become exit-2 usage errors, and the approval token is scrubbed from the recorded command line (`bf0d623`).

### Fixed

- **Capability-governance hardening** — one shared approval-token scrub is used by both CLIs and the evaluate flow, empty approval tokens fail closed as usage errors, load failures are classified into distinct exception classes, and the `istari` import lives inside the fail-closed try (`720a679`).
- **Approval-token abbreviation leak** — the scrub now also matches argparse-abbreviated approval-token flags in both space-separated and inline forms, so an abbreviated flag can no longer leak the token verbatim into the durable JSON report (`b96b69f`).

### Docs

- **Secondary docs aligned with the implemented state** — the README, `istari/README.md`, the Saruman capability doc and this changelog now match the canon: palantir/silmaril package rows, adaptive watcher cadence, both SBOM modules and the non-transactional-snapshot limitation (`4cd7dea`).
- **Audit absorption records tracked** — the external audit #6 and #7 absorption records are tracked on main (`f0f566e`, `0f9caef`).

### Tests

- **Capability governance coverage** — 30 end-to-end tests exercise governance through the public CLI and flow interface (`fda069f`), and 15 resolver hardening tests bring the module to 45 (`bf0d623`); the full suites pass (tests/ 469, harness/ 649, 1 skipped).
- **Wave-2 capability coverage** — the Bombadil consumer, Saruman provenance verification, the Radagast daemon and the governance hardening are covered through the public interfaces and CLI; the full suites pass (tests/ 596, harness/ 649, 1 skipped).

---

## [1.0.0] - 2026-12-22

The entire history of the repository so far: from the first operating contract to a complete
zero-trust agent system with a deterministic trust gate, a nine-phase repository-acquisition
pipeline, an adversarially validated sandbox, four wizard capabilities, and a tag-triggered
release workflow.

> **Highlight** — the zero-trust trust-gate architecture: a deterministic, deny-only security
> gate (strict/normal/exploratory profiles) sits at the heart of every repository evaluation,
> and the nine-phase acquisition pipeline refuses to run anything it has not searched, verified,
> pinned, inspected, scanned, and sandboxed (`b5553ec`, `a276997`).

### Added

- **Deterministic security gate (Gandalf)** — the trust boundary that decides allow/deny for repository evaluation: first-priority gate (`b5553ec`), deny-only capability check wired into phase 5 (`dab377c`, `4726dce`), strict/normal/exploratory profiles requiring complete scanner coverage (`94e6ac5`, `71a7398`), a signed hash-chained evidence manifest (`59ee9a4`), and reap-expiry and root-degradation coverage (`db61538`).
- **Nine-phase acquisition pipeline** — the deterministic search, verify, pin, inspect, scan, dependency-review, sandbox, test, verify protocol (`a276997`), an agentic flow driver that records nine-phase evidence (`e7cb3fd`), and capability governance activated at the production entry point (`4085484`).
- **Adversarially validated sandbox** — per-launch Seatbelt profiles SHA-256-verified before, during, and after launch, failing closed on poison (`c3db365`, `3a57df2`, `21b84df`); a spawn-safe launcher replacing `preexec_fn` (`06e8759`, `6be8e69`); concrete runtime read roots (`b16f20d`); and a detection-only isolation tier registry (`8b5a1d7`).
- **Scanner integrations** — a vetted local gitleaks ruleset with enforced redaction (`63562f4`, `a2133d9`), an offline govulncheck advisory bridge (`3007397`, `089a5be`), transitive dependency review in lockfiles (`7f125f7`), and advisory injection heuristics (`9f6886a`).
- **Hardened analyzer processes** — limits, provenance, and failure classes for scanner processes (`c46a924`), mandatory resource limits with recorded degradation (`1706165`), and bounded reaping on scanner timeouts (`a283c7b`).
- **Level 1 and Level 2 workflows** — vendor-neutral workflow definitions with the agent roster, encoding the research and execution levels (`1a4954c`).
- **Level-1 sanitizer flow** — the sanitizer wired into the Level-1 evidence flow (`cadaf1a`), advisory heuristics recorded there (`52acfcc`), and scanner reports normalized with jq and yq (`fbe118b`).
- **Radagast monitoring** — a one-pass local watch with kill switch and single-instance lock (`654bdaa`) over the inert monitoring plan (`1b2d834`), plus an interval scheduler and launchd plist emission (`984db90`).
- **Saruman offline SBOM** — SHA-256 file-manifest generation and verification (`istari/saruman/sbom.py`, `ea1100c`) and an offline CycloneDX 1.5 component/dependency SBOM (`istari/saruman/cyclonedx.py`, CLI `cyclonedx`/`cyclonedx-verify`, `ee0af55`); the two stay distinct — the file manifest hashes files, the CycloneDX SBOM inventories components; the provenance gate contract stays designed and inert (`d5ed3d3`).
- **Blue Wizards expeditions** — an inert zero-egress expedition policy (`f805b1c`) and an evidence-only expedition runner that stays inert without an operator-injected fetcher (`f14a415`).
- **Bombadil domain root** — the sovereign root with a deny-only grant check, designed inert, never an allow/deny verdict (`922c6b3`).
- **Wizard facades and capability grants** — module facades over the harness (`f10742b`), fail-closed capability grants that also fail closed on unbound approval and resource scope (`4b1cd26`, `8b3db49`), and a designed disabled abliterated LLM connector with tamper-resistant activation (`2e742e5`, `b2719f8`).
- **Read-only explorer subagent** — a bounded subagent definition pinned to the Istari trust boundary (`924137a`).
- **Tag-triggered release workflow** — pushing a `v*` tag publishes a source archive with a SHA-256SUMS checksum file as a GitHub release (`a1a9064`).

### Changed

- **Tolkien module rename (clean break)** — `istari/common` becomes `istari/palantir` and `istari/llm` becomes `istari/silmaril`; the old names are removed, not aliased, with no compatibility shims (`ae8e4f8`, `d706538`).
- **Repository identity renamed to jai_istari** — the master skill is renamed from `gandalf-master` to `istari`, with the legacy trigger words kept (`1b12d33`, `922c6b3`).
- **Strict gate profile is the default** — security verdicts default to the strict profile, where an incomplete scan set blocks the verdict (`9d5bdef`, `bed0b2b`).
- **Honest test outcomes** — a repository without tests is reported as NOT APPLICABLE and is never presented as verified test execution (`9d5bdef`).
- **Shared evidence contract** — the gate evidence contract and scanner test doubles are shared across modules (`9c3fa1e`); report merging is derived from one scanner list (`4ce685c`); a stale report allowlist snapshot and an unreachable argv guard are removed (`03485c7`, `c0cc084`).
- **License** — MITNC-1.0 is added from sibling repositories (`11acddd`), then Apache 2.0-NC is adopted with third-party notices (`b31dc59`, `bebc678`).
- **Repository hygiene and public release preparation** — an initial .gitignore for local material (`06de4aa`) and READMEs prepared for a public release with no local material (`32037d7`).
- **Release workflow on macOS runners** — the release workflow runs on `macos-latest` because the Seatbelt sandbox is macOS-only by design and the package suite cannot construct Sandbox on `ubuntu-latest` (16 errors in run 50929872170); the checksum asset uses the macOS-standard `shasum -a 256` (`7b6a2f8`).

### Fixed

- **Evidence and cleanup integrity** — evidence claims are derived from allowlist results (`745ba36`), allowlist validation is hardened (`60eb3b3`), cleanup failures are surfaced on every run path (`badff8d`, `bf7ffa1`), blank-title evidence rendering is guarded (`2c9e05d`), and unavailable scans are marked not scanned (`6be2e54`).
- **Governance evidence scrubbing** — exception strings are withheld and tokens are scrubbed from capability governance and capability check evidence (`2219013`, `6434100`, `f2db46c`).
- **Sandbox hardening follow-ups** — the profile race is closed (`3a57df2`), per-launch profiles are cleaned and integrity polling backs off (`3173d65`), the watcher bound is declared and the profile path restored (`85c0e62`), delegated isolation and the launcher protocol are hardened (`b5a5c1c`, `6be8e69`), the harness fails closed off darwin (`5a7e276`), limit evidence stays outside sandboxed scratch (`d4daf4b`), and trusted tests run from the sandbox repo root (`7dcaccc`).
- **SBOM and fetch safety** — redirects are refused, a findings budget is enforced, and SBOM traversal fails closed (`9829cb0`); CycloneDX advisory fixes are completed (`07d0a3c`).
- **Scanner report safety** — report normalization stays Python 3.11 compatible (`22a4381`), normalization redaction and output safety are hardened (`c31adaa`), the govulncheck binary is resolved explicitly with bounded parsing (`a2e5b6e`), remaining advisory findings are closed (`1c45a8f`), and fake secret fixtures are built from adjacent literals (`b849148`).
- **Subagent and scheduler contracts** — only supported subagent frontmatter keys are used (`7177838`), and scheduler state decode, plan write, and exit-code reporting are hardened (`ef8fa11`).
- **Launcher-death and PYTHONPATH corrections** — the launcher-death misclassification is corrected and PYTHONPATH pass-through is fixed across the sandbox and scanner processes (RDD R4 correction) (`7659e37`).
- **Fail-closed launched-status** — the final launched-status write is mandatory with one retry, then reserved exit 79 without exec; the outcomes-only escape hatch is removed and the baseline fail-closed path is restored for non-final protocol states (RDD R3/R4 correction) (`19bff21`).
- **Negative-rlimit refusal** — negative rlimit values are refused deterministically before setrlimit at both enforcement points (`rlaunch.apply_limits`, `sandbox.apply_limits`); CPython below 3.13 passed negatives to the macOS kernel, which accepted them, so mandatory limits failed open (CI run 50930525829); the refusal evidence shape and the exit-97 refused protocol are unchanged (`ea492e3`).

### Docs

- **Operating contract and repository maps** — the agent operating contract, the main-default branch policy, and the product directory contracts (`92e3d42`, `0ed9869`, `34537a9`).
- **Wizard canon and status truth** — per-wizard capability manifests (`221541e`), status vocabulary aligned across English and Spanish docs (`fb80fe3`, `6b8328a`, `613f0b2`, `e98499f`), the wizard canon and single-home status declared (`5cde856`, `c31068c`), and the deny-only capability wiring point described (`db3165d`).
- **Test baselines and unittest commands** — the observed unittest baselines are recorded as evidence (`b9a4dd4`, `0864f34`) and the unittest commands are documented (`cce7512`).
- **Honest boundaries** — the audit backlog A1–A4 is reflected in the canon manifest and README (`3bf24e5`), sandbox residual, capability activation, and SBOM scope are stated (`43a2f55`), the saruman sandbox clause is synced with the shipped per-launch profile integrity (`f81b49a`), and operator profile and install guidance are synced with the audit fixes (`bed0b2b`).
- **Security guidance and plans** — primary-source security guidance is recorded (`6340835`), current Gandalf functionality is defined (`7e5dede`), the zero-trust security extension and defense/authorized-attack tooling are planned (`a5c01e7`, `418f433`), and the canonical Istari trust boundary is recorded for installed subagents (`a71e18b`).
- **Changelog created** — the initial changelog is assembled from the full git history, from the first operating contract to the tag-triggered release workflow (`a04648a`).
- **Wizard capability canon relocated** — the wizard capability canon is split into per-wizard `istari/<wizard>/capabilities.md` files with code anchors behind a thin `istari/CAPABILITIES.md` canon, and the agent briefs move to `agents/briefs/` with an index (`6693621`).
- **Capability status truth synced** — the Radagast, Saruman, and Palantir capability manifests are aligned with the merged audit-4 code: implemented interval scheduler and CycloneDX 1.5 SBOM, execution-window-anchored sandbox residual, and the two deny-only governance consumption points (`d998f85`).
- **1.0.0 release section cut** — the changelog's Unreleased section is renamed to 1.0.0 and folds in the commits that landed after the changelog was created, reaching full-history coverage (`13aff12`).

### Tests

- **Adversarial batteries** — a local injection regression suite (`0646aa2`), a prompt-injection corpus over an untrusted wrapper (`0ffc12a`), an amplified Gandalf battery with hostile fixtures and forged-result invariants (`a5df0ec`), and an adversarial sandbox escape battery (`1b5b544`).
- **Invariant pins** — skipped scanners are pinned as never clean (`ff85342`), the integrity chain and designed connector inertness are pinned (`4af1854`), wizard status consistency is guarded (`ee31f8a`), and the Tolkien rename contracts are pinned (`a352c4d`).
- **Negative-rlimit refusal boundary cases** — three regression tests pin the fail-closed fix: asymmetric negative (soft, hard) pairs are refused before setrlimit, huge non-negative values are delegated to the kernel unchanged, and an in-process non-mandatory negative is recorded as NOT applied without raising (`2c5b90e`).

---

*Format inspired by [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html). All merged work is listed under [Unreleased](#unreleased) and the release sections [1.6.1](#161---2026-12-31), [1.6.0](#160---2026-12-31), [1.5.0](#150---2026-12-28), [1.4.0](#140---2026-12-25), [1.3.0](#130---2026-12-23), [1.2.0](#120---2026-12-23), [1.1.0](#110---2026-12-23) and [1.0.0](#100---2026-12-22).*