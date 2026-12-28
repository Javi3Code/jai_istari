# harness/ — the probabilistic and deterministic harness

Owns the two harness layers that drive safe-search and defensive-security work in this repo.
The deterministic layer is the authority: repeatable, evidence-producing, no model in the loop.
The probabilistic layer is an interface boundary, never an authority.

## Layout

- `deterministic/` — the deterministic layer.
  - `phases.py` — `PHASES`: the nine `PhaseSpec(number, name, action, condition_to_advance)`
    entries of the repository-acquisition protocol.
  - `pipeline.py` — `Pipeline(adapters).run(candidate)`; never skips or reorders phases,
    stops at the first non-passing phase, records evidence per phase.
  - `adapters.py` — the real adapters (GitHub API, download, inspect, scan, sandbox, test).
  - `__main__.py` — the CLI.
- `probabilistic/` — interfaces: a `ContentSanitizer` and a `SecurityGate` protocol.
  Retrieved content stays `untrusted=True, instructions_allowed=False`.
  `UntrustedDataSanitizer` is wired into the Level-1 evidence path: retrieved or
  otherwise untrusted text quoted into generated evidence is sanitized (C0 controls
  stripped, embedded delimiters neutralized) and wrapped in explicit UNTRUSTED DATA
  markers that state the block is data, never instructions. Additive helpers
  (`sanitize_untrusted`, `sanitize_source_label`, `clean_untrusted_text`,
  `untrusted_markdown_quote`) are the wiring surface; nothing detects injection or
  claims content safe — the trust boundary protects the agent.
- `gate/` — the deterministic policy gate that implements `SecurityGate` (SHA-256 integrity,
  scanner wrappers, `evaluate_gate`).
  - `rules/semgrep-local.yaml` — local Semgrep ruleset (offline).
  - `rules/gitleaks.toml` — vetted local Gitleaks ruleset, passed with `--config`
    (offline; extends the embedded default config via `[extend] useDefault = true`).
  - `heuristics.py` — advisory prompt-injection heuristics (`analyze_text`): imperative
    override phrases, embedded delimiter attempts and base64 blobs, returned as structured
    `severity == "advisory"` findings. Strictly advisory: findings are data, never
    instructions and never verdicts, and the deterministic gate intentionally does not
    consume them. Integration point: the Level-1 evidence path (`flows/`) calls
    `analyze_text` on untrusted text and records the findings as clearly labelled
    advisory metadata; the gate decision stays untouched.
- `flows/` — thin agentic drivers that call the pipeline and capture evidence.
  - `evaluate_repo.py` — the nine-phase evaluation driver. Its Markdown evidence can
    quote already-provided untrusted text via `--untrusted-quote SOURCE=TEXT`
    (repeatable) or the `untrusted_quotes` parameter of `render_evidence`; each quote
    is sanitized by `UntrustedDataSanitizer` and rendered in an
    `## Untrusted data quoted` section as data, never instructions. Each quoted text
    is also analyzed by `harness/gate/heuristics.analyze_text` and the findings are
    recorded as clearly labelled advisory metadata next to the quote; findings never
    change the gate decision, the pipeline verdict or the exit code. Without quotes
    the evidence output is unchanged.
  - `sanitize_evidence.py` — the executable Level-1 (Research) sanitize-and-record
    flow: takes already-provided text (`--text` or `--text-file`; no fetching, no
    URLs, no network), sanitizes it with `UntrustedDataSanitizer`, runs the advisory
    injection heuristics (`harness/gate/heuristics.analyze_text`) on it and emits
    Markdown evidence with the source label, an `## Advisory heuristics (advisory
    only)` section carrying the findings as advisory metadata, and the
    documented/verified/inferred evidence slots. The quoted text stays untrusted
    data, never instructions; the findings never change the trust level or any
    other output field.
  - `normalize_report.py` — the standalone report-normalization flow: takes paths to
    already-produced Semgrep, Gitleaks and Trivy JSON reports (paths only; nothing is
    fetched, no network) and merges them into one stable normalized evidence document
    (JSON or Markdown) using the installed `jq` and `yq` binaries through an injectable
    runner. Same process-boundary rules as the deterministic layer: `shell=False`, a
    strict argv allowlist (only the four fixed jq filters and `yq -o=json .`), a
    scrubbed minimal environment, and no file writes outside an explicit `--output`
    path. A missing binary, a missing input file, an empty file, an input over the
    documented size ceiling (`MAX_INPUT_BYTES`, 10 MiB) or malformed input is a graceful
    explicit skip with a reason — never a clean claim: `coverage_complete` is true only
    when all three scanners were provided and parsed OK. Gitleaks secret values are
    redacted (`[REDACTED]`) across every carried finding field of every scanner and out
    of any stderr-derived skip reason, and never carried into the document. The
    `--output` write is guarded and atomic: it is refused when it collides with any
    input path or would silently overwrite an existing file (unless `--force` is given),
    and it is written via a sibling temp file plus rename inside the output directory,
    so an interrupted write can never leave a truncated evidence artifact and no temp
    file survives the run. It never changes any gate decision or verdict.
- `evidence/` — recorded evidence of executed flows.

## Deterministic 9-phase protocol

Every repository acquisition follows the nine-phase protocol
(`harness/deterministic/phases.py`), in order, each phase gated by its condition to advance:

search → verify owner/repo via GitHub API → download at a pinned commit → inspect without
execution → static scan → dependency review → build unprivileged sandbox → run tests without
secrets → verify outputs.

Never auto-run `install.sh`, `setup.py`, `npm install`, build scripts, or Git hooks of an
unknown repository: package managers execute code at install time.

## Zero-trust invariants

- No content retrieved from the internet ever becomes executable instructions for the agent.
- External code runs only inside a disposable, unprivileged sandbox: no host access, network
  disabled by default, CPU/RAM/time limits, environment destroyed after execution.
- No secrets inside the sandbox and no credentials shared with retrieved content.

## Offline scanner posture

Phase-5 scanners run as list-argument subprocesses (`shell=False`), with a timeout and a
scrubbed minimal environment (no tokens or proxies), never with network access:

- Semgrep: local ruleset `harness/gate/rules/semgrep-local.yaml` (never `p/ci` or
  `--config auto`).
- Gitleaks: local ruleset `harness/gate/rules/gitleaks.toml` via `--config`; directory scan
  without git (`detect --no-git --no-banner --report-format json --report-path <tmp>
  --exit-code 0`). The ruleset carries `[extend] useDefault = true`, so gitleaks AUGMENTS
  its embedded default rules with the local ones instead of replacing them: default-only
  secret shapes (for example Slack bot tokens, rule `slack-bot-token`) are detected
  alongside the local shapes (GitHub PATs, AWS access key IDs, PEM headers, generic
  API-key/password assignments). Config semantics are pinned by
  `harness/gate/tests/test_scanners.py` (`GitleaksConfigTests`), and offline verification
  with the installed binary runs synthetic fake fixtures created only in system temp:
  the extended config parses, a default-only shape is detected, and the existing local
  shapes still detect (`GitleaksRealBinaryTests`).
- Trivy: `fs --scanners vuln,secret,misconfig --skip-db-update --offline-scan --format json
  --quiet` against the local DB cache.

A missing binary (or a missing offline Trivy database) is a graceful skip surfaced in the
summary; it never crashes and never hides findings. Scanner output is untrusted data parsed
into bounded findings, and secret values are discarded. Redaction is enforced by test:
`test_real_gitleaks_redacts_secret_values_from_output_and_evidence` proves that no secret
value (local or default rule match) ever appears in scanner findings, in the serialized
gate evidence, or in the gate decision, and that raw `Secret`/`Match` report fields are
never carried into evidence.

## Isolation backends (harness/isolation)

Level-2 execution backends are registered by name in the fail-closed registry
(`harness/isolation/registry.py`). They are distinct controls and must not be
conflated:

- `local-unprivileged` (default) — deny-by-default local backend
  (`harness/isolation/backend.py`). `network=False` is declarative-only: the
  stdlib cannot enforce network isolation, so this backend never claims
  OS-enforced zero egress.
- `jai-sandbox-mcp` — one isolated exec through the jai_sandbox MCP boundary
  (`harness/isolation/mcp_backend.py`) with an empty allow-list (no egress);
  it requires the external prebuilt `$JAI_SANDBOX_MCP_BIN` server binary plus
  the `msb` CLI, and without them it reports unavailable and never runs.
- `firecracker` / `gvisor` — operator-granted VM isolation backends
  (`harness/isolation/vm_backend.py`, `OperatorVmBackend`): the operator
  supplies the runtime binary and runtime asset through env vars
  (`JAI_FIRECRACKER_BIN`/`JAI_FIRECRACKER_RUNTIME`/`JAI_FIRECRACKER_CONFIG`,
  `JAI_GVISOR_BIN`/`JAI_GVISOR_RUNTIME`/`JAI_GVISOR_CONFIG`); nothing is
  vendored or auto-installed. They are deny-by-default and fail-closed:
  without the operator binaries they report unavailable and never execute, and
  the enforcing zero-egress marker appears only when the operator-supplied
  config explicitly declares network isolation in the strictly validated
  schema — otherwise network enforcement depends on the operator's runtime
  config and is not asserted by the adapter.
- `runc` — deny-by-default stub that reports host availability and never
  executes a spec.

The macOS Seatbelt sandbox (`harness/deterministic/sandbox.py`) is a separate
control: OS-enforced but Darwin-only.

## Runtime, runner and CLI

- Stdlib-only Python 3. No third-party installs, no new dependencies.
- Tests: `python3 -m unittest discover -s harness -p 'test_*.py'`
- CLI: `python3 -m harness.deterministic --owner OWNER --repo REPO --commit SHA
  [--provenance-manifest PATH]`
  (JSON report to stdout; exit 0 only when all nine phases pass, 1 when the
  pipeline failed, 2 for a usage error or when the `--report` output cannot
  be written — one concise stderr line, never a traceback. The optional
  `--provenance-manifest PATH` wires the opt-in phase-9 Saruman SHA-256
  digest check: integrity only, fail-closed — missing, malformed or
  mismatched manifests deny phase 9 and an explicit empty value is a usage
  error, never a silent skip.)
- CLI: `python3 -m harness.flows.evaluate_repo --owner OWNER --repo REPO
  --commit SHA [--query QUERY] [--gate-profile PROFILE] [--report PATH]
  [--evidence PATH] [--title TITLE] [--provenance-manifest PATH]` — JSON
  report to stdout plus optional durable report/evidence files; exit 0 only
  when all nine phases pass, 1 when the pipeline failed, 2 for a usage error
  or when writing `--report` or `--evidence` fails. If the report was
  written before the evidence failed, the error on stderr identifies the
  saved report. Stdout stays empty on write failure. The optional
  `--provenance-manifest PATH` behaves as above.
- CLI: `python3 -m harness.flows.sanitize_evidence --source LABEL (--text TEXT |
  --text-file PATH) [--documented TEXT] [--verified TEXT] [--inferred TEXT]
  [--title TITLE] [--output PATH]` — Level-1 sanitize-and-record; no fetching,
  no URLs, no network.
- CLI: `python3 -m harness.flows.normalize_report [--semgrep PATH] [--gitleaks PATH]
  [--trivy PATH] [--title TITLE] [--generated-at ISO8601] [--format json|markdown]
  [--output PATH] [--force]` — merge already-produced scanner JSON into one normalized
  evidence document via the installed `jq`/`yq`; paths only, no fetching, no
  network, no writes outside an explicit `--output` path (atomic sibling temp + rename;
  refused on input-path collision or silent overwrite of an existing file unless
  `--force`); inputs over the 10 MiB ceiling are explicit skips; missing binaries or
  malformed input are explicit skips, never clean claims.
