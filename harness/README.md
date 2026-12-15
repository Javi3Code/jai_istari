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
- `gate/` — the deterministic policy gate that implements `SecurityGate` (SHA-256 integrity,
  scanner wrappers, `evaluate_gate`).
- `flows/` — thin agentic drivers that call the pipeline and capture evidence.
- `evidence/` — recorded evidence of executed flows.

## Deterministic 9-phase protocol

Every repository acquisition follows the protocol of `.agents/skills/gandalf-master/SKILL.md`
§4, in order, each phase gated by its condition to advance:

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

## Runtime, runner and CLI

- Stdlib-only Python 3. No third-party installs, no new dependencies.
- Tests: `python3 -m unittest discover -s harness -p 'test_*.py'`
- CLI: `python3 -m harness.deterministic --owner OWNER --repo REPO --commit SHA`
  (JSON report to stdout; exit 0 only when all nine phases pass).
