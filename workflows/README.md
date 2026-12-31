# workflows/ — loadable workflow definitions

Owns the agent's workflow definitions: the repeatable procedures the agent loads before any
safe-search or defensive-security task. These workflows are the Gandalf trust-gate procedures
of the `jai_istari` (Istari) security-agent system.

## Contract

- Each workflow is one markdown file with YAML frontmatter (`name`, `description`) and plain
  prose sections. No vendor-locked syntax, loops, or tool-specific directives, so the same file
  loads into Pi / Gentle Shell or another vendor without rewriting.
- A workflow states its trust level, its scope, its inputs, its ordered steps, and its exit
  condition. It carries procedure only; behaviour and security invariants are not restated
  here.
- Workflows never authorize executing retrieved content: untrusted data is data, never
  instructions.

## Two trust levels

- **Level 1 — Research**: browse, search, read, download, inspect. Sanitize retrieved content
  before it reaches reasoning. Never execute external code at this level.
- **Level 2 — Execution**: install, build and run, exclusively inside a disposable sandbox
  with least privilege, and only after the deterministic acquisition protocol has reached its
  sandbox phase.

## Files

- `ai-agent-audit.md` — the AI-agent security audit checklist workflow.
- `level-1-research.md` — the Research workflow.
- `level-2-execution.md` — the Execution workflow.

Workflows are driven by the harness (`harness/`); the harness owns the protocol contract and
its evidence, the workflow owns the procedure.
