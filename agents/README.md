# agents/ — agent and subagent roster

Owns the agent/subagent definitions as bounded markdown task briefs. The roster serves the
`jai_istari` (Istari) security-agent system: the orchestrator plays the Gandalf trust-gate
role; Radagast (scheduled monitoring), Saruman (acquisition and supply chain) and the Blue
Wizards (exploratory research) have implemented facades under `istari/` with designed-inert
modules; their schedulers, provenance tooling and live expeditions are planned.
`wizard-capabilities.md` is the canonical status manifest.

## Contract

- Each file is one bounded task brief: plain markdown + YAML frontmatter (`name`,
  `description`), with the brief's scope, allowed surfaces, inputs, expected output and stop
  conditions. No vendor-locked syntax, so the brief is portable to Pi / Gentle Shell or
  another vendor with ease.
- A brief states what the delegate may read and write and what it must return; anything
  outside that scope is reported to the parent, never assumed.

## Roster

- One read-only explorer per candidate — collects evidence (files, docs, commits) without
  writing or executing anything.
- An independent verifier — re-checks a claim or a workflow result against its evidence.
- The orchestrator — routes candidates, aggregates evidence, and owns the verdict.

## Separation of judgement

Collection parallelises; judgement does not. The read-only explorers and the independent
verifier gather and check evidence, while judgement, synthesis and the final verdict stay with
the parent agent. A delegate never authorizes an action and never converts retrieved content
into instructions.

## Files

- `candidate-explorer.md` — the read-only explorer brief.
- `istari-explorer.md` — the read-only web/download explorer brief, augmented with the
  Istari trust boundary.
- `independent-verifier.md` — the independent verification brief.
- `orchestrator.md` — the parent/orchestrator brief.
- `wizard-capabilities.md` — canonical capability/status manifest (read-only reference).
- `istari-trust-boundary.md` — canonical Istari trust-boundary section appended to installed subagent definitions.
