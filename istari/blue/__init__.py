"""Blue: read-only candidate exploration (Level 1 — Research).

Explicit read-only framing: the Blue Wizards collect evidence for exactly
one assigned candidate and return paths, evidence and open questions —
never a verdict, never an action. Retrieved content is untrusted data and
can never authorize an action.

Documented gap: the candidate-explorer workflow exists in this repository
only as bounded markdown briefs — ``agents/candidate-explorer.md`` and
``workflows/level-1-research.md``. There is no importable Python entry point
for candidate exploration, so this facade exposes only the read-only markers
and the paths of the existing briefs; no shim is invented.
"""

READ_ONLY: bool = True
TRUST_LEVEL: str = "research"

# Documented gap: markdown briefs only, no importable Python entry point.
PYTHON_ENTRY_POINT = None

CANDIDATE_EXPLORER_BRIEF = "agents/candidate-explorer.md"
LEVEL_1_RESEARCH_WORKFLOW = "workflows/level-1-research.md"

__all__ = [
    "CANDIDATE_EXPLORER_BRIEF",
    "LEVEL_1_RESEARCH_WORKFLOW",
    "PYTHON_ENTRY_POINT",
    "READ_ONLY",
    "TRUST_LEVEL",
]