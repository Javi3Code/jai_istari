"""The nine acquisition phases, verbatim from the master skill section 4."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PhaseSpec:
    number: int
    name: str
    action: str
    condition_to_advance: str


PHASES: tuple[PhaseSpec, ...] = (
    PhaseSpec(1, "search", "Search for the repository", "URL identified"),
    PhaseSpec(2, "verify", "Query the GitHub API", "Owner and repo verified"),
    PhaseSpec(3, "download", "Download the code", "Commit pinned"),
    PhaseSpec(4, "inspect", "Inspect files", "No execution"),
    PhaseSpec(5, "scan", "Scan the code", "Analysis completed"),
    PhaseSpec(6, "dependency review", "Review dependencies", "Risks assessed"),
    PhaseSpec(7, "build sandbox", "Build the sandbox", "Unprivileged"),
    PhaseSpec(8, "run tests", "Run tests", "No access to secrets"),
    PhaseSpec(9, "verify results", "Verify results", "Evidence verified"),
)
