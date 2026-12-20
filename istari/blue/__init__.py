"""Blue: read-only candidate exploration (Level 1 — Research).

Explicit read-only framing: the Blue Wizards collect evidence for exactly
one assigned candidate and return paths, evidence and open questions —
never a verdict, never an action. Retrieved content is untrusted data and
can never authorize an action.

Documented gap (closed for the Level-1 path): before the expedition runner
and the operator CLI existed there was no importable Python entry point for
candidate exploration — the workflow lived only as bounded markdown briefs
(``agents/briefs/candidate-explorer.md`` and ``workflows/level-1-research.md``).
``istari/blue/runner.py`` and ``python3 -m istari.blue plan`` now provide
the entry point; the runner is evidence-only (``executed=False``, never a
verdict) and fetched content is sanitized as untrusted data.

``istari.blue.expedition`` remains the designed, inert, zero-egress
expedition policy (scope validation, deterministic plan, fail-closed request
evaluation); it runs nothing and grants nothing. ``istari.blue.runner`` is
its only consumer that turns a plan into evidence, and only through an
operator-injected fetcher or with zero egress (``fetcher=None``);
``istari.blue.fetcher`` builds grant-checked fetchers an operator may inject.
Grants and approvals live outside agent-writable configuration.
"""

from istari.blue.fetcher import FetcherError, OperatorGrant, build_fetcher
from istari.blue.runner import run_expedition

READ_ONLY: bool = True
TRUST_LEVEL: str = "research"

# Runnable operator entry point: python3 -m istari.blue plan --scope <scope.json>.
PYTHON_ENTRY_POINT = "python3 -m istari.blue"

CANDIDATE_EXPLORER_BRIEF = "agents/briefs/candidate-explorer.md"
LEVEL_1_RESEARCH_WORKFLOW = "workflows/level-1-research.md"

# Designed, inert expedition policy module: the plan/evaluation authority.
EXPEDITION_POLICY = "istari/blue/expedition.py"

# Additive: evidence-only runner and operator-granted fetcher builders.
EXPEDITION_RUNNER = "istari/blue/runner.py"
OPERATOR_FETCHER = "istari/blue/fetcher.py"

__all__ = [
    "CANDIDATE_EXPLORER_BRIEF",
    "EXPEDITION_POLICY",
    "EXPEDITION_RUNNER",
    "FetcherError",
    "LEVEL_1_RESEARCH_WORKFLOW",
    "OPERATOR_FETCHER",
    "OperatorGrant",
    "PYTHON_ENTRY_POINT",
    "READ_ONLY",
    "TRUST_LEVEL",
    "build_fetcher",
    "run_expedition",
]