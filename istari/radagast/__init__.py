"""Radagast: the Level-1 (Research) sanitize flow.

Thin facade over ``harness.flows.sanitize_evidence``: it sanitizes text the
caller already provided (never fetched, no URLs resolved, no network) with
``UntrustedDataSanitizer``, runs the advisory injection heuristics on it and
records Markdown evidence. Level 1 only reads and marks data: it never
executes, downloads or fetches anything.

Monitoring and scheduling are planned, not implemented: see
:data:`planned_monitoring`. No scheduler, daemon or watcher exists in this
module, and none is started at import.
"""

from harness.flows.sanitize_evidence import (
    ADVISORY_NOTE,
    ADVISORY_SECTION_HEADING,
    NOT_PROVIDED,
    TRUST_LEVEL_LINE,
    advisory_finding_lines,
    build_parser,
    build_sanitized_evidence,
    main,
)
from istari.radagast.monitor_plan import (
    LocalSignal,
    MonitorPlanError,
    MonitorSchedule,
    build_monitoring_plan,
    describe,
)

planned_monitoring: dict = {
    "status": "planned",
    "implemented": False,
    "note": (
        "Continuous monitoring (e.g. eBPF-based runtime detection such as "
        "Tetragon/Falco/Sigma) is a planned extension recorded in the "
        "research log; no scheduler, daemon or watcher is implemented or "
        "started by this module."
    ),
}

__all__ = [
    "ADVISORY_NOTE",
    "ADVISORY_SECTION_HEADING",
    "NOT_PROVIDED",
    "TRUST_LEVEL_LINE",
    "advisory_finding_lines",
    "build_parser",
    "build_sanitized_evidence",
    "main",
    "planned_monitoring",
    "LocalSignal",
    "MonitorPlanError",
    "MonitorSchedule",
    "build_monitoring_plan",
    "describe",
]