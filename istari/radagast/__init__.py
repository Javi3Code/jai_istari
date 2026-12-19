"""Radagast: the Level-1 (Research) sanitize flow.

Thin facade over ``harness.flows.sanitize_evidence``: it sanitizes text the
caller already provided (never fetched, no URLs resolved, no network) with
``UntrustedDataSanitizer``, runs the advisory injection heuristics on it and
records Markdown evidence. Level 1 only reads and marks data: it never
executes, downloads or fetches anything.

A one-pass local watch is implemented (``istari.radagast.watch``, operator
CLI ``python3 -m istari.radagast watch``): it reads operator-declared local
signal files read-only and appends one sanitized Markdown record. It is not
a daemon: nothing runs between passes. Continuous monitoring and scheduling
remain planned, not implemented: see :data:`planned_monitoring`. No
scheduler or daemon exists in this module, and none is started at import.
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
from istari.radagast.watch import (
    RECORD_HEADING,
    WatchError,
    append_record,
    build_watch_record,
    load_plan,
    main as watch_main,
    read_signal,
    run_watch,
)

planned_monitoring: dict = {
    "status": "planned",
    "implemented": False,
    "note": (
        "Continuous monitoring (e.g. eBPF-based runtime detection such as "
        "Tetragon/Falco/Sigma, Suricata, MITRE ATT&CK Navigator offline) "
        "is a planned extension recorded in the research log: no scheduler "
        "or daemon is implemented or started by this module. The one-pass "
        "local watch (istari.radagast.watch, CLI "
        "'python3 -m istari.radagast watch') is implemented: read-only "
        "local signals, kill switch, single-instance lock and append-only "
        "sanitized evidence; it runs once per operator invocation and "
        "nothing watches between passes."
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
    "RECORD_HEADING",
    "WatchError",
    "append_record",
    "build_watch_record",
    "load_plan",
    "read_signal",
    "run_watch",
    "watch_main",
]