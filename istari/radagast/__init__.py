"""Radagast: the Level-1 (Research) sanitize flow.

Thin facade over ``harness.flows.sanitize_evidence``: it sanitizes text the
caller already provided (never fetched, no URLs resolved, no network) with
``UntrustedDataSanitizer``, runs the advisory injection heuristics on it and
records Markdown evidence. Level 1 only reads and marks data: it never
executes, downloads or fetches anything.

A one-pass local watch is implemented (``istari.radagast.watch``, operator
CLI ``python3 -m istari.radagast watch``): it reads operator-declared local
signal files read-only and appends one sanitized Markdown record.

Continuous monitoring is implemented as an interval scheduler
(``istari.radagast.scheduler``, operator CLI ``python3 -m istari.radagast
run-scheduled``): it repeatedly runs the one-pass watch over watched paths
with a minimum interval floor, an atomically written state file and
graceful SIGINT/SIGTERM stop. ``python3 -m istari.radagast emit-launchd``
prints a launchd plist (LaunchAgents, ``StartInterval``) but never installs
it and never runs launchctl — installation stays the operator's decision.

A resident daemon is implemented (``istari.radagast.daemon``, operator CLI
``python3 -m istari.radagast daemon``): it repeatedly runs the one-pass
watch at a fixed interval, checks the kill-switch and lock gates before
every pass (skipping and recording why when either is set) and stops
cleanly on SIGINT/SIGTERM. It is explicit only: it never auto-starts and
never installs a system service.

See :data:`planned_monitoring` for the status marker. No scheduler or
daemon is started at import.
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
from istari.radagast.daemon import (
    DEFAULT_STATE_FILENAME as DAEMON_STATE_FILENAME,
    EXIT_PASS_ERROR,
    SKIP_REASON_KILL_SWITCH,
    SKIP_REASON_LOCK,
    check_gates,
    make_watch_pass_runner,
    run_daemon,
)
from istari.radagast.monitor_plan import (
    LocalSignal,
    MonitorPlanError,
    MonitorSchedule,
    build_monitoring_plan,
    describe,
)
from istari.radagast.scheduler import (
    DEFAULT_LABEL,
    DEFAULT_STATE_FILENAME,
    EXIT_REFUSED_INTERVAL,
    EXIT_REFUSED_STATE,
    MIN_INTERVAL_SECONDS,
    Clock,
    IntervalBelowFloorError,
    SchedulerError,
    StateError,
    SystemClock,
    build_launchd_plist,
    build_plan_from_paths,
    derived_paths,
    emit_launchd,
    load_state,
    make_watch_runner,
    run_scheduled,
    write_state_atomic,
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
    "status": "implemented",
    "implemented": True,
    "note": (
        "Continuous monitoring is implemented as an interval scheduler "
        "(istari.radagast.scheduler; CLI 'python3 -m istari.radagast "
        "run-scheduled' and 'emit-launchd'): it repeatedly runs the "
        "one-pass local watch over watched paths, with a 60-second "
        "minimum interval floor, an atomically written state file and "
        "graceful SIGINT/SIGTERM stop. emit-launchd only prints a "
        "launchd plist (LaunchAgents, StartInterval); it never installs "
        "the plist and never runs launchctl — installation stays the "
        "operator's decision. A resident daemon is implemented "
        "(istari.radagast.daemon; CLI 'python3 -m istari.radagast "
        "daemon'): it repeatedly runs the one-pass local watch at a "
        "fixed interval, checks the kill-switch and lock gates before "
        "every pass (skipping and recording why when either is set) and "
        "stops cleanly on SIGINT/SIGTERM; it is explicit only — it "
        "never auto-starts and never installs a system service. Both "
        "loops are operator-run loops over the one-pass watch, not "
        "kernel-level watchers, and nothing runs between passes unless "
        "the operator started the loop. eBPF-based runtime detection "
        "(e.g. Tetragon/Falco/Sigma, Suricata, MITRE ATT&CK Navigator "
        "offline) remains planned."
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
    "DEFAULT_LABEL",
    "DEFAULT_STATE_FILENAME",
    "EXIT_REFUSED_INTERVAL",
    "EXIT_REFUSED_STATE",
    "MIN_INTERVAL_SECONDS",
    "Clock",
    "IntervalBelowFloorError",
    "SchedulerError",
    "StateError",
    "SystemClock",
    "build_launchd_plist",
    "build_plan_from_paths",
    "derived_paths",
    "emit_launchd",
    "load_state",
    "make_watch_runner",
    "run_scheduled",
    "write_state_atomic",
    "daemon",
    "run_daemon",
    "check_gates",
    "make_watch_pass_runner",
    "DAEMON_STATE_FILENAME",
    "EXIT_PASS_ERROR",
    "SKIP_REASON_KILL_SWITCH",
    "SKIP_REASON_LOCK",
]