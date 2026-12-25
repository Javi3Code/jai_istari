---
name: radagast-capabilities
description: "Radagast capability section of the Istari canon — verbatim section body from the canonical manifest, with refs to the istari/radagast/ code anchors. Canonical manifest: istari/CAPABILITIES.md."
role: reference
read_only: true
trust_level: research
status_vocabulary:
  - implemented
  - planned
  - designed
---

## radagast — scheduled monitoring

- trust_level: research (Level 1 only; read-only)
- allowed_tools: Level-1 sanitize-and-record flow only
  (`harness/flows/sanitize_evidence.py` via `istari/radagast/`), the
  one-pass local watch (`istari/radagast/watch.py`, operator CLI
  `python3 -m istari.radagast watch`): kill switch, atomic single-instance
  lock and append-only sanitized evidence; plus the interval scheduler
  (`istari/radagast/scheduler.py`, operator CLI
  `python3 -m istari.radagast run-scheduled` and `emit-launchd`): it
  repeatedly runs the one-pass watch over watched paths with a 60-second
  minimum interval floor, an atomically written state file and graceful
  SIGINT/SIGTERM stop; `emit-launchd` only prints a launchd plist
  (LaunchAgents, `StartInterval`) and never installs it or runs
  `launchctl` — installation stays the operator's decision; plus the
  resident daemon (`istari/radagast/daemon.py`, operator CLI
  `python3 -m istari.radagast daemon`): it repeatedly runs the one-pass
  watch at a fixed interval, checks the kill-switch and lock gates before
  every pass (skipping and recording why when either is set) and stops
  cleanly on SIGINT/SIGTERM; it is explicit only — it never auto-starts
  and never installs a system service; plus the opt-in read-only local
  observer and local defense audit (`istari/radagast/observer.py`,
  `istari/radagast/local_audit.py`, appended by
  `python3 -m istari.radagast watch --local-audit`): pure read-only, non-root
  macOS observations and defense checks (application firewall, FileVault,
  SIP, Time Machine), advisory-only, fail closed as "not observed", never
  blocking the pass, never remediating
- denied_by_default: network; execution of external code; installation;
  automatic remediation; automatic promotion of advisory findings to blocking
- approval_required: any schedule enablement (kill switch and single-instance
  lock proven first); any network need (scope change); any remediation outside
  an explicit written allowlist
- evidence_path: sanitized Level-1 evidence Markdown; append-only sanitized
  watch records (`istari/radagast/watch.py`); advisory-only observer and
  local defense audit records appended by `--local-audit`
  (`istari/radagast/observer.py`, `istari/radagast/local_audit.py`); daemon
  state records (runs, skips, last skip reason, `istari/radagast/daemon.py`);
  planned append-only audit log of the P2 pilot
- status:
  - implemented: Level-1 sanitize-and-record flow; one-pass local watch
    (`istari/radagast/watch.py`, CLI `python3 -m istari.radagast watch`,
    `tests/test_istari_radagast_watch.py`); interval scheduler
    (`istari/radagast/scheduler.py`, CLI `python3 -m istari.radagast
    run-scheduled` / `emit-launchd`,
    `tests/test_istari_radagast_scheduler.py`) — an operator-run loop over
    the one-pass watch, not a kernel-level watcher; resident daemon
    (`istari/radagast/daemon.py`, CLI `python3 -m istari.radagast daemon`,
    `tests/test_istari_radagast_daemon.py`) — an explicit operator-run
    resident loop over the one-pass watch with pre-pass kill-switch/lock
    gate checks; never auto-starts, never installs a service;
    opt-in read-only local observer and local defense audit
    (`istari/radagast/observer.py`, `istari/radagast/local_audit.py`, wired
    through the watch CLI flag `--local-audit`,
    `tests/test_istari_radagast_observer.py`) — every absent, failed,
    timed-out or unparsable command fails closed as `not-observed` with a
    durable note, never a fabricated clean state; records carry
    `advisory_only: true`, `escalation: human`, `auto_remediation: false`,
    `network: false`; no root, no installs, no remediation, and the audit
    never blocks the watch pass
  - designed: `istari/radagast/monitor_plan.py` — inert schedule plan;
    remains designed-inert as an advisory-only plan contract (every finding
    escalates to a human, `scheduled` is always false, no scheduler exists);
    the
    plan builders (`build_monitoring_plan`, `MonitorSchedule`) have no
    wired consumer, while its `MIN_INTERVAL_SECONDS` floor is a shared
    constant consumed by `scheduler.py` and `daemon.py`
  - planned: Tetragon/Falco eBPF (Linux only), Sigma/DRL-1.1, MITRE ATT&CK
    Navigator offline, Suricata

## refs — code anchors

- `istari/radagast/watch.py` — the one-pass local watch cited above.
- `istari/radagast/scheduler.py` — the interval scheduler cited above.
- `istari/radagast/daemon.py` — the resident daemon cited above.
- `istari/radagast/observer.py` — the opt-in read-only local observer cited
  above.
- `istari/radagast/local_audit.py` — the local defense audit cited above.
- `istari/radagast/monitor_plan.py` — the inert schedule plan cited above.
- `istari/radagast/__init__.py` — package entry.
- Tests: `tests/test_istari_radagast_watch.py`,
  `tests/test_istari_radagast_scheduler.py`,
  `tests/test_istari_radagast_daemon.py`,
  `tests/test_istari_radagast_observer.py`.
