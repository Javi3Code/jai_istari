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
  `launchctl` — installation stays the operator's decision; no resident
  daemon exists
- denied_by_default: network; execution of external code; installation;
  automatic remediation; automatic promotion of advisory findings to blocking
- approval_required: any schedule enablement (kill switch and single-instance
  lock proven first); any network need (scope change); any remediation outside
  an explicit written allowlist
- evidence_path: sanitized Level-1 evidence Markdown; append-only sanitized
  watch records (`istari/radagast/watch.py`); planned append-only
  audit log of the P2 pilot
- status:
  - implemented: Level-1 sanitize-and-record flow; one-pass local watch
    (`istari/radagast/watch.py`, CLI `python3 -m istari.radagast watch`,
    `tests/test_istari_radagast_watch.py`); interval scheduler
    (`istari/radagast/scheduler.py`, CLI `python3 -m istari.radagast
    run-scheduled` / `emit-launchd`,
    `tests/test_istari_radagast_scheduler.py`) — an operator-run loop over
    the one-pass watch, not a kernel-level watcher
  - designed: `istari/radagast/monitor_plan.py` — inert schedule plan, no
    scheduler, no wired consumer
  - planned: resident daemon operation (continuous monitoring beyond the
    operator-run scheduler loop), Tetragon/Falco eBPF (Linux only),
    Sigma/DRL-1.1, MITRE ATT&CK Navigator offline, Suricata

## refs — code anchors

- `istari/radagast/watch.py` — the one-pass local watch cited above.
- `istari/radagast/scheduler.py` — the interval scheduler cited above.
- `istari/radagast/monitor_plan.py` — the inert schedule plan cited above.
- `istari/radagast/__init__.py` — package entry.
- Tests: `tests/test_istari_radagast_watch.py`,
  `tests/test_istari_radagast_scheduler.py`.
