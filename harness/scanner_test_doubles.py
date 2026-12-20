"""Shared scanner-process test doubles (F7/R4-A1; S2/R3-S1).

The stuck/reaped scanner doubles were duplicated verbatim in
``harness/gate/tests/test_scanners.py`` and
``harness/deterministic/tests/test_adapters.py``, including the hard-coded
pid 999999: the production code under test may issue a process-group kill
against that pid through ``os.getpgid``/``os.killpg``, and if the host happens
to have a live process at that number the kill would target an unrelated
process group.

The shared doubles below use a pid far above any kernel pid space on this host
(macOS ``kern.maxproc`` = 16000; Linux ``kernel.pid_max`` caps at 4194304), so
``os.getpgid`` raises ``ProcessLookupError`` and the production kill path falls
back to the double's no-op ``kill()`` — the ambient-pid hazard is gone and a
future change to the double is made once.
"""

from __future__ import annotations

import subprocess

# Above any plausible kernel pid space (Linux kernel.pid_max caps at 4194304;
# this host's macOS kern.maxproc is 16000), so it can never name a real
# process or process group: os.getpgid raises ProcessLookupError and the
# production _kill_process_group path falls back to the no-op kill().
FAKE_SCANNER_PID = 999999999


class StuckScannerProcess:
    """Fake scanner child stuck in uninterruptible sleep (F7 test double).

    Every ``communicate`` times out — the grace period expires — and
    ``poll`` never reports an exit, so the bounded reap deadline is the
    only way out: exactly the shape ``_bounded_reap``'s expiry branch
    handles. The pid can never name a real process, so the process-group
    kill falls back harmlessly.
    """

    pid = FAKE_SCANNER_PID
    returncode = None

    def communicate(self, timeout=None):
        raise subprocess.TimeoutExpired(cmd=["stuck-scanner"], timeout=timeout)

    def poll(self):
        return None

    def kill(self):
        pass


class EventuallyReapedScannerProcess(StuckScannerProcess):
    """Stuck child that exits after a few polls: the bounded reap loop
    succeeds instead of expiring (the loop's True branch)."""

    def __init__(self, polls_until_exit: int = 3):
        self._polls_until_exit = polls_until_exit
        self._polls = 0

    def poll(self):
        self._polls += 1
        if self._polls >= self._polls_until_exit:
            return -9  # SIGKILL delivery observed by the poll loop
        return None