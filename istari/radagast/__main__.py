"""Operator CLI entry point: ``python3 -m istari.radagast``.

Additive dispatch: the ``watch`` subcommand keeps its original parser and
behaviour (:mod:`istari.radagast.watch`), plus the opt-in ``--local-audit``
flag that appends advisory-only read-only local observer and local defense
audit records after the watch gates pass; the ``run-scheduled`` and
``emit-launchd`` subcommands of the interval scheduler
(:mod:`istari.radagast.scheduler`) and the ``daemon`` subcommand of the
resident daemon (:mod:`istari.radagast.daemon`) are dispatched here. The
one-pass watch is unaffected by the scheduler and the daemon.
"""

import sys

from istari.radagast import daemon, scheduler
from istari.radagast.watch import main as watch_main

SCHEDULER_COMMANDS = ("run-scheduled", "emit-launchd")
DAEMON_COMMANDS = ("daemon",)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in DAEMON_COMMANDS:
        return daemon.main(args)
    if args and args[0] in SCHEDULER_COMMANDS:
        return scheduler.main(args)
    return watch_main(args)


if __name__ == "__main__":
    sys.exit(main())