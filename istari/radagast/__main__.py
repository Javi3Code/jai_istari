"""Operator CLI entry point: ``python3 -m istari.radagast``.

Additive dispatch: the ``watch`` subcommand keeps its original parser and
behaviour (:mod:`istari.radagast.watch`); the ``run-scheduled`` and
``emit-launchd`` subcommands of the interval scheduler
(:mod:`istari.radagast.scheduler`) are dispatched here. The one-pass
watch is unaffected by the scheduler.
"""

import sys

from istari.radagast import scheduler
from istari.radagast.watch import main as watch_main

SCHEDULER_COMMANDS = ("run-scheduled", "emit-launchd")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in SCHEDULER_COMMANDS:
        return scheduler.main(args)
    return watch_main(args)


if __name__ == "__main__":
    sys.exit(main())