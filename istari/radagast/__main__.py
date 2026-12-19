"""Operator CLI entry point: ``python3 -m istari.radagast``.

Currently exposes the ``watch`` subcommand (one-pass local watch). New
subcommands register on the same parser in :mod:`istari.radagast.watch`.
"""

import sys

from istari.radagast.watch import main

if __name__ == "__main__":
    sys.exit(main())