"""README quick-start pins (T1, S1/S3).

The public README is an operator contract. These structural checks pin the
corrected quick-start against the real parsers and the real files — no
daemon is started, no acquisition command is executed, no network:

- the Radagast daemon example carries every required argument and parses
  against the real daemon parser;
- the acquisition example parses against the real CLI parser and keeps the
  documented default gate profile;
- the exit-code guidance states the documented Saruman codes (2 and 5).
"""

import shlex
import unittest
from pathlib import Path

from harness.deterministic.__main__ import build_parser as build_deterministic_parser
from istari.radagast.daemon import build_parser as build_daemon_parser

README = Path(__file__).resolve().parents[1] / "README.md"


def command_lines(prefix):
    """README code lines whose first token sequence starts with ``prefix``."""
    text = README.read_text(encoding="utf-8")
    return [
        line
        for line in text.splitlines()
        if line.startswith(prefix)
    ]


class TestReadmeDaemonExample(unittest.TestCase):
    REQUIRED_FLAGS = ("--plan", "--evidence", "--lock", "--kill-switch", "--interval")

    def _daemon_line(self):
        lines = command_lines("python3 -m istari.radagast daemon")
        self.assertEqual(
            len(lines), 1, "README must carry exactly one daemon example"
        )
        return lines[0]

    def test_daemon_example_carries_every_required_argument(self):
        # The corrected daemon example names all five required flags; the
        # bare `daemon` invocation exited 2 with five missing flags.
        line = self._daemon_line()
        for flag in self.REQUIRED_FLAGS:
            self.assertIn(flag, line)

    def test_daemon_example_parses_against_the_real_parser(self):
        # Pinned against the real parser WITHOUT starting the daemon:
        # parse_args only. The <seconds> placeholder is normalized to an
        # integer because --interval is type=int.
        line = self._daemon_line()
        tokens = shlex.split(line)[3:]  # drop python3 -m istari.radagast
        # "daemon" is the required subcommand and stays in the tokens.
        tokens = ["300" if token == "<seconds>" else token for token in tokens]
        args = build_daemon_parser().parse_args(tokens)
        self.assertEqual(args.command, "daemon")
        self.assertEqual(args.interval, 300)
        for flag in self.REQUIRED_FLAGS:
            attribute = flag.lstrip("-").replace("-", "_")
            self.assertIsNotNone(getattr(args, attribute))


class TestReadmeAcquisitionExample(unittest.TestCase):
    def test_deterministic_example_parses_against_the_real_parser(self):
        # The quick-start acquisition example parses against the real CLI
        # parser (parse only; nothing runs) and the gate profile default
        # stays `strict` when the optional flag is omitted.
        lines = command_lines("python3 -m harness.deterministic --owner")
        self.assertEqual(
            len(lines), 1, "README must carry exactly one quick-start example"
        )
        tokens = shlex.split(lines[0])[3:]  # drop python3 -m harness.deterministic
        args = build_deterministic_parser().parse_args(tokens)
        self.assertEqual(args.owner, "OWNER")
        self.assertEqual(args.repo, "REPO")
        self.assertEqual(args.commit, "SHA")
        self.assertEqual(args.gate_profile, "strict")


class TestReadmeExitCodeGuidance(unittest.TestCase):
    def test_exit_code_section_documents_saruman_codes(self):
        text = README.read_text(encoding="utf-8")
        self.assertIn("### Exit codes", text)
        section = text.split("### Exit codes", 1)[1].split("\n## ", 1)[0]
        self.assertIn("istari.saruman", section)
        self.assertIn("`2`", section)
        self.assertIn("`5`", section)


if __name__ == "__main__":
    unittest.main()
