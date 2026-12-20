"""Pin the wizard status vocabulary of the public repository.

Every check reads only tracked artifacts (``agents/``, ``workflows/``,
``harness/``) of the self-contained public repository, so the suite holds in
any fresh clone that carries no local-only material.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

STALE = (
    "planned, not built",
    "module implemented, no wired consumer",
    "módulo implementado sin consumidor",
    "25 pruebas",
    "Saruman (build",
    "Saruman (procedencia",
    "rol exploratorio",
    # Retired once the wizard units landed (istari-pantheon T6): the one-pass
    # watch, the local offline SBOM and the evidence-only expedition runner
    # are implemented; only the claims that these do not exist are stale.
    "no scheduler, daemon or watcher exists",
    "daemon or watcher exists",
    "No existe scheduler, daemon ni watcher",
    "No existe punto de entrada Python",
    "PYTHON_ENTRY_POINT = None",
    "sin expediciones implementadas",
    "expediciones en vivo están planificados",
    "SBOM/provenance",
)

# Tracked surfaces scanned for stale status/role strings. Only public-repo
# files appear here; local-only material is never part of the tracked tree.
TRACKED = (
    "agents/wizard-capabilities.md",
    "agents/istari-trust-boundary.md",
    "agents/istari-explorer.md",
    "workflows/level-1-research.md",
    "workflows/level-2-execution.md",
    "harness/README.md",
)


class SemanticConsistencyTest(unittest.TestCase):
    def test_manifest_invariant_present(self):
        text = (ROOT / "agents/wizard-capabilities.md").read_text(encoding="utf-8")
        self.assertIn(
            "A module exported and tested with no runtime consumer is designed, never implemented.",
            text,
        )

    def test_manifest_canon_order(self):
        text = (ROOT / "agents/wizard-capabilities.md").read_text(encoding="utf-8")
        canon = (
            "bombadil",
            "gandalf",
            "radagast",
            "saruman",
            "blue",
            "palantir",
            "designed connector",
        )
        positions = []
        for name in canon:
            marker = f"## {name} —"
            idx = text.find(marker)
            self.assertGreaterEqual(idx, 0, f"missing canon section {marker!r}")
            positions.append(idx)
        self.assertEqual(
            positions,
            sorted(positions),
            f"canon order broken: {dict(zip(canon, positions))}",
        )

    def test_no_stale_status_or_role_strings(self):
        for rel in TRACKED:
            text = (ROOT / rel).read_text(encoding="utf-8")
            for stale in STALE:
                self.assertNotIn(stale, text, f"{rel} contains stale string {stale!r}")

    def test_saruman_role_name_is_canonical(self):
        manifest = (ROOT / "agents/wizard-capabilities.md").read_text(encoding="utf-8")
        self.assertIn("## saruman — acquisition and supply chain", manifest)

    def test_manifest_status_truth_after_wizard_units(self):
        manifest = (ROOT / "agents/wizard-capabilities.md").read_text(
            encoding="utf-8"
        )
        for anchor in (
            "istari/radagast/watch.py",
            "python3 -m istari.radagast watch",
            "istari/saruman/sbom.py",
            "python3 -m istari.saruman",
            "istari/blue/runner.py",
            "istari/blue/fetcher.py",
            "python3 -m istari.blue plan",
        ):
            self.assertIn(anchor, manifest, f"manifest lacks {anchor!r}")

    def test_capabilities_test_count_is_truthful(self):
        manifest = (ROOT / "agents/wizard-capabilities.md").read_text(encoding="utf-8")
        self.assertIn("39 test methods", manifest)
        source = (ROOT / "tests/test_istari_capabilities.py").read_text(encoding="utf-8")
        count = len(re.findall(r"^\s*def test_", source, re.MULTILINE))
        self.assertEqual(count, 39)


if __name__ == "__main__":
    unittest.main()