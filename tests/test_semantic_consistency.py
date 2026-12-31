"""Pin the wizard status vocabulary of the public repository.

Every check reads only tracked artifacts (``istari/``, ``agents/briefs/``,
``workflows/``, ``harness/``) of the self-contained public repository, so the
suite holds in any fresh clone that carries no local-only material.

The canonical capability manifest is the thin canon ``istari/CAPABILITIES.md``;
the per-wizard capability section bodies live next to their code at
``istari/<wizard>/capabilities.md``.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CANON = "istari/CAPABILITIES.md"

# The canon sections live next to the code, one capability doc per wizard, in
# canon order. The designed connector is a Gandalf component, not a role: its
# section body lives inside istari/gandalf/capabilities.md.
WIZARD_DOCS = {
    "bombadil": "istari/bombadil/capabilities.md",
    "gandalf": "istari/gandalf/capabilities.md",
    "radagast": "istari/radagast/capabilities.md",
    "saruman": "istari/saruman/capabilities.md",
    "blue": "istari/blue/capabilities.md",
    "palantir": "istari/palantir/capabilities.md",
}

CANON_ORDER = (
    "bombadil",
    "gandalf",
    "radagast",
    "saruman",
    "blue",
    "palantir",
    "designed connector",
)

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
    "istari/CAPABILITIES.md",
    "agents/briefs/istari-trust-boundary.md",
    "agents/briefs/istari-explorer.md",
    "workflows/ai-agent-audit.md",
    "workflows/level-1-research.md",
    "workflows/level-2-execution.md",
    "harness/README.md",
)


class SemanticConsistencyTest(unittest.TestCase):
    def test_manifest_invariant_present(self):
        text = (ROOT / CANON).read_text(encoding="utf-8")
        self.assertIn(
            "A module exported and tested with no runtime consumer is designed, never implemented.",
            text,
        )

    def test_manifest_canon_order(self):
        text = (ROOT / CANON).read_text(encoding="utf-8")
        positions = []
        for index, name in enumerate(CANON_ORDER, start=1):
            marker = f"| {index} | {name} |"
            idx = text.find(marker)
            self.assertGreaterEqual(idx, 0, f"missing canon table row {marker!r}")
            positions.append(idx)
        self.assertEqual(
            positions,
            sorted(positions),
            f"canon order broken: {dict(zip(CANON_ORDER, positions))}",
        )
        # The canon sections live next to the code: one capability doc per
        # wizard, each keeping its canon section heading.
        for name, rel in WIZARD_DOCS.items():
            path = ROOT / rel
            self.assertTrue(path.is_file(), f"missing capability doc {rel}")
            self.assertIn(
                f"## {name} —",
                path.read_text(encoding="utf-8"),
                f"{rel} lacks its canon section heading '## {name} —'",
            )

    def test_no_stale_status_or_role_strings(self):
        for rel in TRACKED:
            text = (ROOT / rel).read_text(encoding="utf-8")
            for stale in STALE:
                self.assertNotIn(stale, text, f"{rel} contains stale string {stale!r}")

    def test_saruman_role_name_is_canonical(self):
        doc = (ROOT / "istari/saruman/capabilities.md").read_text(encoding="utf-8")
        self.assertIn("## saruman — acquisition and supply chain", doc)

    def test_manifest_status_truth_after_wizard_units(self):
        anchors = {
            "istari/radagast/capabilities.md": (
                "istari/radagast/watch.py",
                "python3 -m istari.radagast watch",
            ),
            "istari/saruman/capabilities.md": (
                "istari/saruman/sbom.py",
                "python3 -m istari.saruman",
            ),
            "istari/blue/capabilities.md": (
                "istari/blue/runner.py",
                "istari/blue/fetcher.py",
                "python3 -m istari.blue plan",
            ),
        }
        for rel, wanted in anchors.items():
            text = (ROOT / rel).read_text(encoding="utf-8")
            for anchor in wanted:
                self.assertIn(anchor, text, f"{rel} lacks {anchor!r}")

    def test_capabilities_test_count_is_truthful(self):
        """The palantir doc's documented test-method count matches the real count.

        The documented number is parsed from the doc (not hardcoded) and
        compared with the AST-measured count of test methods in
        ``tests/test_istari_capabilities.py``, so the claim cannot drift.
        """
        doc = (ROOT / "istari/palantir/capabilities.md").read_text(encoding="utf-8")
        documented = re.search(r"(\d+) test methods", doc)
        self.assertIsNotNone(
            documented,
            "istari/palantir/capabilities.md lacks a '<N> test methods' claim for "
            "tests/test_istari_capabilities.py",
        )
        documented_count = int(documented.group(1))

        source = (ROOT / "tests/test_istari_capabilities.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        count = sum(
            1
            for node in ast.walk(tree)
            if isinstance(node, ast.ClassDef)
            for item in node.body
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            and item.name.startswith("test_")
        )
        self.assertEqual(
            count,
            documented_count,
            f"doc documents {documented_count} test methods but "
            f"tests/test_istari_capabilities.py defines {count}",
        )


if __name__ == "__main__":
    unittest.main()