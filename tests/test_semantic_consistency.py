"""Pin the wizard status vocabulary of the public repository.

Every check reads only tracked artifacts (``agents/``, ``workflows/``,
``harness/``) of the self-contained public repository, so the suite holds in
any fresh clone that carries no local-only material.
"""

from __future__ import annotations

import ast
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
        """The manifest's documented test-method count matches the real count.

        The documented number is parsed from the manifest (not hardcoded) and
        compared with the AST-measured count of test methods in
        ``tests/test_istari_capabilities.py``, so the claim cannot drift.
        """
        manifest = (ROOT / "agents/wizard-capabilities.md").read_text(encoding="utf-8")
        documented = re.search(r"(\d+) test methods", manifest)
        self.assertIsNotNone(
            documented,
            "manifest lacks a '<N> test methods' claim for "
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
            f"manifest documents {documented_count} test methods but "
            f"tests/test_istari_capabilities.py defines {count}",
        )


if __name__ == "__main__":
    unittest.main()