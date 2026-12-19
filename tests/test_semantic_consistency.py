"""Pin the wizard status vocabulary so the drift recorded in
odd/tasks/istari-ontology-status-truth.md cannot recur."""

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
)
DOCS = (
    "AGENTS.md",
    "agents/wizard-capabilities.md",
    "docs/istari-capacidades.md",
    "docs/istari-herramientas.md",
    "docs/gandalf-funcionalidad.md",
    "docs/gandalf-roadmap-seguridad.md",
    ".agents/skills/istari/SKILL.md",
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
            "common",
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
        for rel in DOCS:
            text = (ROOT / rel).read_text(encoding="utf-8")
            for stale in STALE:
                self.assertNotIn(stale, text, f"{rel} contains stale string {stale!r}")

    def test_skill_reference_anchors_resolve(self):
        skill = (ROOT / ".agents/skills/istari/SKILL.md").read_text(encoding="utf-8")
        section = skill.split("## 8. Wizard reference map", 1)[1].split(
            "## 9. Iteration path", 1
        )[0]
        checked = 0
        for span in re.findall(r"`([^`]+)`", section):
            match = re.match(r"^([^\s`]+\.md)(?:\s*§\s*(.+))?$", span)
            if not match:
                continue
            rel, anchor = match.group(1), match.group(2)
            path = ROOT / rel
            self.assertTrue(path.is_file(), f"missing reference file {rel}")
            if anchor is not None:
                checked += 1
                self.assertIn(
                    anchor.lower(),
                    path.read_text(encoding="utf-8").lower(),
                    f"{rel} lacks anchor {anchor!r}",
                )
        self.assertGreaterEqual(checked, 10, f"only {checked} anchors checked")

    def test_saruman_role_name_is_canonical(self):
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("acquisition and supply chain", agents)
        gandalf = (ROOT / "docs/gandalf-funcionalidad.md").read_text(encoding="utf-8")
        self.assertIn("adquisición y cadena de suministro", gandalf)

    def test_capabilities_test_count_is_truthful(self):
        doc = (ROOT / "docs/istari-capacidades.md").read_text(encoding="utf-8")
        self.assertIn("39 pruebas", doc)
        source = (ROOT / "tests/test_istari_capabilities.py").read_text(encoding="utf-8")
        count = len(re.findall(r"^\s*def test_", source, re.MULTILINE))
        self.assertEqual(count, 39)


if __name__ == "__main__":
    unittest.main()
