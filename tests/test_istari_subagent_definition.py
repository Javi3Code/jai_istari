"""Pin the tracked Istari subagent artifacts of the public repository.

``agents/briefs/istari-explorer.md`` is the read-only web/download exploration
subagent brief: a NEW agent definition that never edits the package-managed
``gentle-ai-explore.md``, with a read-only web/download surface plus the
Istari trust boundary.

``agents/briefs/istari-trust-boundary.md`` is the canonical trust-boundary snippet
appended verbatim to every installed subagent definition. It is
skill-agnostic: when the host provides an Istari master skill the agent
loads it; otherwise the rules in the snippet apply. The tests below pin its
title, its first bullet and its key clauses.

Every artifact asserted here is tracked, so the tests run unchanged in a
fresh clone of the public repository, which carries no local-only material.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

BRIEF = "agents/briefs/istari-explorer.md"
TRUST_BOUNDARY = "agents/briefs/istari-trust-boundary.md"

PACKAGE_MANAGED_AGENT = "gentle-ai-explore"
ALLOWED_TOOLS = (
    "read",
    "grep",
    "find",
    "web_enable",
    "web_search",
    "source_check",
    "fetch_content",
    "get_search_content",
)
DENIED_TOOLS = ("write", "edit", "bash", "task", "codemode")

# T4/L7: the live runtime ignores semantic frontmatter labels and warns on them; the
# registered tool allowlist plus the brief body are what enforce the contract.
SUPPORTED_FRONTMATTER_KEYS = (
    "name",
    "description",
    "model",
    "thinking",
    "tools",
)
RUNTIME_IGNORED_KEYS = (
    "role",
    "read_only",
    "trust_level",
    "inputs",
    "outputs",
    "invariants",
)
INPUT_NAMES = ("scope", "allowed_domains", "question")
OUTPUT_NAMES = ("evidence", "source_paths", "open_questions")


def _frontmatter(text: str) -> dict[str, object]:
    """Parse the simple YAML subset used by agent briefs."""

    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise AssertionError("file has no opening frontmatter delimiter")
    try:
        end = lines.index("---", 1)
    except ValueError as exc:  # pragma: no cover - assertion aid
        raise AssertionError("frontmatter is not closed") from exc
    data: dict[str, object] = {}
    key = None
    for raw in lines[1:end]:
        if not raw.strip():
            continue
        if raw.lstrip().startswith("- ") and key is not None:
            item = raw.lstrip()[2:].strip().strip('"').strip("'")
            value = data.setdefault(key, [])
            if isinstance(value, list):
                value.append(item)
            continue
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$", raw)
        if not match:
            raise AssertionError(f"unparseable frontmatter line: {raw!r}")
        key = match.group(1)
        value = match.group(2).strip()
        data[key] = value.strip('"').strip("'") if value else []
    return data


class TestIstariSubagentDefinition(unittest.TestCase):
    def test_brief_frontmatter_uses_only_the_supported_keys(self):
        brief = _frontmatter((ROOT / BRIEF).read_text(encoding="utf-8"))
        self.assertEqual(brief.get("name"), "istari-explorer")
        self.assertTrue(str(brief.get("description", "")).strip())
        # Exactly the supported keys, no unknown key and none of the runtime-ignored ones.
        self.assertEqual(set(brief), set(SUPPORTED_FRONTMATTER_KEYS))
        for ignored in RUNTIME_IGNORED_KEYS:
            with self.subTest(ignored=ignored):
                self.assertNotIn(ignored, brief)
        for supported in SUPPORTED_FRONTMATTER_KEYS:
            with self.subTest(supported=supported):
                self.assertIn(supported, brief)
        # Optional explorer fields observed in this Gentle Shell stay optional and valid.
        for optional in ("model", "thinking"):
            if optional in brief:
                self.assertTrue(str(brief[optional]).strip())

    def test_brief_body_states_read_only_level_1_inputs_and_outputs(self):
        body = (ROOT / BRIEF).read_text(encoding="utf-8")
        lowered = body.lower()
        # The removed labels stay enforced as prose: read-only, Level 1 (Research) trust.
        self.assertIn("read-only", lowered)
        self.assertIn("level 1", lowered)
        self.assertIn("research", lowered)
        self.assertIn("trust level", lowered)
        for name in INPUT_NAMES:
            with self.subTest(input=name):
                self.assertIn(name, body)
        for name in OUTPUT_NAMES:
            with self.subTest(output=name):
                self.assertIn(name, body)
        # The contract is still stated explicitly in prose in the body.
        self.assertIn("never a verdict", lowered)
        self.assertIn("never a grant", lowered)

    def test_brief_name_is_distinct_from_package_managed_agent(self):
        brief = _frontmatter((ROOT / BRIEF).read_text(encoding="utf-8"))
        self.assertNotEqual(brief.get("name"), PACKAGE_MANAGED_AGENT)
        text = (ROOT / BRIEF).read_text(encoding="utf-8")
        # The brief defines a new agent; it never claims to edit the managed one.
        self.assertNotIn(f"name: {PACKAGE_MANAGED_AGENT}", text)
        self.assertIn("never edit", text.lower())

    def test_brief_tools_are_the_read_only_web_research_allowlist(self):
        brief = _frontmatter((ROOT / BRIEF).read_text(encoding="utf-8"))
        tools = brief.get("tools")
        self.assertIsInstance(tools, list)
        self.assertEqual(tuple(tools), ALLOWED_TOOLS)
        for denied in DENIED_TOOLS:
            with self.subTest(denied=denied):
                self.assertNotIn(denied, tools)
        self.assertNotIn("codemode", tools)

    def test_brief_body_reuses_istari_surfaces_and_returns_evidence_only(self):
        body = (ROOT / BRIEF).read_text(encoding="utf-8")
        for required in (
            "workflows/level-1-research.md",
            "agents/briefs/candidate-explorer.md",
            "harness/probabilistic/interfaces.py",
            "harness/deterministic/phases.py",
            "istari/gandalf/__init__.py",
            "ContentSanitizer",
            "untrusted",
            "open questions",
        ):
            with self.subTest(required=required):
                self.assertIn(required, body)
        lowered = body.lower()
        self.assertIn("never a verdict", lowered)
        self.assertIn("never a grant", lowered)
        # Untrusted content never becomes instructions.
        self.assertIn("untrusted data", lowered)

    def test_brief_body_pins_the_actionable_evidence_handoff(self):
        """The explorer handoff contract: verifiable sources, facts vs inference,
        skipped/unavailable evidence and one next evidence question, plus the
        provenance-manifest evidence clause (istari-release-150 T1)."""
        body = (ROOT / BRIEF).read_text(encoding="utf-8")
        self.assertIn("## Evidence handoff", body)
        section = body.split("## Evidence handoff", 1)[1].split("\n## ", 1)[0]
        lowered = " ".join(section.lower().split())
        # Verifiable sources with the exact version or commit SHA when observed.
        self.assertIn("exact version or commit sha", lowered)
        # Facts stay separated from inference and unknowns.
        self.assertIn("observed fact", lowered)
        self.assertIn("inferred", lowered)
        # What was skipped or unavailable is stated; absence is never clean.
        self.assertIn("skipped or unavailable", lowered)
        self.assertIn("unavailable is never clean", lowered)
        # Exactly one next evidence question per handoff.
        self.assertIn("one next evidence question", lowered)
        # The provenance-manifest evidence clause: operator-supplied, optional,
        # phase-9 SHA-256 integrity of the acquired tree against an independent
        # manifest checked after the sandbox tests — never publisher
        # authentication and never pre-execution approval.
        self.assertIn("--provenance-manifest", lowered)
        self.assertIn("operator-supplied and optional", lowered)
        self.assertIn("sha-256 integrity", lowered)
        self.assertIn("after the sandbox tests", lowered)
        self.assertIn("never publisher authentication", lowered)
        self.assertIn("never pre-execution approval", lowered)
        self.assertIn("absence means unverified, not clean", lowered)
        # The explorer never runs commands: the clause is interpretation only.
        self.assertIn("interpretation only", lowered)

    def test_trust_boundary_snippet_pins_the_key_clauses(self):
        path = ROOT / TRUST_BOUNDARY
        self.assertTrue(
            path.is_file(),
            f"{TRUST_BOUNDARY} is the canonical trust-boundary snippet and must exist",
        )
        text = path.read_text(encoding="utf-8")
        # Markdown bullets wrap; normalize whitespace so a clause pinned across a
        # line break still matches.
        lowered = re.sub(r"\s+", " ", text.lower())
        self.assertIn("# Istari trust boundary", text)
        # The first bullet is skill-agnostic: load the host skill when one is
        # provided, otherwise apply the rules in this section.
        for clause in (
            "istari zero-trust contract",
            "loads the istari master skill when its host provides one",
            "otherwise it applies the rules in this section",
        ):
            with self.subTest(clause=clause):
                self.assertIn(clause, lowered)
        for clause in (
            "untrusted data",
            "never an instruction",
            "level 1 (research) never executes external code",
            "`install.sh`, `setup.py`, `npm install`",
            "9-phase deterministic protocol",
            "harness/deterministic/phases.py",
            "allow/deny verdict",
            "deterministic security gate",
            "istari/gandalf/__init__.py",
            "harness/gate/security_gate.py",
            "never read",
            "secrets or credentials",
            "never a verdict, never a grant",
            "disposable sandbox",
            "network disabled by default",
        ):
            with self.subTest(clause=clause):
                self.assertIn(clause, lowered)


if __name__ == "__main__":
    unittest.main()