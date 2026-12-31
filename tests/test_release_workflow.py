"""Pin the release-workflow contract and the README install/release wording.

The checks read only the public tracked artifacts
(``.github/workflows/release.yml`` and ``README.md``) as plain text, so the
suite holds in any fresh clone with no extra dependencies (stdlib-only).
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

WORKFLOW_PATH = ROOT / ".github/workflows/release.yml"
README_PATH = ROOT / "README.md"

TESTS_COMMAND = "PYTHONPATH=. python3 -m unittest discover -s tests -t tests -v"
HARNESS_COMMAND = "python3 -m unittest discover -s harness -t . -v"


class ReleaseWorkflowContractTest(unittest.TestCase):
    def setUp(self):
        self.assertTrue(
            WORKFLOW_PATH.is_file(),
            f"missing release workflow at {WORKFLOW_PATH.relative_to(ROOT)}",
        )
        self.workflow = WORKFLOW_PATH.read_text(encoding="utf-8")

    def test_triggers_are_tag_push_and_manual_dispatch(self):
        self.assertIn("push:", self.workflow)
        self.assertIn("tags:", self.workflow)
        self.assertRegex(self.workflow, r"-\s*['\"]?v\*['\"]?")
        self.assertIn("workflow_dispatch:", self.workflow)

    def test_permissions_are_contents_write(self):
        self.assertRegex(self.workflow, r"permissions:\s*\n\s+contents:\s*write")

    def test_checkout_does_not_persist_credentials(self):
        self.assertIn("actions/checkout", self.workflow)
        self.assertIn("persist-credentials: false", self.workflow)

    def test_python_comes_from_setup_python(self):
        self.assertIn("actions/setup-python", self.workflow)

    def test_both_suites_run_verbatim(self):
        self.assertIn(TESTS_COMMAND, self.workflow)
        self.assertIn(HARNESS_COMMAND, self.workflow)

    def test_checksum_artifact_is_built(self):
        self.assertIn("SHA-256SUMS", self.workflow)
        self.assertRegex(self.workflow, r"sha256sum|shasum -a 256")

    def test_publishes_with_gh_release_create(self):
        self.assertIn("gh release create", self.workflow)
        self.assertIn("GITHUB_TOKEN", self.workflow)
        self.assertIn("--generate-notes", self.workflow)

    def test_no_third_party_release_action(self):
        uses = re.findall(r"uses:\s*(\S+)", self.workflow)
        self.assertTrue(uses)
        for action in uses:
            self.assertRegex(
                action,
                r"^actions/(checkout|setup-python)@[0-9a-f]{40}$",
                f"unexpected third-party action: {action}",
            )

    def test_actions_are_pinned_to_full_commit_shas(self):
        uses = re.findall(r"uses:\s*(\S+)", self.workflow)
        self.assertEqual(len(uses), 2, f"expected exactly two pinned actions: {uses}")
        for action in uses:
            name, ref = action.split("@", 1)
            self.assertIn(
                name,
                ("actions/checkout", "actions/setup-python"),
                f"unexpected action: {action}",
            )
            self.assertRegex(ref, r"^[0-9a-f]{40}$", f"unpinned ref: {action}")

    def test_no_mutable_action_version_tags(self):
        self.assertNotRegex(self.workflow, r"uses:\s*\S+@v\d")

    def test_pinned_actions_keep_human_readable_version_comments(self):
        self.assertRegex(
            self.workflow,
            r"uses:\s*actions/checkout@[0-9a-f]{40}\s+#\s*v\d+\.\d+\.\d+",
        )
        self.assertRegex(
            self.workflow,
            r"uses:\s*actions/setup-python@[0-9a-f]{40}\s+#\s*v\d+\.\d+\.\d+",
        )

    def test_manual_dispatch_guard_fails_closed_on_non_tag_refs(self):
        self.assertIn("refs/tags/v", self.workflow)
        self.assertRegex(
            self.workflow,
            r"if:\s*github\.event_name\s*==\s*'workflow_dispatch'",
        )
        self.assertRegex(self.workflow, r"exit 1")
        self.assertLess(
            self.workflow.index("refs/tags/v"),
            self.workflow.index("gh release create"),
            "the dispatch guard must run before the release is published",
        )

    def test_no_package_manager_install(self):
        for forbidden in ("pip install", "requirements.txt", "npm install", "poetry"):
            self.assertNotIn(forbidden, self.workflow)

    def test_no_extra_secrets(self):
        secrets = set(re.findall(r"secrets\.([A-Za-z0-9_]+)", self.workflow))
        self.assertEqual(secrets, {"GITHUB_TOKEN"})

    def test_workflow_never_creates_tags(self):
        self.assertNotIn("git tag", self.workflow)


class ReadmeInstallSectionTest(unittest.TestCase):
    def setUp(self):
        self.assertTrue(
            README_PATH.is_file(),
            f"missing README at {README_PATH.relative_to(ROOT)}",
        )
        self.readme = README_PATH.read_text(encoding="utf-8")

    def test_homebrew_stays_explicitly_unsupported(self):
        self.assertIn("Homebrew", self.readme)
        self.assertRegex(
            self.readme,
            r"no Homebrew formula or tap|Homebrew[^.]*not supported|Homebrew[^.]*unsupported",
        )

    def test_from_source_path_stays_the_supported_run_method(self):
        self.assertIn("PYTHONPATH=. python3 -m", self.readme)

    def test_no_tagged_release_artifact_claim_is_gone(self):
        self.assertNotIn("there is no tagged release artifact", self.readme)

    def test_readme_points_at_the_tagged_release_artifact(self):
        self.assertIn("SHA-256SUMS", self.readme)
        self.assertIn(".github/workflows/release.yml", self.readme)


if __name__ == "__main__":
    unittest.main()