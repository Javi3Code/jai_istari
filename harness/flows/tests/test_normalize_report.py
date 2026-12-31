"""Behavior tests for the standalone normalize_report flow.

No network, no fetching, no installs: the flow only consumes already-produced
scanner JSON files given as paths, and only ever runs the installed ``jq`` and
``yq`` binaries through an injectable runner with ``shell=False``, a strict
argv allowlist and a scrubbed environment. Synthetic fixtures live only in
system temp directories, removed in teardown.
"""

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from harness.flows import normalize_report

GENERATED_AT = "2026-01-01T00:00:00Z"
FAKE_SECRET = "ghp_FAKE1234567890abcdef"

SEMGREP_FIXTURE = {
    "results": [
        {
            "check_id": "python.lang.security.audit.eval",
            "path": "app.py",
            "start": {"line": 12},
            "extra": {"severity": "ERROR", "message": "Possible eval"},
        }
    ]
}
GITLEAKS_FIXTURE = [
    {
        "RuleID": "github-pat",
        "Description": f"github-pat token {FAKE_SECRET} found in config",
        "File": "config.yml",
        "StartLine": 3,
        "Secret": FAKE_SECRET,
    }
]
TRIVY_FIXTURE = {
    "Results": [
        {
            "Target": "go.mod",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-0001",
                    "PkgName": "example.com/pkg",
                    "Severity": "HIGH",
                    "Title": "bad",
                }
            ],
            "Secrets": [
                {"RuleID": "generic-api-key", "Severity": "CRITICAL", "Title": "api key"}
            ],
            "Misconfigurations": [
                {"ID": "AVD-AWS-0001", "Severity": "MEDIUM", "Title": "open s3"}
            ],
        }
    ]
}


def write_fixture(directory: Path, name: str, payload) -> str:
    path = directory / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


class FakeRunner:
    """Injectable runner: records every call and answers from canned results.

    ``responses`` maps a jq filter constant to either a ``RunnerResult`` or a
    ``(returncode, stdout)`` tuple. ``merge_handler`` optionally answers the
    merge-filter call. Anything unlisted fails loudly so a test never passes
    by accident.
    """

    def __init__(self, responses, merge_handler=None):
        self.responses = responses
        self.merge_handler = merge_handler
        self.calls = []

    def __call__(self, argv, *, env, input_text, timeout):
        self.calls.append(
            {
                "argv": list(argv),
                "env": dict(env),
                "input_text": input_text,
                "timeout": timeout,
            }
        )
        if (
            len(argv) > 2
            and argv[2] == normalize_report.build_merge_filter()
            and self.merge_handler is not None
        ):
            return self.merge_handler(argv, env=env, input_text=input_text, timeout=timeout)
        if argv[1:2] == ["-o=json"]:
            # yq normalization echoes its input (already valid JSON).
            return normalize_report.RunnerResult(0, input_text, "")
        key = argv[2] if len(argv) > 2 and argv[0].endswith("jq") else "yq"
        if key not in self.responses:
            raise AssertionError(f"unexpected argv: {argv!r}")
        response = self.responses[key]
        if isinstance(response, normalize_report.RunnerResult):
            return response
        returncode, stdout = response
        return normalize_report.RunnerResult(returncode, stdout, "")


def extraction_responses():
    """Canned successful jq extraction outputs for all three scanners."""
    return {
        normalize_report.SEMGREP_FILTER: (
            0,
            json.dumps([{"severity": "error", "rule": "r", "path": "a.py",
                         "line": 1, "message": "m"}]),
        ),
        normalize_report.GITLEAKS_FILTER: (
            0,
            json.dumps({"findings": [{"rule": "github-pat", "file": "c.yml",
                                      "line": 2, "description": "d"}],
                        "secrets": []}),
        ),
        normalize_report.TRIVY_FILTER: (
            0,
            json.dumps([{"severity": "high", "category": "vuln", "target": "go.mod",
                         "id": "CVE-1", "title": "pkg", "detail": "t"}]),
        ),
    }


def merge_response(argv, *, env, input_text, timeout):
    payload = json.loads(input_text)
    merged = normalize_report.assemble_document(
        generated_at=payload["generated_at"],
        title=payload["title"],
        tooling=payload["tooling"],
        inputs=payload["inputs"],
        findings=payload["findings"],
        notes=payload["notes"],
    )
    return normalize_report.RunnerResult(0, json.dumps(merged), "")


class RealToolNormalizationTests(unittest.TestCase):
    """End-to-end behavior with the real installed jq and yq binaries."""

    def setUp(self):
        self.scratch = Path(tempfile.mkdtemp(prefix="gandalf-normalize-test-"))
        self.addCleanup(shutil.rmtree, self.scratch, True)
        self.semgrep_path = write_fixture(self.scratch, "semgrep.json", SEMGREP_FIXTURE)
        self.gitleaks_path = write_fixture(self.scratch, "gitleaks.json", GITLEAKS_FIXTURE)
        self.trivy_path = write_fixture(self.scratch, "trivy.json", TRIVY_FIXTURE)

    def run_main(self, *extra):
        argv = [
            "--semgrep", self.semgrep_path,
            "--gitleaks", self.gitleaks_path,
            "--trivy", self.trivy_path,
            "--generated-at", GENERATED_AT,
            *extra,
        ]
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = normalize_report.main(argv)
        return exit_code, buffer.getvalue()

    def test_merges_all_three_scanners_into_stable_normalized_document(self):
        exit_code, text = self.run_main()
        self.assertEqual(exit_code, 0)
        document = json.loads(text)
        self.assertEqual(document["schema"], normalize_report.SCHEMA)
        self.assertEqual(document["generated_at"], GENERATED_AT)
        self.assertTrue(document["coverage_complete"])
        self.assertEqual(document["counts"], {
            "semgrep": 1, "gitleaks": 1, "trivy": 3, "total": 5,
        })
        self.assertEqual(document["skips"], [])
        for name in normalize_report.SCANNER_NAMES:
            self.assertEqual(document["inputs"][name]["status"], "ok")
        semgrep = document["findings"]["semgrep"][0]
        self.assertEqual(
            semgrep,
            {"severity": "error", "rule": "python.lang.security.audit.eval",
             "path": "app.py", "line": 12, "message": "Possible eval"},
        )
        gitleaks = document["findings"]["gitleaks"][0]
        self.assertEqual(gitleaks["rule"], "github-pat")
        self.assertEqual(gitleaks["file"], "config.yml")
        self.assertEqual(gitleaks["line"], 3)
        # The raw secret value is redacted from the description and never
        # carried into the document.
        self.assertNotIn(FAKE_SECRET, text)
        self.assertIn(normalize_report.REDACTED_PLACEHOLDER, gitleaks["description"])
        trivy = document["findings"]["trivy"]
        self.assertEqual(
            [item["category"] for item in trivy], ["vuln", "secret", "misconfig"]
        )
        self.assertEqual(trivy[0]["id"], "CVE-2024-0001")
        self.assertEqual(trivy[0]["severity"], "high")

    def test_output_is_byte_stable_across_runs(self):
        first_code, first = self.run_main()
        second_code, second = self.run_main()
        self.assertEqual((first_code, first), (second_code, second))

    def test_markdown_format_renders_evidence_and_redacts_secrets(self):
        exit_code, text = self.run_main("--format", "markdown")
        self.assertEqual(exit_code, 0)
        self.assertIn("# Normalized scanner evidence", text)
        self.assertIn("## Coverage and explicit skips", text)
        self.assertIn("## Findings", text)
        self.assertIn("python.lang.security.audit.eval", text)
        # Regression (R3-A): the Semgrep findings table renders the exact
        # location string "path:line" via _short.
        self.assertIn("| app.py:12 |", text)
        self.assertIn("CVE-2024-0001", text)
        self.assertIn(normalize_report.REDACTED_PLACEHOLDER, text)
        self.assertNotIn(FAKE_SECRET, text)

    def test_partial_inputs_are_explicit_not_provided_never_clean(self):
        argv = [
            "--semgrep", self.semgrep_path,
            "--generated-at", GENERATED_AT,
            "--format", "markdown",
        ]
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = normalize_report.main(argv)
        self.assertEqual(exit_code, 0)
        text = buffer.getvalue()
        self.assertIn("not-provided", text)
        self.assertIn("## Coverage and explicit skips", text)
        # A not-provided scanner is never reported as clean.
        self.assertNotIn("gitleaks | ok", text)

    def test_missing_input_file_is_explicit_skip_with_exit_zero(self):
        argv = [
            "--semgrep", str(self.scratch / "absent.json"),
            "--generated-at", GENERATED_AT,
        ]
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = normalize_report.main(argv)
        self.assertEqual(exit_code, 0)
        document = json.loads(buffer.getvalue())
        entry = document["inputs"]["semgrep"]
        self.assertEqual(entry["status"], "skipped")
        self.assertIn("not found", entry["reason"])
        self.assertFalse(document["coverage_complete"])
        self.assertEqual(document["findings"]["semgrep"], [])

    def test_empty_input_file_is_explicit_skip(self):
        empty = self.scratch / "empty.json"
        empty.write_text("", encoding="utf-8")
        argv = ["--gitleaks", str(empty), "--generated-at", GENERATED_AT]
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = normalize_report.main(argv)
        self.assertEqual(exit_code, 0)
        document = json.loads(buffer.getvalue())
        self.assertEqual(document["inputs"]["gitleaks"]["status"], "skipped")
        self.assertIn("empty", document["inputs"]["gitleaks"]["reason"])

    def test_malformed_input_is_explicit_skip_never_a_clean_claim(self):
        broken = self.scratch / "broken.json"
        broken.write_text("{not json at all", encoding="utf-8")
        argv = ["--trivy", str(broken), "--generated-at", GENERATED_AT]
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = normalize_report.main(argv)
        self.assertEqual(exit_code, 0)
        document = json.loads(buffer.getvalue())
        entry = document["inputs"]["trivy"]
        self.assertEqual(entry["status"], "skipped")
        self.assertTrue(entry["reason"])
        self.assertFalse(document["coverage_complete"])
        self.assertEqual(document["findings"]["trivy"], [])
        trivy_skip = next(
            item for item in document["skips"] if item["scanner"] == "trivy"
        )
        self.assertEqual(trivy_skip["status"], "skipped")
        self.assertTrue(trivy_skip["reason"])

    def test_wrong_shape_input_is_explicit_skip(self):
        wrong = self.scratch / "wrong.json"
        wrong.write_text("[1, 2, 3]", encoding="utf-8")
        argv = ["--semgrep", str(wrong), "--generated-at", GENERATED_AT]
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = normalize_report.main(argv)
        self.assertEqual(exit_code, 0)
        document = json.loads(buffer.getvalue())
        self.assertEqual(document["inputs"]["semgrep"]["status"], "skipped")
        self.assertFalse(document["coverage_complete"])

    def test_writes_only_the_explicit_output_path(self):
        out_dir = self.scratch / "out"
        out_dir.mkdir()
        output = out_dir / "normalized.json"
        argv = [
            "--semgrep", self.semgrep_path,
            "--gitleaks", self.gitleaks_path,
            "--trivy", self.trivy_path,
            "--generated-at", GENERATED_AT,
            "--output", str(output),
        ]
        with redirect_stdout(io.StringIO()):
            exit_code = normalize_report.main(argv)
        self.assertEqual(exit_code, 0)
        self.assertEqual(sorted(p.name for p in out_dir.iterdir()), ["normalized.json"])
        document = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(document["schema"], normalize_report.SCHEMA)

    def test_default_stdout_run_writes_nothing_next_to_inputs(self):
        before = sorted(p.name for p in self.scratch.iterdir())
        self.run_main()
        after = sorted(p.name for p in self.scratch.iterdir())
        self.assertEqual(before, after)

    def test_generated_at_defaults_to_current_utc(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            normalize_report.main(["--semgrep", self.semgrep_path])
        document = json.loads(buffer.getvalue())
        self.assertRegex(
            document["generated_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"
        )

    def test_secret_values_are_redacted_across_every_finding_field(self):
        # The same secret value appears in semgrep path/message, in the
        # gitleaks description/file and in a trivy title. Every carried
        # finding field must be redacted, not only the gitleaks description.
        semgrep = {"results": [{
            "check_id": "python.lang.security.audit.eval",
            "path": f"app_{FAKE_SECRET}.py",
            "start": {"line": 12},
            "extra": {"severity": "ERROR", "message": f"eval with {FAKE_SECRET}"},
        }]}
        gitleaks = [{
            "RuleID": "github-pat",
            "Description": f"github-pat token {FAKE_SECRET} found",
            "File": f"config_{FAKE_SECRET}.yml",
            "StartLine": 3,
            "Secret": FAKE_SECRET,
        }]
        trivy = {"Results": [{
            "Target": "go.mod",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2024-0001",
                "PkgName": "example.com/pkg",
                "Severity": "HIGH",
                "Title": f"bad {FAKE_SECRET}",
            }],
            "Secrets": [],
            "Misconfigurations": [],
        }]}
        argv = [
            "--semgrep", write_fixture(self.scratch, "s2.json", semgrep),
            "--gitleaks", write_fixture(self.scratch, "g2.json", gitleaks),
            "--trivy", write_fixture(self.scratch, "t2.json", trivy),
            "--generated-at", GENERATED_AT,
        ]
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = normalize_report.main(argv)
        self.assertEqual(exit_code, 0)
        text = buffer.getvalue()
        self.assertNotIn(FAKE_SECRET, text)
        document = json.loads(text)
        semgrep_finding = document["findings"]["semgrep"][0]
        self.assertIn(normalize_report.REDACTED_PLACEHOLDER, semgrep_finding["message"])
        self.assertIn(normalize_report.REDACTED_PLACEHOLDER, semgrep_finding["path"])
        gitleaks_finding = document["findings"]["gitleaks"][0]
        self.assertIn(normalize_report.REDACTED_PLACEHOLDER, gitleaks_finding["description"])
        self.assertIn(normalize_report.REDACTED_PLACEHOLDER, gitleaks_finding["file"])
        trivy_finding = document["findings"]["trivy"][0]
        self.assertIn(normalize_report.REDACTED_PLACEHOLDER, trivy_finding["title"])

    def test_coverage_complete_tracks_a_changed_scanner_list_with_real_jq(self):
        # The authoritative scanner list is patched to two scanners and the
        # real flow runs end to end: the jq merge filter is generated from
        # the same list the Python mirror uses, so coverage_complete is true
        # only when every scanner in the list was provided and parsed OK —
        # the two paths cannot drift.
        with mock.patch.object(
            normalize_report, "SCANNER_NAMES", ("semgrep", "gitleaks")
        ):
            argv = [
                "--semgrep", self.semgrep_path,
                "--gitleaks", self.gitleaks_path,
                "--generated-at", GENERATED_AT,
            ]
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                exit_code = normalize_report.main(argv)
            self.assertEqual(exit_code, 0)
            document = json.loads(buffer.getvalue())
            self.assertNotIn("trivy", document["inputs"])
            self.assertTrue(document["coverage_complete"])
            # One malformed input in the list breaks coverage on both paths.
            broken = self.scratch / "broken.json"
            broken.write_text("{not json", encoding="utf-8")
            argv = [
                "--semgrep", self.semgrep_path,
                "--gitleaks", str(broken),
                "--generated-at", GENERATED_AT,
            ]
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                exit_code = normalize_report.main(argv)
            self.assertEqual(exit_code, 0)
            document = json.loads(buffer.getvalue())
            self.assertFalse(document["coverage_complete"])

    def test_oversized_input_is_explicit_skip_never_a_clean_claim(self):
        huge = self.scratch / "huge.json"
        huge.write_bytes(b"[" + b"x" * normalize_report.MAX_INPUT_BYTES)
        argv = ["--semgrep", str(huge), "--generated-at", GENERATED_AT]
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = normalize_report.main(argv)
        self.assertEqual(exit_code, 0)
        document = json.loads(buffer.getvalue())
        entry = document["inputs"]["semgrep"]
        self.assertEqual(entry["status"], "skipped")
        self.assertIn("ceiling", entry["reason"])
        self.assertFalse(document["coverage_complete"])
        self.assertEqual(document["findings"]["semgrep"], [])


class FakeRunnerTests(unittest.TestCase):
    """Process-boundary behavior with an injected runner (no real binaries)."""

    def setUp(self):
        self.scratch = Path(tempfile.mkdtemp(prefix="gandalf-normalize-fake-"))
        self.addCleanup(shutil.rmtree, self.scratch, True)
        self.semgrep_path = write_fixture(self.scratch, "semgrep.json", SEMGREP_FIXTURE)
        self.gitleaks_path = write_fixture(self.scratch, "gitleaks.json", GITLEAKS_FIXTURE)
        self.trivy_path = write_fixture(self.scratch, "trivy.json", TRIVY_FIXTURE)

    def sources(self):
        return {
            "semgrep": self.semgrep_path,
            "gitleaks": self.gitleaks_path,
            "trivy": self.trivy_path,
        }

    def test_absent_jq_skips_every_scanner_explicitly(self):
        runner = FakeRunner({})
        document = normalize_report.normalize_report(
            self.sources(),
            runner=runner,
            which=lambda name, env: None,
            generated_at=GENERATED_AT,
        )
        self.assertEqual(runner.calls, [])
        self.assertFalse(document["coverage_complete"])
        for name in normalize_report.SCANNER_NAMES:
            entry = document["inputs"][name]
            self.assertEqual(entry["status"], "skipped")
            self.assertIn("jq", entry["reason"])
            self.assertEqual(document["findings"][name], [])
        self.assertEqual(document["counts"]["total"], 0)
        self.assertEqual(document["tooling"]["jq"], "unavailable")

    def test_absent_yq_falls_back_with_an_explicit_note(self):
        runner = FakeRunner(extraction_responses(), merge_handler=merge_response)
        document = normalize_report.normalize_report(
            self.sources(),
            runner=runner,
            which=lambda name, env: "/fake/bin/jq" if name == "jq" else None,
            generated_at=GENERATED_AT,
        )
        self.assertEqual(document["tooling"]["yq"], "unavailable")
        self.assertTrue(any("yq" in note for note in document["notes"]))
        self.assertTrue(any("fallback" in note for note in document["notes"]))
        # jq extraction still ran for every provided input.
        filters = [call["argv"][2] for call in runner.calls if call["argv"][0].endswith("jq")]
        self.assertIn(normalize_report.SEMGREP_FILTER, filters)
        self.assertIn(normalize_report.GITLEAKS_FILTER, filters)
        self.assertIn(normalize_report.TRIVY_FILTER, filters)
        self.assertIn(normalize_report.build_merge_filter(), filters)

    def test_jq_extraction_failure_skips_only_that_scanner(self):
        responses = extraction_responses()
        responses[normalize_report.GITLEAKS_FILTER] = (5, "")
        runner = FakeRunner(responses, merge_handler=merge_response)
        document = normalize_report.normalize_report(
            self.sources(),
            runner=runner,
            which=lambda name, env: f"/fake/bin/{name}",
            generated_at=GENERATED_AT,
        )
        self.assertEqual(document["inputs"]["gitleaks"]["status"], "skipped")
        self.assertEqual(document["inputs"]["semgrep"]["status"], "ok")
        self.assertEqual(document["inputs"]["trivy"]["status"], "ok")
        self.assertFalse(document["coverage_complete"])
        # The merge input carries the explicit skip, never a clean claim.
        merge_calls = [
            c for c in runner.calls if len(c["argv"]) > 2 and c["argv"][2] == normalize_report.build_merge_filter()
        ]
        self.assertEqual(len(merge_calls), 1)
        merge_input = json.loads(merge_calls[0]["input_text"])
        self.assertEqual(merge_input["inputs"]["gitleaks"]["status"], "skipped")

    def test_runner_only_receives_allowlisted_argv_and_scrubbed_env(self):
        runner = FakeRunner(extraction_responses(), merge_handler=merge_response)
        with mock.patch.dict(
            os.environ, {"GANDALF_TEST_LEAK_TOKEN": "do-not-pass"}, clear=False
        ):
            document = normalize_report.normalize_report(
                self.sources(),
                runner=runner,
                which=lambda name, env: f"/fake/bin/{name}",
                generated_at=GENERATED_AT,
            )
        self.assertTrue(document["coverage_complete"])
        self.assertTrue(runner.calls)
        for call_record in runner.calls:
            argv = call_record["argv"]
            self.assertTrue(
                normalize_report.is_allowlisted_argv(
                    argv, jq_path="/fake/bin/jq", yq_path="/fake/bin/yq"
                ),
                f"argv not allowlisted: {argv!r}",
            )
            self.assertNotIn("GANDALF_TEST_LEAK_TOKEN", call_record["env"])
            self.assertIn("PATH", call_record["env"])
            self.assertIn("LANG", call_record["env"])

    def test_strict_allowlist_rejects_non_allowlisted_argv(self):
        jq_path, yq_path = "/fake/bin/jq", "/fake/bin/yq"
        rejected = [
            ["sh", "-c", "jq . x"],
            [jq_path, "-c", "arbitrary filter"],
            [jq_path, normalize_report.build_merge_filter()],
            [jq_path, "-c", normalize_report.SEMGREP_FILTER, "extra"],
            [yq_path, "."],
            [yq_path, "-o=json", ".", "extra"],
            [],
        ]
        for argv in rejected:
            with self.assertRaises(ValueError, msg=f"argv accepted: {argv!r}"):
                normalize_report._run_tool(
                    lambda *a, **k: None,
                    argv,
                    env={"PATH": "/fake/bin"},
                    input_text="",
                    timeout=1,
                    jq_path=jq_path,
                    yq_path=yq_path,
                )
        accepted = [
            [jq_path, "-c", normalize_report.SEMGREP_FILTER],
            [jq_path, "-c", normalize_report.GITLEAKS_FILTER],
            [jq_path, "-c", normalize_report.TRIVY_FILTER],
            [jq_path, "-c", normalize_report.build_merge_filter()],
            [yq_path, "-o=json", "."],
        ]
        for argv in accepted:
            self.assertTrue(
                normalize_report.is_allowlisted_argv(
                    argv, jq_path=jq_path, yq_path=yq_path
                ),
                f"argv rejected: {argv!r}",
            )
        # Drift guard: the allowlist accepts exactly the merge filter derived
        # from the current authoritative scanner list, so a stale
        # hardcoded-count filter is rejected once the list changes. The stale
        # filter is captured from the live derivation before the list changes;
        # no import-time snapshot exists that could silently disagree.
        stale_merge_filter = normalize_report.build_merge_filter()
        with mock.patch.object(
            normalize_report, "SCANNER_NAMES", ("semgrep", "gitleaks")
        ):
            current = normalize_report.build_merge_filter()
            self.assertNotEqual(current, stale_merge_filter)
            self.assertTrue(
                normalize_report.is_allowlisted_argv(
                    [jq_path, "-c", current], jq_path=jq_path, yq_path=yq_path
                ),
                "current derived merge filter rejected",
            )
            self.assertFalse(
                normalize_report.is_allowlisted_argv(
                    [jq_path, "-c", stale_merge_filter],
                    jq_path=jq_path,
                    yq_path=yq_path,
                ),
                "stale hardcoded-count merge filter accepted",
            )

    def test_stderr_derived_skip_reason_is_scrubbed_of_known_secrets(self):
        # Gitleaks extraction succeeds and carries the secret value; the
        # trivy extraction then fails and its stderr (which echoes the same
        # secret) becomes the skip reason. The reason must be scrubbed.
        responses = extraction_responses()
        responses[normalize_report.GITLEAKS_FILTER] = (
            0,
            json.dumps({"findings": [{"rule": "github-pat", "file": "c.yml",
                                      "line": 2, "description": "d"}],
                        "secrets": [FAKE_SECRET]}),
        )
        responses[normalize_report.TRIVY_FILTER] = normalize_report.RunnerResult(
            5, "", f"trivy boom: raw secret {FAKE_SECRET} in stderr"
        )
        runner = FakeRunner(responses, merge_handler=merge_response)
        document = normalize_report.normalize_report(
            self.sources(),
            runner=runner,
            which=lambda name, env: f"/fake/bin/{name}",
            generated_at=GENERATED_AT,
        )
        reason = document["inputs"]["trivy"]["reason"]
        self.assertNotIn(FAKE_SECRET, reason)
        self.assertIn(normalize_report.REDACTED_PLACEHOLDER, reason)
        self.assertNotIn(FAKE_SECRET, json.dumps(document))

    def test_both_merge_paths_derive_coverage_from_the_scanner_list(self):
        # The authoritative scanner list is the single source of truth: the
        # jq merge filter and the Python mirror must both derive the
        # expected OK count from SCANNER_NAMES, so coverage_complete cannot
        # drift when the list changes. Patch the list to two scanners and
        # check both paths against it.
        two = ("semgrep", "gitleaks")
        with mock.patch.object(normalize_report, "SCANNER_NAMES", two):
            # jq path: the filter built at runtime carries the new count.
            merge_filter = normalize_report.build_merge_filter()
            self.assertIn(f"== {len(two)})", merge_filter)
            self.assertNotIn("== 3", merge_filter)
            # Python mirror: assemble_document over the same two scanners.
            inputs = {
                name: {"path": f"/x/{name}.json", "status": "ok", "reason": None}
                for name in two
            }
            document = normalize_report.assemble_document(
                generated_at=GENERATED_AT,
                title="t",
                tooling={},
                inputs=inputs,
                findings={name: [] for name in two},
                notes=[],
            )
            self.assertTrue(document["coverage_complete"])
            # Full run through the flow: the merge argv carries the derived
            # filter and the document agrees with the patched list.
            runner = FakeRunner(extraction_responses(), merge_handler=merge_response)
            result = normalize_report.normalize_report(
                {
                    "semgrep": self.semgrep_path,
                    "gitleaks": self.gitleaks_path,
                    "trivy": self.trivy_path,
                },
                runner=runner,
                which=lambda name, env: f"/fake/bin/{name}",
                generated_at=GENERATED_AT,
            )
            merge_calls = [
                c
                for c in runner.calls
                if len(c["argv"]) > 2 and c["argv"][2] == merge_filter
            ]
            self.assertEqual(len(merge_calls), 1)
            self.assertTrue(result["coverage_complete"])
            self.assertNotIn("trivy", result["inputs"])

    def test_input_at_the_size_ceiling_is_still_processed(self):
        # Boundary: exactly MAX_INPUT_BYTES is processed; one byte over is an
        # explicit skip. The ceiling constant is patched to a small value so
        # the boundary is observable without writing megabytes.
        with mock.patch.object(normalize_report, "MAX_INPUT_BYTES", 64):
            payload = json.dumps({"results": []})
            self.assertLess(len(payload), 64)
            exact = self.scratch / "exact.json"
            exact.write_text(payload.ljust(64), encoding="utf-8")
            oversized = self.scratch / "over.json"
            oversized.write_text(payload.ljust(65), encoding="utf-8")
            runner = FakeRunner(
                {normalize_report.SEMGREP_FILTER: (0, "[]")},
                merge_handler=merge_response,
            )
            document = normalize_report.normalize_report(
                {"semgrep": str(exact), "gitleaks": None, "trivy": None},
                runner=runner,
                which=lambda name, env: "/fake/bin/jq" if name == "jq" else None,
                generated_at=GENERATED_AT,
            )
            self.assertEqual(document["inputs"]["semgrep"]["status"], "ok")
            document = normalize_report.normalize_report(
                {"semgrep": str(oversized), "gitleaks": None, "trivy": None},
                runner=runner,
                which=lambda name, env: "/fake/bin/jq" if name == "jq" else None,
                generated_at=GENERATED_AT,
            )
            entry = document["inputs"]["semgrep"]
            self.assertEqual(entry["status"], "skipped")
            self.assertIn("ceiling", entry["reason"])

    def test_default_runner_uses_shell_false_and_list_argv(self):
        # The default runner is exercised through subprocess with a real
        # allowlisted argv (jq is installed on this host); a non-allowlisted
        # argv never reaches it because _run_tool validates first.
        env = normalize_report.build_scrubbed_env()
        jq = shutil.which("jq", path=env.get("PATH", ""))
        if jq is None:
            self.skipTest("jq not installed")
        result = normalize_report.default_runner(
            [jq, "-c", normalize_report.SEMGREP_FILTER],
            env=env,
            input_text=json.dumps(SEMGREP_FIXTURE),
            timeout=30,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)[0]["rule"], "python.lang.security.audit.eval")

    def test_no_stale_allowlist_snapshot_is_exposed(self):
        # The module exposes only the derived allowlist: no import-time
        # snapshot of the allowed filters or of the merge filter can exist
        # to silently disagree with the live derivation after SCANNER_NAMES
        # changes.
        self.assertFalse(
            hasattr(normalize_report, "ALLOWED_JQ_FILTERS"),
            "stale import-time allowlist snapshot is still exposed",
        )
        self.assertFalse(
            hasattr(normalize_report, "MERGE_FILTER"),
            "stale import-time merge-filter snapshot is still exposed",
        )

    def test_allowlist_cannot_diverge_from_the_scanner_list(self):
        # No consumer can see a divergent set: the allowlist and the merge
        # filter are derived from the live SCANNER_NAMES at every use, so a
        # scanner-list change is reflected immediately and the previous
        # derivation is rejected by the allowlist.
        jq_path, yq_path = "/fake/bin/jq", "/fake/bin/yq"
        base = normalize_report.allowed_jq_filters()
        self.assertEqual(len(base), len(normalize_report.EXTRACTION_FILTERS) + 1)
        self.assertIn(normalize_report.build_merge_filter(), base)
        stale_merge = normalize_report.build_merge_filter()
        with mock.patch.object(
            normalize_report, "SCANNER_NAMES", ("semgrep", "gitleaks")
        ):
            changed = normalize_report.allowed_jq_filters()
            self.assertEqual(len(changed), len(normalize_report.EXTRACTION_FILTERS) + 1)
            self.assertIn(normalize_report.build_merge_filter(), changed)
            self.assertNotIn(stale_merge, changed)
            self.assertNotEqual(changed, base)
            self.assertTrue(
                normalize_report.is_allowlisted_argv(
                    [jq_path, "-c", normalize_report.build_merge_filter()],
                    jq_path=jq_path,
                    yq_path=yq_path,
                ),
                "derived merge filter rejected after scanner-list change",
            )
            self.assertFalse(
                normalize_report.is_allowlisted_argv(
                    [jq_path, "-c", stale_merge],
                    jq_path=jq_path,
                    yq_path=yq_path,
                ),
                "stale merge filter accepted after scanner-list change",
            )
        self.assertEqual(normalize_report.allowed_jq_filters(), base)


class OutputSafetyTests(unittest.TestCase):
    """--output guards: input collision, silent overwrite, atomic write."""

    def setUp(self):
        self.scratch = Path(tempfile.mkdtemp(prefix="gandalf-normalize-output-"))
        self.addCleanup(shutil.rmtree, self.scratch, True)
        self.semgrep_path = write_fixture(self.scratch, "semgrep.json", SEMGREP_FIXTURE)

    def run_main(self, *extra):
        argv = [
            "--semgrep", self.semgrep_path,
            "--generated-at", GENERATED_AT,
            *extra,
        ]
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = normalize_report.main(argv)
        return exit_code, buffer.getvalue()

    def test_output_colliding_with_input_path_is_rejected_and_input_untouched(self):
        original = Path(self.semgrep_path).read_text(encoding="utf-8")
        with self.assertRaises(SystemExit) as ctx:
            with mock.patch("sys.stderr", new_callable=io.StringIO) as err:
                self.run_main("--output", self.semgrep_path)
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("input path", err.getvalue())
        self.assertEqual(Path(self.semgrep_path).read_text(encoding="utf-8"), original)

    def test_output_collision_is_detected_through_path_aliases(self):
        aliased = str(self.scratch / "sub" / ".." / "semgrep.json")
        with self.assertRaises(SystemExit) as ctx:
            with mock.patch("sys.stderr", new_callable=io.StringIO):
                self.run_main("--output", aliased)
        self.assertEqual(ctx.exception.code, 2)

    def test_existing_output_is_not_silently_overwritten(self):
        out = self.scratch / "normalized.json"
        out.write_text("PREVIOUS EVIDENCE", encoding="utf-8")
        with self.assertRaises(SystemExit) as ctx:
            with mock.patch("sys.stderr", new_callable=io.StringIO) as err:
                self.run_main("--output", str(out))
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("force", err.getvalue())
        self.assertEqual(out.read_text(encoding="utf-8"), "PREVIOUS EVIDENCE")

    def test_force_flag_overwrites_existing_output(self):
        out = self.scratch / "normalized.json"
        out.write_text("PREVIOUS EVIDENCE", encoding="utf-8")
        exit_code, _ = self.run_main("--output", str(out), "--force")
        self.assertEqual(exit_code, 0)
        document = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(document["schema"], normalize_report.SCHEMA)

    def test_interrupted_write_leaves_previous_output_intact_and_no_temp_artifact(self):
        out = self.scratch / "normalized.json"
        out.write_text("PREVIOUS EVIDENCE", encoding="utf-8")
        with mock.patch("os.replace", side_effect=OSError("disk on fire")):
            with self.assertRaises(OSError):
                self.run_main("--output", str(out), "--force")
        self.assertEqual(out.read_text(encoding="utf-8"), "PREVIOUS EVIDENCE")
        self.assertEqual(
            sorted(p.name for p in self.scratch.iterdir()),
            ["normalized.json", "semgrep.json"],
        )

    def test_interrupted_write_to_new_path_leaves_nothing_behind(self):
        out = self.scratch / "fresh" / "normalized.json"
        with mock.patch("os.replace", side_effect=OSError("disk on fire")):
            with self.assertRaises(OSError):
                self.run_main("--output", str(out))
        self.assertFalse(out.exists())
        fresh = self.scratch / "fresh"
        # The parent directory may exist (mkdir is pre-existing behavior),
        # but it must hold no leftover temp artifact.
        if fresh.exists():
            self.assertEqual(list(fresh.iterdir()), [])


class ScannerRegistryDerivationTests(unittest.TestCase):
    """S4/T2b: normalize_report derives its scanner list from the registry.

    No module redefines the suite: ``SCANNER_NAMES`` derives from
    ``harness/gate/scanner_registry.py`` (the single declarative registry,
    same derivation as ``harness/flows/evaluate_repo.py``) and no literal
    scanner list remains in the module source. The list/tuple/set scope
    mirrors the AST assertion in ``harness/gate/tests/test_scanners.py``:
    a scanner LIST is what must not be duplicated. Per-scanner filter
    definitions (``EXTRACTION_FILTERS`` is a dict keyed by scanner name)
    are keyed definitions, not a scanner list, and stay out of the check.
    """

    def test_scanner_names_derive_from_the_registry(self):
        from harness.gate import scanner_registry

        self.assertIsInstance(normalize_report.SCANNER_NAMES, tuple)
        self.assertEqual(
            normalize_report.SCANNER_NAMES,
            tuple(spec.name for spec in scanner_registry.SCANNERS),
        )

    def test_no_literal_scanner_list_remains_in_the_module_source(self):
        import ast

        from harness.gate import scanner_registry

        names = {spec.name for spec in scanner_registry.SCANNERS}
        source = Path(normalize_report.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in tree.body:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            if node.value is None:
                continue
            if not isinstance(node.value, (ast.Tuple, ast.List, ast.Set)):
                continue
            literals = {
                item.value
                for item in ast.walk(node.value)
                if isinstance(item, ast.Constant) and isinstance(item.value, str)
            }
            self.assertFalse(
                literals & names,
                f"normalize_report.py keeps a literal scanner list: "
                f"{sorted(literals & names)}",
            )


class CliTests(unittest.TestCase):

    def setUp(self):
        self.scratch = Path(tempfile.mkdtemp(prefix="gandalf-normalize-cli-"))
        self.addCleanup(shutil.rmtree, self.scratch, True)
        self.semgrep_path = write_fixture(self.scratch, "semgrep.json", SEMGREP_FIXTURE)

    def test_rejects_empty_or_whitespace_only_title(self):
        with self.assertRaises(SystemExit) as ctx:
            with mock.patch("sys.stderr", new_callable=io.StringIO):
                normalize_report.main(["--semgrep", self.semgrep_path, "--title", "   "])
        self.assertEqual(ctx.exception.code, 2)

    def test_rejects_unknown_format(self):
        with self.assertRaises(SystemExit) as ctx:
            with mock.patch("sys.stderr", new_callable=io.StringIO):
                normalize_report.main(["--semgrep", self.semgrep_path, "--format", "xml"])
        self.assertEqual(ctx.exception.code, 2)

    def test_no_inputs_produces_explicit_not_provided_document(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = normalize_report.main(["--generated-at", GENERATED_AT])
        self.assertEqual(exit_code, 0)
        document = json.loads(buffer.getvalue())
        for name in normalize_report.SCANNER_NAMES:
            self.assertEqual(document["inputs"][name]["status"], "not-provided")
        self.assertFalse(document["coverage_complete"])


class DirectFileInvocationTests(unittest.TestCase):
    """R3-001: direct file invocation works without the repo root on sys.path.

    ``python3 harness/flows/normalize_report.py`` from a fresh checkout puts
    only this file's directory on ``sys.path``, so the repository package is
    genuinely not importable (PYTHONPATH is cleared from the subprocess
    environment so the bug cannot be masked). Direct invocation must work
    again while ``SCANNER_NAMES`` still derives from
    ``harness.gate.scanner_registry`` — no literal scanner list.
    """

    def setUp(self):
        self.repo_root = Path(normalize_report.__file__).resolve().parents[2]
        self.script = self.repo_root / "harness" / "flows" / "normalize_report.py"

    def run_direct(self, *args):
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        return subprocess.run(
            [sys.executable, str(self.script), *args],
            cwd=str(self.repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def test_direct_file_invocation_help_exits_zero(self):
        result = self.run_direct("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("usage:", result.stdout)

    def test_direct_file_invocation_runs_and_derives_scanner_names(self):
        result = self.run_direct("--generated-at", GENERATED_AT)
        self.assertEqual(result.returncode, 0, result.stderr)
        document = json.loads(result.stdout)
        from harness.gate import scanner_registry

        self.assertEqual(
            set(document["inputs"]),
            {spec.name for spec in scanner_registry.SCANNERS},
        )
        self.assertFalse(document["coverage_complete"])

    def test_module_invocation_is_unchanged(self):
        # PRESERVE: the normal package invocation keeps working identically.
        env = dict(os.environ)
        env["PYTHONPATH"] = str(self.repo_root)
        result = subprocess.run(
            [sys.executable, "-m", "harness.flows.normalize_report", "--help"],
            cwd=str(self.repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("usage:", result.stdout)


if __name__ == "__main__":
    unittest.main()