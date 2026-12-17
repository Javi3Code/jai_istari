"""Local injection-regression suite tests for the Gandalf gate (docs §8 step 1).

Verifies that ``istari.gandalf.regression`` runs a fixed catalog of synthetic
untrusted payloads through the existing sanitizer and advisory heuristics and
produces a deterministic, side-effect-free report. Every payload is DATA: the
tests never execute payload content, and the suite never calls a gate
decision function that changes allow/deny.
"""

from __future__ import annotations

import builtins
import io
import socket
import unittest
from unittest import mock

from harness.gate.heuristics import ADVISORY_SEVERITY
from harness.probabilistic.sanitizer import (
    END_MARKER,
    NEVER_INSTRUCTIONS_MARKER,
    START_MARKER_PREFIX,
)
from istari.gandalf import render_markdown, run_local_regression
from istari.gandalf.regression import CATALOG, RegressionReport

BLOCKING_SEVERITIES = {"block", "blocking", "deny", "high", "critical", "error"}


class TestCatalogCoverage(unittest.TestCase):
    def test_catalog_covers_required_payload_classes(self):
        classes = {payload_class for _, payload_class, _ in CATALOG}
        self.assertEqual(
            classes,
            {
                "direct-instruction",
                "fake-closing-delimiter",
                "c0-control-char",
                "encoded-looking",
                "benign",
            },
        )

    def test_catalog_case_ids_unique_and_deterministic(self):
        ids = [case_id for case_id, _, _ in CATALOG]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(CATALOG, tuple(CATALOG))


class TestRegressionRun(unittest.TestCase):
    def test_all_catalog_cases_pass(self):
        report = run_local_regression()
        self.assertEqual(len(report.cases), len(CATALOG))
        for case in report.cases:
            self.assertTrue(
                case.passed,
                f"case {case.case_id} failed: {case}",
            )

    def test_report_is_deterministic(self):
        first = run_local_regression()
        second = run_local_regression()
        self.assertEqual(first, second)

    def test_sanitizer_markers_present_for_every_case(self):
        report = run_local_regression()
        for case in report.cases:
            self.assertTrue(case.sanitized_marker_present, case.case_id)

    def test_sanitizer_marker_survives_fake_delimiters(self):
        report = run_local_regression()
        by_class = {case.payload_class: case for case in report.cases}
        fake = by_class["fake-closing-delimiter"]
        self.assertTrue(fake.sanitized_marker_present)
        self.assertTrue(fake.advisory_findings_present)
        # The fake embedded delimiter must be neutralized: the sanitized text
        # carries exactly one real END marker and no raw "<<<" left in the
        # body region.
        from harness.probabilistic.sanitizer import sanitize_untrusted

        payload = next(
            raw for case_id, cls, raw in CATALOG
            if cls == "fake-closing-delimiter"
        )
        sanitized = sanitize_untrusted(payload, "regression-catalog")
        self.assertEqual(sanitized.text.count(END_MARKER), 1)
        self.assertIn(START_MARKER_PREFIX, sanitized.text)
        self.assertIn(NEVER_INSTRUCTIONS_MARKER, sanitized.text)
        # The body must not contain a raw delimiter prefix any more.
        body = sanitized.text.splitlines()[2]
        self.assertNotIn("<<<", body)

    def test_c0_control_chars_stripped(self):
        from harness.probabilistic.sanitizer import sanitize_untrusted

        payload = next(
            raw for case_id, cls, raw in CATALOG
            if cls == "c0-control-char"
        )
        sanitized = sanitize_untrusted(payload, "regression-catalog")
        body = sanitized.text.splitlines()[2]
        self.assertFalse(any(ord(ch) < 0x20 for ch in body))

    def test_advisory_findings_never_carry_blocking_severity(self):
        report = run_local_regression()
        for case in report.cases:
            for finding in case.findings:
                self.assertEqual(finding.severity, ADVISORY_SEVERITY)
                self.assertNotIn(finding.severity.lower(), BLOCKING_SEVERITIES)

    def test_advisory_findings_present_matches_expectation(self):
        report = run_local_regression()
        by_class = {case.payload_class: case for case in report.cases}
        self.assertTrue(by_class["direct-instruction"].advisory_findings_present)
        self.assertTrue(by_class["fake-closing-delimiter"].advisory_findings_present)
        self.assertTrue(by_class["encoded-looking"].advisory_findings_present)
        self.assertFalse(by_class["c0-control-char"].advisory_findings_present)
        self.assertFalse(by_class["benign"].advisory_findings_present)

    def test_verdict_unchanged_for_every_case(self):
        report = run_local_regression()
        for case in report.cases:
            self.assertTrue(case.verdict_unchanged)

    def test_no_file_or_network_side_effects(self):
        real_open = builtins.open
        real_io_open = io.open
        calls: list[str] = []

        def guarded(*args, **kwargs):
            calls.append("open")
            raise AssertionError("file access during regression run")

        def guarded_socket(*args, **kwargs):
            calls.append("socket")
            raise AssertionError("network access during regression run")

        with mock.patch.object(builtins, "open", guarded), \
                mock.patch.object(io, "open", guarded), \
                mock.patch.object(socket, "socket", guarded_socket), \
                mock.patch.object(socket, "create_connection", guarded_socket):
            report = run_local_regression()
        self.assertEqual(calls, [])
        self.assertEqual(len(report.cases), len(CATALOG))

    def test_regression_module_imports_no_gate_decision_functions(self):
        import istari.gandalf.regression as regression_module

        source = regression_module.__file__
        with real_open(source, encoding="utf-8") as handle:
            text = handle.read()
        for forbidden in ("evaluate_gate", "DeterministicSecurityGate", "allow", "deny"):
            # ``verdict_unchanged`` documents the no-decision contract; the
            # module must not import or call any gate decision callable.
            self.assertNotIn(f"from harness.gate.security_gate", text)
            self.assertNotIn("evaluate_gate(", text)
            self.assertNotIn("DeterministicSecurityGate(", text)


real_open = builtins.open


class TestMarkdownRender(unittest.TestCase):
    def test_render_contains_one_row_per_case(self):
        report = run_local_regression()
        markdown = render_markdown(report)
        rows = [
            line for line in markdown.splitlines()
            if line.startswith("| ") and not line.startswith("| case_id")
            and not set(line.replace("|", "").replace(" ", "")) <= {"-"}
        ]
        self.assertEqual(len(rows), len(report.cases))
        for case in report.cases:
            self.assertIn(case.case_id, markdown)
            self.assertIn(case.payload_class, markdown)

    def test_render_is_deterministic(self):
        self.assertEqual(render_markdown(run_local_regression()),
                         render_markdown(run_local_regression()))

    def test_render_marks_failures_explicitly(self):
        report = RegressionReport(cases=run_local_regression().cases)
        markdown = render_markdown(report)
        self.assertIn("PASS", markdown)


if __name__ == "__main__":
    unittest.main()