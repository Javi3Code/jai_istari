"""Tests for the Blue Wizards dependency exposure checker (W4 T4.2).

Every assertion goes through the public interface: ``load_advisory_database``,
``component_occurrences`` and ``check_exposure``. Fixtures are temporary
manifest trees plus a local JSON advisory database — no network, no
subprocess, no installs. The contract under test includes the
skip-is-never-clean semantics: with no advisory database supplied the
check reports ``status: "skipped"`` and ``ok: False``, never a clean pass.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from istari.blue.exposure import (
    ExposureError,
    check_exposure,
    component_occurrences,
    load_advisory_database,
)
from istari.saruman.cyclonedx import build_cyclonedx

REQUIREMENTS = "Flask==2.3.1\nrequests>=2.0\nPyYAML==6.0.1\n"


def _advisory(
    advisory_id="ADV-0001",
    component="Flask",
    affected_versions="2.3.1",
    fixed_version="2.3.2",
    severity="high",
    summary="Test advisory for the exposure checker.",
):
    return {
        "id": advisory_id,
        "component": component,
        "affected_versions": affected_versions,
        "fixed_version": fixed_version,
        "severity": severity,
        "summary": summary,
    }


class ExposureTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "requirements.txt").write_text(
            REQUIREMENTS, encoding="utf-8"
        )
        self.sbom = build_cyclonedx(self.root, timestamp="2024-01-01T00:00:00Z")

    def write_db(self, records, name="advisories.json"):
        path = self.root / name
        path.write_text(json.dumps(records), encoding="utf-8")
        return path


class ComponentOccurrencesTests(ExposureTestCase):
    def test_present_dependency_query_normalizes_names(self):
        # PEP 503 normalization: Flask / FLASK / flask are the same name.
        for query in ("Flask", "FLASK", "flask"):
            occurrences = component_occurrences(self.sbom, query)
            self.assertEqual(len(occurrences), 1, query)
            entry = occurrences[0]
            self.assertEqual(entry["name"], "flask")
            self.assertEqual(entry["version"], "2.3.1")
            self.assertEqual(entry["purl"], "pkg:pypi/flask@2.3.1")
            self.assertEqual(entry["bom-ref"], "pkg:pypi/flask@2.3.1")

    def test_absent_dependency_returns_empty_list(self):
        # Empty means "not declared in the SBOM" — never a runtime claim.
        self.assertEqual(component_occurrences(self.sbom, "django"), [])

    def test_unpinned_declaration_has_null_version(self):
        occurrences = component_occurrences(self.sbom, "Requests")
        self.assertEqual(len(occurrences), 1)
        self.assertIsNone(occurrences[0]["version"])

    def test_invalid_sbom_raises_exposure_error(self):
        with self.assertRaises(ExposureError):
            component_occurrences({"components": "nope"}, "flask")
        with self.assertRaises(ExposureError):
            component_occurrences(self.sbom, "")


class AdvisoryDatabaseTests(ExposureTestCase):
    def test_loads_list_form(self):
        path = self.write_db([_advisory()])
        records = load_advisory_database(path)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["component"], "flask")  # PEP 503

    def test_loads_dict_form(self):
        path = self.write_db({"advisories": [_advisory()]})
        records = load_advisory_database(path)
        self.assertEqual(len(records), 1)

    def test_malformed_databases_fail_closed(self):
        cases = {
            "not-json": "{not json",
            "not-a-list": '{"other": 1}',
            "missing-severity": [
                {k: v for k, v in _advisory().items() if k != "severity"}
            ],
            "empty-component": [_advisory(component="  ")],
            "no-affected": [
                {
                    k: v
                    for k, v in _advisory().items()
                    if k != "affected_versions"
                }
            ],
            "duplicate-ids": [_advisory(), _advisory()],
            "record-not-object": ["flask"],
        }
        for label, payload in cases.items():
            with self.subTest(case=label):
                path = self.root / f"db-{abs(hash(label))}.json"
                if isinstance(payload, str):
                    path.write_text(payload, encoding="utf-8")
                else:
                    path.write_text(json.dumps(payload), encoding="utf-8")
                with self.assertRaises(ExposureError):
                    load_advisory_database(path)

    def test_missing_database_file_raises(self):
        with self.assertRaises(ExposureError):
            load_advisory_database(self.root / "absent.json")


class CheckExposureTests(ExposureTestCase):
    def test_exact_version_match_reports_exposure(self):
        db = self.write_db([_advisory()])
        result = check_exposure(self.root, database_path=db)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["exposures"]), 1)
        exposure = result["exposures"][0]
        self.assertEqual(exposure["id"], "ADV-0001")
        self.assertEqual(exposure["component"], "flask")
        self.assertEqual(exposure["installed_version"], "2.3.1")
        self.assertEqual(exposure["version_match"], "exact")
        self.assertEqual(exposure["fixed_version"], "2.3.2")
        self.assertTrue(exposure["present_in_tree"])
        self.assertTrue(exposure["advisory_only"])
        self.assertEqual(exposure["escalation"], "human")
        self.assertEqual(len(exposure["occurrences"]), 1)

    def test_comma_separated_affected_versions_match(self):
        db = self.write_db([_advisory(affected_versions="2.0,2.3.1,3.0")])
        result = check_exposure(self.root, database_path=db)
        self.assertEqual(len(result["exposures"]), 1)
        self.assertEqual(result["exposures"][0]["version_match"], "exact")

    def test_version_outside_advisory_is_not_an_exposure(self):
        db = self.write_db([_advisory(affected_versions="1.0,1.1")])
        result = check_exposure(self.root, database_path=db)
        self.assertTrue(result["ok"])
        self.assertEqual(result["exposures"], [])

    def test_unpinned_dependency_is_flagged_with_unknown_version(self):
        db = self.write_db(
            [_advisory(component="requests", affected_versions="2.2.0")]
        )
        result = check_exposure(self.root, database_path=db)
        self.assertEqual(len(result["exposures"]), 1)
        exposure = result["exposures"][0]
        self.assertIsNone(exposure["installed_version"])
        self.assertEqual(exposure["version_match"], "unknown")

    def test_range_only_advisory_reports_unknown_version_match(self):
        # A range-only advisory (affected_range without affected_versions)
        # cannot be evaluated offline: even a pinned match must be
        # reported with version_match "unknown", never "exact".
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            (target / "requirements.txt").write_text(
                "requests==2.28.0\n", encoding="utf-8"
            )
            db = target / "db.json"
            db.write_text(
                json.dumps(
                    [
                        {
                            "id": "ADV-R",
                            "component": "requests",
                            "affected_range": ">=2.0",
                            "fixed_version": "2.31.0",
                            "severity": "critical",
                            "summary": "s",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            result = check_exposure(target, database_path=db)
        self.assertEqual(len(result["exposures"]), 1)
        self.assertEqual(result["exposures"][0]["version_match"], "unknown")

    def test_missing_database_is_skipped_never_clean(self):
        result = check_exposure(self.root)
        self.assertFalse(result["checked"])
        self.assertEqual(result["status"], "skipped")
        self.assertEqual(result["reason"], "no advisory database supplied")
        self.assertTrue(result["skip_is_not_clean"])
        self.assertFalse(result["ok"])
        self.assertEqual(result["exposures"], [])
        # Skip is never clean: every declared component stays not_checked.
        self.assertEqual(
            result["not_checked"], ["flask", "pyyaml", "requests"]
        )

    def test_inline_advisories_without_database_file(self):
        result = check_exposure(self.root, advisories=[_advisory()])
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["exposures"]), 1)

    def test_explicit_sbom_is_accepted(self):
        db = self.write_db([_advisory()])
        result = check_exposure(self.root, database_path=db, sbom=self.sbom)
        self.assertEqual(len(result["exposures"]), 1)

    def test_not_checked_lists_components_without_advisory_coverage(self):
        db = self.write_db([_advisory(component="flask")])
        result = check_exposure(self.root, database_path=db)
        self.assertEqual(result["not_checked"], ["pyyaml", "requests"])

    def test_output_is_deterministic(self):
        db = self.write_db(
            [
                _advisory(advisory_id="ADV-0002", component="PyYAML",
                          affected_versions="6.0.1"),
                _advisory(advisory_id="ADV-0001"),
            ]
        )
        first = check_exposure(self.root, database_path=db)
        second = check_exposure(self.root, database_path=db)
        self.assertEqual(
            json.dumps(first, sort_keys=True),
            json.dumps(second, sort_keys=True),
        )
        self.assertEqual(
            [e["id"] for e in first["exposures"]], ["ADV-0001", "ADV-0002"]
        )

    def test_never_auto_installs_updates_or_remediates(self):
        db = self.write_db([_advisory()])
        result = check_exposure(self.root, database_path=db)
        self.assertFalse(result["auto_remediation"])
        self.assertTrue(result["no_auto_install"])
        self.assertTrue(result["no_auto_update"])
        self.assertTrue(result["advisory_only"])
        for exposure in result["exposures"]:
            self.assertEqual(exposure["escalation"], "human")

    def test_max_findings_truncates_deterministically(self):
        db = self.write_db(
            [
                _advisory(advisory_id="ADV-0003"),
                _advisory(advisory_id="ADV-0001"),
                _advisory(advisory_id="ADV-0002"),
            ]
        )
        result = check_exposure(self.root, database_path=db, max_findings=2)
        self.assertEqual([e["id"] for e in result["exposures"]],
                         ["ADV-0001", "ADV-0002"])
        self.assertTrue(result["truncated"])

    def test_invalid_max_findings_raises(self):
        db = self.write_db([_advisory()])
        with self.assertRaises(ExposureError):
            check_exposure(self.root, database_path=db, max_findings=0)


if __name__ == "__main__":
    unittest.main()