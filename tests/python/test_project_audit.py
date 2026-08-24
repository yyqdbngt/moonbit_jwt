"""Unit tests for the tracked-file engineering evidence audit."""
from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("project_audit", ROOT / "scripts/project_audit.py")
assert SPEC and SPEC.loader
AUDIT = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = AUDIT
SPEC.loader.exec_module(AUDIT)


class ProjectAuditTests(unittest.TestCase):
    def test_categories_distinguish_production_and_tests(self) -> None:
        cases = {
            "jwt.mbt": "moonbit-source",
            "jwt_wbtest.mbt": "moonbit-test",
            "cmd/jwt-cli/main.mbt": "moonbit-example",
            "tests/python/test_project_audit.py": "python-test",
            "scripts/project_audit.py": "python-tool",
            "docs/ARCHITECTURE.md": "documentation",
            ".github/workflows/ci.yml": "ci",
            ".github/dependabot.yml": "community",
            "tests/conformance/jwt_vectors.json": "fixture",
            "scripts/release_gate.sh": "automation",
            "pkg.generated.mbti": "generated-interface",
        }
        for relative, expected in cases.items():
            with self.subTest(relative=relative):
                self.assertEqual(AUDIT.category(ROOT / relative), expected)

    def test_file_metric_serializes_every_field(self) -> None:
        metric = AUDIT.FileMetric("a.mbt", "moonbit-source", ".mbt", 9, 2, 1, 1)
        self.assertEqual(metric.as_json()["path"], "a.mbt")
        self.assertEqual(metric.as_json()["bytes"], 9)
        self.assertEqual(metric.as_json()["comment"], 1)

    def test_check_passes_at_floor(self) -> None:
        self.assertTrue(AUDIT.Check("commits", 95, 95).passed)
        self.assertFalse(AUDIT.Check("commits", 94, 95).passed)

    def test_comment_counting_is_language_specific(self) -> None:
        self.assertEqual(AUDIT.comment_lines(["// a", "code", " /// b"], ".mbt"), 2)
        self.assertEqual(AUDIT.comment_lines(["# a", "code"], ".py"), 1)
        self.assertEqual(AUDIT.comment_lines(["<!-- a -->", "text"], ".md"), 1)

    def test_inspect_file_counts_blank_and_nonblank(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = pathlib.Path(directory) / "sample.mbt"
            path.write_text("// comment\n\nlet x = 1\n", encoding="utf-8")
            metric = AUDIT.inspect_file(path)
        self.assertEqual(metric.lines, 3)
        self.assertEqual(metric.nonblank, 2)
        self.assertEqual(metric.comment, 1)

    def test_binary_file_has_zero_text_lines(self) -> None:
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            path = pathlib.Path(directory) / "sample.bin"
            path.write_bytes(b"\xff\xfe\xfd")
            metric = AUDIT.inspect_file(path)
        self.assertEqual(metric.lines, 0)
        self.assertEqual(metric.nonblank, 0)

    def test_count_cases_handles_absent_file(self) -> None:
        self.assertEqual(AUDIT.count_cases(ROOT / "does-not-exist.json"), 0)

    def test_count_cases_reads_cases_array(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "cases.json"
            path.write_text(json.dumps({"cases": [{}, {}, {}]}), encoding="utf-8")
            self.assertEqual(AUDIT.count_cases(path), 3)

    def test_count_cases_ignores_non_array(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "cases.json"
            path.write_text(json.dumps({"cases": "wrong"}), encoding="utf-8")
            self.assertEqual(AUDIT.count_cases(path), 0)

    def test_baseline_requires_schema_version(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "baseline.json"
            path.write_text(json.dumps({"schemaVersion": 2, "thresholds": {}}))
            with self.assertRaises(AUDIT.AuditError):
                AUDIT.load_baseline(path)

    def test_baseline_requires_threshold_object(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "baseline.json"
            path.write_text(json.dumps({"schemaVersion": 1, "thresholds": []}))
            with self.assertRaises(AUDIT.AuditError):
                AUDIT.load_baseline(path)

    def test_baseline_rejects_negative_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "baseline.json"
            path.write_text(json.dumps({"schemaVersion": 1, "thresholds": {"commits": -1}}))
            with self.assertRaises(AUDIT.AuditError):
                AUDIT.load_baseline(path)

    def test_checks_preserve_declared_order(self) -> None:
        summary = {"commits": 95, "trackedFiles": 70}
        baseline = {"thresholds": {"commits": 95, "trackedFiles": 65}}
        checks = AUDIT.checks(summary, baseline)
        self.assertEqual([check.name for check in checks], ["commits", "trackedFiles"])

    def test_checks_reject_unknown_metric(self) -> None:
        with self.assertRaises(AUDIT.AuditError):
            AUDIT.checks({}, {"thresholds": {"unknown": 1}})

    def test_markdown_contains_status_and_categories(self) -> None:
        summary = {"categories": {"moonbit-source": {"files": 1, "lines": 2, "nonblank": 2, "comment": 1}}}
        report = AUDIT.markdown(summary, [AUDIT.Check("commits", 95, 95)])
        self.assertIn("| `commits` | 95 | 95 | PASS |", report)
        self.assertIn("| `moonbit-source` | 1 | 2 | 2 | 1 |", report)

    def test_repository_paths_are_sorted_by_git(self) -> None:
        paths = AUDIT.tracked_paths()
        relatives = [path.relative_to(ROOT).as_posix() for path in paths]
        self.assertEqual(relatives, sorted(relatives))
        self.assertIn("moon.mod", relatives)

    def test_repository_crypto_check_count_is_independent(self) -> None:
        document = json.loads((ROOT / "tests/conformance/crypto_vectors.json").read_text())
        expected = 3 * (len(document["hashCases"]) + len(document["hmacCases"]))
        self.assertEqual(AUDIT.count_crypto_checks(), expected)


if __name__ == "__main__":
    unittest.main()
