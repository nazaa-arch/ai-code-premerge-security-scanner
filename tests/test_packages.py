"""Unit tests for hallucinated package, typosquatting, and undeclared import detection."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from premerge_scanner.detectors.packages import PackageDetector, levenshtein_distance
from premerge_scanner.models import Category, Severity


class PackageDetectorTests(unittest.TestCase):
    def test_levenshtein_distance(self) -> None:
        self.assertEqual(levenshtein_distance("requests", "requests"), 0)
        self.assertEqual(levenshtein_distance("reqeusts", "requests"), 1)
        self.assertEqual(levenshtein_distance("axois", "axios"), 1)

    def test_detects_known_hallucinated_and_typosquatted_requirements(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / "requirements.txt"
            req.write_text(
                "\n".join([
                    "fastapi==0.115.0",
                    "reqeusts==2.31.0",
                    "huggingface-cli-tools==1.0.0",
                    "smart-json-parser-pro==0.2.0",
                    "http://evil.example.com/pkg.whl",
                ]),
                encoding="utf-8",
            )

            detector = PackageDetector()
            findings = detector.scan_workspace(root, [req])
            rule_ids = {f.rule_id for f in findings}

            self.assertIn("PKG-001", rule_ids)
            self.assertIn("PKG-002", rule_ids)
            self.assertIn("PKG-003", rule_ids)
            self.assertIn("PKG-004", rule_ids)

    def test_detects_undeclared_python_and_npm_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / "requirements.txt"
            req.write_text("requests==2.32.3\n", encoding="utf-8")

            py_file = root / "service.py"
            py_file.write_text(
                "import os\nimport requests\nimport reqeusts\nimport some_unlisted_lib\n",
                encoding="utf-8",
            )

            pkg_json = root / "package.json"
            pkg_json.write_text(
                json.dumps({"dependencies": {"react": "^19.0.0", "axois": "^1.0.0"}}),
                encoding="utf-8",
            )

            ts_file = root / "index.ts"
            ts_file.write_text(
                "import fs from 'node:fs';\nimport React from 'react';\nimport lodash from 'lodash';\n",
                encoding="utf-8",
            )

            detector = PackageDetector()
            findings = detector.scan_workspace(root, [req, py_file, pkg_json, ts_file])

            rules = [f.rule_id for f in findings]
            self.assertIn("PKG-002", rules)  # axois typosquat
            self.assertIn("PKG-006", rules)  # reqeusts undeclared typosquat
            self.assertIn("PKG-007", rules)  # some_unlisted_lib
            self.assertIn("PKG-008", rules)  # lodash missing from package.json
            self.assertTrue(
                all(f.category in {Category.HALLUCINATED_PACKAGE, Category.UNDECLARED_DEPENDENCY} for f in findings)
            )

    def test_respects_allowed_packages_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / "requirements.txt"
            req.write_text("huggingface-cli-tools==1.0.0\n", encoding="utf-8")

            detector = PackageDetector(allowed_packages=("huggingface-cli-tools",))
            findings = detector.scan_workspace(root, [req])
            self.assertEqual(findings, [])

    def test_online_registry_check_flags_404(self) -> None:
        import urllib.error

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / "requirements.txt"
            req.write_text("definitely-nonexistent-ai-pkg-999==0.1.0\n", encoding="utf-8")

            err = urllib.error.HTTPError(
                url="https://pypi.org/pypi/definitely-nonexistent-ai-pkg-999/json",
                code=404,
                msg="Not Found",
                hdrs=MagicMock(),
                fp=None,
            )
            with patch("urllib.request.urlopen", side_effect=err):
                detector = PackageDetector(online=True)
                findings = detector.scan_workspace(root, [req])

            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "PKG-005")
            self.assertEqual(findings[0].severity, Severity.CRITICAL)


if __name__ == "__main__":
    unittest.main()
