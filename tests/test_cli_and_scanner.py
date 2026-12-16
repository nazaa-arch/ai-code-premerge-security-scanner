"""Integration tests for scanner orchestration, output formats, git diff, and CLI."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from premerge_scanner.cli import main
from premerge_scanner.models import ScanConfig, Severity
from premerge_scanner.reporters import format_report
from premerge_scanner.scanner import scan_paths


class ScannerAndCliTests(unittest.TestCase):
    def test_scan_passes_clean_project_and_blocks_vulnerable_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("fastapi==0.115.0\n", encoding="utf-8")
            (root / "app.py").write_text(
                "import fastapi\n\ndef ping():\n    return {'ok': True}\n",
                encoding="utf-8",
            )

            clean_result = scan_paths(root)
            self.assertTrue(clean_result.passed)
            self.assertEqual(clean_result.findings, [])

            # Introduce an unsafe pattern + hallucinated dependency
            (root / "requirements.txt").write_text(
                "fastapi==0.115.0\nhuggingface-cli-tools==1.0.0\n",
                encoding="utf-8",
            )
            (root / "app.py").write_text(
                "import fastapi\nimport pickle\n\ndef load(b):\n    return pickle.loads(b)\n",
                encoding="utf-8",
            )

            vuln_result = scan_paths(root, config=ScanConfig(fail_on=Severity.HIGH))
            self.assertFalse(vuln_result.passed)
            self.assertEqual(len(vuln_result.findings), 2)

            sarif = json.loads(format_report(vuln_result, "sarif"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 2)

            markdown = format_report(vuln_result, "markdown")
            self.assertIn("BLOCKED", markdown)
            self.assertIn("PKG-001", markdown)
            self.assertIn("PAT-PY-004", markdown)

    def test_cli_exit_codes_and_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "bad.py"
            target.write_text("import pickle\npickle.loads(b'123')\n", encoding="utf-8")
            out_file = root / "report.json"

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([
                    str(root),
                    "--format",
                    "json",
                    "--fail-on",
                    "high",
                    "--output",
                    str(out_file),
                ])

            self.assertEqual(code, 1)
            payload = json.loads(buf.getvalue())
            self.assertFalse(payload["passed"])
            self.assertEqual(payload["summary"]["by_severity"]["critical"], 1)
            self.assertTrue(out_file.is_file())

    def test_git_diff_base_scans_only_changed_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "CI Bot"], cwd=repo, check=True)

            legacy_file = repo / "legacy.py"
            legacy_file.write_text("eval('1+1')\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)

            subprocess.run(["git", "checkout", "-b", "feature/ai-pr"], cwd=repo, check=True, capture_output=True)
            new_file = repo / "new_pr.py"
            new_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            subprocess.run(["git", "add", "new_pr.py"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "add clean fn"], cwd=repo, check=True, capture_output=True)

            result = scan_paths(repo, diff_base="main")
            self.assertEqual(result.scanned_files, 1)
            self.assertTrue(result.passed)
            self.assertEqual(result.findings, [])


if __name__ == "__main__":
    unittest.main()
