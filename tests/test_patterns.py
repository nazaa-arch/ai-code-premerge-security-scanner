"""Unit tests for unsafe AI-generated code pattern detection."""

from __future__ import annotations

import unittest
from pathlib import Path

from premerge_scanner.detectors.patterns import UnsafePatternDetector
from premerge_scanner.models import Category


class UnsafePatternDetectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = UnsafePatternDetector()

    def test_detects_unsafe_python_patterns(self) -> None:
        code = "\n".join([
            "import hashlib, os, pickle, requests, subprocess, yaml",
            "def run_ai_code(user_input, raw_bytes, cursor):",
            "    eval(user_input)",
            "    os.system('ls ' + user_input)",
            "    subprocess.run(user_input, shell=True)",
            "    pickle.loads(raw_bytes)",
            "    yaml.load(user_input)",
            "    requests.get('https://example.com', verify=False)",
            "    hashlib.md5(b'password')",
            "    cursor.execute(f'SELECT * FROM accounts WHERE id = {user_input}')",
        ])

        findings = self.detector.scan_file(Path("ai_generated.py"), code)
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(
            rule_ids,
            {
                "PAT-PY-001",
                "PAT-PY-002",
                "PAT-PY-003",
                "PAT-PY-004",
                "PAT-PY-005",
                "PAT-PY-006",
                "PAT-PY-007",
                "PAT-PY-008",
            },
        )
        self.assertTrue(all(f.category == Category.UNSAFE_PATTERN for f in findings))

    def test_allows_safe_python_alternatives(self) -> None:
        safe_code = "\n".join([
            "import hashlib, json, subprocess, yaml",
            "def safe_handler(user_id, raw_text, cursor):",
            "    data = json.loads(raw_text)",
            "    cfg = yaml.load(raw_text, Loader=yaml.SafeLoader)",
            "    digest = hashlib.md5(b'cache-key', usedforsecurity=False).hexdigest()",
            "    subprocess.run(['echo', user_id], shell=False, check=True)",
            "    cursor.execute('SELECT * FROM accounts WHERE id = ?', (user_id,))",
            "    return data, cfg, digest",
        ])

        findings = self.detector.scan_file(Path("safe_module.py"), safe_code)
        self.assertEqual(findings, [])

    def test_detects_unsafe_typescript_patterns(self) -> None:
        ts_code = "\n".join([
            "import { exec } from 'child_process';",
            "export function renderUnsafe(html: string, code: string) {",
            "  const val = eval(code);",
            "  exec('rm -rf ' + code);",
            "  const opts = { rejectUnauthorized: false };",
            "  return { dangerouslySetInnerHTML: { __html: html }, val, opts };",
            "}",
        ])

        findings = self.detector.scan_file(Path("widget.tsx"), ts_code)
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(rule_ids, {"PAT-JS-001", "PAT-JS-002", "PAT-JS-003", "PAT-JS-004"})


if __name__ == "__main__":
    unittest.main()
