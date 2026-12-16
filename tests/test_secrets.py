"""Unit tests for hardcoded secret and entropy-based credential detection."""

from __future__ import annotations

import unittest
from pathlib import Path

from premerge_scanner.detectors.secrets import SecretDetector, mask_secret, shannon_entropy
from premerge_scanner.models import Category, Severity


class SecretDetectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = SecretDetector()

    def test_detects_provider_secrets_and_redacts_snippets(self) -> None:
        aws_key = "AKIA" + "9X8K7M6N5P4Q3R2S"
        gh_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1L2m3N4"
        sk_tok = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234"
        db_uri = "postgresql://admin:" + "SuperSecretPass99" + "@db.internal:5432/prod"

        content = "\n".join([
            f'AWS_KEY = "{aws_key}"',
            f'GITHUB_TOKEN = "{gh_tok}"',
            f'OPENAI_KEY = "{sk_tok}"',
            f'DATABASE_URL = "{db_uri}"',
            "-----BEGIN " + "RSA PRIVATE KEY-----",
        ])

        findings = self.detector.scan_file(Path("config.py"), content)
        rule_ids = {f.rule_id for f in findings}

        self.assertEqual(rule_ids, {"SEC-001", "SEC-002", "SEC-003", "SEC-007", "SEC-006"})
        for finding in findings:
            self.assertEqual(finding.category, Category.HARDCODED_SECRET)
            self.assertNotIn(aws_key, finding.snippet)
            self.assertNotIn(gh_tok, finding.snippet)
            self.assertNotIn(sk_tok, finding.snippet)

    def test_detects_high_entropy_assignment_and_ignores_placeholders(self) -> None:
        high_entropy_val = "zX9qK2mP7vL4nR8wT1yB6cF3jH5dG0"
        content = "\n".join([
            f'service_api_key = "{high_entropy_val}"',
            'example_api_key = "your_placeholder_api_key_here"',
            'test_token = "aaaaaaaaaaaaaaaaaaaa"',
        ])

        findings = self.detector.scan_file(Path("settings.py"), content)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SEC-008")
        self.assertEqual(findings[0].severity, Severity.HIGH)
        self.assertNotIn(high_entropy_val, findings[0].snippet)

    def test_inline_premerge_ignore_suppresses_line(self) -> None:
        gh_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1L2m3N4"
        content = f'TOKEN = "{gh_tok}"  # premerge-ignore\n'
        findings = self.detector.scan_file(Path("fixtures.py"), content)
        self.assertEqual(findings, [])

    def test_helpers_mask_and_entropy(self) -> None:
        self.assertEqual(mask_secret("12345678"), "***")
        self.assertEqual(mask_secret("abcdefghijkl"), "abcd...ijkl")
        self.assertGreater(shannon_entropy("aB3$xY9!mK2@pQ7&"), 3.5)


if __name__ == "__main__":
    unittest.main()
