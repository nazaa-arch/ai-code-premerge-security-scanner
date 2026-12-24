"""Hardcoded secret, committed .env, and Shannon-entropy credential detection."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from pathlib import Path

from ..models import Category, Finding, Severity
from .suppression import is_line_suppressed


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    message: str
    remediation: str


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="SEC-001",
        title="AWS Access Key ID detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        message="Hardcoded AWS Access Key ID found in source file.",
        remediation="Revoke the key in IAM and load credentials via environment variables or IAM roles.",
    ),
    SecretRule(
        rule_id="SEC-002",
        title="GitHub personal access token detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        message="Hardcoded GitHub token found in source file.",
        remediation="Revoke the token immediately and inject it via GitHub Actions secrets.",
    ),
    SecretRule(
        rule_id="SEC-003",
        title="LLM / API provider key detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,})\b"),
        message="Hardcoded API key (OpenAI/Anthropic/Stripe-style sk- prefix) detected.",
        remediation="Rotate the API key and load it from a secret manager or environment variable.",
    ),
    SecretRule(
        rule_id="SEC-004",
        title="Google / Gemini API key detected",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        message="Hardcoded Google / Gemini API key detected.",
        remediation="Restrict or rotate the key and supply it via runtime environment configuration.",
    ),
    SecretRule(
        rule_id="SEC-005",
        title="Slack token detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
        message="Hardcoded Slack API token detected.",
        remediation="Revoke the Slack token and move it to encrypted CI/runtime secrets.",
    ),
    SecretRule(
        rule_id="SEC-006",
        title="Private cryptographic key material detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"),
        message="PEM-encoded private key committed in repository.",
        remediation="Remove the private key from git history, rotate it, and store keys outside the repo.",
    ),
    SecretRule(
        rule_id="SEC-007",
        title="Database connection string with embedded credentials",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s'\"]+:[^@\s'\"]{4,}@[^\s'\"]+)"
        ),
        message="Connection URI includes an embedded username and password.",
        remediation="Load database credentials via environment variables rather than hardcoding URIs.",
    ),
    SecretRule(
        rule_id="SEC-009",
        title="Telegram Bot API token detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(\d{8,10}:[A-Za-z0-9_-]{35})\b"),
        message="Hardcoded Telegram Bot token detected in source file.",
        remediation="Revoke the token via @BotFather and inject TELEGRAM_BOT_TOKEN via environment variables.",
    ),
    SecretRule(
        rule_id="SEC-010",
        title="WhatsApp / Meta Cloud API Bearer token detected",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(EAA[A-Za-z0-9]{40,})\b"),
        message="Hardcoded Meta / WhatsApp Cloud API access token detected.",
        remediation="Revoke the Meta access token and load WHATSAPP_ACCESS_TOKEN from a secret manager.",
    ),
)

_GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"""(?ix)
    \b([A-Za-z_][A-Za-z0-9_]*(?:api_?key|secret|token|password|passwd|private_?key|access_?key|auth_?key))\b
    \s*[:=]\s*
    ['"]([A-Za-z0-9+/=._-]{16,})['"]
    """
)

_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "your-",
    "dummy",
    "sample",
    "test_key",
    "fake_",
    "replace_me",
    "xxxxxx",
    "000000",
    "123456",
)

_ALLOWED_ENV_SUFFIXES: tuple[str, ...] = (
    ".example",
    ".sample",
    ".template",
    ".dist",
    ".defaults",
)


def is_committed_env_file(path: Path) -> bool:
    """Return True if path is a real `.env` file (excluding safe templates like `.env.example`)."""
    name = path.name.lower()
    if name == ".env":
        return True
    if name.startswith(".env."):
        return not any(name.endswith(suffix) for suffix in _ALLOWED_ENV_SUFFIXES)
    return False


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def mask_secret(secret: str) -> str:
    """Redact middle characters of a matched secret for safe logging."""
    if len(secret) <= 8:
        return "***"
    return f"{secret[:4]}...{secret[-4:]}"


def _is_placeholder(value: str) -> bool:
    lower = value.lower()
    if any(marker in lower for marker in _PLACEHOLDER_MARKERS):
        return True
    if len(set(value)) <= 3:
        return True
    return False


class SecretDetector:
    """Detects hardcoded credentials, committed .env files, and high-entropy secret assignments."""

    def __init__(self, entropy_threshold: float = 3.5) -> None:
        self.entropy_threshold = entropy_threshold

    def scan_file(self, path: Path, text: str) -> list[Finding]:
        findings: list[Finding] = []
        lines = text.splitlines()

        if is_committed_env_file(path):
            first_line = lines[0] if lines else ""
            if not is_line_suppressed(first_line, "SEC-011"):
                findings.append(
                    Finding(
                        rule_id="SEC-011",
                        title="Committed environment file (.env) detected",
                        category=Category.HARDCODED_SECRET,
                        severity=Severity.CRITICAL,
                        file_path=str(path),
                        line=1,
                        column=1,
                        snippet=path.name,
                        message=f"Sensitive environment file '{path.name}' should not be committed to git.",
                        remediation="Add '.env' to .gitignore, remove from git index, and commit a sanitized '.env.example' instead.",
                    )
                )

        for line_no, line in enumerate(lines, start=1):
            if is_line_suppressed(line):
                # Check rule-specific suppression per rule below if a scoped tag is used
                pass

            matched_on_line = False
            for rule in SECRET_RULES:
                if is_line_suppressed(line, rule.rule_id):
                    continue
                match = rule.pattern.search(line)
                if match:
                    raw_secret = match.group(1)
                    if _is_placeholder(raw_secret):
                        continue
                    matched_on_line = True
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            category=Category.HARDCODED_SECRET,
                            severity=rule.severity,
                            file_path=str(path),
                            line=line_no,
                            column=match.start(1) + 1,
                            snippet=mask_secret(raw_secret),
                            message=rule.message,
                            remediation=rule.remediation,
                        )
                    )

            if matched_on_line:
                continue

            if is_line_suppressed(line, "SEC-008"):
                continue

            generic_match = _GENERIC_SECRET_ASSIGN_RE.search(line)
            if generic_match:
                var_name, candidate = generic_match.group(1), generic_match.group(2)
                entropy = shannon_entropy(candidate)
                if not _is_placeholder(candidate) and entropy >= self.entropy_threshold:
                    findings.append(
                        Finding(
                            rule_id="SEC-008",
                            title="High-entropy hardcoded credential assignment",
                            category=Category.HARDCODED_SECRET,
                            severity=Severity.HIGH,
                            file_path=str(path),
                            line=line_no,
                            column=generic_match.start(2) + 1,
                            snippet=f"{var_name}={mask_secret(candidate)}",
                            message=(
                                f"High-entropy string (H={entropy:.2f}) assigned to sensitive identifier '{var_name}'."
                            ),
                            remediation="Move credentials to environment variables or a secret manager.",
                        )
                    )

        return findings
