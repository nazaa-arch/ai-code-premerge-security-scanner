"""Output formatters (text, JSON, SARIF 2.1.0, Markdown PR summary)."""

from __future__ import annotations

import json

from . import __version__
from .models import ScanResult, Severity

_SARIF_LEVEL_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def format_text(result: ScanResult) -> str:
    """Format scan findings as human-readable terminal text."""
    lines: list[str] = [
        "AI-Generated Code Pre-Merge Security Scanner",
        f"Target: {result.target} | Files scanned: {result.scanned_files}",
        "-" * 68,
    ]

    if not result.findings:
        lines.append("No security findings detected.")
    else:
        for finding in result.findings:
            sev = finding.severity.value.upper()
            lines.append(
                f"[{sev}] {finding.rule_id} {finding.file_path}:{finding.line} - {finding.title}"
            )
            if finding.message:
                lines.append(f"  Detail: {finding.message}")
            if finding.snippet:
                lines.append(f"  Code:   {finding.snippet}")
            if finding.remediation:
                lines.append(f"  Fix:    {finding.remediation}")
            lines.append("")

    counts = result.counts_by_severity()
    summary_parts = [f"{k}={v}" for k, v in counts.items() if v > 0]
    summary_str = ", ".join(summary_parts) if summary_parts else "none"
    status = "PASSED" if result.passed else "FAILED"
    threshold = result.fail_on.value if result.fail_on else "none"
    lines.append("-" * 68)
    lines.append(
        f"Status: {status} (threshold={threshold}, total={len(result.findings)}, breakdown: {summary_str})"
    )
    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    """Format scan result as pretty JSON."""
    return json.dumps(result.to_dict(), indent=2)


def format_markdown(result: ScanResult) -> str:
    """Format scan result as a GitHub Pull Request Markdown comment."""
    badge = "PASSED" if result.passed else "BLOCKED"
    threshold = result.fail_on.value.upper() if result.fail_on else "NONE"
    lines: list[str] = [
        f"### Pre-Merge AI Code Security Scan: **{badge}**",
        "",
        f"- **Files scanned:** {result.scanned_files}",
        f"- **Total findings:** {len(result.findings)}",
        f"- **Gate threshold:** `{threshold}`",
        "",
    ]

    if not result.findings:
        lines.append("No hallucinated packages, hardcoded secrets, or unsafe AI code patterns were detected.")
        return "\n".join(lines)

    lines.extend([
        "| Severity | Rule | Location | Issue | Remediation |",
        "| --- | --- | --- | --- | --- |",
    ])
    for finding in result.findings[:50]:
        loc = f"`{finding.file_path}:{finding.line}`"
        title = finding.title.replace("|", "\\|")
        fix = finding.remediation.replace("|", "\\|")
        lines.append(
            f"| **{finding.severity.value.upper()}** | `{finding.rule_id}` | {loc} | {title} | {fix} |"
        )
    if len(result.findings) > 50:
        lines.append(f"\n_Showing first 50 of {len(result.findings)} findings._")
    return "\n".join(lines)


def format_sarif(result: ScanResult) -> str:
    """Format scan result as SARIF v2.1.0 for GitHub Code Scanning."""
    rules_map: dict[str, dict[str, object]] = {}
    sarif_results: list[dict[str, object]] = []

    for finding in result.findings:
        if finding.rule_id not in rules_map:
            rules_map[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.message or finding.title},
                "help": {"text": finding.remediation or finding.title},
                "properties": {
                    "category": finding.category.value,
                    "severity": finding.severity.value,
                },
            }

        sarif_results.append({
            "ruleId": finding.rule_id,
            "level": _SARIF_LEVEL_MAP[finding.severity],
            "message": {"text": finding.message or finding.title},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.file_path},
                        "region": {
                            "startLine": max(1, finding.line),
                            "startColumn": max(1, finding.column),
                        },
                    }
                }
            ],
        })

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ai-code-premerge-security-scanner",
                        "version": __version__,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(payload, indent=2)


def format_report(result: ScanResult, fmt: str) -> str:
    """Render ScanResult in the requested output format."""
    normalized = fmt.strip().lower()
    if normalized == "text":
        return format_text(result)
    if normalized == "json":
        return format_json(result)
    if normalized == "sarif":
        return format_sarif(result)
    if normalized == "markdown":
        return format_markdown(result)
    raise ValueError(f"Unsupported format '{fmt}'. Choose from: text, json, sarif, markdown.")
