# AI-Generated Code Pre-Merge Security Scanner

[![CI](https://github.com/nazaa-arch/ai-code-premerge-security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/ai-code-premerge-security-scanner/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

A zero-dependency Python CLI + GitHub Actions pre-merge gate and TypeScript/Next.js inspection dashboard built to catch security issues commonly introduced by AI coding assistants before pull requests are merged.

## Why This Exists

Industry reports highlight that ~90% of engineering teams encounter issues in AI-generated code while ~40% lack dedicated pre-merge scanning ([AIGovernance.com](https://aigovernance.com/news/only-37-of-firms-govern-mcp-connections-as-agent-incidents-hit-81)). Coding assistants routinely introduce **hallucinated / slopsquatted dependencies**, **hardcoded credentials**, and **unsafe execution sinks** (e.g., `shell=True`, `pickle.loads`, f-string SQL queries, `eval()`, `dangerouslySetInnerHTML`).

This starter repository provides:
- **Zero-install Python Standard Library Scanner (`premerge_scanner`)**: Runs immediately with Python 3.11+ (`python -m premerge_scanner`) with zero third-party `pip` dependencies.
- **GitHub Actions CI Workflow (`.github/workflows/premerge-security-scan.yml`)**: Scans PR diffs (`--diff-base`), uploads SARIF v2.1.0 alerts to GitHub Code Scanning, posts a Markdown PR summary, and blocks merges above a configurable severity threshold.
- **TypeScript + Next.js Interactive Dashboard (`src/`)**: Mirrors the core rule engine in TypeScript so teams can test snippets, inspect findings, and preview merge-gate decisions locally.

## Key Features

1. **Hallucinated & Slopsquatted Package Detection (`PKG-001` – `PKG-008`)**
   - Detects known LLM-hallucinated package names (`huggingface-cli-tools`, `fast-json-parser-pro`, etc.).
   - Flags typosquatted dependencies using Levenshtein edit distance against popular PyPI and npm ecosystems (e.g., `reqeusts`, `axois`).
   - Flags suspicious AI-generated naming patterns and unencrypted `http://` dependency URLs.
   - Detects undeclared third-party imports in Python (via `ast`) and JS/TS compared against `requirements.txt`, `pyproject.toml`, and `package.json`.
   - Optional `--online` flag verifies unknown packages against live PyPI and npm registry APIs.
2. **Hardcoded Secret & Credential Detection (`SEC-001` – `SEC-008`)**
   - Detects AWS keys, GitHub PATs, LLM/API `sk-` tokens, Google API keys, Slack tokens, PEM private keys, and database URIs with embedded passwords.
   - Uses Shannon entropy filtering for generic secret assignments while ignoring obvious placeholders.
   - Redacts matched secrets in output (`ghp_...abcd`) so CI logs never expose raw credentials.
3. **Unsafe AI Code Pattern Detection (`PAT-PY-*`, `PAT-JS-*`)**
   - Python AST checks for `eval()`/`exec()`, `os.system()`, `subprocess.*(..., shell=True)`, `pickle.loads()`, unsafe `yaml.load()`, `verify=False`, weak `md5`/`sha1`, and SQL injection via formatted `.execute()` queries.
   - JS/TS checks for `eval()`/`new Function()`, `dangerouslySetInnerHTML`/`.innerHTML`, `child_process.exec()`, and `rejectUnauthorized: false`.
4. **Suppression & Config**
   - Inline `# premerge-ignore` or `// premerge-ignore` comments for intentional exceptions.
   - Configurable `.premerge-scanner.json` (`fail_on`, `allowed_packages`, `ignore_rules`, `ignore_dirs`).

## Architecture

```text
ai-code-premerge-security-scanner/
├── premerge_scanner/           # Zero-dependency Python stdlib scanner
│   ├── __init__.py
│   ├── __main__.py             # `python -m premerge_scanner` entrypoint
│   ├── cli.py                  # CLI flags, exit codes (0 pass, 1 blocked, 2 error)
│   ├── config.py               # `.premerge-scanner.json` loader
│   ├── models.py               # Severity, Category, Finding, ScanConfig, ScanResult
│   ├── reporters.py            # text, json, sarif (v2.1.0), markdown formatters
│   ├── scanner.py              # File discovery, git diff integration, orchestration
│   └── detectors/
│       ├── packages.py         # Hallucinated packages, typosquatting, undeclared imports
│       ├── secrets.py          # Provider regexes, Shannon entropy, secret masking
│       └── patterns.py         # Python AST + JS/TS unsafe code detectors
├── src/                        # TypeScript + Next.js starter dashboard
│   ├── lib/
│   │   ├── rules.ts            # Shared TypeScript rule definitions
│   │   └── scanner.ts          # Browser/Node-compatible snippet scanner
│   └── app/
│       ├── layout.tsx
│       ├── globals.css
│       └── page.tsx            # Interactive Pre-Merge Security Gate UI
├── .github/workflows/
│   └── premerge-security-scan.yml
├── tests/                      # Python unittest suite
├── .premerge-scanner.json
└── pyproject.toml
```

## Installation & Quick Start

### Python CLI (Zero Dependencies)

Requires **Python 3.11+**. No `pip install` needed:

```bash
# Scan the current repository
python -m premerge_scanner .

# Scan only files changed in a PR relative to main, failing on high or critical findings
python -m premerge_scanner . --diff-base origin/main --fail-on high

# Output SARIF v2.1.0 for GitHub Code Scanning
python -m premerge_scanner . --format sarif --output premerge-results.sarif

# Output Markdown summary for PR comments
python -m premerge_scanner . --format markdown

# Enable live PyPI / npm registry checks for unknown packages
python -m premerge_scanner . --online
```

Optional editable install for the `premerge-scan` console script:

```bash
pip install -e .
premerge-scan . --format json
```

### Next.js / TypeScript Dashboard (Optional UI)

```bash
npm install
npm run dev
```

Open `http://localhost:3000` to test AI-generated Python, TypeScript, and `requirements.txt` snippets interactively.

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — Copyright (c) 2026 Muhammad Naza Firmansyah. See [LICENSE](LICENSE).
