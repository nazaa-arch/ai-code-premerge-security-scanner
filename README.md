# AI-Generated Code Pre-Merge Security Scanner

[![CI](https://github.com/nazaa-arch/ai-code-premerge-security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/ai-code-premerge-security-scanner/actions/workflows/ci.yml) ![Version](https://img.shields.io/badge/version-0.2.0-blue.svg) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--24-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

A zero-dependency Python multi-language SAST, secret/entropy, and hallucinated-package pre-merge security scanner built for engineering teams to catch accidental `.env`/secret leaks, SQL/shell/XSS/SSRF injection, insecure deserialization, and unsafe AI-generated code before pull requests merge.

## Key Features

1. **Secret & Shannon-Entropy Scanner (`SEC-001` – `SEC-011`)**
   - High-precision provider rules: AWS (`AKIA`/`ASIA`), GitHub (`ghp_`/`github_pat_`), OpenAI/Anthropic (`sk-`), Google/Gemini (`AIza...`), Slack (`xox...`), Telegram Bot tokens, WhatsApp/Meta Bearer tokens (`EAA...`), PEM private keys, and Postgres/MySQL/Mongo/Redis URIs with embedded passwords.
   - Committed `.env` file detection (`SEC-011`) while allowing sanitized `.env.example` / `.env.sample` / `.env.template` files.
   - Shannon entropy scoring (`SEC-008`) for generic credential assignments with placeholder filtering and automatic secret redaction in logs (`ghp_...m3N4`).
2. **Multi-Language SAST (`PAT-PY-*`, `PAT-JS-*`, `PAT-SH-*`, `PAT-YAML-*`, `PAT-DOCKER-*`)**
   - **Python AST (zero comment/docstring false positives)**: `eval`/`exec`, `os.system`/`os.popen`, `subprocess.*(..., shell=True)` (including aliased imports), `pickle.loads`/`marshal.loads`, `yaml.load` without `SafeLoader`, `verify=False` & `ssl._create_unverified_context()`, SQL injection in `.execute()` (f-strings, `%`, `+`, `.format()`), hardcoded `0.0.0.0` bindings, weak `md5`/`sha1`, and dynamic-host SSRF URL interpolation.
   - **JS/TS**: `eval`/`new Function`, `dangerouslySetInnerHTML`/`.innerHTML`, `child_process.exec` (escalated to `CRITICAL` on template-literal interpolation), and `rejectUnauthorized: false`, with comment filtering.
   - **Shell / YAML / Dockerfile**: `curl/wget | sh`, `rm -rf /`, `chmod 777`, TLS bypass flags, Kubernetes `privileged: true`, `USER root` or missing non-root `USER`, and plaintext `ADD http://`.
3. **Hallucinated & Slopsquatted Package Detection (`PKG-001` – `PKG-008`)**
   - Detects LLM-hallucinated packages, Damerau-Levenshtein typosquatting against PyPI/npm, undeclared imports, and optional `--online` registry verification.
4. **PR Diff Mode, SARIF 2.1.0, Markdown PR Comments & Inline Suppression**
   - `--diff-base origin/main` scans only PR-modified files.
   - `--format sarif` outputs GitHub Code Scanning SARIF v2.1.0; `--format markdown` outputs a PR comment table; `--fail-on critical|high|medium|low|none` enforces CI exit-code gates (`0` pass, `1` blocked, `2` error).
   - Inline suppressions: `# sentinel-ignore`, `# nosec`, `# premerge-ignore` (plus `//` variants and rule-scoped `# sentinel-ignore[PAT-PY-001]`).

## Installation & Quick Start

Requires **Python 3.11+** with zero third-party runtime dependencies:

```bash
# Scan the current repository
python -m premerge_scanner .

# Diff-aware PR scan failing on high or critical findings
python -m premerge_scanner . --diff-base origin/main --fail-on high

# Generate SARIF 2.1.0 for GitHub Code Scanning
python -m premerge_scanner . --format sarif --output premerge-results.sarif

# Generate GitHub PR Markdown comment
python -m premerge_scanner . --format markdown

# Optional editable install for the `premerge-scan` console script
pip install -e .
premerge-scan . --format json
```

## Development & Testing

```bash
pip install -e ".[dev]"
ruff check premerge_scanner tests
pytest -v
```

## License

MIT License — Copyright (c) 2026 Muhammad Naza Firmansyah. See [LICENSE](LICENSE).
