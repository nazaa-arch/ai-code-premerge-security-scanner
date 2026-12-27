# Changelog

All notable changes to **ai-code-premerge-security-scanner** are documented in this file.

## [1.0.0] - 2026-12-27 (`update`)

### Stable Release
- Promoted to stable `v1.0.0` release.

## [0.2.0] - 2026-12-24 (`update`)

### Added
- **Expanded Secret & Entropy Scanner (`SEC-009` – `SEC-011`)**:
  - Telegram Bot API token detection (`SEC-009`) and WhatsApp / Meta Cloud API Bearer token detection (`SEC-010`).
  - Committed `.env` file detection (`SEC-011`) while safely allowing `.env.example` / `.env.sample` / `.env.template`.
  - Shannon entropy score reporting on high-entropy generic secret assignments (`SEC-008`).
- **Upgraded Python AST SAST Rules (`PAT-PY-009`, `PAT-PY-010`)**:
  - Tracks `from ... import ... as ...` aliases so aliased calls (e.g. `from subprocess import run; run(..., shell=True)`) are still caught.
  - Detects hardcoded `0.0.0.0` network bindings (`PAT-PY-009`), `ssl._create_unverified_context()` TLS bypasses (`PAT-PY-006`), and dynamic scheme/host SSRF URL interpolation (`PAT-PY-010`).
- **Multi-Language SAST Rules (JS/TS, Shell, YAML, Dockerfile)**:
  - JS/TS comment filtering and `CRITICAL` escalation for `child_process.exec` with template-literal interpolation.
  - Shell script rules (`PAT-SH-001` – `PAT-SH-003`): `curl/wget | sh`, `rm -rf /` / `chmod 777`, and `-k`/`--insecure` TLS bypass.
  - YAML rules (`PAT-YAML-001` – `PAT-YAML-003`): pipe-to-shell in workflows, `privileged: true`, and `insecure_skip_verify: true`.
  - Dockerfile rules (`PAT-DOCKER-001` – `PAT-DOCKER-003`): `curl | sh`, `USER root` / missing non-root `USER`, and plaintext `ADD http://`.
- **Inline Suppression Engine (`premerge_scanner/detectors/suppression.py`)**:
  - Supports `# sentinel-ignore`, `# nosec`, `# premerge-ignore`, `//` variants, and rule-scoped directives (`# sentinel-ignore[PAT-PY-001]`).
- **Pytest & Ruff CI**:
  - Added comprehensive `pytest` suite (`tests/test_expert_sast.py`) and `ruff check` to GitHub Actions CI.

## [0.1.1] - 2026-12-19 (`update`)

### Added
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running `unittest` on Python 3.11 and 3.13.
- CI status, update (`2026-12-19`), and MIT license badges in `README.md`.
- Repository `update` label and topic metadata for automated maintenance tracking.

### Verified
- All unit tests pass cleanly with `python -m unittest discover -s tests -v`.

## [0.1.0] - Sabtu, 12 Desember 2026 (19.10 WIB)

### Added
- Initial MVP implementation for **AI-Generated Code Pre-Merge Security Scanner**.
