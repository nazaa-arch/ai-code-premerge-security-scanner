"""Core scan orchestration for pre-merge security analysis."""

from __future__ import annotations

import os
import subprocess
from dataclasses import replace
from pathlib import Path

from .config import load_config
from .detectors import PackageDetector, SecretDetector, UnsafePatternDetector
from .models import Finding, ScanConfig, ScanResult

BINARY_EXTENSIONS: frozenset[str] = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".7z", ".whl",
    ".exe", ".dll", ".so", ".dylib", ".pyc", ".pyo",
    ".mp3", ".mp4", ".wav", ".mov", ".sqlite", ".db",
})

SCANNABLE_FILENAMES: frozenset[str] = frozenset({
    "requirements.txt", "pyproject.toml", "package.json",
    ".env", ".env.local", ".env.production", "dockerfile",
})


def _is_ignored_path(path: Path, root: Path, ignore_dirs: tuple[str, ...]) -> bool:
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        rel_parts = path.parts
    return any(part in ignore_dirs for part in rel_parts)


def collect_files(target: Path, config: ScanConfig) -> list[Path]:
    """Collect candidate text/source files under target respecting ignore rules."""
    if target.is_file():
        return [target]
    if not target.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    collected: list[Path] = []
    ignore_set = set(config.ignore_dirs)

    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = sorted(d for d in dirnames if d not in ignore_set)
        current_dir = Path(dirpath)
        for fname in sorted(filenames):
            fpath = current_dir / fname
            if fpath.suffix.lower() in BINARY_EXTENSIONS:
                continue
            try:
                if fpath.stat().st_size > config.max_file_bytes:
                    continue
            except OSError:
                continue
            collected.append(fpath)

    return collected


def get_git_diff_files(repo_root: Path, base_ref: str) -> list[Path]:
    """Return existing files modified compared to `base_ref` using git diff."""
    cmd = ["git", "diff", "--name-only", "--diff-filter=ACMR", f"{base_ref}...HEAD"]
    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        # Fallback to two-dot diff when merge-base is unavailable (e.g. shallow clone)
        fallback = subprocess.run(
            ["git", "diff", "--name-only", "--diff-filter=ACMR", base_ref],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if fallback.returncode != 0:
            stderr = (fallback.stderr or proc.stderr).strip()
            raise RuntimeError(f"git diff failed for base '{base_ref}': {stderr}")
        output = fallback.stdout
    else:
        output = proc.stdout

    files: list[Path] = []
    for line in output.splitlines():
        rel = line.strip()
        if not rel:
            continue
        candidate = (repo_root / rel).resolve()
        if candidate.is_file():
            files.append(candidate)
    return files


def _read_text_safe(path: Path) -> str | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


def _normalize_finding_path(finding: Finding, root: Path) -> Finding:
    try:
        rel = Path(finding.file_path).resolve().relative_to(root.resolve())
        return replace(finding, file_path=rel.as_posix())
    except ValueError:
        return replace(finding, file_path=Path(finding.file_path).as_posix())


def scan_paths(
    target: str | Path = ".",
    *,
    config: ScanConfig | None = None,
    explicit_files: list[Path] | None = None,
    diff_base: str | None = None,
) -> ScanResult:
    """Run package, secret, and unsafe-pattern detectors against target."""
    target_path = Path(target).resolve()
    root_dir = target_path.parent if target_path.is_file() else target_path
    active_config = config or load_config(base_dir=root_dir)
    errors: list[str] = []

    if explicit_files is not None:
        files = [
            f.resolve()
            for f in explicit_files
            if f.is_file() and not _is_ignored_path(f.resolve(), root_dir, active_config.ignore_dirs)
        ]
    elif diff_base:
        diff_files = get_git_diff_files(root_dir, diff_base)
        files = [
            f
            for f in diff_files
            if not _is_ignored_path(f, root_dir, active_config.ignore_dirs)
            and f.suffix.lower() not in BINARY_EXTENSIONS
        ]
    else:
        files = collect_files(target_path, active_config)

    pkg_detector = PackageDetector(
        allowed_packages=active_config.allowed_packages,
        online=active_config.online,
        check_undeclared_imports=active_config.check_undeclared_imports,
    )
    secret_detector = SecretDetector()
    pattern_detector = UnsafePatternDetector()

    findings: list[Finding] = []
    # In diff mode, still include workspace manifests so undeclared-import checks have context
    package_files = list(files)
    if diff_base or explicit_files is not None:
        for manifest_name in ("requirements.txt", "pyproject.toml", "package.json"):
            manifest_path = root_dir / manifest_name
            if manifest_path.is_file() and manifest_path not in package_files:
                package_files.append(manifest_path)

    findings.extend(pkg_detector.scan_workspace(root_dir, package_files))

    for file_path in files:
        text = _read_text_safe(file_path)
        if text is None:
            continue
        findings.extend(secret_detector.scan_file(file_path, text))
        findings.extend(pattern_detector.scan_file(file_path, text))

    ignore_rules = set(active_config.ignore_rules)
    filtered = [
        _normalize_finding_path(f, root_dir)
        for f in findings
        if f.rule_id not in ignore_rules
    ]
    filtered.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))

    return ScanResult(
        target=str(target),
        scanned_files=len(files),
        findings=filtered,
        fail_on=active_config.fail_on,
        errors=errors,
    )
