"""Configuration loading for `.premerge-scanner.json`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import ScanConfig, Severity

DEFAULT_CONFIG_FILENAME = ".premerge-scanner.json"


def parse_severity(value: str | None) -> Severity | None:
    """Parse severity string into Severity or None when 'none'."""
    if value is None:
        return None
    normalized = value.strip().lower()
    if normalized in ("none", "off", "false", ""):
        return None
    try:
        return Severity(normalized)
    except ValueError as exc:
        valid = ", ".join([s.value for s in Severity] + ["none"])
        raise ValueError(f"Invalid severity '{value}'. Expected one of: {valid}") from exc


def load_config(config_path: str | Path | None = None, base_dir: str | Path = ".") -> ScanConfig:
    """Load configuration from an explicit path or `.premerge-scanner.json` in base_dir."""
    path: Path | None = None
    if config_path is not None:
        path = Path(config_path)
        if not path.is_file():
            raise FileNotFoundError(f"Config file not found: {path}")
    else:
        candidate = Path(base_dir) / DEFAULT_CONFIG_FILENAME
        if candidate.is_file():
            path = candidate

    if path is None:
        return ScanConfig()

    raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Config file must contain a JSON object: {path}")

    default = ScanConfig()
    fail_on = (
        parse_severity(str(raw["fail_on"]))
        if "fail_on" in raw
        else default.fail_on
    )
    ignore_dirs = tuple(str(x) for x in raw.get("ignore_dirs", default.ignore_dirs))
    allowed_packages = tuple(str(x).lower() for x in raw.get("allowed_packages", ()))
    ignore_rules = tuple(str(x) for x in raw.get("ignore_rules", ()))

    return ScanConfig(
        fail_on=fail_on,
        online=bool(raw.get("online", default.online)),
        max_file_bytes=int(raw.get("max_file_bytes", default.max_file_bytes)),
        ignore_dirs=ignore_dirs,
        allowed_packages=allowed_packages,
        ignore_rules=ignore_rules,
        check_undeclared_imports=bool(
            raw.get("check_undeclared_imports", default.check_undeclared_imports)
        ),
    )
