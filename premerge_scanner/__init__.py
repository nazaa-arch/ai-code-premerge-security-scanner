"""AI-Generated Code Pre-Merge Security Scanner."""

from .models import Category, Finding, ScanConfig, ScanResult, Severity
from .scanner import scan_paths

__all__ = [
    "Category",
    "Finding",
    "ScanConfig",
    "ScanResult",
    "Severity",
    "scan_paths",
]

__version__ = "0.1.0"
