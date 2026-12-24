"""Inline suppression comment parsing for security findings."""

from __future__ import annotations

import re

_SUPPRESSION_RE = re.compile(
    r"""(?ix)
    (?:\#|//|<!--)\s*
    (?:sentinel-ignore|nosec|premerge-ignore)
    (?:\s*[\[(]?\s*([A-Za-z0-9_,-]+)\s*[\])]?)?
    """
)


def is_line_suppressed(line: str, rule_id: str | None = None) -> bool:
    """Return True if a source line carries an inline suppression directive.

    Supports `# sentinel-ignore`, `# nosec`, `# premerge-ignore` (and `//` variants),
    either globally on the line or scoped to specific rule IDs such as
    `# sentinel-ignore[PAT-PY-001]` or `# nosec SEC-001,SEC-002`.
    """
    for match in _SUPPRESSION_RE.finditer(line):
        scoped = match.group(1)
        if not scoped or rule_id is None:
            return True
        tokens = {tok.strip().upper() for tok in scoped.split(",") if tok.strip()}
        if not tokens or rule_id.upper() in tokens:
            return True
    return False
