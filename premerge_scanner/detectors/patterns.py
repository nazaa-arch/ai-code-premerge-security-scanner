"""Unsafe AI-generated code pattern detection for Python (AST) and JS/TS."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from ..models import Category, Finding, Severity


@dataclass(frozen=True)
class RegexPatternRule:
    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    message: str
    remediation: str


JS_UNSAFE_RULES: tuple[RegexPatternRule, ...] = (
    RegexPatternRule(
        rule_id="PAT-JS-001",
        title="Dynamic code execution via eval() or new Function()",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()"),
        message="Dynamic JS code execution exposes applications to XSS and RCE.",
        remediation="Replace eval()/Function() with structured JSON parsing or explicit dispatch maps.",
    ),
    RegexPatternRule(
        rule_id="PAT-JS-002",
        title="Unsafe HTML injection sink",
        severity=Severity.HIGH,
        pattern=re.compile(r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=)"),
        message="Raw HTML injection can introduce Cross-Site Scripting (XSS) vulnerabilities.",
        remediation="Render escaped text or sanitize HTML with a vetted sanitizer such as DOMPurify.",
    ),
    RegexPatternRule(
        rule_id="PAT-JS-003",
        title="Shell command execution via child_process.exec",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(?:child_process\.)?(?:exec|execSync)\s*\("),
        message="Shell-based process execution risks command injection if arguments include user input.",
        remediation="Use execFile/spawn with an explicit argument array and shell=false.",
    ),
    RegexPatternRule(
        rule_id="PAT-JS-004",
        title="TLS certificate verification disabled",
        severity=Severity.HIGH,
        pattern=re.compile(r"rejectUnauthorized\s*:\s*false"),
        message="Disabling TLS certificate validation enables man-in-the-middle attacks.",
        remediation="Remove rejectUnauthorized: false and configure proper CA certificates.",
    ),
)

_SQL_KEYWORDS_RE = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\b", re.I)


class _PythonAstVisitor(ast.NodeVisitor):
    """AST visitor detecting common unsafe patterns in AI-generated Python code."""

    def __init__(self, path: Path, lines: list[str]) -> None:
        self.path = path
        self.lines = lines
        self.findings: list[Finding] = []

    def _snippet(self, lineno: int) -> str:
        if 0 < lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()[:140]
        return ""

    def _is_ignored(self, lineno: int) -> bool:
        if 0 < lineno <= len(self.lines):
            return "premerge-ignore" in self.lines[lineno - 1]
        return False

    def _add(
        self,
        node: ast.AST,
        *,
        rule_id: str,
        title: str,
        severity: Severity,
        message: str,
        remediation: str,
    ) -> None:
        lineno = getattr(node, "lineno", 1)
        if self._is_ignored(lineno):
            return
        col = getattr(node, "col_offset", 0) + 1
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                category=Category.UNSAFE_PATTERN,
                severity=severity,
                file_path=str(self.path),
                line=lineno,
                column=col,
                snippet=self._snippet(lineno),
                message=message,
                remediation=remediation,
            )
        )

    def visit_Call(self, node: ast.Call) -> None:
        func_name = self._call_name(node.func)

        if func_name in {"eval", "exec"}:
            self._add(
                node,
                rule_id="PAT-PY-001",
                title=f"Arbitrary code execution via {func_name}()",
                severity=Severity.HIGH,
                message=f"Calling {func_name}() on dynamic strings can lead to remote code execution.",
                remediation="Use ast.literal_eval() for literals or explicit function/operator dispatch.",
            )

        elif func_name in {"os.system", "os.popen"}:
            self._add(
                node,
                rule_id="PAT-PY-002",
                title=f"Shell command execution via {func_name}()",
                severity=Severity.HIGH,
                message=f"{func_name}() invokes a subshell and is prone to command injection.",
                remediation="Use subprocess.run([...], shell=False, check=True) with an argument list.",
            )

        elif func_name in {
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_call",
            "subprocess.check_output",
        }:
            if self._has_kwarg_true(node, "shell"):
                self._add(
                    node,
                    rule_id="PAT-PY-003",
                    title="Subprocess invoked with shell=True",
                    severity=Severity.HIGH,
                    message=f"{func_name}(..., shell=True) enables shell injection when inputs are untrusted.",
                    remediation="Pass an argument list and omit shell=True (default is shell=False).",
                )

        elif func_name in {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load"}:
            self._add(
                node,
                rule_id="PAT-PY-004",
                title=f"Unsafe deserialization via {func_name}()",
                severity=Severity.CRITICAL,
                message=f"{func_name}() can execute arbitrary code when loading untrusted data.",
                remediation="Use JSON or another safe data-only serialization format.",
            )

        elif func_name == "yaml.load":
            if not self._uses_safe_yaml_loader(node):
                self._add(
                    node,
                    rule_id="PAT-PY-005",
                    title="Unsafe yaml.load() without SafeLoader",
                    severity=Severity.HIGH,
                    message="yaml.load() without SafeLoader can instantiate arbitrary Python objects.",
                    remediation="Replace with yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                )

        elif func_name in {
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.delete",
            "requests.request",
            "httpx.get",
            "httpx.post",
            "httpx.Client",
            "httpx.AsyncClient",
        }:
            if self._has_kwarg_false(node, "verify"):
                self._add(
                    node,
                    rule_id="PAT-PY-006",
                    title="TLS certificate verification disabled (verify=False)",
                    severity=Severity.HIGH,
                    message="Disabling SSL/TLS verification exposes network traffic to interception.",
                    remediation="Remove verify=False and supply a valid CA bundle if needed.",
                )

        elif func_name in {"hashlib.md5", "hashlib.sha1"}:
            if not self._has_kwarg_false(node, "usedforsecurity"):
                self._add(
                    node,
                    rule_id="PAT-PY-007",
                    title=f"Weak hash algorithm ({func_name})",
                    severity=Severity.MEDIUM,
                    message=f"{func_name} is cryptographically broken for security-sensitive hashing.",
                    remediation="Use hashlib.sha256/sha512 or pass usedforsecurity=False for non-security checksums.",
                )

        elif isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executemany"}:
            if node.args and self._looks_like_sql_injection(node.args[0]):
                self._add(
                    node,
                    rule_id="PAT-PY-008",
                    title="Potential SQL injection via formatted query string",
                    severity=Severity.CRITICAL,
                    message="Dynamic SQL built with f-strings, %, or + passed directly to .execute().",
                    remediation="Use parameterized queries (e.g. cursor.execute(sql, (param,))).",
                )

        self.generic_visit(node)

    @staticmethod
    def _call_name(func: ast.expr) -> str:
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            return f"{func.value.id}.{func.attr}"
        return ""

    @staticmethod
    def _has_kwarg_true(node: ast.Call, name: str) -> bool:
        for kw in node.keywords:
            if kw.arg == name and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                return True
        return False

    @staticmethod
    def _has_kwarg_false(node: ast.Call, name: str) -> bool:
        for kw in node.keywords:
            if kw.arg == name and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                return True
        return False

    @staticmethod
    def _uses_safe_yaml_loader(node: ast.Call) -> bool:
        for kw in node.keywords:
            if kw.arg == "Loader":
                if isinstance(kw.value, ast.Attribute) and kw.value.attr in {"SafeLoader", "CSafeLoader"}:
                    return True
                if isinstance(kw.value, ast.Name) and kw.value.id in {"SafeLoader", "CSafeLoader"}:
                    return True
        return False

    @staticmethod
    def _looks_like_sql_injection(arg: ast.expr) -> bool:
        if isinstance(arg, ast.JoinedStr):
            parts = [
                v.value for v in arg.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
            ]
            return bool(_SQL_KEYWORDS_RE.search(" ".join(parts)))
        if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Mod, ast.Add)):
            if isinstance(arg.left, ast.Constant) and isinstance(arg.left.value, str):
                return bool(_SQL_KEYWORDS_RE.search(arg.left.value))
        if (
            isinstance(arg, ast.Call)
            and isinstance(arg.func, ast.Attribute)
            and arg.func.attr == "format"
            and isinstance(arg.func.value, ast.Constant)
            and isinstance(arg.func.value.value, str)
        ):
            return bool(_SQL_KEYWORDS_RE.search(arg.func.value.value))
        return False


class UnsafePatternDetector:
    """Scans Python, JavaScript, and TypeScript files for unsafe code patterns."""

    def scan_file(self, path: Path, text: str) -> list[Finding]:
        suffix = path.suffix.lower()
        if suffix == ".py":
            return self._scan_python(path, text)
        if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            return self._scan_js(path, text)
        return []

    def _scan_python(self, path: Path, text: str) -> list[Finding]:
        try:
            tree = ast.parse(text, filename=str(path))
        except SyntaxError:
            return []
        visitor = _PythonAstVisitor(path, text.splitlines())
        visitor.visit(tree)
        return visitor.findings

    def _scan_js(self, path: Path, text: str) -> list[Finding]:
        findings: list[Finding] = []
        lines = text.splitlines()
        for line_no, line in enumerate(lines, start=1):
            if "premerge-ignore" in line:
                continue
            for rule in JS_UNSAFE_RULES:
                match = rule.pattern.search(line)
                if match:
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            category=Category.UNSAFE_PATTERN,
                            severity=rule.severity,
                            file_path=str(path),
                            line=line_no,
                            column=match.start() + 1,
                            snippet=line.strip()[:140],
                            message=rule.message,
                            remediation=rule.remediation,
                        )
                    )
        return findings
