"""Multi-language SAST unsafe pattern detection (Python AST, JS/TS, Shell, YAML, Dockerfile)."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from ..models import Category, Finding, Severity
from .suppression import is_line_suppressed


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

_JS_TEMPLATE_EXEC_RE = re.compile(r"\b(?:child_process\.)?(?:exec|execSync)\s*\(\s*`[^`]*\$\{")

SHELL_UNSAFE_RULES: tuple[RegexPatternRule, ...] = (
    RegexPatternRule(
        rule_id="PAT-SH-001",
        title="Remote script piped directly to shell (curl/wget | sh)",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I),
        message="Piping remote HTTP responses directly into a shell allows arbitrary code execution.",
        remediation="Download the script, verify its SHA-256 checksum or GPG signature, then execute it.",
    ),
    RegexPatternRule(
        rule_id="PAT-SH-002",
        title="Destructive root deletion or world-writable permissions",
        severity=Severity.HIGH,
        pattern=re.compile(r"(?:\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/\s*(?:\*|$)|chmod\s+(?:-R\s+)?777\b)"),
        message="Destructive recursive root deletion or chmod 777 introduces severe integrity/security risk.",
        remediation="Scope rm targets to explicit non-root directories and use least-privilege permissions (e.g. 755/640).",
    ),
    RegexPatternRule(
        rule_id="PAT-SH-003",
        title="TLS certificate verification disabled in shell download",
        severity=Severity.HIGH,
        pattern=re.compile(r"\b(?:curl\b[^\n]*(?:\s-k\b|\s--insecure\b)|wget\b[^\n]*\s--no-check-certificate\b)"),
        message="Disabling TLS certificate checks allows man-in-the-middle tampering.",
        remediation="Remove -k/--insecure/--no-check-certificate and trust the proper CA bundle.",
    ),
)

YAML_UNSAFE_RULES: tuple[RegexPatternRule, ...] = (
    RegexPatternRule(
        rule_id="PAT-YAML-001",
        title="Remote pipe-to-shell command inside YAML workflow/config",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I),
        message="Executing remote scripts via pipe-to-shell inside CI/CD or infrastructure YAML risks supply-chain compromise.",
        remediation="Pin verified actions/packages or download and verify checksums before execution.",
    ),
    RegexPatternRule(
        rule_id="PAT-YAML-002",
        title="Privileged container security context enabled",
        severity=Severity.HIGH,
        pattern=re.compile(r"^\s*(?:privileged|allowPrivilegeEscalation)\s*:\s*true\b", re.I),
        message="Running containers in privileged mode grants near-host root capabilities.",
        remediation="Set privileged: false and allowPrivilegeEscalation: false with minimal Linux capabilities.",
    ),
    RegexPatternRule(
        rule_id="PAT-YAML-003",
        title="TLS verification disabled in YAML configuration",
        severity=Severity.HIGH,
        pattern=re.compile(r"^\s*(?:insecure_skip_verify|tls_insecure_skip_verify|ssl_verify)\s*:\s*(?:true|false)\b", re.I),
        message="YAML configuration disables TLS certificate validation.",
        remediation="Enable strict TLS verification and configure trusted CA certificates.",
    ),
)

_SQL_KEYWORDS_RE = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE)\b", re.I)
_DOCKER_PIPE_SHELL_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I)
_DOCKER_HTTP_ADD_RE = re.compile(r"^\s*ADD\s+http://", re.I)
_DOCKER_USER_RE = re.compile(r"^\s*USER\s+(\S+)", re.I)
_DOCKER_FROM_RE = re.compile(r"^\s*FROM\s+", re.I)
_DOCKER_RUNTIME_RE = re.compile(r"^\s*(?:CMD|ENTRYPOINT)\s+", re.I)


class _PythonAstVisitor(ast.NodeVisitor):
    """AST visitor detecting unsafe patterns in Python code without comment false positives."""

    def __init__(self, path: Path, lines: list[str]) -> None:
        self.path = path
        self.lines = lines
        self.findings: list[Finding] = []
        self._import_aliases: dict[str, str] = {}

    def _snippet(self, lineno: int) -> str:
        if 0 < lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()[:140]
        return ""

    def _is_ignored(self, lineno: int, rule_id: str) -> bool:
        if 0 < lineno <= len(self.lines):
            return is_line_suppressed(self.lines[lineno - 1], rule_id)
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
        if self._is_ignored(lineno, rule_id):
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

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name
            self._import_aliases[bound] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name
                self._import_aliases[bound] = f"{node.module}.{alias.name}"
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        # Detect hardcoded bind to all interfaces: host = "0.0.0.0"
        if isinstance(node.value, ast.Constant) and node.value.value == "0.0.0.0":
            for target in node.targets:
                if isinstance(target, ast.Name) and any(
                    tok in target.id.lower() for tok in ("host", "bind", "addr", "listen")
                ):
                    self._add(
                        node,
                        rule_id="PAT-PY-009",
                        title="Hardcoded bind to all network interfaces (0.0.0.0)",
                        severity=Severity.MEDIUM,
                        message=f"Variable '{target.id}' binds directly to '0.0.0.0', exposing the service on all interfaces.",
                        remediation="Default to '127.0.0.1' and allow overriding via an environment variable.",
                    )
        self.generic_visit(node)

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

        elif func_name == "ssl._create_unverified_context":
            self._add(
                node,
                rule_id="PAT-PY-006",
                title="TLS certificate verification disabled (unverified SSL context)",
                severity=Severity.HIGH,
                message="ssl._create_unverified_context() bypasses TLS certificate verification.",
                remediation="Use ssl.create_default_context() with a valid CA bundle.",
            )

        elif func_name in {
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.delete",
            "requests.patch",
            "requests.request",
            "httpx.get",
            "httpx.post",
            "httpx.put",
            "httpx.delete",
            "httpx.Client",
            "httpx.AsyncClient",
            "urllib.request.urlopen",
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
            if node.args and self._looks_like_ssrf_url(node.args[0]):
                self._add(
                    node,
                    rule_id="PAT-PY-010",
                    title="Potential SSRF via dynamic host/scheme URL interpolation",
                    severity=Severity.HIGH,
                    message=f"{func_name}() receives a URL whose scheme or host is dynamically interpolated.",
                    remediation="Validate URLs against an explicit host allowlist and block private/link-local IP ranges.",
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

        # Hardcoded 0.0.0.0 bind in call kwargs (app.run(host="0.0.0.0"), uvicorn.run(..., host="0.0.0.0"))
        # or tuple arg (sock.bind(("0.0.0.0", 8080)))
        if self._has_bind_all_interfaces(node):
            self._add(
                node,
                rule_id="PAT-PY-009",
                title="Hardcoded bind to all network interfaces (0.0.0.0)",
                severity=Severity.MEDIUM,
                message="Binding to '0.0.0.0' exposes the server on every network interface.",
                remediation="Bind to '127.0.0.1' by default and configure public bindings via environment variables.",
            )

        self.generic_visit(node)

    def _call_name(self, func: ast.expr) -> str:
        if isinstance(func, ast.Name):
            return self._import_aliases.get(func.id, func.id)
        if isinstance(func, ast.Attribute):
            parts: list[str] = [func.attr]
            cur = func.value
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                root = self._import_aliases.get(cur.id, cur.id)
                parts.append(root)
                return ".".join(reversed(parts))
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
    def _has_bind_all_interfaces(node: ast.Call) -> bool:
        for kw in node.keywords:
            if (
                kw.arg in {"host", "bind", "listen"}
                and isinstance(kw.value, ast.Constant)
                and kw.value.value == "0.0.0.0"
            ):
                return True
        if isinstance(node.func, ast.Attribute) and node.func.attr == "bind" and node.args:
            first = node.args[0]
            if (
                isinstance(first, ast.Tuple)
                and first.elts
                and isinstance(first.elts[0], ast.Constant)
                and first.elts[0].value == "0.0.0.0"
            ):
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
        if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod | ast.Add):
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

    @staticmethod
    def _looks_like_ssrf_url(arg: ast.expr) -> bool:
        """Detect dynamic scheme/host interpolation like f'http://{host}/...'."""
        if isinstance(arg, ast.JoinedStr) and arg.values:
            first = arg.values[0]
            if isinstance(first, ast.FormattedValue):
                return True
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                if re.fullmatch(r"https?://", first.value.strip(), re.I):
                    return True
        return False


def _is_dockerfile(path: Path) -> bool:
    name = path.name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


class UnsafePatternDetector:
    """Scans Python, JS/TS, Shell, YAML, and Dockerfile files for unsafe code patterns."""

    def scan_file(self, path: Path, text: str) -> list[Finding]:
        suffix = path.suffix.lower()
        if _is_dockerfile(path):
            return self._scan_dockerfile(path, text)
        if suffix == ".py":
            return self._scan_python(path, text)
        if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            return self._scan_js(path, text)
        if suffix in {".sh", ".bash", ".zsh"}:
            return self._scan_shell(path, text)
        if suffix in {".yml", ".yaml"}:
            return self._scan_yaml(path, text)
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
        in_block_comment = False

        for line_no, line in enumerate(lines, start=1):
            stripped = line.strip()
            if in_block_comment:
                if "*/" in stripped:
                    in_block_comment = False
                continue
            if stripped.startswith("/*"):
                if "*/" not in stripped:
                    in_block_comment = True
                continue
            if stripped.startswith("//") or stripped.startswith("*"):
                continue

            for rule in JS_UNSAFE_RULES:
                if is_line_suppressed(line, rule.rule_id):
                    continue
                match = rule.pattern.search(line)
                if match:
                    severity = rule.severity
                    title = rule.title
                    if rule.rule_id == "PAT-JS-003" and _JS_TEMPLATE_EXEC_RE.search(line):
                        severity = Severity.CRITICAL
                        title = "Shell command injection via child_process.exec template literal"
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=title,
                            category=Category.UNSAFE_PATTERN,
                            severity=severity,
                            file_path=str(path),
                            line=line_no,
                            column=match.start() + 1,
                            snippet=stripped[:140],
                            message=rule.message,
                            remediation=rule.remediation,
                        )
                    )
        return findings

    def _scan_shell(self, path: Path, text: str) -> list[Finding]:
        findings: list[Finding] = []
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for rule in SHELL_UNSAFE_RULES:
                if is_line_suppressed(line, rule.rule_id):
                    continue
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
                            snippet=stripped[:140],
                            message=rule.message,
                            remediation=rule.remediation,
                        )
                    )
        return findings

    def _scan_yaml(self, path: Path, text: str) -> list[Finding]:
        findings: list[Finding] = []
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for rule in YAML_UNSAFE_RULES:
                if is_line_suppressed(line, rule.rule_id):
                    continue
                match = rule.pattern.search(line)
                if match:
                    # For PAT-YAML-003, only flag insecure settings (insecure_skip_verify: true or ssl_verify: false)
                    if rule.rule_id == "PAT-YAML-003":
                        low = stripped.lower()
                        if "ssl_verify" in low and "true" in low:
                            continue
                        if "insecure_skip_verify" in low and "false" in low:
                            continue
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            category=Category.UNSAFE_PATTERN,
                            severity=rule.severity,
                            file_path=str(path),
                            line=line_no,
                            column=match.start() + 1,
                            snippet=stripped[:140],
                            message=rule.message,
                            remediation=rule.remediation,
                        )
                    )
        return findings

    def _scan_dockerfile(self, path: Path, text: str) -> list[Finding]:
        findings: list[Finding] = []
        lines = text.splitlines()
        has_from = False
        has_runtime = False
        last_user: tuple[int, str] | None = None
        last_from_line = 1

        for line_no, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if _DOCKER_FROM_RE.match(line):
                has_from = True
                last_from_line = line_no
                last_user = None  # Reset per build stage

            if _DOCKER_RUNTIME_RE.match(line):
                has_runtime = True

            user_match = _DOCKER_USER_RE.match(line)
            if user_match:
                last_user = (line_no, user_match.group(1).strip())

            if not is_line_suppressed(line, "PAT-DOCKER-001"):
                pipe_match = _DOCKER_PIPE_SHELL_RE.search(line)
                if pipe_match:
                    findings.append(
                        Finding(
                            rule_id="PAT-DOCKER-001",
                            title="Remote script piped to shell in Dockerfile",
                            category=Category.UNSAFE_PATTERN,
                            severity=Severity.CRITICAL,
                            file_path=str(path),
                            line=line_no,
                            column=pipe_match.start() + 1,
                            snippet=stripped[:140],
                            message="Dockerfile pipes curl/wget output directly into a shell.",
                            remediation="Download artifacts, verify checksums, and avoid piping remote URLs to sh.",
                        )
                    )

            if not is_line_suppressed(line, "PAT-DOCKER-003"):
                http_add = _DOCKER_HTTP_ADD_RE.search(line)
                if http_add:
                    findings.append(
                        Finding(
                            rule_id="PAT-DOCKER-003",
                            title="Unencrypted HTTP URL used with Dockerfile ADD",
                            category=Category.UNSAFE_PATTERN,
                            severity=Severity.HIGH,
                            file_path=str(path),
                            line=line_no,
                            column=1,
                            snippet=stripped[:140],
                            message="ADD over plaintext http:// allows tampered files during image builds.",
                            remediation="Use HTTPS with checksum verification or COPY from a trusted build stage.",
                        )
                    )

        if has_from:
            if last_user is not None:
                user_line, user_val = last_user
                base_user = user_val.split(":", 1)[0].lower()
                if base_user in {"root", "0"} and not is_line_suppressed(lines[user_line - 1], "PAT-DOCKER-002"):
                    findings.append(
                        Finding(
                            rule_id="PAT-DOCKER-002",
                            title="Container configured to run as root (USER root)",
                            category=Category.UNSAFE_PATTERN,
                            severity=Severity.HIGH,
                            file_path=str(path),
                            line=user_line,
                            column=1,
                            snippet=lines[user_line - 1].strip()[:140],
                            message="Final Dockerfile stage sets USER root, increasing container escape impact.",
                            remediation="Create and switch to a dedicated non-root user (e.g. USER appuser).",
                        )
                    )
            elif has_runtime and not is_line_suppressed(lines[last_from_line - 1], "PAT-DOCKER-002"):
                findings.append(
                    Finding(
                        rule_id="PAT-DOCKER-002",
                        title="Dockerfile missing non-root USER instruction",
                        category=Category.UNSAFE_PATTERN,
                        severity=Severity.MEDIUM,
                        file_path=str(path),
                        line=last_from_line,
                        column=1,
                        snippet=lines[last_from_line - 1].strip()[:140],
                        message="No non-root USER instruction found in final Dockerfile stage; container will default to root.",
                        remediation="Add a non-root user (e.g. RUN useradd -m app && USER app) before CMD/ENTRYPOINT.",
                    )
                )

        return findings
