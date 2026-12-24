"""Hallucinated package, slopsquatting, and undeclared dependency detection."""

from __future__ import annotations

import ast
import json
import re
import sys
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from ..models import Category, Finding, Severity
from .suppression import is_line_suppressed

POPULAR_PYPI_PACKAGES: frozenset[str] = frozenset({
    "requests", "urllib3", "httpx", "aiohttp", "flask", "django", "fastapi",
    "uvicorn", "starlette", "pydantic", "sqlalchemy", "alembic", "psycopg2",
    "psycopg", "pymongo", "redis", "celery", "numpy", "pandas", "scipy",
    "scikit-learn", "torch", "tensorflow", "transformers", "openai", "anthropic",
    "langchain", "langchain-core", "langchain-openai", "llama-index", "tiktoken",
    "pytest", "pytest-cov", "ruff", "black", "mypy", "flake8", "isort",
    "pyyaml", "python-dotenv", "click", "typer", "rich", "cryptography",
    "pyjwt", "passlib", "bcrypt", "boto3", "botocore", "google-cloud-storage",
    "pillow", "matplotlib", "seaborn", "beautifulsoup4", "lxml", "selenium",
    "playwright", "jinja2", "setuptools", "wheel", "pip", "tqdm", "loguru",
})

POPULAR_NPM_PACKAGES: frozenset[str] = frozenset({
    "react", "react-dom", "next", "typescript", "axios", "lodash", "express",
    "fastify", "nestjs", "zod", "prisma", "drizzle-orm", "mongoose", "pg",
    "redis", "ioredis", "openai", "langchain", "tailwindcss", "postcss",
    "autoprefixer", "eslint", "prettier", "vitest", "jest", "playwright",
    "dotenv", "jsonwebtoken", "bcryptjs", "helmet", "cors", "uuid", "dayjs",
    "date-fns", "lucide-react", "clsx", "tailwind-merge", "chalk", "commander",
    "yargs", "ws", "socket.io", "cheerio", "puppeteer", "sharp", "multer",
})

# Common Python import name -> PyPI package name mapping
PYPI_IMPORT_ALIASES: dict[str, str] = {
    "yaml": "pyyaml",
    "dotenv": "python-dotenv",
    "bs4": "beautifulsoup4",
    "cv2": "opencv-python",
    "pil": "pillow",
    "sklearn": "scikit-learn",
    "jwt": "pyjwt",
    "jose": "python-jose",
    "dateutil": "python-dateutil",
    "google": "google-cloud-storage",
    "fitz": "pymupdf",
    "attr": "attrs",
    "git": "gitpython",
}

NODE_BUILTINS: frozenset[str] = frozenset({
    "assert", "async_hooks", "buffer", "child_process", "cluster", "console",
    "constants", "crypto", "dgram", "diagnostics_channel", "dns", "domain",
    "events", "fs", "http", "http2", "https", "inspector", "module", "net",
    "os", "path", "perf_hooks", "process", "punycode", "querystring",
    "readline", "repl", "stream", "string_decoder", "timers", "tls", "trace_events",
    "tty", "url", "util", "v8", "vm", "wasi", "worker_threads", "zlib",
})

# Patterns strongly correlated with LLM package hallucinations / slopsquatting
HALLUCINATION_NAME_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(py|python|node|js|ts)[-_].*[-_](helper|utils|toolkit|wrapper)[-_](pro|ai|v2)$", re.I),
    re.compile(r"^.*[-_](ai|gpt|llm)[-_](helper|utils|magic|tools|auto)$", re.I),
    re.compile(r"^(fast|auto|smart|super)[-_](json|yaml|http|sql|auth)[-_](parser|client|helper)[-_]?(pro|ai)?$", re.I),
    re.compile(r"^(huggingface|openai|anthropic|langchain)[-_](cli|helper|magic|auto)[-_]?(tools|utils|pro)$", re.I),
    re.compile(r"^react[-_]native[-_]ai[-_]magic.*$", re.I),
)

KNOWN_HALLUCINATED_PACKAGES: frozenset[str] = frozenset({
    "huggingface-cli-tools",
    "py-openai-helper",
    "langchain-helper-utils",
    "fast-json-parser-pro",
    "auto-gpt-tools",
    "react-ai-magic-hooks",
    "node-secure-crypto-helper",
    "python-dotenv-pro",
})

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[\s\S]*?\s+from\s+)?|require\s*\(\s*)['"]([^'"]+)['"]""",
    re.MULTILINE,
)


def normalize_pkg_name(name: str) -> str:
    """Normalize PEP 503 / npm package names for comparison."""
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def levenshtein_distance(a: str, b: str) -> int:
    """Compute Damerau-Levenshtein (optimal string alignment) distance."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    len_a, len_b = len(a), len(b)
    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j

    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,      # deletion
                dp[i][j - 1] + 1,      # insertion
                dp[i - 1][j - 1] + cost,  # substitution
            )
            if (
                i > 1
                and j > 1
                and a[i - 1] == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + cost)  # transposition
    return dp[len_a][len_b]


@dataclass(frozen=True)
class DeclaredPackage:
    name: str
    ecosystem: str  # "pypi" | "npm"
    file_path: str
    line: int
    raw_spec: str


class PackageDetector:
    """Detects hallucinated packages, typosquatting, and undeclared imports."""

    def __init__(
        self,
        *,
        allowed_packages: tuple[str, ...] = (),
        online: bool = False,
        check_undeclared_imports: bool = True,
        timeout_seconds: float = 3.0,
    ) -> None:
        self.allowed_packages = {normalize_pkg_name(p) for p in allowed_packages}
        self.online = online
        self.check_undeclared_imports = check_undeclared_imports
        self.timeout_seconds = timeout_seconds
        self._online_cache: dict[tuple[str, str], bool | None] = {}

    def scan_workspace(
        self,
        root: Path,
        files: list[Path],
    ) -> list[Finding]:
        """Scan dependency manifests and source imports across scanned files."""
        findings: list[Finding] = []
        declared_pypi: set[str] = set()
        declared_npm: set[str] = set()
        has_python_manifest = False
        has_npm_manifest = False

        local_py_modules = self._discover_local_python_modules(root, files)

        manifest_entries: list[DeclaredPackage] = []
        for path in files:
            name = path.name.lower()
            if name == "requirements.txt" or (name.startswith("requirements") and name.endswith(".txt")):
                has_python_manifest = True
                entries, url_findings = self._parse_requirements_txt(path)
                manifest_entries.extend(entries)
                findings.extend(url_findings)
                declared_pypi.update(normalize_pkg_name(e.name) for e in entries)
            elif name == "pyproject.toml":
                has_python_manifest = True
                entries = self._parse_pyproject_toml(path)
                manifest_entries.extend(entries)
                declared_pypi.update(normalize_pkg_name(e.name) for e in entries)
            elif name == "package.json":
                has_npm_manifest = True
                entries, url_findings = self._parse_package_json(path)
                manifest_entries.extend(entries)
                findings.extend(url_findings)
                declared_npm.update(e.name.lower() for e in entries)

        for entry in manifest_entries:
            findings.extend(self._check_declared_package(entry))

        if self.check_undeclared_imports:
            for path in files:
                suffix = path.suffix.lower()
                if suffix == ".py" and has_python_manifest:
                    findings.extend(
                        self._check_python_imports(path, declared_pypi, local_py_modules)
                    )
                elif suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"} and has_npm_manifest:
                    findings.extend(self._check_js_imports(path, declared_npm))

        return findings

    def _discover_local_python_modules(self, root: Path, files: list[Path]) -> set[str]:
        modules: set[str] = set()
        for path in files:
            if path.suffix.lower() == ".py":
                modules.add(path.stem.lower())
                try:
                    rel = path.relative_to(root)
                    if len(rel.parts) > 1:
                        modules.add(rel.parts[0].lower())
                except ValueError:
                    pass
                if path.parent.name:
                    modules.add(path.parent.name.lower())
        return modules

    def _parse_requirements_txt(
        self, path: Path
    ) -> tuple[list[DeclaredPackage], list[Finding]]:
        entries: list[DeclaredPackage] = []
        findings: list[Finding] = []
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return entries, findings

        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith(("-r", "--", "-c", "-f")):
                continue
            if stripped.startswith(("http://", "git+http://")):
                findings.append(
                    Finding(
                        rule_id="PKG-004",
                        title="Insecure unencrypted dependency URL",
                        category=Category.HALLUCINATED_PACKAGE,
                        severity=Severity.HIGH,
                        file_path=str(path),
                        line=idx,
                        snippet=stripped[:120],
                        message="Dependency points to an unencrypted HTTP URL instead of a verified registry.",
                        remediation="Use a pinned PyPI package version or HTTPS with an integrity hash.",
                    )
                )
                continue
            if stripped.startswith(("-e ", "git+", "https://")):
                continue

            match = _REQ_LINE_RE.match(stripped)
            if match:
                pkg_name = match.group(1)
                entries.append(
                    DeclaredPackage(
                        name=pkg_name,
                        ecosystem="pypi",
                        file_path=str(path),
                        line=idx,
                        raw_spec=stripped,
                    )
                )
        return entries, findings

    def _parse_pyproject_toml(self, path: Path) -> list[DeclaredPackage]:
        entries: list[DeclaredPackage] = []
        try:
            raw_text = path.read_text(encoding="utf-8", errors="replace")
            data = tomllib.loads(raw_text)
        except (OSError, tomllib.TOMLDecodeError):
            return entries

        lines = raw_text.splitlines()
        deps: list[str] = []
        project = data.get("project", {})
        if isinstance(project, dict):
            raw_deps = project.get("dependencies", [])
            if isinstance(raw_deps, list):
                deps.extend(str(d) for d in raw_deps)
            opt_deps = project.get("optional-dependencies", {})
            if isinstance(opt_deps, dict):
                for group_deps in opt_deps.values():
                    if isinstance(group_deps, list):
                        deps.extend(str(d) for d in group_deps)

        for dep in deps:
            match = _REQ_LINE_RE.match(dep)
            if not match:
                continue
            pkg_name = match.group(1)
            line_no = self._find_line_number(lines, pkg_name)
            entries.append(
                DeclaredPackage(
                    name=pkg_name,
                    ecosystem="pypi",
                    file_path=str(path),
                    line=line_no,
                    raw_spec=dep,
                )
            )
        return entries

    def _parse_package_json(
        self, path: Path
    ) -> tuple[list[DeclaredPackage], list[Finding]]:
        entries: list[DeclaredPackage] = []
        findings: list[Finding] = []
        try:
            raw_text = path.read_text(encoding="utf-8", errors="replace")
            data = json.loads(raw_text)
        except (OSError, json.JSONDecodeError):
            return entries, findings

        if not isinstance(data, dict):
            return entries, findings

        lines = raw_text.splitlines()
        for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            block = data.get(section)
            if not isinstance(block, dict):
                continue
            for pkg_name, spec in block.items():
                line_no = self._find_line_number(lines, f'"{pkg_name}"')
                spec_str = str(spec)
                if spec_str.startswith(("http://", "git+http://")):
                    findings.append(
                        Finding(
                            rule_id="PKG-004",
                            title="Insecure unencrypted npm dependency URL",
                            category=Category.HALLUCINATED_PACKAGE,
                            severity=Severity.HIGH,
                            file_path=str(path),
                            line=line_no,
                            snippet=f'"{pkg_name}": "{spec_str}"',
                            message=f"Package '{pkg_name}' uses an unencrypted HTTP URL.",
                            remediation="Pin a verified version from the npm registry.",
                        )
                    )
                entries.append(
                    DeclaredPackage(
                        name=str(pkg_name),
                        ecosystem="npm",
                        file_path=str(path),
                        line=line_no,
                        raw_spec=f"{pkg_name}@{spec_str}",
                    )
                )
        return entries, findings

    def _check_declared_package(self, entry: DeclaredPackage) -> list[Finding]:
        findings: list[Finding] = []
        norm = normalize_pkg_name(entry.name)
        raw_lower = entry.name.strip().lower()
        if norm in self.allowed_packages or raw_lower in self.allowed_packages:
            return findings

        popular = POPULAR_PYPI_PACKAGES if entry.ecosystem == "pypi" else POPULAR_NPM_PACKAGES

        # 1. Known hallucinated / slopsquatted package names
        if norm in KNOWN_HALLUCINATED_PACKAGES or raw_lower in KNOWN_HALLUCINATED_PACKAGES:
            findings.append(
                Finding(
                    rule_id="PKG-001",
                    title="Known AI-hallucinated / slopsquatting package",
                    category=Category.HALLUCINATED_PACKAGE,
                    severity=Severity.CRITICAL,
                    file_path=entry.file_path,
                    line=entry.line,
                    snippet=entry.raw_spec,
                    message=f"Package '{entry.name}' ({entry.ecosystem}) matches a known AI-hallucinated package name.",
                    remediation="Remove this package and verify the intended official package in the registry.",
                )
            )
            return findings

        # 2. Typosquatting check against popular packages
        if raw_lower not in popular and norm not in popular:
            typo_target = self._find_typosquat_target(raw_lower, popular)
            if typo_target is not None:
                findings.append(
                    Finding(
                        rule_id="PKG-002",
                        title="Possible typosquatted / slopsquatted package",
                        category=Category.HALLUCINATED_PACKAGE,
                        severity=Severity.HIGH,
                        file_path=entry.file_path,
                        line=entry.line,
                        snippet=entry.raw_spec,
                        message=(
                            f"Package '{entry.name}' ({entry.ecosystem}) is suspiciously close "
                            f"to popular package '{typo_target}'."
                        ),
                        remediation=f"Confirm whether you intended '{typo_target}' and update the dependency.",
                    )
                )
                return findings

        # 3. Suspicious AI-generated package naming patterns
        if any(pattern.match(raw_lower) for pattern in HALLUCINATION_NAME_PATTERNS):
            findings.append(
                Finding(
                    rule_id="PKG-003",
                    title="Suspicious AI-hallucinated package name pattern",
                    category=Category.HALLUCINATED_PACKAGE,
                    severity=Severity.HIGH,
                    file_path=entry.file_path,
                    line=entry.line,
                    snippet=entry.raw_spec,
                    message=f"Package '{entry.name}' matches a naming pattern commonly hallucinated by LLMs.",
                    remediation="Verify the package exists, check its publisher and download stats, or remove it.",
                )
            )
            return findings

        # 4. Optional live registry existence verification
        if self.online and raw_lower not in popular and norm not in popular:
            exists = self._verify_registry_exists(entry.name, entry.ecosystem)
            if exists is False:
                findings.append(
                    Finding(
                        rule_id="PKG-005",
                        title="Package not found in public registry",
                        category=Category.HALLUCINATED_PACKAGE,
                        severity=Severity.CRITICAL,
                        file_path=entry.file_path,
                        line=entry.line,
                        snippet=entry.raw_spec,
                        message=f"Package '{entry.name}' does not exist in the public {entry.ecosystem} registry.",
                        remediation="Remove the non-existent package or configure a private registry allowlist.",
                    )
                )

        return findings

    def _find_typosquat_target(self, pkg: str, popular: frozenset[str]) -> str | None:
        if len(pkg) < 4:
            return None
        # Strip common scope for npm packages when comparing base name
        compare_name = pkg.split("/", 1)[-1] if pkg.startswith("@") and "/" in pkg else pkg
        max_dist = 1 if len(compare_name) <= 6 else 2
        best_match: str | None = None
        best_dist = max_dist + 1

        for candidate in popular:
            if abs(len(candidate) - len(compare_name)) > max_dist:
                continue
            dist = levenshtein_distance(compare_name, candidate)
            if 0 < dist <= max_dist and dist < best_dist:
                # Avoid false positives on very short or distinct prefixes unless very close
                if dist == 2 and compare_name[0] != candidate[0]:
                    continue
                best_dist = dist
                best_match = candidate
        return best_match

    def _verify_registry_exists(self, pkg_name: str, ecosystem: str) -> bool | None:
        cache_key = (ecosystem, pkg_name.lower())
        if cache_key in self._online_cache:
            return self._online_cache[cache_key]

        url = (
            f"https://pypi.org/pypi/{pkg_name}/json"
            if ecosystem == "pypi"
            else f"https://registry.npmjs.org/{pkg_name}"
        )
        req = urllib.request.Request(url, method="HEAD")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                result = resp.status == 200
        except urllib.error.HTTPError as err:
            result = False if err.code == 404 else None
        except (urllib.error.URLError, TimeoutError, OSError):
            result = None

        self._online_cache[cache_key] = result
        return result

    def _check_python_imports(
        self,
        path: Path,
        declared_pypi: set[str],
        local_modules: set[str],
    ) -> list[Finding]:
        findings: list[Finding] = []
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(source, filename=str(path))
        except (OSError, SyntaxError):
            return findings

        stdlib = sys.stdlib_module_names
        lines = source.splitlines()
        seen: set[tuple[str, int]] = set()

        for node in ast.walk(tree):
            top_pkg: str | None = None
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_pkg = alias.name.split(".", 1)[0]
                    self._maybe_flag_python_import(
                        top_pkg, node.lineno, path, lines, stdlib, declared_pypi, local_modules, seen, findings
                    )
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    continue
                if node.module:
                    top_pkg = node.module.split(".", 1)[0]
                    self._maybe_flag_python_import(
                        top_pkg, node.lineno, path, lines, stdlib, declared_pypi, local_modules, seen, findings
                    )
        return findings

    def _maybe_flag_python_import(
        self,
        top_pkg: str,
        lineno: int,
        path: Path,
        lines: list[str],
        stdlib: frozenset[str],
        declared_pypi: set[str],
        local_modules: set[str],
        seen: set[tuple[str, int]],
        findings: list[Finding],
    ) -> None:
        lower = top_pkg.lower()
        if lower in stdlib or lower in local_modules or lower == "__future__":
            return
        mapped = normalize_pkg_name(PYPI_IMPORT_ALIASES.get(lower, lower))
        norm_raw = normalize_pkg_name(lower)
        if mapped in declared_pypi or norm_raw in declared_pypi:
            return
        if mapped in self.allowed_packages or norm_raw in self.allowed_packages:
            return
        if (lower, lineno) in seen:
            return
        seen.add((lower, lineno))

        snippet = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else top_pkg
        if is_line_suppressed(snippet):
            return
        typo_target = self._find_typosquat_target(norm_raw, POPULAR_PYPI_PACKAGES)
        if typo_target or norm_raw in KNOWN_HALLUCINATED_PACKAGES:
            findings.append(
                Finding(
                    rule_id="PKG-006",
                    title="Suspicious undeclared AI-generated import",
                    category=Category.HALLUCINATED_PACKAGE,
                    severity=Severity.HIGH,
                    file_path=str(path),
                    line=lineno,
                    snippet=snippet,
                    message=f"Imported module '{top_pkg}' is undeclared and resembles hallucinated or typosquatted package '{typo_target or top_pkg}'.",
                    remediation="Verify the library name and declare valid dependencies in requirements.txt or pyproject.toml.",
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="PKG-007",
                    title="Undeclared third-party Python import",
                    category=Category.UNDECLARED_DEPENDENCY,
                    severity=Severity.MEDIUM,
                    file_path=str(path),
                    line=lineno,
                    snippet=snippet,
                    message=f"Module '{top_pkg}' is imported but not declared in requirements.txt or pyproject.toml.",
                    remediation="Add the verified package to your dependency manifest or remove unused AI-generated imports.",
                )
            )

    def _check_js_imports(self, path: Path, declared_npm: set[str]) -> list[Finding]:
        findings: list[Finding] = []
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return findings

        lines = text.splitlines()
        for match in _JS_IMPORT_RE.finditer(text):
            spec = match.group(1).strip()
            if not spec or spec.startswith((".", "/", "@/", "~/")) or spec.startswith("node:"):
                continue
            pkg_name = self._extract_npm_package_name(spec)
            lower = pkg_name.lower()
            if lower in NODE_BUILTINS or lower in declared_npm or lower in self.allowed_packages:
                continue
            line_no = text[: match.start()].count("\n") + 1
            snippet = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else spec
            if is_line_suppressed(snippet):
                continue
            findings.append(
                Finding(
                    rule_id="PKG-008",
                    title="Undeclared npm import",
                    category=Category.UNDECLARED_DEPENDENCY,
                    severity=Severity.MEDIUM,
                    file_path=str(path),
                    line=line_no,
                    snippet=snippet,
                    message=f"Package '{pkg_name}' is imported but missing from package.json.",
                    remediation="Install and declare the verified package in package.json or remove the import.",
                )
            )
        return findings

    @staticmethod
    def _extract_npm_package_name(specifier: str) -> str:
        parts = specifier.split("/")
        if specifier.startswith("@") and len(parts) >= 2:
            return f"{parts[0]}/{parts[1]}"
        return parts[0]

    @staticmethod
    def _find_line_number(lines: list[str], needle: str) -> int:
        needle_lower = needle.lower()
        for idx, line in enumerate(lines, start=1):
            if needle_lower in line.lower():
                return idx
        return 1
