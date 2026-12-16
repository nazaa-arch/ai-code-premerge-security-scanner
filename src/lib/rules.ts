export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type Category =
  | "hallucinated_package"
  | "undeclared_dependency"
  | "hardcoded_secret"
  | "unsafe_pattern";

export interface Finding {
  ruleId: string;
  title: string;
  category: Category;
  severity: Severity;
  filePath: string;
  line: number;
  snippet: string;
  message: string;
  remediation: string;
}

export const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const POPULAR_PYPI_PACKAGES = [
  "requests",
  "urllib3",
  "httpx",
  "flask",
  "django",
  "fastapi",
  "uvicorn",
  "pydantic",
  "sqlalchemy",
  "numpy",
  "pandas",
  "openai",
  "anthropic",
  "langchain",
  "pytest",
  "pyyaml",
  "python-dotenv",
  "cryptography",
  "boto3",
];

export const POPULAR_NPM_PACKAGES = [
  "react",
  "react-dom",
  "next",
  "typescript",
  "axios",
  "lodash",
  "express",
  "fastify",
  "zod",
  "prisma",
  "openai",
  "langchain",
  "tailwindcss",
  "dotenv",
  "jsonwebtoken",
  "bcryptjs",
  "helmet",
  "cors",
];

export const KNOWN_HALLUCINATED_PACKAGES = new Set([
  "huggingface-cli-tools",
  "py-openai-helper",
  "langchain-helper-utils",
  "fast-json-parser-pro",
  "auto-gpt-tools",
  "react-ai-magic-hooks",
  "node-secure-crypto-helper",
  "python-dotenv-pro",
]);

export const HALLUCINATION_NAME_PATTERNS: RegExp[] = [
  /^(py|python|node|js|ts)[-_].*[-_](helper|utils|toolkit|wrapper)[-_](pro|ai|v2)$/i,
  /^.*[-_](ai|gpt|llm)[-_](helper|utils|magic|tools|auto)$/i,
  /^(fast|auto|smart|super)[-_](json|yaml|http|sql|auth)[-_](parser|client|helper)[-_]?(pro|ai)?$/i,
  /^(huggingface|openai|anthropic|langchain)[-_](cli|helper|magic|auto)[-_]?(tools|utils|pro)$/i,
];

export interface PatternRule {
  ruleId: string;
  title: string;
  category: Category;
  severity: Severity;
  pattern: RegExp;
  message: string;
  remediation: string;
  redactMatch?: boolean;
}

export const SECRET_RULES: PatternRule[] = [
  {
    ruleId: "SEC-001",
    title: "AWS Access Key ID detected",
    category: "hardcoded_secret",
    severity: "critical",
    pattern: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/,
    message: "Hardcoded AWS Access Key ID found in source file.",
    remediation: "Revoke the key in IAM and load credentials from environment variables.",
    redactMatch: true,
  },
  {
    ruleId: "SEC-002",
    title: "GitHub personal access token detected",
    category: "hardcoded_secret",
    severity: "critical",
    pattern: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/,
    message: "Hardcoded GitHub token found in source file.",
    remediation: "Revoke the token immediately and inject it via GitHub Actions secrets.",
    redactMatch: true,
  },
  {
    ruleId: "SEC-003",
    title: "LLM / API provider key detected",
    category: "hardcoded_secret",
    severity: "critical",
    pattern: /\b(sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,})\b/,
    message: "Hardcoded API key (OpenAI/Anthropic/Stripe-style sk- prefix) detected.",
    remediation: "Rotate the API key and load it from a secret manager.",
    redactMatch: true,
  },
  {
    ruleId: "SEC-007",
    title: "Database connection string with embedded credentials",
    category: "hardcoded_secret",
    severity: "high",
    pattern: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s'"]+:[^@\s'"]{4,}@[^\s'"]+)/,
    message: "Connection URI includes an embedded username and password.",
    remediation: "Supply database credentials via runtime environment variables.",
    redactMatch: true,
  },
];

export const UNSAFE_CODE_RULES: PatternRule[] = [
  {
    ruleId: "PAT-PY-003",
    title: "Subprocess invoked with shell=True",
    category: "unsafe_pattern",
    severity: "high",
    pattern: /\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True/,
    message: "Passing shell=True enables command injection when arguments contain untrusted input.",
    remediation: "Pass an explicit argument array and omit shell=True.",
  },
  {
    ruleId: "PAT-PY-004",
    title: "Unsafe deserialization via pickle.loads",
    category: "unsafe_pattern",
    severity: "critical",
    pattern: /\bpickle\.loads?\s*\(/,
    message: "pickle.load(s) can execute arbitrary code on untrusted payloads.",
    remediation: "Use JSON or another data-only serialization format.",
  },
  {
    ruleId: "PAT-PY-006",
    title: "TLS certificate verification disabled (verify=False)",
    category: "unsafe_pattern",
    severity: "high",
    pattern: /\b(?:requests|httpx)\.[a-z]+\s*\([^)]*verify\s*=\s*False/,
    message: "Disabling SSL verification exposes requests to man-in-the-middle interception.",
    remediation: "Remove verify=False and use trusted CA certificates.",
  },
  {
    ruleId: "PAT-PY-008",
    title: "Potential SQL injection via formatted query",
    category: "unsafe_pattern",
    severity: "critical",
    pattern: /\.execute\s*\(\s*f['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE|DROP)/i,
    message: "Formatted f-string SQL query passed directly to .execute().",
    remediation: "Use parameterized queries with bind placeholders.",
  },
  {
    ruleId: "PAT-JS-001",
    title: "Dynamic code execution via eval or new Function",
    category: "unsafe_pattern",
    severity: "high",
    pattern: new RegExp("\\b(?:" + "eval\\s*\\(|new\\s+" + "Function\\s*\\()"),
    message: "Dynamic code execution exposes the runtime to XSS and RCE.",
    remediation: "Use JSON.parse() or an explicit lookup table instead.",
  },
  {
    ruleId: "PAT-JS-002",
    title: "Unsafe HTML injection sink",
    category: "unsafe_pattern",
    severity: "high",
    pattern: new RegExp("(?:" + "dangerously" + "SetInnerHTML|\\." + "innerHTML\\s*=)"),
    message: "Raw HTML sinks can introduce Cross-Site Scripting (XSS).",
    remediation: "Render escaped JSX text or sanitize HTML with DOMPurify.",
  },
];
