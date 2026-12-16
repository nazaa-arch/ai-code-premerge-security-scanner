import {
  Finding,
  HALLUCINATION_NAME_PATTERNS,
  KNOWN_HALLUCINATED_PACKAGES,
  POPULAR_NPM_PACKAGES,
  POPULAR_PYPI_PACKAGES,
  SECRET_RULES,
  SEVERITY_RANK,
  Severity,
  UNSAFE_CODE_RULES,
} from "./rules";

export interface ScanSummary {
  passed: boolean;
  failOn: Severity;
  total: number;
  bySeverity: Record<Severity, number>;
  findings: Finding[];
}

export function maskSecret(value: string): string {
  if (value.length <= 8) return "***";
  return `${value.slice(0, 4)}...${value.slice(-4)}`;
}

export function levenshteinDistance(a: string, b: string): number {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;

  const dp: number[][] = Array.from({ length: a.length + 1 }, () =>
    new Array<number>(b.length + 1).fill(0)
  );
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;

  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + cost);
      }
    }
  }
  return dp[a.length][b.length];
}

function findTyposquatTarget(pkg: string, popular: string[]): string | null {
  if (pkg.length < 4) return null;
  const maxDist = pkg.length <= 6 ? 1 : 2;
  let best: string | null = null;
  let bestDist = maxDist + 1;

  for (const candidate of popular) {
    if (Math.abs(candidate.length - pkg.length) > maxDist) continue;
    const dist = levenshteinDistance(pkg, candidate);
    if (dist > 0 && dist <= maxDist && dist < bestDist) {
      if (dist === 2 && pkg[0] !== candidate[0]) continue;
      bestDist = dist;
      best = candidate;
    }
  }
  return best;
}

function checkPackageName(
  pkgName: string,
  ecosystem: "pypi" | "npm",
  filePath: string,
  line: number,
  rawLine: string
): Finding | null {
  const lower = pkgName.trim().toLowerCase();
  const popular = ecosystem === "pypi" ? POPULAR_PYPI_PACKAGES : POPULAR_NPM_PACKAGES;

  if (KNOWN_HALLUCINATED_PACKAGES.has(lower)) {
    return {
      ruleId: "PKG-001",
      title: "Known AI-hallucinated / slopsquatting package",
      category: "hallucinated_package",
      severity: "critical",
      filePath,
      line,
      snippet: rawLine.trim(),
      message: `Package '${pkgName}' (${ecosystem}) matches a known hallucinated package name.`,
      remediation: "Remove this dependency and verify the official package name in the registry.",
    };
  }

  if (!popular.includes(lower)) {
    const typo = findTyposquatTarget(lower, popular);
    if (typo) {
      return {
        ruleId: "PKG-002",
        title: "Possible typosquatted / slopsquatted package",
        category: "hallucinated_package",
        severity: "high",
        filePath,
        line,
        snippet: rawLine.trim(),
        message: `Package '${pkgName}' (${ecosystem}) is suspiciously close to '${typo}'.`,
        remediation: `Verify whether you intended '${typo}' and update the dependency.`,
      };
    }
  }

  if (HALLUCINATION_NAME_PATTERNS.some((pattern) => pattern.test(lower))) {
    return {
      ruleId: "PKG-003",
      title: "Suspicious AI-hallucinated package name pattern",
      category: "hallucinated_package",
      severity: "high",
      filePath,
      line,
      snippet: rawLine.trim(),
      message: `Package '${pkgName}' matches a naming pattern commonly hallucinated by LLMs.`,
      remediation: "Confirm the package exists and inspect its publisher before merging.",
    };
  }

  return null;
}

function scanDependencies(filePath: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const lowerPath = filePath.toLowerCase();
  const lines = content.split(/\r?\n/);

  if (lowerPath.endsWith("requirements.txt")) {
    lines.forEach((rawLine, idx) => {
      const clean = rawLine.split("#")[0].trim();
      if (!clean || clean.startsWith("-")) return;
      const match = clean.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)/);
      if (match) {
        const finding = checkPackageName(match[1], "pypi", filePath, idx + 1, rawLine);
        if (finding) findings.push(finding);
      }
    });
  } else if (lowerPath.endsWith("package.json")) {
    try {
      const parsed = JSON.parse(content) as Record<string, unknown>;
      for (const section of ["dependencies", "devDependencies", "peerDependencies"]) {
        const block = parsed[section];
        if (!block || typeof block !== "object") continue;
        for (const pkgName of Object.keys(block as Record<string, unknown>)) {
          const lineIdx = lines.findIndex((l) => l.includes(`"${pkgName}"`));
          const finding = checkPackageName(
            pkgName,
            "npm",
            filePath,
            lineIdx >= 0 ? lineIdx + 1 : 1,
            `"${pkgName}"`
          );
          if (finding) findings.push(finding);
        }
      }
    } catch {
      // Ignore malformed JSON during interactive typing
    }
  }

  return findings;
}

export function scanSnippet(
  filePath: string,
  content: string,
  failOn: Severity = "high"
): ScanSummary {
  const findings: Finding[] = [...scanDependencies(filePath, content)];
  const lines = content.split(/\r?\n/);

  lines.forEach((line, idx) => {
    if (line.includes("premerge-ignore")) return;

    for (const rule of [...SECRET_RULES, ...UNSAFE_CODE_RULES]) {
      const match = line.match(rule.pattern);
      if (!match) continue;
      const snippet = rule.redactMatch && match[1] ? maskSecret(match[1]) : line.trim();
      findings.push({
        ruleId: rule.ruleId,
        title: rule.title,
        category: rule.category,
        severity: rule.severity,
        filePath,
        line: idx + 1,
        snippet,
        message: rule.message,
        remediation: rule.remediation,
      });
    }
  });

  findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.line - b.line);

  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of findings) {
    bySeverity[f.severity] += 1;
  }

  const passed = !findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[failOn]);
  return {
    passed,
    failOn,
    total: findings.length,
    bySeverity,
    findings,
  };
}
