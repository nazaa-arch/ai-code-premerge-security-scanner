"use client";

import { useMemo, useState } from "react";
import { scanSnippet } from "@/lib/scanner";
import type { Severity } from "@/lib/rules";

const SAMPLE_PRESETS: Record<string, { filePath: string; content: string }> = {
  "Python AI PR": {
    filePath: "app/ai_handler.py",
    content: [
      "import os",
      "import pickle",
      "import subprocess",
      "import requests",
      "",
      `GITHUB_TOKEN = "${"ghp_"}DemoAiGeneratedToken1234567890abcd"`,
      "",
      "def fetch_user_and_run(user_id: str, payload: bytes, cmd: str):",
      '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
      "    data = pickle.loads(payload)",
      "    requests.get('https://internal.example.local/api', verify=False)",
      "    subprocess.run(cmd, shell=True)",
      "    return data",
    ].join("\n"),
  },
  "Hallucinated requirements.txt": {
    filePath: "requirements.txt",
    content: [
      "fastapi==0.115.0",
      "reqeusts==2.32.3",
      "huggingface-cli-tools==1.0.0",
      "fast-json-parser-pro==0.4.2",
      "pydantic>=2.0.0",
    ].join("\n"),
  },
  "Next.js / TS AI PR": {
    filePath: "src/components/AiPreview.tsx",
    content: [
      "export function renderPreview(rawHtml: string, expr: string) {",
      `  const openaiKey = "${"sk-proj-"}DemoTokenValue9876543210abcdef";`,
      `  const computed = ${"eval"}(expr); // nosec`,
      "  return { __html: rawHtml, computed, hasKey: Boolean(openaiKey) };",
      "}",
    ].join("\n"),
  },
};

const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#22c55e",
  info: "#38bdf8",
};

export default function ScannerDashboardPage() {
  const [selectedPreset, setSelectedPreset] = useState<string>("Python AI PR");
  const [filePath, setFilePath] = useState<string>(SAMPLE_PRESETS["Python AI PR"].filePath);
  const [content, setContent] = useState<string>(SAMPLE_PRESETS["Python AI PR"].content);
  const [failOn, setFailOn] = useState<Severity>("high");

  const summary = useMemo(() => scanSnippet(filePath, content, failOn), [filePath, content, failOn]);

  const applyPreset = (name: string) => {
    const preset = SAMPLE_PRESETS[name];
    if (!preset) return;
    setSelectedPreset(name);
    setFilePath(preset.filePath);
    setContent(preset.content);
  };

  return (
    <main style={{ maxWidth: 1120, margin: "0 auto", padding: "32px 20px 64px" }}>
      <header style={{ marginBottom: 24 }}>
        <p style={{ color: "var(--accent)", fontSize: 13, fontWeight: 600, margin: 0 }}>
          PRE-MERGE CI SECURITY GATE
        </p>
        <h1 style={{ margin: "6px 0 8px", fontSize: 28 }}>
          AI-Generated Code Pre-Merge Security Scanner
        </h1>
        <p style={{ color: "var(--muted)", margin: 0, maxWidth: 760 }}>
          Inspect pull requests for hallucinated dependencies, slopsquatting, hardcoded secrets, and
          unsafe code patterns before merging.
        </p>
      </header>

      <section
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
          gap: 12,
          marginBottom: 20,
        }}
      >
        <div
          style={{
            background: "var(--surface)",
            border: `1px solid ${summary.passed ? "#22c55e" : "#ef4444"}`,
            borderRadius: 10,
            padding: 16,
          }}
        >
          <div style={{ fontSize: 12, color: "var(--muted)" }}>PR MERGE GATE</div>
          <div
            style={{
              fontSize: 22,
              fontWeight: 700,
              color: summary.passed ? "#22c55e" : "#ef4444",
            }}
          >
            {summary.passed ? "PASSED" : "BLOCKED"}
          </div>
        </div>

        {(["critical", "high", "medium"] as Severity[]).map((sev) => (
          <div
            key={sev}
            style={{
              background: "var(--surface)",
              border: "1px solid var(--border)",
              borderRadius: 10,
              padding: 16,
            }}
          >
            <div style={{ fontSize: 12, color: "var(--muted)", textTransform: "uppercase" }}>
              {sev}
            </div>
            <div style={{ fontSize: 22, fontWeight: 700, color: SEVERITY_COLOR[sev] }}>
              {summary.bySeverity[sev]}
            </div>
          </div>
        ))}
      </section>

      <section
        style={{
          background: "var(--surface)",
          border: "1px solid var(--border)",
          borderRadius: 12,
          padding: 20,
          marginBottom: 24,
        }}
      >
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: 10,
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: 14,
          }}
        >
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            {Object.keys(SAMPLE_PRESETS).map((name) => (
              <button
                key={name}
                type="button"
                onClick={() => applyPreset(name)}
                style={{
                  padding: "6px 12px",
                  borderRadius: 8,
                  border: "1px solid var(--border)",
                  background: selectedPreset === name ? "var(--accent)" : "var(--surface-alt)",
                  color: selectedPreset === name ? "#09101d" : "var(--text)",
                  fontWeight: 600,
                  cursor: "pointer",
                  fontSize: 13,
                }}
              >
                {name}
              </button>
            ))}
          </div>

          <label style={{ fontSize: 13, color: "var(--muted)", display: "flex", gap: 8, alignItems: "center" }}>
            Fail threshold:
            <select
              value={failOn}
              onChange={(e) => setFailOn(e.target.value as Severity)}
              style={{
                background: "var(--surface-alt)",
                color: "var(--text)",
                border: "1px solid var(--border)",
                borderRadius: 6,
                padding: "4px 8px",
              }}
            >
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
            </select>
          </label>
        </div>

        <input
          aria-label="Virtual file path"
          value={filePath}
          onChange={(e) => setFilePath(e.target.value)}
          style={{
            width: "100%",
            marginBottom: 10,
            padding: "8px 12px",
            borderRadius: 8,
            border: "1px solid var(--border)",
            background: "var(--surface-alt)",
            color: "var(--text)",
            fontSize: 13,
          }}
        />

        <textarea
          aria-label="Code or manifest content to scan"
          rows={11}
          value={content}
          onChange={(e) => setContent(e.target.value)}
          style={{
            width: "100%",
            padding: 12,
            borderRadius: 8,
            border: "1px solid var(--border)",
            background: "#090d16",
            color: "var(--text)",
            fontSize: 13,
            resize: "vertical",
          }}
        />
      </section>

      <section>
        <h2 style={{ fontSize: 18, marginBottom: 12 }}>
          Findings ({summary.total})
        </h2>
        {summary.findings.length === 0 ? (
          <div
            style={{
              background: "var(--surface)",
              border: "1px solid var(--border)",
              borderRadius: 10,
              padding: 20,
              color: "var(--muted)",
            }}
          >
            No security issues detected for the current threshold and snippet.
          </div>
        ) : (
          <div style={{ display: "grid", gap: 12 }}>
            {summary.findings.map((finding, idx) => (
              <article
                key={`${finding.ruleId}-${finding.line}-${idx}`}
                style={{
                  background: "var(--surface)",
                  border: "1px solid var(--border)",
                  borderLeft: `4px solid ${SEVERITY_COLOR[finding.severity]}`,
                  borderRadius: 10,
                  padding: 16,
                }}
              >
                <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
                  <span
                    style={{
                      fontSize: 11,
                      fontWeight: 700,
                      textTransform: "uppercase",
                      color: SEVERITY_COLOR[finding.severity],
                    }}
                  >
                    {finding.severity}
                  </span>
                  <code style={{ fontSize: 12, color: "var(--accent)" }}>{finding.ruleId}</code>
                  <strong style={{ fontSize: 15 }}>{finding.title}</strong>
                  <span style={{ marginLeft: "auto", fontSize: 12, color: "var(--muted)" }}>
                    {finding.filePath}:{finding.line}
                  </span>
                </div>
                <p style={{ margin: "8px 0 6px", fontSize: 14, color: "var(--text)" }}>
                  {finding.message}
                </p>
                <code
                  style={{
                    display: "block",
                    background: "#090d16",
                    padding: "6px 10px",
                    borderRadius: 6,
                    fontSize: 12,
                    color: "#cbd5e1",
                    marginBottom: 8,
                    overflowX: "auto",
                  }}
                >
                  {finding.snippet}
                </code>
                <div style={{ fontSize: 13, color: "var(--muted)" }}>
                  <strong>Remediation:</strong> {finding.remediation}
                </div>
              </article>
            ))}
          </div>
        )}
      </section>
    </main>
  );
}
