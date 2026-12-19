// Reports of a check: plain text for a terminal, Markdown for a GitHub job summary, and SARIF 2.1.0 for code scanning.

import { RANK } from "./verdicts.mjs";
import { VERSION } from "./client.mjs";

const HOME = "https://github.com/ruggedxsi/ruggedx-triage";
const order = (a, b) => (RANK[b.verdict] ?? 3) - (RANK[a.verdict] ?? 3) || a.component.localeCompare(b.component);
const where = (r) => (r.sources && r.sources.length ? r.sources.map((s) => `${s.file}${s.line ? `:${s.line}` : ""}`).join(", ") : "");

export function textReport(results, { color = false } = {}) {
  const paint = (v, s) => {
    if (!color) return s;
    const c = { malicious: 31, suspicious: 33, insecure: 33, caution: 36, clean: 32 }[v];
    return c ? `\x1b[${c}m${s}\x1b[0m` : `\x1b[2m${s}\x1b[0m`;
  };
  const lines = [];
  for (const r of [...results].sort(order)) {
    lines.push(`${paint(r.verdict, r.verdict.toUpperCase().padEnd(10))} ${r.component}${r.pinned ? "" : r.type !== "unsupported" ? "  (not pinned)" : ""}`);
    if (r.reason) lines.push(`           ${r.reason}`);
    if (where(r)) lines.push(`           found in ${where(r)}`);
    if (r.url) lines.push(`           ${r.url}`);
  }
  if (!results.length) lines.push("No MCP servers, skills, models or editor extensions found.");
  return lines.join("\n");
}

const mdEscape = (s) => String(s ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ").replace(/</g, "&lt;");

export function markdownReport(results, { title = "ruggedx Triage" } = {}) {
  const counts = {};
  for (const r of results) counts[r.verdict] = (counts[r.verdict] || 0) + 1;
  const head = ["malicious", "suspicious", "insecure", "caution", "clean", "unknown", "error"].filter((v) => counts[v]).map((v) => `${counts[v]} ${v}`).join(" · ") || "nothing found";
  const out = [`### ${title}`, "", `${results.length} component(s) checked: ${head}`, ""];
  if (results.length) {
    out.push("| Verdict | Component | Pinned | Found in | Why |", "|---|---|---|---|---|");
    for (const r of [...results].sort(order)) {
      out.push(`| **${r.verdict}** | ${r.url ? `[${mdEscape(r.component)}](${r.url})` : mdEscape(r.component)} | ${r.type === "unsupported" ? "" : r.pinned ? "yes" : "no"} | ${mdEscape(where(r))} | ${mdEscape(r.reason)} |`);
    }
    out.push("");
  }
  out.push(`Only names, versions and hashes were sent to ruggedx Triage; no code, file contents or prompts, and nothing was run. [About these checks](${HOME})`);
  return out.join("\n") + "\n";
}

const LEVEL = { malicious: "error", suspicious: "warning", insecure: "note", caution: "note" };
const RULES = {
  malicious: "Known harmful: code, a payload or behaviour that a safe component does not have. Do not install or use it.",
  suspicious: "Needs a closer look before use: do not use it on a machine that matters until the findings are explained.",
  insecure: "Not pinned: every file checked is clean, but what loads later may not be what was scanned. Pin the commit.",
  caution: "A notice: something worth a look, not known to be harmful.",
};

// SARIF 2.1.0: one result for each flagged component (malicious, suspicious, insecure, caution), at the file and line
// where it was found. Clean and unchecked components are left out.
export function sarifReport(results) {
  const rules = Object.keys(RULES).map((v) => ({
    id: `ruggedx-triage/${v}`,
    name: `Triage${v[0].toUpperCase()}${v.slice(1)}`,
    shortDescription: { text: `ruggedx Triage: ${v}` },
    fullDescription: { text: RULES[v] },
    helpUri: "https://ruggedx.si/triage-api.html",
    defaultConfiguration: { level: LEVEL[v] },
    properties: { tags: ["security", "supply-chain", "ai"], "security-severity": { malicious: "9.5", suspicious: "7.0", insecure: "4.0", caution: "2.0" }[v] },
  }));
  const out = [];
  for (const r of [...results].sort(order)) {
    if (!LEVEL[r.verdict]) continue;
    const srcs = r.sources && r.sources.length ? r.sources : [{ file: ".", line: null }];
    const s = srcs[0];
    out.push({
      ruleId: `ruggedx-triage/${r.verdict}`,
      ruleIndex: Object.keys(RULES).indexOf(r.verdict),
      level: LEVEL[r.verdict],
      message: { text: `${r.component}: ${r.reason}${r.url ? ` More: ${r.url}` : ""}` },
      locations: [{ physicalLocation: { artifactLocation: { uri: s.file.startsWith("~") ? s.file.replace(/^~\//, "") : s.file }, ...(s.line ? { region: { startLine: s.line } } : {}) } }],
      partialFingerprints: { "ruggedxTriageComponent/v1": `${r.component}|${r.verdict}` },
      properties: { component: r.component, verdict: r.verdict, pinned: r.pinned, scanned_at: r.scanned_at, url: r.url },
    });
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "ruggedx-triage", informationUri: HOME, version: VERSION, semanticVersion: VERSION, rules } },
      results: out,
      columnKind: "utf16CodeUnits",
    }],
  };
}
