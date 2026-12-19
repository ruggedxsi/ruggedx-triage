// ruggedx-triage: the command line.
//
//   ruggedx-triage check [<path|component>...] [--json | --sarif [file] | --markdown] [--fail-on malicious|suspicious|caution|none]
//                        [--key <key>] [--user] [--no-cache] [--allow-errors] [--summary <file>]
//   ruggedx-triage scan <component>            ask for a scan (a key from sales)
//   ruggedx-triage explain <verdict> [class...]
//
// Exit codes: 0 nothing at or above --fail-on; 1 something at or above it; 2 a usage error (also: no API key); 3
// ruggedx Triage could not answer for some components (rate limit, used-up quota, network), unless --allow-errors.

import { appendFileSync, existsSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseRef, componentId } from "./refs.mjs";
import { discover } from "./discover.mjs";
import { TriageClient, TriageError, Cache, VERSION, noKeyMessage, usageLine, SIGNUP_URL, FREE_LOOKUPS_PER_DAY } from "./client.mjs";
import { checkComponents } from "./check.mjs";
import { textReport, markdownReport, sarifReport } from "./report.mjs";
import { failsOn, FAIL_ON } from "./verdicts.mjs";
import { explainVerdict } from "./explain.mjs";

export const USAGE = `ruggedx-triage ${VERSION}: check MCP servers, agent skills, models and editor extensions against ruggedx Triage

Usage:
  ruggedx-triage check [<path|component>...] [options]   (no argument: the current folder)
  ruggedx-triage scan <component> [--key <key>]          ask for a scan of something not yet rated (a key from sales)
  ruggedx-triage explain <verdict> [<finding class>...]  what a verdict and its findings mean
  ruggedx-triage mcp                                     run the MCP server over stdio (for AI agents)

Components:
  npm:<name>[@version]  pypi:<name>[==version]  "npx -y <pkg>"  "uvx <pkg>"   the package an MCP server runs from
  github:<owner>/<repo>/<folder>[@commit]  a github.com/.../tree/... link     a skill folder on GitHub
  <path to SKILL.md>  skill-sha256:<hex>                                       a skill file (only its SHA-256 is sent)
  hf:<owner>/<name>[@commit]  modelscope:<owner>/<name>  ollama:<name>[:tag]  "ollama pull <name>"   a model
  model-sha256:<hex>                                                           one model file
  vscode:<publisher.name>@<version>  openvsx:...  jetbrains:<id>@<version>     an editor extension

Options:
  --json                 the results as JSON
  --sarif [file.sarif]   SARIF 2.1.0 (to the file, or to standard output); --sarif-file <file> for any name
  --markdown             a Markdown table (as in a GitHub job summary)
  --summary <file>       also append the Markdown table to this file (e.g. $GITHUB_STEP_SUMMARY)
  --fail-on <verdict>    exit 1 when anything is rated this or worse: malicious (default), suspicious, caution, none
  --key <key>            your ruggedx Triage API key (or the RUGGEDX_TRIAGE_KEY variable); required for check and scan
  --user                 also read your own MCP configs (Claude Desktop, Claude Code, Cursor, Windsurf) and ~/.claude/skills
  --no-cache             do not read or write the local cache (answers are kept an hour by default)
  --allow-errors         exit 0 even when Triage could not answer for some components
  --url <url>            another Triage site (RUGGEDX_TRIAGE_URL); https only

Only identifiers, versions and SHA-256 hashes are sent. Never code, file contents or prompts; nothing is run.
An API key is required: a free one (${FREE_LOOKUPS_PER_DAY} lookups a day, e-mail sign-up) at ${SIGNUP_URL}
Each distinct component is one lookup; answers are cached for an hour. More volume or scans: sales@ruggedx.si
`;

class UsageError extends Error {}

export function parseArgs(argv) {
  const o = { cmd: null, targets: [], fail: "malicious", format: "text", sarifFile: null, summary: null, key: null, user: false, cache: true, allowErrors: false, url: null, help: false, version: false };
  const a = [...argv];
  if (a[0] && !a[0].startsWith("-")) o.cmd = a.shift();
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    const val = () => { const v = a[++i]; if (v === undefined || v.startsWith("--")) throw new UsageError(`${x} needs a value`); return v; };
    if (x === "-h" || x === "--help") o.help = true;
    else if (x === "-V" || x === "--version") o.version = true;
    else if (x === "--json") o.format = "json";
    else if (x === "--markdown" || x === "--md") o.format = "markdown";
    else if (x === "--sarif") { o.format = "sarif"; if (a[i + 1] && !a[i + 1].startsWith("-") && /\.(?:sarif|json)$/i.test(a[i + 1])) o.sarifFile = a[++i]; }
    else if (x.startsWith("--sarif=")) { o.format = "sarif"; o.sarifFile = x.slice(8); }
    else if (x === "--sarif-file") { o.format = "sarif"; o.sarifFile = val(); }
    else if (x === "--fail-on") o.fail = val();
    else if (x.startsWith("--fail-on=")) o.fail = x.slice(10);
    else if (x === "--summary") o.summary = val();
    else if (x === "--key") o.key = val();
    else if (x.startsWith("--key=")) o.key = x.slice(6);
    else if (x === "--url") o.url = val();
    else if (x === "--user") o.user = true;
    else if (x === "--no-cache") o.cache = false;
    else if (x === "--allow-errors") o.allowErrors = true;
    else if (x.startsWith("-")) throw new UsageError(`unknown option: ${x}`);
    else o.targets.push(x);
  }
  o.fail = String(o.fail).toLowerCase();
  if (!Object.hasOwn(FAIL_ON, o.fail) || o.fail === "insecure") throw new UsageError(`--fail-on: one of malicious, suspicious, caution, none (got ${o.fail})`);
  return o;
}

// The arguments -> [{component, sources}]: a path is discovered, anything else parsed as a reference.
export function collect(targets, { user = false, cwd = process.cwd() } = {}) {
  const list = [];
  const bad = [];
  const ts = targets.length ? targets : ["."];
  for (const t of ts) {
    const p = resolve(cwd, t);
    const looksLikePath = t === "." || t.startsWith("./") || t.startsWith("../") || t.startsWith("/") || /^[A-Za-z]:[\\/]/.test(t) || (existsSync(p) && !/^[a-z-]+:/i.test(t));
    if (looksLikePath && existsSync(p)) { list.push(...discover(p).components); continue; }
    const c = parseRef(t);
    if (c) list.push({ component: c, sources: [] });
    else bad.push(t);
  }
  if (user) list.push(...discover(cwd, { user: true }).components.filter((e) => e.sources.some((s) => s.file.startsWith("~"))));
  return { list, bad };
}

export async function main(argv, { stdout = process.stdout, stderr = process.stderr, env = process.env, fetchImpl, sleep, cwd = process.cwd() } = {}) {
  const out = (s) => stdout.write(s.endsWith("\n") ? s : `${s}\n`);
  const err = (s) => stderr.write(s.endsWith("\n") ? s : `${s}\n`);
  let o;
  try { o = parseArgs(argv); } catch (e) { err(`ruggedx-triage: ${e.message}\n\n${USAGE}`); return 2; }
  if (o.version) { out(VERSION); return 0; }
  if (o.help || !o.cmd) { (o.help ? out : err)(USAGE); return o.help ? 0 : 2; }

  let client;
  const mkClient = (key) => new TriageClient({
    site: o.url || env.RUGGEDX_TRIAGE_URL || undefined,
    key,
    cache: new Cache({ enabled: o.cache && env.RUGGEDX_TRIAGE_NO_CACHE !== "1" }),
    ...(fetchImpl ? { fetchImpl } : {}),
    ...(sleep ? { sleep } : {}),
  });
  const key = o.key || env.RUGGEDX_TRIAGE_KEY || null;

  if (o.cmd === "mcp") {   // the MCP server over stdio (the same as ruggedx-triage-mcp); without a usable key its tools say how to get one
    const [{ StdioServerTransport }, { createServer, badKeyMessage }] = await Promise.all([import("@modelcontextprotocol/sdk/server/stdio.js"), import("./mcp.mjs")]);
    let keyProblem = null;
    try { client = mkClient(key); } catch (e) {
      if (!(e instanceof TriageError) || !/key/.test(e.message)) { err(`ruggedx-triage: ${e.message}`); return 2; }
      keyProblem = badKeyMessage();
      try { client = mkClient(null); } catch (e2) { err(`ruggedx-triage: ${e2.message}`); return 2; }
    }
    await createServer({ client, keyProblem }).connect(new StdioServerTransport());
    return null;   // keep running until the client closes standard input
  }

  try { client = mkClient(key); } catch (e) { err(`ruggedx-triage: ${e.message}`); return 2; }

  if (o.cmd === "explain") {
    if (!o.targets.length) { err("ruggedx-triage explain <verdict> [<finding class>...]"); return 2; }
    const [verdict, ...classes] = o.targets;
    const x = await explainVerdict({ verdict, findings: classes.map((c) => ({ class: c })) }, { client: classes.length ? client : null });
    if (o.format === "json") out(JSON.stringify(x, null, 2));
    else {
      out(`${x.verdict}: ${x.meaning}\nWhat to do: ${x.what_to_do}`);
      for (const f of x.findings) out(`  ${f.class}: ${f.title}. ${f.meaning}`);
    }
    return 0;
  }

  if (o.cmd === "scan") {
    if (o.targets.length !== 1) { err("ruggedx-triage scan <component>"); return 2; }
    const c = parseRef(o.targets[0]);
    if (!c) { err(`ruggedx-triage: not a component ruggedx Triage can scan: ${o.targets[0]}`); return 2; }
    try {
      const r = await client.requestScan(c);
      if (o.format === "json") out(JSON.stringify(r, null, 2));
      else out(`${componentId(c)}: ${r && r.scan === "skipped" ? `already rated recently: ${r.result && r.result.verdict}` : `scan ${r && r.scan || "queued"} (id ${r && r.id}); poll: ${client.site}/triage.php?api=result&id=${r && r.id}`}`);
      return 0;
    } catch (e) {
      err(`ruggedx-triage: ${e.message}${e.code === "key" || e.code === "plan" ? `\nWithout a key from sales, a person can ask for a free check on the website: ${client.site}/triage.html` : ""}`);
      return e.code === "key" || e.code === "invalid" ? 2 : 3;
    }
  }

  if (o.cmd !== "check") { err(`ruggedx-triage: unknown command: ${o.cmd}\n\n${USAGE}`); return 2; }
  if (!client.key) { err(`ruggedx-triage: ${noKeyMessage(env.GITHUB_ACTIONS === "true" ? "action" : "cli")}`); return 2; }

  let list, bad;
  try { ({ list, bad } = collect(o.targets, { user: o.user, cwd })); } catch (e) { err(`ruggedx-triage: ${e.message}`); return 2; }
  if (bad.length) { err(`ruggedx-triage: not a path or a component ruggedx Triage rates: ${bad.join(", ")}\n(see ruggedx-triage --help for the forms)`); return 2; }

  let results;
  try { results = await checkComponents(list, { client }); }
  catch (e) { err(`ruggedx-triage: ${e.message}`); return e instanceof TriageError && (e.code === "usage" || e.code === "no_key") ? 2 : 3; }
  const usage = client.lastUsage;

  if (o.format === "json") out(JSON.stringify({ tool: "ruggedx-triage", version: VERSION, site: client.site, ...(usage ? { usage } : {}), results }, null, 2));
  else if (o.format === "markdown") out(markdownReport(results));
  else if (o.format === "sarif") {
    const s = JSON.stringify(sarifReport(results), null, 2);
    if (o.sarifFile) { writeFileSync(o.sarifFile, s + "\n"); err(textReport(results)); }
    else out(s);
  } else out(textReport(results, { color: !!(stdout.isTTY && !env.NO_COLOR) }));
  if (usageLine(usage)) err(usageLine(usage));
  if (o.summary) { try { appendFileSync(o.summary, markdownReport(results) + (usageLine(usage) ? `\n${usageLine(usage)}\n` : "")); } catch (e) { err(`ruggedx-triage: could not write the summary: ${e.message}`); } }

  const failed = results.filter((r) => failsOn(r.verdict, o.fail));
  const errors = results.filter((r) => r.state === "error");
  if (failed.length) { err(`ruggedx-triage: ${failed.length} component(s) rated ${o.fail} or worse: ${failed.map((r) => `${r.component} (${r.verdict})`).join(", ")}`); return 1; }
  if (errors.length && !o.allowErrors) { err(`ruggedx-triage: ruggedx Triage could not answer for ${errors.length} component(s): ${errors[0].reason}`); return 3; }
  if (errors.length) err(`ruggedx-triage: ruggedx Triage could not answer for ${errors.length} component(s): ${errors[0].reason}`);
  return 0;
}
