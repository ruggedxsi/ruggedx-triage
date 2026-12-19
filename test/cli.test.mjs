import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { startStub, rated, KEY as STUB_KEY, SPENT_KEY } from "./helpers/stub.mjs";
import { main, parseArgs } from "../src/cli.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const FX = join(HERE, "fixtures", "project");
const BIN = join(HERE, "..", "bin", "ruggedx-triage.mjs");

const API = {
  "ecosystem=npm&name=@acme/files-mcp&service=mcp&version=1.2.3": rated("malicious", { scanned: "2026-11-02" }),
  "ecosystem=npm&name=acme-mcp&service=mcp": rated("caution", { scanned: "2026-11-03", match: "worst-rated", rated: "1.0.0" }),
  "ecosystem=pypi&name=mcp-thing&service=mcp&version=0.4.0": rated("suspicious", { scanned: "2026-11-03" }),
  "repo=acme/chat-model&service=model": rated("clean", { scanned: "2026-11-04", match: "worst-rated", rated: "c".repeat(40) }),
};

function sink() { let s = ""; return { write: (x) => { s += x; return true; }, get text() { return s; }, isTTY: false }; }
async function run(args, stub, extraEnv = {}) {
  const out = sink(), err = sink();
  const code = await main(args, { stdout: out, stderr: err, env: { RUGGEDX_TRIAGE_URL: stub.url, RUGGEDX_TRIAGE_NO_CACHE: "1", RUGGEDX_TRIAGE_KEY: STUB_KEY, ...extraEnv }, sleep: async () => {}, cwd: FX });
  return { code, out: out.text, err: err.text };
}

test("exit codes follow --fail-on", async () => {
  const stub = await startStub({ api: API });
  try {
    assert.equal((await run(["check", "npm:@acme/files-mcp@1.2.3"], stub)).code, 1, "malicious fails by default");
    assert.equal((await run(["check", "pypi:mcp-thing==0.4.0"], stub)).code, 0, "suspicious passes the default");
    assert.equal((await run(["check", "pypi:mcp-thing==0.4.0", "--fail-on", "suspicious"], stub)).code, 1);
    assert.equal((await run(["check", "npm:acme-mcp", "--fail-on", "suspicious"], stub)).code, 0, "caution passes suspicious");
    assert.equal((await run(["check", "npm:acme-mcp", "--fail-on=caution"], stub)).code, 1);
    assert.equal((await run(["check", "npm:@acme/files-mcp@1.2.3", "--fail-on", "none"], stub)).code, 0);
    assert.equal((await run(["check", "npm:never-seen@1.0.0", "--fail-on", "caution"], stub)).code, 0, "unknown is not a finding");
  } finally { await stub.close(); }
});

test("usage errors exit 2", async () => {
  const stub = await startStub();
  try {
    assert.equal((await run([], stub)).code, 2);
    assert.equal((await run(["check", "--fail-on", "bogus"], stub)).code, 2);
    assert.equal((await run(["check", "--nope"], stub)).code, 2);
    assert.equal((await run(["check", "not a component at all"], stub)).code, 2);
    assert.equal((await run(["check", "npm:x@1.0.0", "--key", "bad"], stub)).code, 2);
    assert.equal((await run(["frobnicate"], stub)).code, 2);
    assert.equal(stub.requests.length, 0, "nothing is sent on a usage error");
    const h = await run(["--help"], stub);
    assert.equal(h.code, 0);
    assert.match(h.out, /Only identifiers, versions and SHA-256 hashes are sent/);
  } finally { await stub.close(); }
});

test("Triage not answering exits 3, or 0 with --allow-errors", async () => {
  const stub = await startStub({ rateLimit: { times: 100, retryAfter: 600 } });
  try {
    assert.equal((await run(["check", "npm:acme-mcp@1.0.0"], stub)).code, 3);
    assert.equal((await run(["check", "npm:acme-mcp@1.0.0", "--allow-errors"], stub)).code, 0);
  } finally { await stub.close(); }
});

test("--json gives the normalized results", async () => {
  const stub = await startStub({ api: API });
  try {
    const r = await run(["check", ".", "--json", "--fail-on", "none"], stub);
    assert.equal(r.code, 0);
    const j = JSON.parse(r.out);
    assert.equal(j.tool, "ruggedx-triage");
    const files = j.results.find((x) => x.component === "npm:@acme/files-mcp@1.2.3");
    assert.deepEqual(Object.keys(files).filter((k) => ["component", "verdict", "reason", "url", "scanned_at", "pinned"].includes(k)).sort(), ["component", "pinned", "reason", "scanned_at", "url", "verdict"]);
    assert.equal(files.verdict, "malicious");
    assert.deepEqual(files.sources, [{ file: ".mcp.json", line: 3 }]);
  } finally { await stub.close(); }
});

function validateSarif(s) {
  assert.equal(s.version, "2.1.0");
  assert.match(s.$schema, /sarif-2\.1\.0/);
  assert.equal(s.runs.length, 1);
  const run0 = s.runs[0];
  assert.equal(typeof run0.tool.driver.name, "string");
  const ids = run0.tool.driver.rules.map((r) => r.id);
  assert.equal(new Set(ids).size, ids.length, "rule ids are unique");
  for (const rule of run0.tool.driver.rules) { assert.ok(rule.shortDescription.text); assert.ok(["error", "warning", "note", "none"].includes(rule.defaultConfiguration.level)); }
  for (const r of run0.results) {
    assert.ok(ids.includes(r.ruleId));
    assert.equal(ids[r.ruleIndex], r.ruleId);
    assert.ok(["error", "warning", "note", "none"].includes(r.level));
    assert.equal(typeof r.message.text, "string");
    assert.ok(r.locations.length >= 1);
    const pl = r.locations[0].physicalLocation;
    assert.equal(typeof pl.artifactLocation.uri, "string");
    assert.ok(!pl.artifactLocation.uri.startsWith("/"), "a relative URI");
    if (pl.region) assert.ok(Number.isInteger(pl.region.startLine) && pl.region.startLine >= 1);
  }
  return run0.results;
}

test("--sarif is valid SARIF 2.1.0 with the flagged components at their lines", async () => {
  const stub = await startStub({ api: API });
  const dir = mkdtempSync(join(tmpdir(), "rxt-sarif-"));
  try {
    const r = await run(["check", ".", "--sarif", "--fail-on", "none"], stub);
    const results = validateSarif(JSON.parse(r.out));
    const levels = Object.fromEntries(results.map((x) => [x.properties.component, x.level]));
    assert.equal(levels["npm:@acme/files-mcp@1.2.3"], "error");
    assert.equal(levels["pypi:mcp-thing==0.4.0"], "warning");
    assert.equal(levels["npm:acme-mcp"], "note");
    assert.equal(levels["hf:acme/chat-model"], undefined, "clean is not a finding");
    const f = join(dir, "out.sarif");
    const r2 = await run(["check", ".", "--sarif-file", f, "--fail-on", "malicious"], stub);
    assert.equal(r2.code, 1);
    validateSarif(JSON.parse(readFileSync(f, "utf8")));
    assert.match(r2.err, /MALICIOUS/);
  } finally { await stub.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("--markdown and --summary write the job summary table", async () => {
  const stub = await startStub({ api: API });
  const dir = mkdtempSync(join(tmpdir(), "rxt-sum-"));
  try {
    const sum = join(dir, "summary.md");
    const r = await run(["check", "npm:@acme/files-mcp@1.2.3", "--markdown", "--summary", sum, "--fail-on", "none"], stub);
    assert.match(r.out, /\| \*\*malicious\*\* \| \[npm:@acme\/files-mcp@1\.2\.3\]\(/);
    assert.match(readFileSync(sum, "utf8"), /### ruggedx Triage/);
    assert.match(readFileSync(sum, "utf8"), /lookups left today/);
    assert.match(r.out, /no code, file contents or prompts/);
  } finally { await stub.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("the key comes from --key or RUGGEDX_TRIAGE_KEY", async () => {
  const stub = await startStub();
  try {
    const KEY = `rxs_live_${"ef".repeat(16)}`;
    await run(["check", "vscode:acme.helper@1.0.0"], stub, { RUGGEDX_TRIAGE_KEY: KEY });
    assert.equal(stub.lookups().at(-1).headers.authorization, `Bearer ${KEY}`);
    await run(["check", "vscode:acme.helper@2.0.0", "--key", KEY.replace("ef", "12")], stub, { RUGGEDX_TRIAGE_KEY: "" });
    assert.equal(stub.lookups().at(-1).headers.authorization, `Bearer ${KEY.replace("ef", "12")}`);
  } finally { await stub.close(); }
});

test("without a key: a friendly message on how to get a free one, exit 2, nothing sent", async () => {
  const stub = await startStub({ api: API });
  try {
    const r = await run(["check", "npm:@acme/files-mcp@1.2.3"], stub, { RUGGEDX_TRIAGE_KEY: "" });
    assert.equal(r.code, 2);
    assert.equal(r.out, "");
    assert.match(r.err, /needs an API key, and a free one is quick to get: sign up with your e-mail address at https:\/\/ruggedx\.si\/triage-account\.html/);
    assert.match(r.err, /50 lookups a day/);
    assert.match(r.err, /set RUGGEDX_TRIAGE_KEY=rxs_live_\.\.\. in your environment \(or pass --key\)/);
    const ci = await run(["check", "."], stub, { RUGGEDX_TRIAGE_KEY: "", GITHUB_ACTIONS: "true" });
    assert.equal(ci.code, 2);
    assert.match(ci.err, /repository secret named RUGGEDX_TRIAGE_KEY/);
    assert.equal(stub.requests.length, 0);
    const h = await run(["--help"], stub, { RUGGEDX_TRIAGE_KEY: "" });
    assert.match(h.out, /An API key is required: a free one \(50 lookups a day, e-mail sign-up\) at https:\/\/ruggedx\.si\/triage-account\.html/);
    const ex = await run(["explain", "suspicious"], stub, { RUGGEDX_TRIAGE_KEY: "" });
    assert.equal(ex.code, 0, "explaining a verdict needs no key");
  } finally { await stub.close(); }
});

test("the remaining quota is shown, and in --json", async () => {
  const stub = await startStub({ api: API });
  try {
    const r = await run(["check", "npm:@acme/files-mcp@1.2.3", "npm:acme-mcp", "--fail-on", "none"], stub);
    assert.equal(r.code, 0);
    assert.match(r.err, /ruggedx Triage API: 48 of 50 lookups left today/);
    const j = JSON.parse((await run(["check", "npm:acme-mcp", "--json", "--fail-on", "none"], stub)).out);
    assert.deepEqual([j.usage.quota, j.usage.remaining], [50, 47]);
  } finally { await stub.close(); }
});

test("402: a used-up quota exits 3 with a clear message, or 0 with --allow-errors", async () => {
  const stub = await startStub({ api: API });
  try {
    const r = await run(["check", "npm:@acme/files-mcp@1.2.3", "npm:acme-mcp"], stub, { RUGGEDX_TRIAGE_KEY: SPENT_KEY });
    assert.equal(r.code, 3);
    assert.match(r.err, /could not answer for 2 component\(s\): The free tier's 0 lookups for today .* are used up\. It resets at midnight UTC/);
    assert.equal(stub.lookups().length, 1);
    assert.equal((await run(["check", "npm:acme-mcp", "--allow-errors"], stub, { RUGGEDX_TRIAGE_KEY: SPENT_KEY })).code, 0);
  } finally { await stub.close(); }
});

test("parseArgs", () => {
  const o = parseArgs(["check", "a", "b", "--json", "--user"]);
  assert.deepEqual([o.cmd, o.targets, o.format, o.user], ["check", ["a", "b"], "json", true]);
  assert.throws(() => parseArgs(["check", "--api"]), /unknown option/);
});

test("the installed command's exit code", async () => {
  const stub = await startStub({ api: API });
  try {
    const p = spawn(process.execPath, [BIN, "check", "npm:@acme/files-mcp@1.2.3"], { env: { ...process.env, RUGGEDX_TRIAGE_URL: stub.url, RUGGEDX_TRIAGE_NO_CACHE: "1", RUGGEDX_TRIAGE_KEY: STUB_KEY } });
    const status = await new Promise((r) => p.on("close", r));
    assert.equal(status, 1, "malicious: exit 1");
    const v = spawnSync(process.execPath, [BIN, "--version"], { encoding: "utf8" });
    assert.equal(v.status, 0);
    assert.match(v.stdout.trim(), /^\d+\.\d+\.\d+$/);
  } finally { await stub.close(); }
});

test("`ruggedx-triage mcp` serves MCP over stdio, even without a key (its tools then say how to get one)", async () => {
  const p = spawn(process.execPath, [BIN, "mcp"], { env: { ...process.env, RUGGEDX_TRIAGE_NO_CACHE: "1", RUGGEDX_TRIAGE_KEY: "" } });
  let out = "";
  p.stdout.on("data", (d) => { out += d; });
  p.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } }) + "\n");
  for (let i = 0; i < 100 && !out.includes("\n"); i++) await new Promise((r) => setTimeout(r, 50));
  p.stdin.end();
  await new Promise((r) => p.on("close", r));
  const msg = JSON.parse(out.split("\n")[0]);
  assert.equal(msg.result.serverInfo.name, "ruggedx-triage");
});
