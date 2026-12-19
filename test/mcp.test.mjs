import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { startStub, COMMIT } from "./helpers/stub.mjs";
import { createServer, toComponent } from "../src/mcp.mjs";
import { TriageClient } from "../src/client.mjs";
import { componentId } from "../src/refs.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const FX = join(HERE, "fixtures", "project");
const SKILL = join(FX, ".claude/skills/demo/SKILL.md");
const SKILL_SHA = createHash("sha256").update(readFileSync(SKILL)).digest("hex");

async function connect(stub, key = null) {
  const server = createServer({ client: new TriageClient({ site: stub.url, key, sleep: async () => {} }) });
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "1.0.0" });
  await Promise.all([server.connect(a), client.connect(b)]);
  return { client, close: async () => { await client.close(); await server.close(); } };
}

const FREE = {
  "mcp:npm:@acme/files-mcp@1.2.3": { status: "found", verdict: "malicious", scanned_at: "2026-11-02", match: "exact" },
  "mcp:pypi:mcp-thing@": { status: "found", verdict: "suspicious", scanned_at: "2026-11-03", match: "worst-rated", rated: "0.3.0" },
  [`skill-sha:${SKILL_SHA}`]: { status: "found", verdict: "clean", scanned_at: "2026-11-04", match: "exact" },
  [`skill:acme/s/skills/pdf@${COMMIT("1")}`]: { status: "found", verdict: "caution", scanned_at: "2026-11-05", match: "exact" },
  "model:ollama:library/tinyllm@": { status: "found", verdict: "clean", scanned_at: "2026-11-06", match: "worst-rated", rated: "b".repeat(64) },
  "model:hf:acme/tiny-model@": { status: "found", verdict: "clean", scanned_at: "2026-11-07", match: "worst-rated", rated: COMMIT("2") },
};

test("lists six read-only tools with descriptions", async () => {
  const stub = await startStub();
  const { client, close } = await connect(stub);
  try {
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((t) => t.name).sort(), ["check_extension", "check_mcp_server", "check_model", "check_project", "check_skill", "explain_verdict"]);
    for (const t of tools) {
      assert.equal(t.annotations.readOnlyHint, true, t.name);
      assert.equal(t.annotations.destructiveHint, false, t.name);
      assert.ok(t.description.length > 80, t.name);
    }
  } finally { await close(); await stub.close(); }
});

test("check_mcp_server: a package, and a config's command and args", async () => {
  const stub = await startStub({ free: FREE });
  const { client, close } = await connect(stub);
  try {
    let r = await client.callTool({ name: "check_mcp_server", arguments: { package: "@acme/files-mcp@1.2.3" } });
    assert.equal(r.structuredContent.worst, "malicious");
    assert.equal(r.structuredContent.results[0].action, "refuse");
    assert.match(r.content[0].text, /MALICIOUS npm:@acme\/files-mcp@1\.2\.3/);
    assert.match(r.content[0].text, /Do not install or use it/);
    r = await client.callTool({ name: "check_mcp_server", arguments: { command: "uvx", args: ["mcp-thing"] } });
    assert.equal(r.structuredContent.results[0].verdict, "suspicious");
    assert.equal(r.structuredContent.results[0].pinned, false);
    r = await client.callTool({ name: "check_mcp_server", arguments: { command: "docker", args: ["run", "-i", "example/img"] } });
    assert.equal(r.structuredContent.results[0].state, "unsupported");
    r = await client.callTool({ name: "check_mcp_server", arguments: { package: "Not A Package!" } });
    assert.equal(r.isError, true);
  } finally { await close(); await stub.close(); }
});

test("check_skill: a local SKILL.md goes by its hash only; a GitHub folder at a commit", async () => {
  const stub = await startStub({ free: FREE });
  const { client, close } = await connect(stub);
  try {
    let r = await client.callTool({ name: "check_skill", arguments: { file_path: SKILL } });
    assert.equal(r.structuredContent.results[0].verdict, "clean");
    assert.equal(r.structuredContent.results[0].component, `skill-sha256:${SKILL_SHA}`);
    assert.ok(!stub.requests.some((q) => q.body.includes("FIXTURE-PRIVATE-MARKER")), "the skill's text is never sent");
    r = await client.callTool({ name: "check_skill", arguments: { repo: "acme/s", path: "skills/pdf", commit: COMMIT("1") } });
    assert.equal(r.structuredContent.results[0].verdict, "caution");
    assert.equal(r.structuredContent.results[0].action, "mention");
    r = await client.callTool({ name: "check_skill", arguments: { file_path: join(FX, "no-such-file") } });
    assert.equal(r.isError, true);
  } finally { await close(); await stub.close(); }
});

test("check_model and check_extension", async () => {
  const stub = await startStub({ free: FREE });
  const { client, close } = await connect(stub);
  try {
    let r = await client.callTool({ name: "check_model", arguments: { model: "ollama pull tinyllm:1b" } });
    assert.equal(r.structuredContent.results[0].verdict, "clean");
    assert.match(r.structuredContent.results[0].reason, /tag "1b" can move/);
    r = await client.callTool({ name: "check_model", arguments: { model: "tinyllm", hub: "ollama" } });
    assert.equal(r.structuredContent.results[0].component, "ollama:library/tinyllm");
    r = await client.callTool({ name: "check_model", arguments: { model: "acme/tiny-model" } });
    assert.equal(r.structuredContent.results[0].match, "worst-rated");
    r = await client.callTool({ name: "check_extension", arguments: { id: "acme.helper@1.0.0" } });
    assert.equal(r.structuredContent.results[0].state, "needs_key");
  } finally { await close(); await stub.close(); }
});

test("check_project: finds and checks everything", async () => {
  const stub = await startStub({ free: FREE });
  const { client, close } = await connect(stub);
  try {
    const r = await client.callTool({ name: "check_project", arguments: { path: FX } });
    const ids = r.structuredContent.results.map((x) => x.component);
    assert.ok(ids.includes("npm:@acme/files-mcp@1.2.3"));
    assert.ok(ids.includes(`skill-sha256:${SKILL_SHA}`));
    assert.equal(r.structuredContent.worst, "malicious");
    assert.match(r.content[0].text, /found in \.mcp\.json:3/);
  } finally { await close(); await stub.close(); }
});

test("explain_verdict: meaning, action and finding classes", async () => {
  const stub = await startStub({ explanations: { classes: { "pkg-remote-code": { t: "Downloads and runs code", d: "It fetches code at run time." } }, patterns: [{ re: "^cve-(\\d{4}-\\d+)$", t: "Known exploit pattern (CVE-{1})", d: "Matches CVE-{1}." }] } });
  const { client, close } = await connect(stub);
  try {
    const r = await client.callTool({ name: "explain_verdict", arguments: { verdict: "suspicious", findings: ["pkg-remote-code", "cve-2025-1234", "no-such-class"] } });
    const x = r.structuredContent;
    assert.equal(x.verdict, "suspicious");
    assert.equal(x.action, "ask");
    assert.deepEqual(x.findings.map((f) => f.title), ["Downloads and runs code", "Known exploit pattern (CVE-2025-1234)", "no-such-class"]);
    const plain = await client.callTool({ name: "explain_verdict", arguments: { verdict: "brand-new-value" } });
    assert.equal(plain.structuredContent.verdict, "unknown", "a value Triage adds later reads as unknown");
  } finally { await close(); await stub.close(); }
});

test("argument forms", () => {
  assert.equal(componentId(toComponent.mcp({ package: "acme-mcp", version: "1.0.0" })), "npm:acme-mcp@1.0.0");
  assert.equal(componentId(toComponent.mcp({ package: "mcp-thing", ecosystem: "pypi", version: "1.0" })), "pypi:mcp-thing==1.0");
  assert.equal(componentId(toComponent.mcp({ package: "npx -y acme-mcp@2.0.0" })), "npm:acme-mcp@2.0.0");
  assert.equal(componentId(toComponent.skill({ url: "https://github.com/acme/s/tree/main/skills/pdf", commit: COMMIT("3") })), `github:acme/s/skills/pdf@${COMMIT("3")}`);
  assert.equal(componentId(toComponent.model({ model: "acme/m", revision: COMMIT("4") })), `hf:acme/m@${COMMIT("4")}`);
  assert.equal(componentId(toComponent.model({ model: "acme/m", hub: "modelscope" })), "modelscope:acme/m");
  assert.equal(componentId(toComponent.extension({ id: "Acme.Helper", version: "2.0.0", marketplace: "openvsx" })), "openvsx:acme.helper@2.0.0");
});
