import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { startStub, rated, COMMIT, KEY, SPENT_KEY } from "./helpers/stub.mjs";
import { createServer, toComponent, badKeyMessage } from "../src/mcp.mjs";
import { TriageClient } from "../src/client.mjs";
import { componentId } from "../src/refs.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const FX = join(HERE, "fixtures", "project");
const SKILL = join(FX, ".claude/skills/demo/SKILL.md");
const SKILL_SHA = createHash("sha256").update(readFileSync(SKILL)).digest("hex");

async function connect(stub, key = KEY, opts = {}) {
  const server = createServer({ client: new TriageClient({ site: stub.url, key, sleep: async () => {} }), ...opts });
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "1.0.0" });
  await Promise.all([server.connect(a), client.connect(b)]);
  return { client, close: async () => { await client.close(); await server.close(); } };
}

const API = {
  "ecosystem=npm&name=@acme/files-mcp&service=mcp&version=1.2.3": rated("malicious", { scanned: "2026-11-02" }),
  "ecosystem=pypi&name=mcp-thing&service=mcp": rated("suspicious", { scanned: "2026-11-03", match: "worst-rated", rated: "0.3.0" }),
  [`content_sha256=${SKILL_SHA}&service=skill`]: rated("clean", { scanned: "2026-11-04" }),
  [`commit=${COMMIT("1")}&path=skills/pdf&repo=acme/s&service=skill`]: rated("caution", { scanned: "2026-11-05" }),
  "hub=ollama&repo=library/tinyllm&service=model": rated("clean", { scanned: "2026-11-06", match: "worst-rated", rated: "b".repeat(64) }),
  "repo=acme/tiny-model&service=model": rated("clean", { scanned: "2026-11-07", match: "worst-rated", rated: COMMIT("2") }),
  "id=acme.helper&marketplace=vscode&service=extension&version=1.0.0": rated("clean", { scanned: "2026-11-08" }),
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
  const stub = await startStub({ api: API });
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
  const stub = await startStub({ api: API });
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
  const stub = await startStub({ api: API });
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
    assert.equal(r.structuredContent.results[0].verdict, "clean");
    assert.match(r.content[0].text, /ruggedx Triage API: \d+ of 50 lookups left today/);
    assert.ok(Number.isInteger(r.structuredContent.usage.remaining));
  } finally { await close(); await stub.close(); }
});

test("check_project: finds and checks everything", async () => {
  const stub = await startStub({ api: API });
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

test("without a key every check tool answers, as a normal result, how to get a free key; nothing is sent", async () => {
  const stub = await startStub({ api: API });
  const { client, close } = await connect(stub, null);
  try {
    const calls = [
      ["check_mcp_server", { package: "@acme/files-mcp@1.2.3" }],
      ["check_skill", { file_path: SKILL }],
      ["check_model", { model: "acme/tiny-model" }],
      ["check_extension", { id: "acme.helper@1.0.0" }],
      ["check_project", { path: FX }],
    ];
    for (const [name, args] of calls) {
      const r = await client.callTool({ name, arguments: args });
      assert.ok(!r.isError, `${name}: not an error`);
      assert.equal(r.structuredContent.needs_key, true, name);
      assert.equal(r.structuredContent.signup_url, "https://ruggedx.si/triage-account.html");
      assert.match(r.content[0].text, /free one is quick to get: sign up with your e-mail address at https:\/\/ruggedx\.si\/triage-account\.html/);
      assert.match(r.content[0].text, /50 lookups a day/);
      assert.match(r.content[0].text, /"env": \{ "RUGGEDX_TRIAGE_KEY": "rxs_live_\.\.\." \}/);
      assert.match(r.content[0].text, /tell the user/);
    }
    const ex = await client.callTool({ name: "explain_verdict", arguments: { verdict: "malicious" } });
    assert.equal(ex.structuredContent.verdict, "malicious", "explaining needs no key");
    assert.equal(stub.requests.length, 0);
  } finally { await close(); await stub.close(); }
});

test("a malformed key in the client config: the tools say so instead of the server failing to start", async () => {
  const stub = await startStub();
  const { client, close } = await connect(stub, null, { keyProblem: badKeyMessage() });
  try {
    const r = await client.callTool({ name: "check_model", arguments: { model: "acme/tiny-model" } });
    assert.ok(!r.isError);
    assert.match(r.content[0].text, /does not look like a ruggedx Triage key/);
    assert.equal(stub.requests.length, 0);
  } finally { await close(); await stub.close(); }
});

test("a used-up quota comes back as the verdict error with the reason", async () => {
  const stub = await startStub({ api: API });
  const { client, close } = await connect(stub, SPENT_KEY);
  try {
    const r = await client.callTool({ name: "check_mcp_server", arguments: { package: "@acme/files-mcp@1.2.3" } });
    assert.equal(r.structuredContent.results[0].verdict, "error");
    assert.match(r.content[0].text, /used up\. It resets at midnight UTC/);
  } finally { await close(); await stub.close(); }
});
