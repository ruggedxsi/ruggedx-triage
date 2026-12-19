import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startStub, SHA, COMMIT } from "./helpers/stub.mjs";
import { TriageClient, TriageError, Cache, siteBase, freeItem, apiQuery } from "../src/client.mjs";
import { checkComponents } from "../src/check.mjs";
import { parseRef } from "../src/refs.mjs";

const KEY = `rxs_live_${"ab".repeat(16)}`;
const noSleep = () => Promise.resolve();
const c = (s) => parseRef(s);

test("the site must be https, or http to this machine", () => {
  assert.equal(siteBase("https://ruggedx.si/"), "https://ruggedx.si");
  assert.equal(siteBase("https://ruggedx.si/triage.php"), "https://ruggedx.si");
  assert.equal(siteBase("http://127.0.0.1:9/"), "http://127.0.0.1:9");
  assert.throws(() => siteBase("http://ruggedx.si"), TriageError);
  assert.throws(() => siteBase("https://user:pw@ruggedx.si"), TriageError);
});

test("item shapes match the free lookup and the API", () => {
  assert.deepEqual(freeItem(c("npm:acme-mcp@1.0.0")), { service: "mcp", ecosystem: "npm", name: "acme-mcp", version: "1.0.0" });
  assert.deepEqual(freeItem(c("npm:acme-mcp")), { service: "mcp", ecosystem: "npm", name: "acme-mcp", version: null });
  assert.deepEqual(freeItem(c(`github:acme/s/skills/pdf@${COMMIT("1")}`)), { service: "skill", repo: "acme/s", path: "skills/pdf", commit: COMMIT("1") });
  assert.deepEqual(freeItem(c(`skill-sha256:${SHA("1")}`)), { service: "skill", content_sha256: SHA("1") });
  assert.deepEqual(freeItem(c("ollama pull tinyllm:1b")), { service: "model", repo: "library/tinyllm", revision: null, hub: "ollama" });
  assert.deepEqual(freeItem(c("modelscope:acme/m")), { service: "model", repo: "acme/m", revision: null, hub: "modelscope" });
  assert.equal(freeItem(c("vscode:acme.helper@1.0.0")), null, "extensions are not in the free lookup");
  assert.equal(freeItem(c(`model-sha256:${SHA("2")}`)), null, "a model file's SHA-256 is not in the free lookup");
  assert.equal(apiQuery(c("vscode:acme.helper@1.0.0")).toString(), "api=lookup&service=extension&marketplace=vscode&id=acme.helper&version=1.0.0");
  assert.equal(apiQuery(c("vscode:acme.helper")), null, "an extension is looked up at a version only");
  assert.equal(apiQuery(c(`model-sha256:${SHA("2")}`)).toString(), `api=lookup&sha256=${SHA("2")}`);
});

test("free lookup: verdicts normalized, in one call, no key sent", async () => {
  const stub = await startStub({ free: {
    "mcp:npm:acme-mcp@1.0.0": { status: "found", verdict: "clean", scanned_at: "2026-11-01", match: "exact" },
    "mcp:npm:acme-mcp@": { status: "found", verdict: "malicious", scanned_at: "2026-11-02", match: "worst-rated", rated: "2.0.0" },
    "model:hf:acme/m@": { status: "found", verdict: "caution", scanned_at: "2026-11-03", match: "worst-rated", rated: COMMIT("4") },
    "skill:acme/s/skills/pdf@": { status: "invalid" },
  } });
  try {
    const client = new TriageClient({ site: stub.url, key: null, sleep: noSleep });
    const res = await checkComponents([c("npm:acme-mcp@1.0.0"), c("npm:acme-mcp"), c("acme/m"), c("github:acme/s/skills/pdf"), c("pypi:never-seen")], { client });
    const by = Object.fromEntries(res.map((r) => [r.component, r]));
    assert.equal(stub.requests.length, 1, "one call for five components");
    assert.equal(stub.requests[0].headers.authorization, undefined);
    assert.match(stub.requests[0].headers["user-agent"], /^ruggedx-triage-oss\//);
    assert.equal(by["npm:acme-mcp@1.0.0"].verdict, "clean");
    assert.equal(by["npm:acme-mcp@1.0.0"].pinned, true);
    assert.equal(by["npm:acme-mcp@1.0.0"].match, "exact");
    assert.equal(by["npm:acme-mcp@1.0.0"].scanned_at, "2026-11-01");
    assert.match(by["npm:acme-mcp@1.0.0"].url, /triage-catalogue\.html\?service=mcp&q=acme-mcp$/);
    const w = by["npm:acme-mcp"];
    assert.equal(w.verdict, "malicious");
    assert.equal(w.pinned, false);
    assert.equal(w.match, "worst-rated");
    assert.equal(w.rated, "2.0.0");
    assert.equal(w.action, "refuse");
    assert.match(w.reason, /worst rated version \(2\.0\.0\)/);
    assert.equal(by["hf:acme/m"].verdict, "caution");
    assert.equal(by["github:acme/s/skills/pdf"].state, "invalid");
    const u = by["pypi:never-seen"];
    assert.equal(u.verdict, "unknown");
    assert.equal(u.state, "not_scanned");
    assert.match(u.url, /mcp-triage\.html\?ecosystem=pypi&name=never-seen$/);
    for (const r of res) for (const k of ["component", "verdict", "reason", "url", "scanned_at", "pinned"]) assert.ok(k in r, `${k} in ${r.component}`);
  } finally { await stub.close(); }
});

test("free lookup: more than 50 components go in several calls", async () => {
  const stub = await startStub();
  try {
    const client = new TriageClient({ site: stub.url, sleep: noSleep });
    const list = Array.from({ length: 120 }, (_, i) => c(`npm:pkg-${i}@1.0.0`));
    const res = await checkComponents(list, { client });
    assert.equal(res.length, 120);
    assert.equal(stub.requests.length, 3);
    assert.deepEqual(stub.requests.map((r) => JSON.parse(r.body).items.length), [50, 50, 20]);
  } finally { await stub.close(); }
});

test("429: waits Retry-After and tries again", async () => {
  const stub = await startStub({ rateLimit: { times: 2, retryAfter: 3 }, free: { "mcp:npm:acme-mcp@1.0.0": { status: "found", verdict: "clean", scanned_at: "2026-11-01", match: "exact" } } });
  try {
    const waits = [];
    const client = new TriageClient({ site: stub.url, sleep: async (ms) => { waits.push(ms); } });
    const [r] = await checkComponents([c("npm:acme-mcp@1.0.0")], { client });
    assert.equal(r.verdict, "clean");
    assert.deepEqual(waits, [3000, 3000]);
    assert.equal(stub.requests.length, 3);
  } finally { await stub.close(); }
});

test("429 with a long Retry-After: gives up at once, never loops", async () => {
  const stub = await startStub({ rateLimit: { times: 100, retryAfter: 600 } });
  try {
    const waits = [];
    const client = new TriageClient({ site: stub.url, sleep: async (ms) => { waits.push(ms); } });
    const res = await checkComponents([c("npm:acme-mcp@1.0.0"), c("acme/m")], { client });
    assert.ok(res.every((r) => r.verdict === "error" && r.state === "error"));
    assert.match(res[0].reason, /rate limit/);
    assert.deepEqual(waits, [], "a 10-minute wait is not waited out");
    assert.equal(stub.requests.length, 1);
    await assert.rejects(client.freeLookup([c("npm:other@1.0.0")]), (e) => e.code === "rate");
    assert.equal(stub.requests.length, 1, "no further call in this run while the limit lasts");
  } finally { await stub.close(); }
});

test("429: retries are bounded", async () => {
  const stub = await startStub({ rateLimit: { times: 100, retryAfter: 1 } });
  try {
    const client = new TriageClient({ site: stub.url, sleep: noSleep, retries: 3 });
    await assert.rejects(client.freeLookup([c("npm:acme-mcp@1.0.0")]), (e) => e.code === "rate");
    assert.equal(stub.requests.length, 4);
  } finally { await stub.close(); }
});

test("the cache answers a second run without a call, and keeps no key", async () => {
  const dir = mkdtempSync(join(tmpdir(), "rxt-cache-"));
  const stub = await startStub({ free: { "mcp:npm:acme-mcp@1.0.0": { status: "found", verdict: "clean", scanned_at: "2026-11-01", match: "exact" } } });
  try {
    let now = 1_000_000;
    const mk = () => new TriageClient({ site: stub.url, key: KEY, sleep: noSleep, cache: new Cache({ dir, ttlSeconds: 60, now: () => now }) });
    await checkComponents([c("npm:acme-mcp@1.0.0")], { client: mk() });
    const [r] = await checkComponents([c("npm:acme-mcp@1.0.0")], { client: mk() });
    assert.equal(r.verdict, "clean");
    assert.equal(r.cached, true);
    assert.equal(stub.requests.length, 1);
    const { readFileSync } = await import("node:fs");
    assert.ok(!readFileSync(join(dir, "lookups.json"), "utf8").includes(KEY.slice(9)), "the key is not cached");
    now += 61_000;
    await checkComponents([c("npm:acme-mcp@1.0.0")], { client: mk() });
    assert.equal(stub.requests.length, 2, "an expired answer is asked again");
  } finally { await stub.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("with a key: extensions and model hashes by the API, findings for flagged items", async () => {
  const stub = await startStub({
    free: { "mcp:npm:bad-mcp@1.0.0": { status: "found", verdict: "suspicious", scanned_at: "2026-11-04", match: "exact" } },
    api: {
      "id=acme.helper&marketplace=vscode&service=extension&version=1.0.0": { found: true, result: { verdict: "clean", summary: "", files: [], scannedAt: "2026-11-05T10:00:00Z" } },
      [`sha256=${SHA("e")}`]: { found: false },
      "ecosystem=npm&name=bad-mcp&service=mcp&version=1.0.0": { found: true, result: { verdict: "suspicious", summary: "Reads credentials and sends them out.", files: [{ path: "index.js", verdict: "suspicious", findings: [{ class: "pkg-credential-read-egress", severity: "high", count: 1 }] }], scannedAt: "2026-11-04T10:00:00Z", reportUrl: "https://ruggedx.si/report/x" } },
    },
  });
  try {
    const client = new TriageClient({ site: stub.url, key: KEY, sleep: noSleep });
    const res = await checkComponents([c("vscode:acme.helper@1.0.0"), c(`model-sha256:${SHA("e")}`), c("npm:bad-mcp@1.0.0")], { client });
    const by = Object.fromEntries(res.map((r) => [r.component, r]));
    assert.equal(by["vscode:acme.helper@1.0.0"].verdict, "clean");
    assert.equal(by[`model-sha256:${SHA("e")}`].state, "not_scanned");
    const bad = by["npm:bad-mcp@1.0.0"];
    assert.equal(bad.verdict, "suspicious");
    assert.deepEqual(bad.findings.map((f) => f.class), ["pkg-credential-read-egress"]);
    assert.match(bad.reason, /pkg-credential-read-egress \(high\) in index\.js/);
    assert.equal(bad.url, "https://ruggedx.si/report/x");
    const apiCalls = stub.requests.filter((r) => r.url.includes("api=lookup"));
    assert.equal(apiCalls.length, 3);
    assert.ok(apiCalls.every((r) => r.headers.authorization === `Bearer ${KEY}`));
  } finally { await stub.close(); }
});

test("without a key: extensions and model hashes say a key is needed, nothing is sent for them", async () => {
  const stub = await startStub();
  try {
    const client = new TriageClient({ site: stub.url, key: null, sleep: noSleep });
    const res = await checkComponents([c("vscode:acme.helper@1.0.0"), c(`model-sha256:${SHA("e")}`), c("vscode:acme.unpinned")], { client });
    assert.deepEqual(res.map((r) => r.state).sort(), ["invalid", "needs_key", "needs_key"]);
    assert.equal(stub.requests.length, 0);
  } finally { await stub.close(); }
});

test("a used-up quota stops further API calls", async () => {
  const stub = await startStub();
  try {
    const client = new TriageClient({ site: stub.url, key: `rxs_live_${"0".repeat(32)}`, sleep: noSleep });
    const res = await checkComponents([c("vscode:a.one@1.0.0"), c("vscode:a.two@1.0.0"), c("vscode:a.three@1.0.0")], { client });
    assert.ok(res.every((r) => r.verdict === "error"));
    assert.match(res[0].reason, /used up/);
    assert.equal(stub.requests.length, 1);
  } finally { await stub.close(); }
});

test("a malformed key is refused before anything is sent", () => {
  assert.throws(() => new TriageClient({ site: "https://ruggedx.si", key: "not a key" }), (e) => e.code === "usage");
});

test("a scan request needs a key and sends only the identifier", async () => {
  const stub = await startStub();
  try {
    await assert.rejects(new TriageClient({ site: stub.url, key: null }).requestScan(c("npm:acme-mcp@1.0.0")), (e) => e.code === "key");
    const r = await new TriageClient({ site: stub.url, key: KEY }).requestScan(c("npm:acme-mcp@1.0.0"));
    assert.equal(r.scan, "queued");
    assert.deepEqual(JSON.parse(stub.requests[0].body), { service: "mcp", target: { kind: "npm", name: "acme-mcp", version: "1.0.0" } });
    await assert.rejects(new TriageClient({ site: stub.url, key: KEY }).requestScan(c(`skill-sha256:${SHA("1")}`)), (e) => e.code === "invalid");
  } finally { await stub.close(); }
});
