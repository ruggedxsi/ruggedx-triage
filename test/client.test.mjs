import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startStub, rated, SHA, COMMIT, KEY, SPENT_KEY } from "./helpers/stub.mjs";
import { TriageClient, TriageError, Cache, siteBase, apiQuery, noKeyMessage, usageLine } from "../src/client.mjs";
import { checkComponents } from "../src/check.mjs";
import { parseRef } from "../src/refs.mjs";

const noSleep = () => Promise.resolve();
const c = (s) => parseRef(s);

test("the site must be https, or http to this machine", () => {
  assert.equal(siteBase("https://ruggedx.si/"), "https://ruggedx.si");
  assert.equal(siteBase("https://ruggedx.si/triage.php"), "https://ruggedx.si");
  assert.equal(siteBase("http://127.0.0.1:9/"), "http://127.0.0.1:9");
  assert.throws(() => siteBase("http://ruggedx.si"), TriageError);
  assert.throws(() => siteBase("https://user:pw@ruggedx.si"), TriageError);
});

test("API query shapes", () => {
  assert.equal(apiQuery(c("npm:acme-mcp@1.0.0")).toString(), "api=lookup&service=mcp&ecosystem=npm&name=acme-mcp&version=1.0.0");
  assert.equal(apiQuery(c("npm:acme-mcp")).toString(), "api=lookup&service=mcp&ecosystem=npm&name=acme-mcp");
  assert.equal(apiQuery(c(`github:acme/s/skills/pdf@${COMMIT("1")}`)).toString(), `api=lookup&service=skill&repo=acme%2Fs&path=skills%2Fpdf&commit=${COMMIT("1")}`);
  assert.equal(apiQuery(c(`skill-sha256:${SHA("1")}`)).toString(), `api=lookup&service=skill&content_sha256=${SHA("1")}`);
  assert.equal(apiQuery(c("ollama pull tinyllm:1b")).toString(), "api=lookup&service=model&hub=ollama&repo=library%2Ftinyllm");
  assert.equal(apiQuery(c("modelscope:acme/m")).toString(), "api=lookup&service=model&hub=modelscope&repo=acme%2Fm");
  assert.equal(apiQuery(c("vscode:acme.helper@1.0.0")).toString(), "api=lookup&service=extension&marketplace=vscode&id=acme.helper&version=1.0.0");
  assert.equal(apiQuery(c("vscode:acme.helper")), null, "an extension is looked up at a version only");
  assert.equal(apiQuery(c(`model-sha256:${SHA("2")}`)).toString(), `api=lookup&sha256=${SHA("2")}`);
});

test("without a key: nothing is sent, and the message says how to get a free key", async () => {
  const stub = await startStub();
  try {
    const client = new TriageClient({ site: stub.url, key: null, sleep: noSleep });
    await assert.rejects(checkComponents([c("npm:acme-mcp@1.0.0")], { client }), (e) => {
      assert.equal(e.code, "no_key");
      assert.match(e.message, /https:\/\/ruggedx\.si\/triage-account\.html/);
      assert.match(e.message, /50 lookups a day/);
      assert.match(e.message, /RUGGEDX_TRIAGE_KEY/);
      assert.match(e.message, /e-mail/);
      return true;
    });
    assert.equal(stub.requests.length, 0);
    assert.match(noKeyMessage("mcp"), /"env": \{ "RUGGEDX_TRIAGE_KEY"/);
    assert.match(noKeyMessage("action"), /secrets\.RUGGEDX_TRIAGE_KEY/);
  } finally { await stub.close(); }
});

test("with a key: verdicts and findings normalized, the key sent, the keyless free lookup never used", async () => {
  const stub = await startStub({ api: {
    "ecosystem=npm&name=acme-mcp&service=mcp&version=1.0.0": rated("clean"),
    "ecosystem=npm&name=acme-mcp&service=mcp": rated("malicious", { scanned: "2026-11-02", match: "worst-rated", rated: "2.0.0" }),
    "repo=acme/m&service=model": rated("caution", { scanned: "2026-11-03", match: "worst-rated", rated: COMMIT("4") }),
    "id=acme.helper&marketplace=vscode&service=extension&version=1.0.0": rated("clean", { scanned: "2026-11-05" }),
    "ecosystem=npm&name=bad-mcp&service=mcp&version=1.0.0": rated("suspicious", { scanned: "2026-11-04", summary: "Reads credentials and sends them out.", files: [{ path: "index.js", verdict: "suspicious", findings: [{ class: "pkg-credential-read-egress", severity: "high", count: 1 }] }], reportUrl: "https://ruggedx.si/report/x" }),
  } });
  try {
    const client = new TriageClient({ site: stub.url, key: KEY, sleep: noSleep });
    const res = await checkComponents([c("npm:acme-mcp@1.0.0"), c("npm:acme-mcp"), c("acme/m"), c("pypi:never-seen"), c("vscode:acme.helper@1.0.0"), c(`model-sha256:${SHA("e")}`), c("npm:bad-mcp@1.0.0"), c("vscode:acme.unpinned")], { client });
    const by = Object.fromEntries(res.map((r) => [r.component, r]));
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
    assert.match(w.reason, /worst rated one \(2\.0\.0\)/);
    assert.equal(by["hf:acme/m"].verdict, "caution");
    const u = by["pypi:never-seen"];
    assert.equal(u.verdict, "unknown");
    assert.equal(u.state, "not_scanned");
    assert.match(u.reason, /mcp-triage\.html\?ecosystem=pypi&name=never-seen/);
    assert.equal(by["vscode:acme.helper@1.0.0"].verdict, "clean");
    assert.equal(by[`model-sha256:${SHA("e")}`].state, "not_scanned");
    assert.equal(by["vscode:acme.unpinned"].state, "invalid");
    const bad = by["npm:bad-mcp@1.0.0"];
    assert.equal(bad.verdict, "suspicious");
    assert.deepEqual(bad.findings.map((f) => f.class), ["pkg-credential-read-egress"]);
    assert.match(bad.reason, /pkg-credential-read-egress \(high\) in index\.js/);
    assert.equal(bad.url, "https://ruggedx.si/report/x");
    for (const r of res) for (const k of ["component", "verdict", "reason", "url", "scanned_at", "pinned"]) assert.ok(k in r, `${k} in ${r.component}`);
    assert.equal(stub.lookups().length, 7, "one lookup per item; the unpinned extension is not sent");
    assert.ok(stub.requests.every((r) => r.headers.authorization === `Bearer ${KEY}`));
    assert.match(stub.requests[0].headers["user-agent"], /^ruggedx-triage-oss\//);
    assert.ok(!stub.requests.some((r) => r.url.includes("free=")), "the keyless free lookup is never called");
    assert.deepEqual([client.lastUsage.quota, client.lastUsage.used, client.lastUsage.remaining], [50, 7, 43], "the remaining quota is read after the run");
    assert.match(usageLine(client.lastUsage), /^ruggedx Triage API: 43 of 50 lookups left today \(\d{4}-\d\d-\d\d, UTC\)\.$/);
  } finally { await stub.close(); }
});

test("one project check spends one lookup per distinct item", async () => {
  const stub = await startStub();
  try {
    const client = new TriageClient({ site: stub.url, key: KEY, sleep: noSleep });
    const list = [
      { component: c("npm:acme-mcp@1.0.0"), sources: [{ file: ".mcp.json", line: 3 }] },
      { component: c("npm:acme-mcp@1.0.0"), sources: [{ file: ".cursor/mcp.json", line: 5 }] },
      c("ollama:qwen3:8b"), c("ollama:qwen3:4b"), c("ollama pull qwen3"),   // the same item: Triage rates Ollama models by manifest, a tag can move
    ];
    const res = await checkComponents(list, { client });
    assert.equal(stub.lookups().length, 2);
    assert.equal(client.spent, 2);
    assert.deepEqual(res.find((r) => r.component === "npm:acme-mcp@1.0.0").sources.map((s) => s.file), [".mcp.json", ".cursor/mcp.json"]);
  } finally { await stub.close(); }
});

test("429: waits Retry-After and tries again", async () => {
  const stub = await startStub({ rateLimit: { times: 2, retryAfter: 3 }, api: { "ecosystem=npm&name=acme-mcp&service=mcp&version=1.0.0": rated("clean") } });
  try {
    const waits = [];
    const client = new TriageClient({ site: stub.url, key: KEY, sleep: async (ms) => { waits.push(ms); } });
    const [r] = await checkComponents([c("npm:acme-mcp@1.0.0")], { client });
    assert.equal(r.verdict, "clean");
    assert.deepEqual(waits, [3000, 3000]);
    assert.equal(stub.lookups().length, 3);
  } finally { await stub.close(); }
});

test("429 with a long Retry-After: gives up at once, never loops", async () => {
  const stub = await startStub({ rateLimit: { times: 100, retryAfter: 600 } });
  try {
    const waits = [];
    const client = new TriageClient({ site: stub.url, key: KEY, sleep: async (ms) => { waits.push(ms); } });
    const res = await checkComponents([c("npm:acme-mcp@1.0.0"), c("acme/m")], { client });
    assert.ok(res.every((r) => r.verdict === "error" && r.state === "error"));
    assert.match(res[0].reason, /rate limit/);
    assert.deepEqual(waits, [], "a 10-minute wait is not waited out");
    assert.equal(stub.requests.length, 1);
    await assert.rejects(client.apiLookup(c("npm:other@1.0.0")), (e) => e.code === "rate");
    assert.equal(stub.requests.length, 1, "no further call in this run while the limit lasts");
  } finally { await stub.close(); }
});

test("429: retries are bounded", async () => {
  const stub = await startStub({ rateLimit: { times: 100, retryAfter: 1 } });
  try {
    const client = new TriageClient({ site: stub.url, key: KEY, sleep: noSleep, retries: 3 });
    await assert.rejects(client.apiLookup(c("npm:acme-mcp@1.0.0")), (e) => e.code === "rate");
    assert.equal(stub.requests.length, 4);
  } finally { await stub.close(); }
});

test("the cache answers a second run without spending a lookup, and keeps no key", async () => {
  const dir = mkdtempSync(join(tmpdir(), "rxt-cache-"));
  const stub = await startStub({ api: { "ecosystem=npm&name=acme-mcp&service=mcp&version=1.0.0": rated("clean") } });
  try {
    let now = 1_000_000;
    const mk = () => new TriageClient({ site: stub.url, key: KEY, sleep: noSleep, cache: new Cache({ dir, ttlSeconds: 60, now: () => now }) });
    await checkComponents([c("npm:acme-mcp@1.0.0")], { client: mk() });
    const second = mk();
    const [r] = await checkComponents([c("npm:acme-mcp@1.0.0")], { client: second });
    assert.equal(r.verdict, "clean");
    assert.equal(r.cached, true);
    assert.equal(second.spent, 0);
    assert.equal(stub.lookups().length, 1);
    assert.ok(!readFileSync(join(dir, "lookups.json"), "utf8").includes(KEY.slice(9)), "the key is not cached");
    now += 61_000;
    await checkComponents([c("npm:acme-mcp@1.0.0")], { client: mk() });
    assert.equal(stub.lookups().length, 2, "an expired answer is asked again");
  } finally { await stub.close(); rmSync(dir, { recursive: true, force: true }); }
});

test("402: a used-up quota stops further lookups, with a clear message", async () => {
  const stub = await startStub();
  try {
    const client = new TriageClient({ site: stub.url, key: SPENT_KEY, sleep: noSleep });
    const res = await checkComponents([c("vscode:a.one@1.0.0"), c("vscode:a.two@1.0.0"), c("vscode:a.three@1.0.0")], { client });
    assert.ok(res.every((r) => r.verdict === "error" && r.state === "error"));
    assert.match(res[0].reason, /lookups for today .* are used up\. It resets at midnight UTC/);
    assert.match(res[0].reason, /stay in the local cache/);
    assert.equal(stub.requests.length, 1, "one refused call, then no more");
    assert.equal(client.lastUsage.remaining, 0);
  } finally { await stub.close(); }
});

test("402 part-way: what was looked up keeps its answer", async () => {
  const stub = await startStub({ quota: 2, api: { "ecosystem=npm&name=a&service=mcp&version=1.0.0": rated("clean") } });
  try {
    const client = new TriageClient({ site: stub.url, key: KEY, sleep: noSleep });
    const res = await checkComponents([c("npm:a@1.0.0"), c("npm:b@1.0.0"), c("npm:c@1.0.0"), c("npm:d@1.0.0")], { client });
    assert.deepEqual(res.map((r) => r.verdict), ["clean", "unknown", "error", "error"]);
    assert.equal(stub.lookups().length, 3);
  } finally { await stub.close(); }
});

test("401: a refused key says how to get a new one", async () => {
  const stub = await startStub();
  try {
    const client = new TriageClient({ site: stub.url, key: `rxs_live_${"A".repeat(32)}`, sleep: noSleep });
    const res = await checkComponents([c("npm:a@1.0.0"), c("npm:b@1.0.0")], { client });
    assert.match(res[0].reason, /refused.*triage-account\.html/);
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
