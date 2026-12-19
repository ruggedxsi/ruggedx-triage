// What leaves the machine: only identifiers, versions and SHA-256 hashes. These tests check a project's whole run
// against the stub, with and without a key, and look at every request it received.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { startStub } from "./helpers/stub.mjs";
import { TriageClient } from "../src/client.mjs";
import { checkComponents } from "../src/check.mjs";
import { discover } from "../src/discover.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const FX = join(HERE, "fixtures", "project");
const KEY = `rxs_live_${"cd".repeat(16)}`;
const MARKER = "FIXTURE-PRIVATE-MARKER-7c1e";

// Every line of every fixture file that is longer than a short identifier: none of it may appear in a request.
function fixtureLines(dir) {
  const out = [];
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) out.push(...fixtureLines(p));
    else for (const l of readFileSync(p, "utf8").split("\n")) if (l.trim().length > 40) out.push(l.trim());
  }
  return out;
}

const ALLOWED_ITEM_KEYS = new Set(["service", "ecosystem", "name", "version", "repo", "path", "commit", "content_sha256", "revision", "hub"]);
const ALLOWED_QUERY_KEYS = new Set(["api", "service", "ecosystem", "name", "version", "repo", "path", "commit", "content_sha256", "revision", "hub", "sha256", "marketplace", "id", "free"]);

function inspect(requests) {
  const lines = fixtureLines(FX);
  for (const r of requests) {
    const all = `${r.url}\n${r.body}\n${JSON.stringify(r.headers)}`;
    assert.ok(!all.includes(MARKER), "a file's text was sent");
    for (const l of lines) assert.ok(!all.includes(l), `a line of a fixture file was sent: ${l}`);
    assert.ok(!all.includes(FX), "a path on this machine was sent");
    assert.ok(!all.includes("/srv/data"), "a server's arguments were sent");
    assert.ok(!all.includes("token=abc"), "a remote server's URL was sent");
    const u = new URL(r.url, "http://x");
    for (const k of u.searchParams.keys()) assert.ok(ALLOWED_QUERY_KEYS.has(k), `query key ${k}`);
    if (r.body) {
      const j = JSON.parse(r.body);
      assert.deepEqual(Object.keys(j), ["items"]);
      for (const it of j.items) {
        for (const [k, v] of Object.entries(it)) {
          assert.ok(ALLOWED_ITEM_KEYS.has(k), `item key ${k}`);
          assert.ok(v === null || (typeof v === "string" && v.length <= 214), `item value ${k}`);
        }
        if (it.content_sha256) assert.match(it.content_sha256, /^[a-f0-9]{64}$/);
      }
    }
  }
}

test("a whole project, free lookup: only identifiers and hashes are sent", async () => {
  const stub = await startStub();
  try {
    const client = new TriageClient({ site: stub.url, key: null, sleep: async () => {} });
    const results = await checkComponents(discover(FX).components, { client });
    assert.ok(results.length >= 15);
    assert.ok(stub.requests.length >= 1);
    inspect(stub.requests);
    const items = stub.requests.flatMap((r) => JSON.parse(r.body).items);
    assert.ok(items.some((it) => it.content_sha256), "the skill went by its hash");
  } finally { await stub.close(); }
});

test("a whole project, with a key and the API for everything: still only identifiers and hashes", async () => {
  const stub = await startStub();
  try {
    const client = new TriageClient({ site: stub.url, key: KEY, sleep: async () => {} });
    await checkComponents(discover(FX).components, { client, preferApi: true });
    assert.ok(stub.requests.filter((r) => r.url.includes("api=lookup")).length >= 10);
    inspect(stub.requests);
  } finally { await stub.close(); }
});

test("nothing in the source code runs or installs what it checks", () => {
  const src = join(HERE, "..", "src");
  for (const f of readdirSync(src)) {
    const t = readFileSync(join(src, f), "utf8");
    assert.ok(!/from\s+["']node:child_process["']|require\(["']child_process["']\)|\bexecSync\b|\bspawn\(|\beval\(|new Function\(/.test(t), `${f} must not run anything`);
  }
});
