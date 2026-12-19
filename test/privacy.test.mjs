// What leaves the machine: only identifiers, versions and SHA-256 hashes. These tests check a project's whole run
// against the stub and look at every request it received.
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

const ALLOWED_QUERY_KEYS = new Set(["api", "service", "ecosystem", "name", "version", "repo", "path", "commit", "content_sha256", "revision", "hub", "sha256", "marketplace", "id"]);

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
    assert.equal(r.method, "GET", "a lookup sends no body");
    assert.equal(r.body, "");
    for (const v of u.searchParams.values()) assert.ok(v.length <= 214, "a query value");
    if (u.searchParams.get("content_sha256")) assert.match(u.searchParams.get("content_sha256"), /^[a-f0-9]{64}$/);
  }
}

test("a whole project: only identifiers and hashes are sent, one lookup per distinct item", async () => {
  const stub = await startStub();
  try {
    const client = new TriageClient({ site: stub.url, key: KEY, sleep: async () => {} });
    const results = await checkComponents(discover(FX).components, { client });
    assert.ok(results.length >= 15);
    const lookups = stub.lookups();
    assert.ok(lookups.length >= 10);
    assert.equal(new Set(lookups.map((r) => r.url)).size, lookups.length, "no item is asked twice");
    inspect(stub.requests);
    assert.ok(lookups.some((r) => r.url.includes("content_sha256=")), "the skill went by its hash");
  } finally { await stub.close(); }
});

test("the keyless free lookup is gone from the code", () => {
  const src = join(HERE, "..", "src");
  for (const f of readdirSync(src)) assert.ok(!/free=lookup|freeLookup|freeItem/.test(readFileSync(join(src, f), "utf8")), f);
});

test("nothing in the source code runs or installs what it checks", () => {
  const src = join(HERE, "..", "src");
  for (const f of readdirSync(src)) {
    const t = readFileSync(join(src, f), "utf8");
    assert.ok(!/from\s+["']node:child_process["']|require\(["']child_process["']\)|\bexecSync\b|\bspawn\(|\beval\(|new Function\(/.test(t), `${f} must not run anything`);
  }
});
