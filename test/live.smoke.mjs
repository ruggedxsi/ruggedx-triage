// One live call to the real ruggedx Triage free lookup, with a handful of well-known public components. It uses the
// free allowance only (one call; no retries on a 429) and checks the shape of the answers, not particular verdicts.
// Run on purpose only: RUGGEDX_TRIAGE_LIVE=1 node --test test/live.smoke.mjs   (npm run test:live)
import { test } from "node:test";
import assert from "node:assert/strict";
import { TriageClient } from "../src/client.mjs";
import { checkComponents } from "../src/check.mjs";
import { parseRef } from "../src/refs.mjs";

const LIVE = process.env.RUGGEDX_TRIAGE_LIVE === "1";
const COMPONENTS = [
  "npm:@modelcontextprotocol/server-filesystem",
  "pypi:mcp-server-fetch",
  "github:anthropics/skills/skills/pdf",
  "hf:openai-community/gpt2",
  "ollama:llama3.2",
];

test("live: the free lookup answers for well-known components", { skip: !LIVE && "set RUGGEDX_TRIAGE_LIVE=1 to call the real service" }, async () => {
  let calls = 0;
  const client = new TriageClient({ key: null, retries: 0, fetchImpl: (...a) => { calls++; return fetch(...a); } });
  const results = await checkComponents(COMPONENTS.map(parseRef), { client });
  assert.equal(calls, 1, "one call for all of them");
  for (const r of results) {
    console.log(`${r.verdict.padEnd(10)} ${r.state.padEnd(12)} ${r.component}${r.match ? ` (${r.match}${r.rated ? ` ${r.rated}` : ""}, ${r.scanned_at})` : ""}`);
    assert.ok(["malicious", "suspicious", "insecure", "caution", "clean", "unknown", "error"].includes(r.verdict));
    assert.ok(r.url.startsWith("https://ruggedx.si/"));
    if (r.state === "rated") assert.match(r.scanned_at, /^\d{4}-\d\d-\d\d$/);
  }
  assert.ok(results.every((r) => r.state !== "error"), results.map((r) => r.reason).join("; "));
});
