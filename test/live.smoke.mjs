// A live check against the real ruggedx Triage API with your own key, for a handful of well-known public components.
// It spends one lookup per component (five of the key's daily lookups; no retries on a 429) and checks the shape of
// the answers, not particular verdicts.
// Run on purpose only: RUGGEDX_TRIAGE_LIVE=1 RUGGEDX_TRIAGE_KEY=rxs_live_... node --test test/live.smoke.mjs   (npm run test:live)
import { test } from "node:test";
import assert from "node:assert/strict";
import { TriageClient } from "../src/client.mjs";
import { checkComponents } from "../src/check.mjs";
import { parseRef } from "../src/refs.mjs";

const LIVE = process.env.RUGGEDX_TRIAGE_LIVE === "1" && !!process.env.RUGGEDX_TRIAGE_KEY;
const COMPONENTS = [
  "npm:@modelcontextprotocol/server-filesystem",
  "pypi:mcp-server-fetch",
  "github:anthropics/skills/skills/pdf",
  "hf:openai-community/gpt2",
  "ollama:llama3.2",
];

test("live: the API answers for well-known components", { skip: !LIVE && "set RUGGEDX_TRIAGE_LIVE=1 and RUGGEDX_TRIAGE_KEY to call the real service" }, async () => {
  let calls = 0;
  const client = new TriageClient({ retries: 0, fetchImpl: (...a) => { calls++; return fetch(...a); } });
  const results = await checkComponents(COMPONENTS.map(parseRef), { client });
  assert.ok(calls <= COMPONENTS.length + 1, "one lookup per component, and one usage read");
  for (const r of results) {
    console.log(`${r.verdict.padEnd(10)} ${r.state.padEnd(12)} ${r.component}${r.match ? ` (${r.match}${r.rated ? ` ${r.rated}` : ""}, ${r.scanned_at})` : ""}`);
    assert.ok(["malicious", "suspicious", "insecure", "caution", "clean", "unknown", "error"].includes(r.verdict));
    assert.ok(r.url.startsWith("https://ruggedx.si/"));
    if (r.state === "rated") assert.match(r.scanned_at, /^\d{4}-\d\d-\d\d$/);
  }
  assert.ok(results.every((r) => r.state !== "error"), results.map((r) => r.reason).join("; "));
  if (client.lastUsage) console.log(`remaining: ${client.lastUsage.remaining} of ${client.lastUsage.quota}`);
});
