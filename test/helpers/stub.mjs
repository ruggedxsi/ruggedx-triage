// A local stand-in for ruggedx Triage: the free lookup, the API lookup and scan, and the explanations file, answering
// from a table. Every request is recorded (method, URL, headers, body) so tests can check what was sent.
import { createServer } from "node:http";

export const SHA = (c) => c.repeat(64);
export const COMMIT = (c) => c.repeat(40);

// Answers by the free lookup's item, keyed by a short form of the item.
export function itemKey(it) {
  if (it.service === "mcp") return `mcp:${it.ecosystem}:${it.name}@${it.version ?? ""}`;
  if (it.service === "skill" && it.content_sha256) return `skill-sha:${it.content_sha256}`;
  if (it.service === "skill") return `skill:${it.repo}/${it.path}@${it.commit ?? ""}`;
  if (it.service === "model") return `model:${it.hub ?? "hf"}:${it.repo}@${it.revision ?? ""}`;
  return "invalid";
}

export async function startStub({ free = {}, api = {}, explanations = null, rateLimit = null } = {}) {
  const requests = [];
  let calls429 = 0;
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (d) => { body += d; });
    req.on("end", () => {
      const url = new URL(req.url, "http://x");
      requests.push({ method: req.method, url: req.url, headers: req.headers, body });
      const send = (code, obj, headers = {}) => { res.writeHead(code, { "content-type": "application/json", ...headers }); res.end(JSON.stringify(obj)); };
      if (rateLimit && calls429 < rateLimit.times) { calls429++; return send(429, { ok: false, error: "rate" }, { "retry-after": String(rateLimit.retryAfter) }); }
      if (url.pathname === "/triage-explanations.json") return explanations ? send(200, explanations) : send(404, {});
      if (url.pathname !== "/triage.php") return send(404, {});
      if (url.searchParams.get("free") === "lookup") {
        if (req.method !== "POST") return send(405, { ok: false, error: "method" });
        let j;
        try { j = JSON.parse(body); } catch { return send(400, { ok: false, error: "shape" }); }
        if (!j || !Array.isArray(j.items) || !j.items.length || j.items.length > 50 || Object.keys(j).join() !== "items") return send(400, { ok: false, error: "shape" });
        return send(200, { ok: true, items: j.items.map((it) => free[itemKey(it)] || { status: "unknown" }) });
      }
      if (url.searchParams.get("api")) {
        const auth = req.headers.authorization || "";
        if (!/^Bearer rxs_live_[0-9a-f]{32}$/.test(auth)) return send(401, { error: "key" });
        if (auth.endsWith("0".repeat(32))) return send(402, { error: "quota", message: "The free tier's 10 lookups for today are used up." });
        if (url.searchParams.get("api") === "lookup") {
          const q = Object.fromEntries([...url.searchParams].filter(([k]) => k !== "api"));
          const key = Object.entries(q).sort().map(([k, v]) => `${k}=${v}`).join("&");
          return send(200, api[key] || { found: false });
        }
        if (url.searchParams.get("api") === "scan") return send(202, { id: "f".repeat(32), status: "queued", scan: "queued" });
      }
      return send(404, {});
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  return { url: `http://127.0.0.1:${port}`, requests, close: () => new Promise((r) => server.close(r)) };
}
