// A local stand-in for ruggedx Triage: the API lookup, usage and scan, and the explanations file, answering from a
// table. Every request is recorded (method, URL, headers, body) so tests can check what was sent. It meters lookups
// per key as the real API's free tier does (a daily quota, 402 when it is used up; usage reports what is left).
// The keyless free lookup (?free=lookup) is not offered: the tool must never call it.
import { createServer } from "node:http";

export const SHA = (c) => c.repeat(64);
export const COMMIT = (c) => c.repeat(40);
export const KEY = `rxs_live_${"ab".repeat(16)}`;
export const SPENT_KEY = `rxs_live_${"0".repeat(32)}`;   // a key whose quota is already used up

// An API lookup's answer: found, with a verdict (and optional match/rated, findings, summary, report link).
export function rated(verdict, { scanned = "2026-11-01", match = null, rated: r = null, files = [], summary = "", reportUrl = null } = {}) {
  return { found: true, ...(match ? { match, rated: r, rated_count: 3 } : {}), result: { verdict, summary, files, scannedAt: `${scanned}T10:00:00Z`, ...(reportUrl ? { reportUrl } : {}) } };
}

export async function startStub({ api = {}, explanations = null, rateLimit = null, quota = 50 } = {}) {
  const requests = [];
  const used = new Map();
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
      if (url.searchParams.has("free")) return send(410, { ok: false, error: "gone" });
      if (url.searchParams.get("api")) {
        const auth = req.headers.authorization || "";
        if (!/^Bearer rxs_live_[0-9a-f]{32}$/.test(auth)) return send(401, { error: "unauthorized" });
        const k = auth.slice(7);
        const q = k === SPENT_KEY ? 0 : quota;
        const n = used.get(k) || 0;
        const period = new Date().toISOString().slice(0, 10);
        if (url.searchParams.get("api") === "usage") return send(200, { plan: "free", quota: q, used: n, remaining: Math.max(0, q - n), period, scans: 0, lookups: n });
        if (url.searchParams.get("api") === "lookup") {
          if (n >= q) return send(402, { error: "quota", message: `The free tier's ${q} lookups for today (${period}, UTC) are used up. It resets at midnight UTC; for more, contact sales: sales@ruggedx.si.`, quota: q, used: n, period });
          used.set(k, n + 1);
          const params = Object.fromEntries([...url.searchParams].filter(([x]) => x !== "api"));
          const key = Object.entries(params).sort().map(([x, v]) => `${x}=${v}`).join("&");
          return send(200, api[key] || { found: false });
        }
        if (url.searchParams.get("api") === "scan") return send(202, { id: "f".repeat(32), status: "queued", scan: "queued" });
      }
      return send(404, {});
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  return { url: `http://127.0.0.1:${port}`, requests, lookups: () => requests.filter((r) => r.url.includes("api=lookup")), close: () => new Promise((r) => server.close(r)) };
}
