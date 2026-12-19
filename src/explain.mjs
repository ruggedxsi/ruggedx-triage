// Explain a verdict and the findings behind it, in plain words. Verdict meanings are built in; the meaning of each
// finding class comes from ruggedx Triage's public explanations file (https://ruggedx.si/triage-explanations.json),
// fetched once and cached for a day. Nothing about the project is sent: the file is read the same for everyone.

import { ACTION, ACTION_TEXT, MEANING, normalizeVerdict } from "./verdicts.mjs";
import { Cache } from "./client.mjs";

export async function loadExplanations(client) {
  const cache = new Cache({ dir: client.cache && client.cache.dir ? client.cache.dir : undefined, ttlSeconds: 86400, enabled: !!(client.cache && client.cache.enabled) });
  const hit = cache.get("explanations");
  if (hit) return hit;
  const { status, body } = await client.request(`${client.site}/triage-explanations.json`);
  if (status !== 200 || !body || typeof body !== "object") return null;
  const slim = { classes: body.classes && typeof body.classes === "object" ? body.classes : {}, patterns: Array.isArray(body.patterns) ? body.patterns : [] };
  cache.set("explanations", slim); cache.save();
  return slim;
}

export function explainClass(ex, cls) {
  if (!ex || typeof cls !== "string") return null;
  const c = ex.classes[cls];
  if (c && typeof c === "object") return { class: cls, title: String(c.t || cls), meaning: String(c.d || "") };
  for (const p of ex.patterns) {
    let m;
    try { m = new RegExp(p.re).exec(cls); } catch { continue; }
    if (!m) continue;
    const fill = (s) => String(s || "").replace(/\{(\d)\}/g, (_, i) => m[Number(i)] ?? "");
    return { class: cls, title: fill(p.t), meaning: fill(p.d) };
  }
  return null;
}

// verdict (and optional findings [{class, severity}]) -> { verdict, meaning, action, what_to_do, findings: [...] }
export async function explainVerdict({ verdict, findings = [] }, { client = null } = {}) {
  const v = normalizeVerdict(verdict);
  const out = { verdict: v, meaning: MEANING[v], action: ACTION[v], what_to_do: ACTION_TEXT[ACTION[v]], findings: [] };
  const list = (Array.isArray(findings) ? findings : []).filter((f) => f && typeof f.class === "string").slice(0, 50);
  if (list.length) {
    let ex = null;
    if (client) { try { ex = await loadExplanations(client); } catch { ex = null; } }
    for (const f of list) {
      const e = explainClass(ex, f.class);
      out.findings.push({ class: f.class, severity: f.severity || null, title: e ? e.title : f.class, meaning: e ? e.meaning : "No explanation available offline; see https://ruggedx.si/triage-api.html" });
    }
  }
  return out;
}
