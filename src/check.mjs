// Check components against ruggedx Triage and normalize every answer to one shape:
//
//   { component, type, verdict, reason, url, scanned_at, pinned, state, match, rated, action, findings, sources }
//
//   component   the component's one-line name (npm:pkg@1.2.3, hf:owner/name, github:owner/repo/path@commit, ...)
//   verdict     malicious | suspicious | insecure | caution | clean | unknown | error
//   reason      one or two plain sentences: why this verdict, and what it rests on
//   url         where a person reads more: the Triage report or catalogue entry, or the page that checks it
//   scanned_at  the date of the scan the verdict comes from (YYYY-MM-DD), or null
//   pinned      true when the reference names one exact version, commit, digest or hash
//   state       rated | not_scanned | needs_key | invalid | unsupported | error
//   match       exact | worst-rated | null (worst-rated: no version was pinned, so the worst rated one answers)
//   rated       the version or commit a worst-rated answer is about
//   action      refuse | ask | mention | proceed | proceed-unchecked | retry
//   findings    with an API key: [{class, severity, count, file}] (names of checks, never content)
//   sources     where in the project it was found: [{file, line}]

import { componentId, isPinned } from "./refs.mjs";
import { freeItem, apiQuery, TriageError } from "./client.mjs";
import { ACTION, MEANING, normalizeVerdict } from "./verdicts.mjs";

const DETAIL_VERDICTS = new Set(["malicious", "suspicious", "caution", "insecure"]);
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

function serviceOf(c) { return c.type; }

// Where a person reads about a component on ruggedx.si: the catalogue when Triage has a public verdict, otherwise the
// page that checks it (filled in from the link where the page takes it; nothing is sent until the person asks).
export function linkFor(site, c, rated) {
  const enc = encodeURIComponent;
  if (c.type === "mcp") {
    return rated ? `${site}/triage-catalogue.html?service=mcp&q=${enc(c.name)}` : `${site}/mcp-triage.html?ecosystem=${c.ecosystem}&name=${enc(c.name)}${c.version ? `&version=${enc(c.version)}` : ""}`;
  }
  if (c.type === "skill" && c.repo) {
    const leaf = c.path.split("/").pop();
    return rated ? `${site}/triage-catalogue.html?service=skill&q=${enc(leaf)}` : `${site}/skill-triage.html?folder=${enc(`${c.repo}/${c.path}`).replace(/%2F/g, "/")}${c.commit ? `&ref=${c.commit}` : ""}`;
  }
  if (c.type === "skill") return `${site}/skill-triage.html`;
  if (c.type === "model" && c.repo) return rated ? `${site}/triage-catalogue.html?service=model&q=${enc(c.repo.replace(/^library\//, ""))}` : `${site}/model-triage.html`;
  if (c.type === "model") return `${site}/model-triage.html`;
  if (c.type === "extension") return `${site}/triage-api.html`;
  return `${site}/triage.html`;
}

function base(c, site) {
  return {
    component: componentId(c),
    type: serviceOf(c),
    verdict: "unknown",
    reason: "",
    url: linkFor(site, c, false),
    scanned_at: null,
    pinned: isPinned(c),
    state: "not_scanned",
    match: null,
    rated: null,
    action: ACTION.unknown,
    findings: [],
    sources: [],
  };
}

function unpinnedNote(c) {
  if (c.type === "model" && c.hub === "ollama" && c.tag) return ` The tag "${c.tag}" can move, so Triage rates the model by manifest digest and the worst rated one answers.`;
  if (c.asked) return ` "${c.asked}" is not an exact version or full commit, so the worst rated one answers.`;
  return "";
}

function fromFree(r, c, a, site) {
  if (a.status === "found") {
    const v = normalizeVerdict(a.verdict);
    const date = /^\d{4}-\d\d-\d\d$/.test(String(a.scanned_at || "")) ? a.scanned_at : null;
    const worstRated = a.match === "worst-rated";
    const what = c.type === "skill" && !c.sha256 ? "commit" : c.type === "model" ? (c.hub === "ollama" ? "manifest" : "commit") : "version";
    const rated = typeof a.rated === "string" ? a.rated.slice(0, 80) : null;
    const reason = [
      `${cap(v)} by ruggedx Triage${date ? ` (scanned ${date})` : ""}.`,
      worstRated ? `No ${what} was pinned, so this is the worst rated ${what}${rated ? ` (${rated})` : ""} in the public catalogue.${unpinnedNote(c)}` : "",
      c.type === "skill" && c.sha256 ? "Matched by the SKILL.md's SHA-256." : "",
      a.review && a.review.note ? String(a.review.note).slice(0, 200) : "",
      MEANING[v],
    ].filter(Boolean).join(" ");
    return { ...r, verdict: v, state: v === "unknown" ? "not_scanned" : "rated", reason, scanned_at: date, match: worstRated ? "worst-rated" : "exact", rated, action: ACTION[v], url: linkFor(site, c, true), source: "free", ...(a.cached ? { cached: true } : {}) };
  }
  if (a.status === "invalid") return { ...r, state: "invalid", reason: "ruggedx Triage did not accept this identifier. Check the name, version or commit." };
  return { ...r, state: "not_scanned", reason: `ruggedx Triage has no public verdict for this yet.${c.type === "skill" && c.sha256 ? " This SKILL.md's text is not in the public catalogue." : ""} Treat it as unchecked; a scan can be requested at ${linkFor(site, c, false)}`, action: ACTION.unknown, source: "free", ...(a.cached ? { cached: true } : {}) };
}

function fromApi(r, c, a, site) {
  if (!a.found) return { ...r, state: "not_scanned", reason: `ruggedx Triage has not rated this in the last 30 days. Treat it as unchecked; with a key from sales a scan can be requested (ruggedx-triage scan).`, source: "api" };
  const res = a.result && typeof a.result === "object" ? a.result : {};
  const v = normalizeVerdict(res.verdict);
  const findings = [];
  for (const f of Array.isArray(res.files) ? res.files : []) {
    for (const x of Array.isArray(f.findings) ? f.findings : []) {
      if (x && typeof x.class === "string") findings.push({ class: x.class.slice(0, 120), severity: typeof x.severity === "string" ? x.severity : null, count: Number.isInteger(x.count) ? x.count : 1, file: typeof f.path === "string" ? f.path.slice(0, 200) : null });
    }
  }
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((x, y) => (order[x.severity] ?? 5) - (order[y.severity] ?? 5));
  const date = typeof res.scannedAt === "string" ? res.scannedAt.slice(0, 10) : null;
  const top = findings.slice(0, 5).map((f) => `${f.class}${f.severity ? ` (${f.severity})` : ""}${f.file ? ` in ${f.file}` : ""}`);
  const worstRated = a.match === "worst-rated";
  const reason = [
    `${cap(v)} by ruggedx Triage${date ? ` (scanned ${date})` : ""}.`,
    typeof res.summary === "string" && res.summary ? res.summary.slice(0, 600) : "",
    top.length ? `Findings: ${top.join("; ")}${findings.length > 5 ? `; and ${findings.length - 5} more` : ""}.` : "",
    worstRated ? `No version or commit was pinned, so this is the worst rated one${a.rated ? ` (${String(a.rated).slice(0, 80)})` : ""} of ${Number.isInteger(a.rated_count) ? a.rated_count : "those"} rated recently.${unpinnedNote(c)}` : "",
    res.review && res.review.note ? String(res.review.note).slice(0, 200) : "",
    !top.length && !res.summary ? MEANING[v] : "",
  ].filter(Boolean).join(" ");
  const report = typeof res.reportUrl === "string" && /^https:\/\//.test(res.reportUrl) ? res.reportUrl : null;
  return { ...r, verdict: v, state: v === "unknown" ? "not_scanned" : "rated", reason, scanned_at: date, match: a.match === "worst-rated" ? "worst-rated" : "exact", rated: a.rated ? String(a.rated).slice(0, 80) : null, action: ACTION[v], findings, url: report || linkFor(site, c, true), source: "api", ...(a.cached ? { cached: true } : {}) };
}

function errorResult(r, e) {
  return { ...r, verdict: "error", state: e && e.code === "key" ? "needs_key" : "error", reason: e && e.message ? e.message : String(e), action: ACTION.error };
}

// components: [component] or [{component, sources}] (from discovery). opts: { client, details: true (with a key, look
// up the findings of anything flagged), maxDetails: 10, preferApi: false (with a key, use the API for everything) }
export async function checkComponents(list, { client, details = true, maxDetails = 10, preferApi = false } = {}) {
  if (!client) throw new Error("checkComponents needs a client");
  const site = client.site;
  const byId = new Map();
  for (const entry of list) {
    const c = entry && entry.component ? entry.component : entry;
    if (!c || !c.type) continue;
    const id = componentId(c);
    if (!byId.has(id)) byId.set(id, { c, sources: [] });
    for (const s of (entry.sources || (entry.source ? [entry.source] : []))) byId.get(id).sources.push(s);
  }
  const results = new Map();
  const useApi = preferApi && !!client.key;
  const free = [], api = [];
  for (const [id, { c, sources }] of byId) {
    const r = { ...base(c, site), sources };
    if (c.type === "unsupported") { results.set(id, { ...r, component: c.what, type: "unsupported", state: "unsupported", reason: `Not checked: ${c.reason}.`, url: `${site}/triage.html`, action: ACTION.unknown }); continue; }
    results.set(id, r);
    if (c.type === "extension" && !c.version) { results.set(id, { ...r, state: "invalid", reason: "ruggedx Triage looks up an editor extension at an exact version only. Give it as publisher.name@version (the installed version)." }); continue; }
    if (!useApi && freeItem(c)) free.push(c); else api.push(c);
  }

  if (free.length) {
    try {
      const answers = await client.freeLookup(free);
      for (const c of free) { const id = componentId(c); const a = answers.get(id); if (a) results.set(id, fromFree(results.get(id), c, a, site)); }
    } catch (e) {
      if (client.key && e instanceof TriageError && e.code !== "usage") api.push(...free);   // the API answers instead
      else for (const c of free) results.set(componentId(c), errorResult(results.get(componentId(c)), e));
    }
  }

  // the API: what the free lookup does not take, and with a key the findings of what was flagged
  const viaApi = [...api];
  if (client.key && details) {
    let n = 0;
    for (const c of free) {
      const r = results.get(componentId(c));
      if (r.source === "free" && DETAIL_VERDICTS.has(r.verdict) && apiQuery(c) && n < maxDetails) { viaApi.push(c); n++; }
    }
  }
  for (const c of viaApi) {
    const id = componentId(c);
    const r = results.get(id);
    if (!client.key) { results.set(id, { ...r, state: "needs_key", reason: c.type === "extension" ? "Editor extensions are looked up with a ruggedx Triage API key (free with an e-mail sign-up: 10 lookups a day). Set RUGGEDX_TRIAGE_KEY." : "A model file's SHA-256 is looked up with a ruggedx Triage API key (free with an e-mail sign-up: 10 lookups a day). Set RUGGEDX_TRIAGE_KEY." }); continue; }
    try {
      const a = await client.apiLookup(c);
      const prev = r.source === "free" && r.state === "rated" ? r : null;
      const next = fromApi(r, c, a, site);
      // a flagged free answer stays, with the API's findings added; never let a detail lookup hide a verdict
      results.set(id, prev && next.state !== "rated" ? prev : next);
    } catch (e) {
      if (r.state === "rated") continue;   // keep the free answer when only the details failed
      results.set(id, errorResult(r, e));
      if (e instanceof TriageError && (e.code === "rate" || e.code === "quota" || e.code === "key")) {
        // stop asking: every further call would be refused too
        for (const rest of viaApi.slice(viaApi.indexOf(c) + 1)) { const rid = componentId(rest); const rr = results.get(rid); if (rr.state !== "rated") results.set(rid, errorResult(rr, e)); }
        break;
      }
    }
  }
  return [...results.values()];
}

export function summarize(results) {
  const counts = {};
  for (const r of results) counts[r.verdict] = (counts[r.verdict] || 0) + 1;
  return counts;
}
