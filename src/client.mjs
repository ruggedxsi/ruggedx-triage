// The ruggedx Triage client: lookups with the ruggedx Triage API key, a short local cache and polite backoff.
//
//   A key is required (Authorization: Bearer rxs_live_...). A free one, 50 lookups a day (UTC), comes with a free
//   account (an e-mail sign-up): https://ruggedx.si/triage-account.html. Set it in RUGGEDX_TRIAGE_KEY or pass --key.
//   GET <site>/triage.php?api=lookup&... one item a call, with the findings behind the verdict. Every call counts
//     against the key's quota (402 when it is used up), so each distinct item is asked once a run and answers are
//     cached locally. 60 requests a minute per key (429 with Retry-After).
//   GET <site>/triage.php?api=usage  the key's quota, used and remaining (does not count as a lookup).
//   With a key from sales: POST <site>/triage.php?api=scan asks for a scan of something not yet rated.
//
// WHAT IS SENT: identifiers only (registry, name, version; owner/repo/folder/commit; hub/model/revision; marketplace,
// id, version) and SHA-256 hashes. Never a file's contents, a prompt, a path on this machine or a host name.
// Nothing that is checked is ever downloaded, installed or run.

import { mkdirSync, readFileSync, writeFileSync, renameSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { componentId } from "./refs.mjs";

export const DEFAULT_SITE = "https://ruggedx.si";
export const SIGNUP_URL = "https://ruggedx.si/triage-account.html";
export const FREE_LOOKUPS_PER_DAY = 50;
export const VERSION = "0.1.0";
const USER_AGENT = `ruggedx-triage-oss/${VERSION}`;
const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);
const KEY_RE = /^rxs_(?:live|test)_[A-Za-z0-9]{16,64}$/;

export class TriageError extends Error {
  constructor(message, { status = null, retryAfter = null, code = "error" } = {}) {
    super(message);
    this.name = "TriageError";
    this.status = status;
    this.retryAfter = retryAfter;
    this.code = code;
  }
}

// The site: https, or plain http to this machine only (tests and local stubs).
export function siteBase(raw = process.env.RUGGEDX_TRIAGE_URL || DEFAULT_SITE) {
  let u;
  try { u = new URL(String(raw)); } catch { throw new TriageError(`not a URL: ${raw}`, { code: "usage" }); }
  if (u.username || u.password) throw new TriageError("the Triage URL must not carry a user name or password", { code: "usage" });
  if (u.protocol !== "https:" && !(u.protocol === "http:" && LOOPBACK.has(u.hostname.toLowerCase()))) throw new TriageError("the Triage URL must be https (plain http to this machine only)", { code: "usage" });
  const path = u.pathname.replace(/\/(?:triage|model-scanner)\.php$/, "").replace(/\/+$/, "");
  return `${u.origin}${path}`;
}

// The message shown wherever a key is missing: the command line, the MCP tools and the GitHub Action.
export function noKeyMessage(where = "cli") {
  const set = {
    cli: "then set RUGGEDX_TRIAGE_KEY=rxs_live_... in your environment (or pass --key)",
    mcp: 'then add it to this MCP server\'s entry in your MCP client config as an environment variable, "env": { "RUGGEDX_TRIAGE_KEY": "rxs_live_..." }, and restart the client',
    action: "then save it as a repository secret named RUGGEDX_TRIAGE_KEY and pass it to the action: key: ${{ secrets.RUGGEDX_TRIAGE_KEY }}",
  }[where] || "then set RUGGEDX_TRIAGE_KEY";
  return `ruggedx Triage needs an API key, and a free one is quick to get: sign up with your e-mail address at ${SIGNUP_URL} and issue a key there (free: ${FREE_LOOKUPS_PER_DAY} lookups a day), ${set}. Only names, versions and SHA-256 hashes are ever sent.`;
}

export function validKey(k) { return typeof k === "string" && KEY_RE.test(k.trim()); }

// ---- the item shapes ----

// A component -> the API lookup's query string, or null when the API does not look it up.
export function apiQuery(c) {
  const q = new URLSearchParams({ api: "lookup" });
  if (c.type === "mcp") { q.set("service", "mcp"); q.set("ecosystem", c.ecosystem); q.set("name", c.name); if (c.version) q.set("version", c.version); }
  else if (c.type === "skill" && c.sha256) { q.set("service", "skill"); q.set("content_sha256", c.sha256); }
  else if (c.type === "skill") { q.set("service", "skill"); q.set("repo", c.repo); q.set("path", c.path); if (c.commit) q.set("commit", c.commit); }
  else if (c.type === "model" && c.sha256) { q.set("sha256", c.sha256); }
  else if (c.type === "model") {
    q.set("service", "model");
    if (c.hub !== "hf") q.set("hub", c.hub);
    q.set("repo", c.repo);
    if (c.revision) q.set("revision", c.revision);
  } else if (c.type === "extension") {
    if (!c.version) return null;   // an extension is looked up at an exact version only
    q.set("service", "extension"); q.set("marketplace", c.marketplace); q.set("id", c.id); q.set("version", c.version);
  } else return null;
  return q;
}

// A component -> the paid API's scan target (POST ?api=scan), or null.
export function scanBody(c) {
  if (c.type === "mcp") return { service: "mcp", target: { kind: c.ecosystem, name: c.name, ...(c.version ? { version: c.version } : {}) } };
  if (c.type === "skill" && c.repo) { const [owner, repo] = c.repo.split("/"); return { service: "skill", target: { kind: "github", owner, repo, path: c.path, ...(c.commit ? { ref: c.commit } : {}) } }; }
  if (c.type === "model" && !c.sha256) {
    if (c.hub === "ollama") return { service: "model", target: { kind: "ollama", name: c.repo.replace(/^library\//, ""), ...(c.revision ? { tag: `sha256:${c.revision}` } : c.tag ? { tag: c.tag } : {}) } };
    return { service: "model", target: { kind: c.hub === "modelscope" ? "modelscope" : "hf", repo: c.repo, ...(c.revision ? { revision: c.revision } : {}) } };
  }
  if (c.type === "extension" && c.version) return { service: "extension", target: { kind: c.marketplace, id: c.id, version: c.version } };
  return null;   // a SHA-256 is answered from earlier scans only: there is nothing to scan
}

// ---- the cache: a small JSON file of answers, kept for a short time ----

export function defaultCacheDir() {
  if (process.env.RUGGEDX_TRIAGE_CACHE_DIR) return process.env.RUGGEDX_TRIAGE_CACHE_DIR;
  const base = process.env.XDG_CACHE_HOME || (process.platform === "win32" ? process.env.LOCALAPPDATA : null) || join(homedir(), ".cache");
  return join(base || ".", "ruggedx-triage");
}

export class Cache {
  constructor({ dir = defaultCacheDir(), ttlSeconds = Number(process.env.RUGGEDX_TRIAGE_CACHE_TTL || 3600), enabled = true, now = () => Date.now() } = {}) {
    this.file = join(dir, "lookups.json");
    this.dir = dir;
    this.ttl = Math.max(0, ttlSeconds) * 1000;
    this.enabled = enabled && this.ttl > 0;
    this.now = now;
    this.data = null;
  }
  load() {
    if (this.data) return this.data;
    this.data = { v: 1, entries: {} };
    if (!this.enabled) return this.data;
    try { const j = JSON.parse(readFileSync(this.file, "utf8")); if (j && j.v === 1 && j.entries && typeof j.entries === "object") this.data = j; } catch { /* none yet */ }
    return this.data;
  }
  get(key) {
    if (!this.enabled) return null;
    const e = this.load().entries[key];
    if (!e || typeof e.at !== "number" || this.now() - e.at > this.ttl) return null;
    return e.value;
  }
  set(key, value) {
    if (!this.enabled) return;
    const d = this.load();
    d.entries[key] = { at: this.now(), value };
    const cutoff = this.now() - this.ttl;
    for (const [k, e] of Object.entries(d.entries)) if (!e || e.at < cutoff) delete d.entries[k];
  }
  save() {
    if (!this.enabled || !this.data) return;
    try {
      mkdirSync(this.dir, { recursive: true, mode: 0o700 });
      const tmp = `${this.file}.${process.pid}.tmp`;
      writeFileSync(tmp, JSON.stringify(this.data), { mode: 0o600 });
      renameSync(tmp, this.file);
    } catch { /* a cache that cannot be written is no cache */ }
  }
}

// ---- HTTP with backoff ----

const sleepReal = (ms) => new Promise((r) => setTimeout(r, ms));

function retryAfterMs(res, attempt) {
  const h = res.headers.get("retry-after");
  if (h != null) {
    const n = Number(h);
    if (Number.isFinite(n) && n >= 0) return n * 1000;
    const d = Date.parse(h);
    if (Number.isFinite(d)) return Math.max(0, d - Date.now());
  }
  return 1000 * 2 ** attempt;
}

export class TriageClient {
  // key: an API key (rxs_live_...; RUGGEDX_TRIAGE_KEY by default). Without one, nothing is looked up: lookups answer
  // with the no-key message. maxWaitMs: the longest a 429's Retry-After is waited for; longer than that and the lookup
  // gives up with a rate-limit error instead of waiting. retries: how many times one request is tried again.
  constructor({ site, key = process.env.RUGGEDX_TRIAGE_KEY || null, fetchImpl = globalThis.fetch, sleep = sleepReal, cache = null, maxWaitMs = 20000, retries = 3, timeoutMs = 20000 } = {}) {
    this.site = siteBase(site);
    this.key = key ? String(key).trim() : null;
    if (this.key && !validKey(this.key)) throw new TriageError("the API key does not look like a ruggedx Triage key (rxs_live_...)", { code: "usage" });
    this.fetch = fetchImpl;
    this.sleep = sleep;
    this.cache = cache || new Cache({ enabled: false });
    this.maxWaitMs = maxWaitMs;
    this.retries = retries;
    this.timeoutMs = timeoutMs;
    this.rateLimitedUntil = 0;
    this.spent = 0;            // lookups sent in this run (each counts against the key's quota; cached answers do not)
    this.lastUsage = null;     // the key's quota as the API last reported it: {plan, quota, used, remaining, period}
  }

  async request(url, init = {}) {
    for (let attempt = 0; ; attempt++) {
      if (this.rateLimitedUntil > Date.now()) {
        throw new TriageError(`ruggedx Triage's rate limit was reached; try again after ${new Date(this.rateLimitedUntil).toISOString()}`, { status: 429, retryAfter: Math.ceil((this.rateLimitedUntil - Date.now()) / 1000), code: "rate" });
      }
      let res;
      try {
        res = await this.fetch(url, { ...init, redirect: "error", signal: AbortSignal.timeout(this.timeoutMs), headers: { "user-agent": USER_AGENT, accept: "application/json", ...(init.headers || {}) } });
      } catch (e) {
        if (attempt < Math.min(1, this.retries)) { await this.sleep(1000 * 2 ** attempt); continue; }
        throw new TriageError(`ruggedx Triage could not be reached (${e.name === "TimeoutError" ? "timed out" : e.cause?.code || e.code || e.message})`, { code: "network" });
      }
      if (res.status === 429) {
        const wait = retryAfterMs(res, attempt);
        if (attempt < this.retries && wait <= this.maxWaitMs) { await this.sleep(wait); continue; }
        this.rateLimitedUntil = Date.now() + wait;   // no further calls in this run until then: never loop on a 429
        throw new TriageError(`ruggedx Triage's rate limit was reached (retry after ${Math.ceil(wait / 1000)} s)`, { status: 429, retryAfter: Math.ceil(wait / 1000), code: "rate" });
      }
      if (res.status >= 500 && attempt < Math.min(2, this.retries)) { await this.sleep(retryAfterMs(res, attempt)); continue; }
      let body = null;
      try { body = await res.json(); } catch { body = null; }
      return { status: res.status, body };
    }
  }

  requireKey(where = "cli") {
    if (!this.key) throw new TriageError(noKeyMessage(where), { code: "no_key" });
  }

  // One API lookup. -> {found: false} | {found: true, match?, rated?, rated_count?, result}
  async apiLookup(c) {
    this.requireKey();
    const q = apiQuery(c);
    if (!q) throw new TriageError("the API does not look this up", { code: "invalid" });
    const ck = `api|${q}`;
    const hit = this.cache.get(ck);
    if (hit) return { ...hit, cached: true };
    const { status, body } = await this.request(`${this.site}/triage.php?${q}`, { headers: this.authHeaders() });
    if (status !== 400 && status !== 401 && status !== 402) this.spent++;
    if (status === 200 && body && typeof body.found === "boolean") { this.cache.set(ck, body); this.cache.save(); return body; }
    if (status === 400) throw new TriageError(`Triage did not accept this identifier${body && body.message ? `: ${body.message}` : ""}`, { status, code: "invalid" });
    if (status === 401) throw new TriageError(`the API key was refused (unknown or revoked). Issue a new free key at ${SIGNUP_URL} and set RUGGEDX_TRIAGE_KEY.`, { status, code: "key" });
    if (status === 402) {
      if (body && Number.isInteger(body.quota) && Number.isInteger(body.used)) this.lastUsage = { plan: body.plan || null, quota: body.quota, used: body.used, remaining: Math.max(0, body.quota - body.used), period: body.period || null };
      const msg = body && body.error === "plan" ? (body.message || "this key's plan does not answer this") : `${body && body.message ? body.message : "This key's lookups are used up for now."} Answers already looked up stay in the local cache for an hour.`;
      throw new TriageError(msg, { status, code: body && body.error === "plan" ? "plan" : "quota" });
    }
    throw new TriageError(`the API answered HTTP ${status}`, { status });
  }

  // Look up many components, spending as few lookups as possible: components that name the same API item are asked
  // once, cached answers cost nothing, and a used-up quota, a refused key or a long rate limit stops further calls.
  // -> Map(componentId -> answer | TriageError)
  async lookupMany(components) {
    this.requireKey();
    const out = new Map();
    const byQuery = new Map();   // query string -> [component ids]
    for (const c of components) {
      const q = apiQuery(c);
      if (!q) { out.set(componentId(c), new TriageError("the API does not look this up", { code: "invalid" })); continue; }
      const k = q.toString();
      if (!byQuery.has(k)) byQuery.set(k, { c, ids: [] });
      byQuery.get(k).ids.push(componentId(c));
    }
    let stop = null;
    for (const { c, ids } of byQuery.values()) {
      let a;
      if (stop) a = stop;
      else {
        try { a = await this.apiLookup(c); } catch (e) {
          a = e;
          if (e instanceof TriageError && (e.code === "rate" || e.code === "quota" || e.code === "key")) stop = e;   // every further call would be refused too
        }
      }
      for (const id of ids) out.set(id, a);
    }
    return out;
  }

  // The key's quota (GET ?api=usage; not counted as a lookup). -> {plan, quota, used, remaining, period} | null
  async usage() {
    if (!this.key) return null;
    try {
      const { status, body } = await this.request(`${this.site}/triage.php?api=usage`, { headers: this.authHeaders() });
      if (status === 200 && body && Number.isInteger(body.quota) && Number.isInteger(body.remaining)) {
        this.lastUsage = { plan: typeof body.plan === "string" ? body.plan : null, quota: body.quota, used: Number.isInteger(body.used) ? body.used : body.quota - body.remaining, remaining: body.remaining, period: typeof body.period === "string" ? body.period : null };
      }
    } catch { /* the quota is shown when it can be read; a lookup never fails over it */ }
    return this.lastUsage;
  }

  // Ask for a scan (a key from sales; the free tier's key answers 402 plan). -> the API's answer
  async requestScan(c) {
    if (!this.key) throw new TriageError(`a scan needs a ruggedx Triage API key from sales (sales@ruggedx.si). ${noKeyMessage("cli")}`, { code: "key" });
    const body = scanBody(c);
    if (!body) throw new TriageError("this cannot be scanned (a SHA-256 is answered from earlier scans only)", { code: "invalid" });
    const r = await this.request(`${this.site}/triage.php?api=scan`, { method: "POST", headers: { ...this.authHeaders(), "content-type": "application/json" }, body: JSON.stringify(body) });
    if (r.status === 200 || r.status === 202) return r.body;
    if (r.status === 402) throw new TriageError(r.body && r.body.message ? r.body.message : "scans need a key from sales (sales@ruggedx.si)", { status: 402, code: "plan" });
    throw new TriageError(`the API answered HTTP ${r.status}${r.body && r.body.error ? ` (${r.body.error})` : ""}`, { status: r.status });
  }

  authHeaders() { return this.key ? { authorization: `Bearer ${this.key}` } : {}; }
}

// "37 of 50 lookups left today (2026-12-19, UTC)" from the API's usage answer, or "".
export function usageLine(u) {
  if (!u || !Number.isInteger(u.quota) || !Number.isInteger(u.remaining)) return "";
  const when = u.plan === "free" ? ` today${u.period ? ` (${u.period}, UTC)` : ""}` : u.period ? ` in ${u.period}` : "";
  return `ruggedx Triage API: ${u.remaining} of ${u.quota} lookups left${when}.`;
}
