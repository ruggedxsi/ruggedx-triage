// Component references: what a person, an agent or a config file names, made into one of four kinds of component.
//
//   { type: "mcp",       ecosystem: "npm" | "pypi", name, version }          the package an MCP server is launched from
//   { type: "skill",     repo: "<owner>/<repo>", path, commit }              a skill folder on GitHub
//   { type: "skill",     sha256 }                                            a skill file (SKILL.md) by its SHA-256
//   { type: "model",     hub: "hf" | "modelscope" | "ollama", repo, revision, tag }
//   { type: "model",     sha256 }                                            one model file by its SHA-256
//   { type: "extension", marketplace: "vscode" | "openvsx" | "jetbrains", id, version }
//   { type: "unsupported", what, reason }                                    found, but not something Triage rates
//
// version, commit and revision are null unless they pin one exact thing (a full version, a 40-digit commit, an
// Ollama manifest digest). Anything that can move (a branch, a tag, a range, "latest") is dropped and kept in `asked`,
// so the lookup answers for the worst rated version instead, and says so.
//
// Nothing here reads the network or runs anything. The rules follow the identifiers ruggedx Triage accepts.

const NPM_NAME = /^(@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/;
const PYPI_NAME = /^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$/;
const PKG_VERSION = /^[0-9A-Za-z][0-9A-Za-z.!+_-]*$/;
const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PEP440 = /^\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?(?:\+[0-9A-Za-z.]+)?$/i;
const COMMIT = /^[a-f0-9]{40}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const HF_REPO = /^[A-Za-z0-9][\w.-]{0,95}\/[\w.-]{1,96}$/;
const OLLAMA_REPO = /^[a-z0-9][a-z0-9._-]{0,79}\/[a-z0-9][a-z0-9._-]{0,127}$/;
const OLLAMA_TAG = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/;
const GH_OWNER = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/;
const GH_REPO = /^[A-Za-z0-9._-]{1,100}$/;
const GH_SEG = /^[A-Za-z0-9._+-]{1,200}$/;
const VSX_ID = /^[a-z0-9][a-z0-9-]{0,62}\.[a-z0-9][a-z0-9._-]{0,127}$/;
const JB_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const EXT_VERSION = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/;
const MAX_REF = 300;

export const validNpmName = (s) => typeof s === "string" && s.length <= 214 && NPM_NAME.test(s);
export const validPypiName = (s) => typeof s === "string" && s.length <= 100 && PYPI_NAME.test(s);
const okRepoParts = (s) => s.split("/").every((p) => p !== "." && p !== ".." && !p.includes(".."));
export const validHfRepo = (s) => typeof s === "string" && HF_REPO.test(s) && okRepoParts(s);
export const validOllamaRepo = (s) => typeof s === "string" && OLLAMA_REPO.test(s) && !s.includes("..");
const validGhPath = (s) => typeof s === "string" && s.length > 0 && s.length <= 255 && s.split("/").every((p) => GH_SEG.test(p) && p !== "." && p !== "..");

// An exact package version, or null: a tag ("latest"), a range or anything else that can move is not exact.
export function exactVersion(ecosystem, v) {
  if (v == null) return null;
  const s = String(v).trim().replace(/^v(?=\d)/, "");
  if (!s || s.length > 64 || !PKG_VERSION.test(s)) return null;
  return (ecosystem === "pypi" ? PEP440 : SEMVER).test(s) ? s : null;
}

export function mcp(ecosystem, name, version = null, asked = undefined) {
  const eco = String(ecosystem || "").toLowerCase();
  const n = String(name || "").trim();
  if (eco === "npm" ? !validNpmName(n) : eco === "pypi" ? !validPypiName(n) : true) return null;
  const v = exactVersion(eco, version);
  const out = { type: "mcp", ecosystem: eco, name: n, version: v };
  const a = asked === undefined ? version : asked;
  if (a != null && String(a) !== "" && String(a) !== v) out.asked = String(a).slice(0, 64);
  return out;
}

export function skillFolder(repo, path, commit = null) {
  const parts = String(repo || "").split("/");
  const p = String(path || "").replace(/^\/+|\/+$/g, "").replace(/\/SKILL\.md$/i, "");
  if (parts.length !== 2 || !GH_OWNER.test(parts[0]) || !GH_REPO.test(parts[1]) || parts[1] === "." || parts[1] === "..") return null;
  if (!validGhPath(p)) return null;
  const c = commit && COMMIT.test(String(commit).toLowerCase()) ? String(commit).toLowerCase() : null;
  const out = { type: "skill", repo: `${parts[0]}/${parts[1].replace(/\.git$/, "")}`, path: p, commit: c };
  if (commit && !c) out.asked = String(commit).slice(0, 100);
  return out;
}

export function skillText(sha256) {
  const h = String(sha256 || "").toLowerCase().replace(/^sha256:/, "");
  return SHA256.test(h) ? { type: "skill", sha256: h } : null;
}

export function model(hub, repo, revision = null) {
  const h = hub || "hf";
  if (h === "ollama") return ollama(repo, revision);
  if (h !== "hf" && h !== "modelscope") return null;
  const r = String(repo || "").trim().replace(/\/+$/, "");
  if (!validHfRepo(r)) return null;
  const rev = revision && COMMIT.test(String(revision).toLowerCase()) ? String(revision).toLowerCase() : null;
  const out = { type: "model", hub: h, repo: r, revision: rev };
  if (revision && !rev) out.asked = String(revision).slice(0, 100);
  return out;
}

// An Ollama name: "qwen3", "qwen3:8b", "user/name:tag", "library/qwen3@sha256:<digest>". The registry's official
// models are library/<name>. Triage rates an Ollama model by its manifest digest; a tag can move, so it is kept apart.
export function ollama(name, tagOrDigest = null) {
  let s = String(name || "").trim().toLowerCase().replace(/^(?:https?:\/\/)?(?:www\.)?(?:registry\.)?ollama\.(?:com|ai)\/(?:library\/)?/, (m) => (m.endsWith("library/") ? "library/" : ""));
  s = s.replace(/^\/+|\/+$/g, "");
  let tag = tagOrDigest == null ? null : String(tagOrDigest).toLowerCase();
  let m;
  if ((m = /^(.+)@sha256:([a-f0-9]{64})$/.exec(s))) { s = m[1]; tag = m[2]; }
  else if ((m = /^([^:]+):([^:/]+)$/.exec(s))) { s = m[1]; if (tag == null) tag = m[2]; }
  if (tag) tag = tag.replace(/^sha256:/, "");
  if (!s.includes("/")) s = `library/${s}`;
  if (!validOllamaRepo(s)) return null;
  if (tag && !(SHA256.test(tag) || OLLAMA_TAG.test(tag))) return null;
  const digest = tag && SHA256.test(tag) ? tag : null;
  const out = { type: "model", hub: "ollama", repo: s, revision: digest };
  if (tag && !digest && tag !== "latest") out.tag = tag;
  return out;
}

export function modelFile(sha256) {
  const h = String(sha256 || "").toLowerCase().replace(/^sha256:/, "");
  return SHA256.test(h) ? { type: "model", sha256: h } : null;
}

export function extension(marketplace, id, version = null) {
  const mkt = String(marketplace || "").toLowerCase();
  let i = String(id || "").trim();
  if (mkt === "vscode" || mkt === "openvsx") { i = i.toLowerCase(); if (!VSX_ID.test(i)) return null; }
  else if (mkt === "jetbrains") { if (!JB_ID.test(i)) return null; }
  else return null;
  const v = version != null && EXT_VERSION.test(String(version)) ? String(version) : null;
  return { type: "extension", marketplace: mkt, id: i, version: v };
}

export const unsupported = (what, reason) => ({ type: "unsupported", what: String(what).slice(0, 200), reason });

// A component -> its one-line name, also the cache key: npm:name@1.2.3, pypi:name==1.0, hf:owner/name@<commit>,
// ollama:library/qwen3:8b, github:owner/repo/path@<commit>, skill-sha256:<hex>, vscode:pub.name@1.0 ...
export function componentId(c) {
  switch (c.type) {
    case "mcp": return c.ecosystem === "npm" ? `npm:${c.name}${c.version ? `@${c.version}` : ""}` : `pypi:${c.name}${c.version ? `==${c.version}` : ""}`;
    case "skill": return c.sha256 ? `skill-sha256:${c.sha256}` : `github:${c.repo}/${c.path}${c.commit ? `@${c.commit}` : ""}`;
    case "model":
      if (c.sha256) return `model-sha256:${c.sha256}`;
      if (c.hub === "ollama") return `ollama:${c.repo}${c.revision ? `@sha256:${c.revision}` : c.tag ? `:${c.tag}` : ""}`;
      return `${c.hub}:${c.repo}${c.revision ? `@${c.revision}` : ""}`;
    case "extension": return `${c.marketplace}:${c.id}${c.version ? `@${c.version}` : ""}`;
    default: return `unsupported:${c.what}`;
  }
}

// Does the reference name one exact thing (a version, a commit, a digest, a hash)?
export function isPinned(c) {
  if (c.type === "mcp" || c.type === "extension") return !!c.version;
  if (c.type === "skill") return !!(c.sha256 || c.commit);
  if (c.type === "model") return !!(c.sha256 || c.revision);
  return false;
}

// "name@1.2.3", "@scope/name@1.2.3", "name" -> [name, version or null]
export function splitNpmSpec(spec) {
  const s = String(spec || "").trim();
  const at = s.lastIndexOf("@");
  if (at > 0) return [s.slice(0, at), s.slice(at + 1) || null];
  return [s, null];
}

// "name==1.0", "name[extra]==1.0", "name@1.0", "name>=1" -> [name, exact version or the raw spec, or null]
export function splitPypiSpec(spec) {
  const s = String(spec || "").trim();
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:(===?|@)\s*([^\s;,]+)|([<>~!=][^;]*))?/.exec(s);
  if (!m) return [s, null];
  return [m[1], m[3] || (m[4] ? m[4].trim() : null)];
}

const HF_HOSTS = /^(?:https?:\/\/)?(?:www\.)?(?:huggingface\.co|hf\.co)\//i;

// Parse what someone typed: a prefixed reference, a registry or marketplace link, a command line (npx, uvx, ollama
// pull, claude mcp add ...), or a bare name. -> a component, or null when it names nothing Triage can rate.
export function parseRef(input) {
  let s = String(input ?? "").trim();
  if (!s || s.length > MAX_REF) return null;
  let m;

  // command lines
  if (/^(?:ollama)\s+(?:pull|run)\s+/i.test(s)) { const w = s.split(/\s+/).filter((x) => !x.startsWith("-")); return w[2] ? ollama(w[2]) : null; }
  if (/^(?:claude\s+mcp\s+add|npx|bunx|pnpm\s+dlx|yarn\s+dlx|npm\s+(?:exec|x)|uvx|uv\s+tool\s+(?:run|install)|pipx\s+(?:run|install)|pip3?\s+install|npm\s+(?:i|install))\b/i.test(s)) {
    const r = commandToComponent(tokenize(s));
    return r && r.type !== "unsupported" ? r : null;
  }

  // prefixed references
  if ((m = /^npm:(.+)$/i.exec(s))) { const [n, v] = splitNpmSpec(m[1]); return mcp("npm", n, v); }
  if ((m = /^(?:pypi|pip):(.+)$/i.exec(s))) { const [n, v] = splitPypiSpec(m[1]); return mcp("pypi", n, v); }
  if ((m = /^(?:hf|huggingface):(.+)$/i.exec(s))) return modelWithRev("hf", m[1]);
  if ((m = /^modelscope:(.+)$/i.exec(s))) return modelWithRev("modelscope", m[1]);
  if ((m = /^ollama:(.+)$/i.exec(s))) return ollama(m[1]);
  if ((m = /^(?:skill-sha256|skill):([a-f0-9]{64})$/i.exec(s))) return skillText(m[1]);
  if ((m = /^model-sha256:([a-f0-9]{64})$/i.exec(s))) return modelFile(m[1]);
  if ((m = /^(?:github|skill|gh):(.+)$/i.exec(s))) return githubRef(m[1]);
  if ((m = /^(vscode|openvsx|open-vsx|jetbrains):(.+)$/i.exec(s))) {
    const mkt = m[1].toLowerCase().replace("open-vsx", "openvsx");
    const at = m[2].lastIndexOf("@");
    return at > 0 ? extension(mkt, m[2].slice(0, at), m[2].slice(at + 1)) : extension(mkt, m[2]);
  }

  // links
  if (HF_HOSTS.test(s)) {
    const p = s.replace(HF_HOSTS, "").replace(/[?#].*$/, "").split("/").filter(Boolean);
    if (p[0] === "datasets" || p[0] === "spaces" || p.length < 2) return null;
    const repo = `${p[0]}/${p[1].replace(/:[A-Za-z0-9._-]+$/, "")}`;
    const rev = (p[2] === "tree" || p[2] === "blob" || p[2] === "resolve" || p[2] === "commit") ? p[3] : null;
    return model("hf", repo, rev);
  }
  if ((m = /^(?:https?:\/\/)?(?:www\.)?modelscope\.cn\/models\/([^/?#]+)\/([^/?#]+)/i.exec(s))) return model("modelscope", `${m[1]}/${m[2]}`);
  if (/^(?:https?:\/\/)?(?:www\.)?ollama\.(?:com|ai)\//i.test(s)) return ollama(s.replace(/[?#].*$/, ""));
  if ((m = /^(?:https?:\/\/)?(?:www\.)?npmjs\.com\/package\/((?:@[^/]+\/)?[^/?#]+)(?:\/v\/([^/?#]+))?/i.exec(s))) return mcp("npm", decodeURIComponent(m[1]), m[2] || null);
  if ((m = /^(?:https?:\/\/)?pypi\.org\/project\/([^/?#]+)(?:\/([^/?#]+))?/i.exec(s))) return mcp("pypi", m[1], m[2] || null);
  if ((m = /^(?:https?:\/\/)?marketplace\.visualstudio\.com\/items\?itemName=([^&#]+)/i.exec(s))) return extension("vscode", decodeURIComponent(m[1]));
  if ((m = /^(?:https?:\/\/)?open-vsx\.org\/extension\/([^/?#]+)\/([^/?#]+)(?:\/([^/?#]+))?/i.exec(s))) return extension("openvsx", `${m[1]}.${m[2]}`, m[3] || null);
  if ((m = /^(?:https?:\/\/)?plugins\.jetbrains\.com\/plugin\/\d+-([^/?#]+)/i.exec(s))) return null;   // the id is not in the link
  if (/^(?:https?:\/\/)?(?:www\.)?github\.com\//i.test(s)) return githubRef(s);

  // bare forms
  if (SHA256.test(s.toLowerCase())) return skillText(s);   // a bare SHA-256: a skill file (use model-sha256: for a model file)
  if (/^@[^/]+\/[^/@]+(?:@[^/]+)?$/.test(s)) { const [n, v] = splitNpmSpec(s); return mcp("npm", n, v); }   // @scope/name: npm
  const parts = s.split("/");
  if (parts.length >= 3 && !s.includes("@") && !s.includes(":")) return skillFolder(`${parts[0]}/${parts[1]}`, parts.slice(2).join("/"));
  if (parts.length >= 3) return githubRef(s);
  if (parts.length === 2) return modelWithRev("hf", s);   // owner/name: a Hugging Face model, as Triage's own form reads it
  return null;
}

function modelWithRev(hub, s) {
  const at = s.lastIndexOf("@");
  return at > 0 ? model(hub, s.slice(0, at), s.slice(at + 1)) : model(hub, s);
}

// A GitHub skill folder: "owner/repo/path[@commit]", a github.com tree or blob link (a SKILL.md at the end gives its
// folder), "github:owner/repo/path@ref".
export function githubRef(raw) {
  let f = String(raw || "").trim().replace(/^(?:https?:\/\/)?(?:www\.)?github\.com\//i, "").replace(/[?#].*$/, "").replace(/^github:/i, "");
  let ref = null;
  const at = f.lastIndexOf("@");
  if (at > 0) { ref = f.slice(at + 1); f = f.slice(0, at); }
  let parts = f.split("/").filter(Boolean);
  if (parts.length >= 2) parts[1] = parts[1].replace(/\.git$/, "");
  if (parts.length >= 4 && (parts[2] === "tree" || parts[2] === "blob")) {
    if (!ref) ref = parts[3];
    let rest = parts.slice(4);
    if (rest.length && (parts[2] === "blob" || /^skill\.md$/i.test(rest[rest.length - 1]))) rest = rest.slice(0, -1);
    parts = [...parts.slice(0, 2), ...rest];
  } else if (parts.length >= 4 && /^skill\.md$/i.test(parts[parts.length - 1])) parts = parts.slice(0, -1);
  if (parts.length < 3) return null;
  return skillFolder(`${parts[0]}/${parts[1]}`, parts.slice(2).join("/"), ref);
}

// Split a command line into words (quotes kept together; no shell expansion, nothing is run).
export function tokenize(line) {
  const out = [];
  const re = /"((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(String(line)))) out.push(m[1] !== undefined ? m[1].replace(/\\(.)/g, "$1") : m[2] !== undefined ? m[2] : m[3]);
  return out;
}

const NPX_VALUE_FLAGS = new Set(["-p", "--package", "--registry", "--cache", "--userconfig", "-c", "--call", "--node-options", "--workspace", "-w"]);
const UVX_VALUE_FLAGS = new Set(["--from", "--with", "--with-editable", "--with-requirements", "-p", "--python", "--index", "--index-url", "--extra-index-url", "--default-index", "-i", "--constraint", "-c", "--override", "--cache-dir", "--directory", "--project", "--config-file", "--env-file", "--refresh-package", "--reinstall-package", "--upgrade-package", "-P", "--python-preference", "--index-strategy", "--keyring-provider", "--resolution", "--prerelease", "--exclude-newer", "--link-mode", "--color"]);
const PIP_VALUE_FLAGS = new Set(["-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-t", "--target", "--prefix", "--root", "-e", "--editable", "-f", "--find-links"]);

function firstPositional(args, valueFlags) {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") return args[i + 1] ?? null;
    if (a.startsWith("-")) { if (!a.includes("=") && valueFlags.has(a)) i++; continue; }
    return a;
  }
  return null;
}
function flagValue(args, names) {
  for (let i = 0; i < args.length; i++) {
    for (const n of names) {
      if (args[i] === n) return args[i + 1] ?? null;
      if (args[i].startsWith(`${n}=`)) return args[i].slice(n.length + 1);
    }
    if (args[i] === "--") break;
  }
  return null;
}
const looksLocal = (s) => /^(?:\.{0,2}\/|~\/|[A-Za-z]:[\\/]|file:)/.test(s) || /\.(?:tgz|tar\.gz|whl|zip)$/i.test(s);
const looksGit = (s) => /^(?:git\+|github:|https?:\/\/|git@)/i.test(s) || /^[\w.-]+\/[\w.-]+(?:#.*)?$/.test(s) && !s.startsWith("@");

function npmSpecComponent(spec, how) {
  if (!spec) return unsupported(how, "no package named");
  if (looksLocal(spec)) return unsupported(spec, "a local path, not a published package");
  if (looksGit(spec)) return unsupported(spec, "a git or URL source, not a published package");
  const [n, v] = splitNpmSpec(spec);
  return mcp("npm", n, v) || unsupported(spec, "not a valid npm package name");
}
function pypiSpecComponent(spec, how) {
  if (!spec) return unsupported(how, "no package named");
  if (looksLocal(spec) || /^(?:git\+|https?:)/i.test(spec)) return unsupported(spec, "a local path or URL source, not a published package");
  const at = /^([A-Za-z0-9][A-Za-z0-9._-]*)@(\d[^\s]*)$/.exec(spec);   // uvx name@1.2.3
  const [n, v] = at ? [at[1], at[2]] : splitPypiSpec(spec);
  return mcp("pypi", n, v) || unsupported(spec, "not a valid PyPI package name");
}

// A launch command (as an MCP config holds it: command + args, or a line someone typed) -> the package it runs.
// npx / bunx / pnpm dlx / yarn dlx / npm exec: npm. uvx / uv tool run / pipx run: PyPI. docker: a container image
// (not rated by Triage). node / python with a path: local code.
export function commandToComponent(words) {
  let w = (words || []).map(String).filter((x) => x !== "");
  if (!w.length) return null;
  // claude mcp add [options] <name> -- <command> [args]  /  claude mcp add <name> <command> [args]
  if (/^claude$/i.test(w[0]) && /^mcp$/i.test(w[1] || "") && /^add$/i.test(w[2] || "")) {
    const dd = w.indexOf("--");
    if (dd >= 0) w = w.slice(dd + 1);
    else {
      const rest = [];
      for (let i = 3; i < w.length; i++) { if (w[i].startsWith("-")) { if (/^(-s|--scope|-t|--transport|-e|--env|-H|--header)$/.test(w[i])) i++; continue; } rest.push(w[i]); }
      if (/^https?:\/\//i.test(rest[1] || "")) return unsupported(rest[1], "a remote MCP server (a URL): no package to check");
      w = rest.slice(1);
    }
    if (!w.length) return null;
  }
  // cmd /c npx ..., or a full path to the launcher
  if (/^cmd(?:\.exe)?$/i.test(w[0]) && /^\/[ck]$/i.test(w[1] || "")) w = w.slice(2);
  const bin = (w[0].split(/[\\/]/).pop() || "").toLowerCase().replace(/\.(?:cmd|exe|bat)$/, "");
  const args = w.slice(1);
  switch (bin) {
    case "npx": case "bunx": {
      const p = flagValue(args, ["-p", "--package"]);
      return npmSpecComponent(p || firstPositional(args, NPX_VALUE_FLAGS), w.join(" "));
    }
    case "bun": if (args[0] === "x") return npmSpecComponent(firstPositional(args.slice(1), NPX_VALUE_FLAGS), w.join(" ")); break;
    case "pnpm": case "yarn": if (args[0] === "dlx") return npmSpecComponent(flagValue(args, ["-p", "--package"]) || firstPositional(args.slice(1), NPX_VALUE_FLAGS), w.join(" ")); break;
    case "npm":
      if (args[0] === "exec" || args[0] === "x") return npmSpecComponent(flagValue(args, ["-p", "--package"]) || firstPositional(args.slice(1), NPX_VALUE_FLAGS), w.join(" "));
      if (args[0] === "i" || args[0] === "install" || args[0] === "add") return npmSpecComponent(firstPositional(args.slice(1), NPX_VALUE_FLAGS), w.join(" "));
      break;
    case "uvx": return pypiSpecComponent(flagValue(args, ["--from"]) || firstPositional(args, UVX_VALUE_FLAGS), w.join(" "));
    case "uv": if (args[0] === "tool" && (args[1] === "run" || args[1] === "install")) return pypiSpecComponent(flagValue(args, ["--from"]) || firstPositional(args.slice(2), UVX_VALUE_FLAGS), w.join(" ")); break;
    case "pipx": if (args[0] === "run" || args[0] === "install") return pypiSpecComponent(flagValue(args, ["--spec"]) || firstPositional(args.slice(1), new Set(["--spec", "--python", "--pip-args", "--index-url"])), w.join(" ")); break;
    case "pip": case "pip3": if (args[0] === "install") return pypiSpecComponent(firstPositional(args.slice(1), PIP_VALUE_FLAGS), w.join(" ")); break;
    case "python": case "python3": case "py":
      if (args[0] === "-m" && (args[1] === "pip") && args[2] === "install") return pypiSpecComponent(firstPositional(args.slice(3), PIP_VALUE_FLAGS), w.join(" "));
      return unsupported(w.slice(0, 3).join(" "), "local code run by an interpreter, not a published package");
    case "node": case "deno": case "bun.exe":
      return unsupported(w.slice(0, 2).join(" "), "local code run by an interpreter, not a published package");
    case "docker": case "podman": {
      const img = args[0] === "run" ? firstPositional(args.slice(1), new Set(["-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "--env-file", "-w", "--workdir", "-u", "--user", "--entrypoint", "--mount", "--platform"])) : null;
      return unsupported(img || w.join(" "), "a container image: ruggedx Triage rates npm and PyPI packages, not images");
    }
    default: break;
  }
  return unsupported(w.slice(0, 2).join(" "), "a local or unknown command: no npm or PyPI package to check");
}
