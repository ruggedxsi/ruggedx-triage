// Find the AI components a project uses, by reading its files. Nothing is run, installed or sent from here: the
// result is a list of identifiers (package names and versions, model ids, extension ids) and SHA-256 hashes of skill
// files, each with the file and line where it was found.
//
//   MCP servers   .mcp.json, mcp.json, .cursor/mcp.json, .vscode/mcp.json, .roo/mcp.json, .gemini/settings.json,
//                 claude_desktop_config.json, mcp_config.json (and with { user: true } the user's own Claude Desktop,
//                 Claude Code, Cursor and Windsurf configs): the npm or PyPI package each server is launched from
//   Skills        every SKILL.md (in .claude/skills/*/, skills/, plugins ...): the SHA-256 of the file's bytes
//   Models        from_pretrained("..."), pipeline(model="..."), hf_hub_download / snapshot_download(repo_id=...),
//                 SentenceTransformer("..."), `ollama pull|run <name>`, a Modelfile's FROM, and model ids under
//                 model-like keys in JSON, YAML and TOML config files
//   Extensions    .vscode/extensions.json recommendations and .devcontainer/devcontainer.json extensions

import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync, lstatSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join, relative, sep } from "node:path";
import { commandToComponent, componentId, extension, model, ollama, parseRef, unsupported, validHfRepo } from "./refs.mjs";

const SKIP_DIRS = new Set(["node_modules", ".git", ".hg", ".svn", "venv", ".venv", "env", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build", "out", "target", ".next", ".nuxt", ".cache", "vendor", "site-packages", ".gradle", ".idea", "coverage", ".terraform"]);
const MCP_FILES = new Set([".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json", "mcp_settings.json", "cline_mcp_settings.json"]);
const MCP_PATHS = [".cursor/mcp.json", ".vscode/mcp.json", ".roo/mcp.json", ".gemini/settings.json", ".kiro/settings/mcp.json", ".amazonq/mcp.json"];
const TEXT_EXT = new Set([".py", ".ipynb", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".jsonc", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".sh", ".bash", ".zsh", ".ps1", ".md", ".txt", ".env", ".go", ".rs", ".java", ".kt", ".rb"]);
const TEXT_NAMES = new Set(["Dockerfile", "Containerfile", "Makefile", "Modelfile", "docker-compose.yml", "compose.yml", "Justfile", "Procfile"]);
const MAX_FILE = 1024 * 1024;
const MAX_FILES = 20000;
const MAX_DEPTH = 8;

// Model ids written under these keys are taken (JSON, YAML, TOML).
const MODEL_KEYS = "model|model_id|model_name|model_path|model_name_or_path|pretrained_model_name_or_path|base_model|base_model_name_or_path|repo_id|hf_model|hf_repo|embedding_model|embed_model|embeddings_model|reranker_model|tokenizer_name|tokenizer|draft_model|vision_model|llm_model|chat_model";
// Provider prefixes of hosted APIs (LiteLLM, OpenRouter and the like): "openai/gpt-4o" is not a model download.
const PROVIDERS = new Set(["openai", "azure", "azure_ai", "anthropic", "bedrock", "vertex_ai", "vertex_ai_beta", "gemini", "google", "openrouter", "together_ai", "together", "groq", "mistral", "cohere", "fireworks_ai", "fireworks", "deepinfra", "replicate", "perplexity", "xai", "cerebras", "sagemaker", "watsonx", "databricks", "nvidia_nim", "hosted_vllm", "lm_studio", "github", "voyage", "ai21", "anyscale", "cloudflare", "huggingface", "ollama", "ollama_chat", "text-completion-openai", "openai_like", "custom_openai", "litellm_proxy", "friendliai", "sambanova", "novita", "nebius", "hyperbolic", "lambda_ai", "dashscope", "moonshot", "deepseek", "codestral", "vllm", "llamafile", "azure_text", "bedrock_converse", "claude", "gpt", "accounts",
  // local folders that look like owner/name
  "models", "model", "checkpoints", "checkpoint", "ckpt", "weights", "output", "outputs", "data", "results", "runs", "saved_models", "tmp", "local", "cache", "artifacts", "assets"]);

const sha256File = (p) => createHash("sha256").update(readFileSync(p)).digest("hex");

// JSON with comments and trailing commas (VS Code's settings files) -> a value, or null.
export function parseJsonc(text) {
  try { return JSON.parse(text); } catch { /* try JSONC */ }
  let out = "", i = 0, inStr = false;
  while (i < text.length) {
    const ch = text[i], nx = text[i + 1];
    if (inStr) { out += ch; if (ch === "\\") { out += nx ?? ""; i += 2; continue; } if (ch === '"') inStr = false; i++; continue; }
    if (ch === '"') { inStr = true; out += ch; i++; continue; }
    if (ch === "/" && nx === "/") { while (i < text.length && text[i] !== "\n") i++; continue; }
    if (ch === "/" && nx === "*") { i += 2; while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++; i += 2; continue; }
    out += ch; i++;
  }
  out = out.replace(/,(\s*[}\]])/g, "$1");
  try { return JSON.parse(out); } catch { return null; }
}

// The line a string first appears on (1-based), for SARIF and the report; null when not found.
function lineOf(text, needle) {
  const i = text.indexOf(needle);
  return i < 0 ? null : text.slice(0, i).split("\n").length;
}

// The servers of an MCP config: Claude/Cursor "mcpServers", VS Code "servers" (also under "mcp"), Zed
// "context_servers". -> [{name, command, args, url}]
export function mcpServersOf(json) {
  if (!json || typeof json !== "object") return [];
  const maps = [json.mcpServers, json.servers, json.mcp && json.mcp.servers, json.context_servers, json["mcp.servers"]].filter((m) => m && typeof m === "object" && !Array.isArray(m));
  const out = [];
  for (const m of maps) {
    for (const [name, s] of Object.entries(m)) {
      if (!s || typeof s !== "object") continue;
      const cmd = s.command && typeof s.command === "object" ? s.command : s;   // Zed: {command: {path, args}}
      const command = typeof cmd.command === "string" ? cmd.command : typeof cmd.path === "string" ? cmd.path : null;
      const args = Array.isArray(cmd.args) ? cmd.args.filter((a) => typeof a === "string") : [];
      const url = typeof s.url === "string" ? s.url : typeof s.serverUrl === "string" ? s.serverUrl : typeof s.httpUrl === "string" ? s.httpUrl : null;
      out.push({ name, command, args, url, type: typeof s.type === "string" ? s.type : null });
    }
  }
  return out;
}

// One MCP server entry -> a component (or an unsupported note).
export function serverComponent(s) {
  if (s.url && !s.command) return unsupported(`${s.name} (${s.url.replace(/[?#].*$/, "")})`, "a remote MCP server (a URL): there is no package to check; check who runs it");
  if (!s.command) return unsupported(s.name, "no command or URL");
  const words = s.command.includes(" ") && !s.args.length ? s.command.split(/\s+/) : [s.command, ...s.args];
  return commandToComponent(words) || unsupported(s.name, "an unknown command");
}

function add(found, component, file, line) {
  if (!component) return;
  const id = componentId(component);
  let e = found.get(id);
  if (!e) { e = { component, sources: [] }; found.set(id, e); }
  if (file && !e.sources.some((s) => s.file === file && s.line === line)) e.sources.push({ file, ...(line ? { line } : {}) });
}

function readText(p) {
  try { const st = statSync(p); if (!st.isFile() || st.size > MAX_FILE) return null; return readFileSync(p, "utf8"); } catch { return null; }
}

function scanMcpConfig(found, path, rel) {
  const text = readText(path);
  if (text == null) return;
  const json = parseJsonc(text);
  for (const s of mcpServersOf(json)) {
    const c = serverComponent(s);
    const needle = c.type === "mcp" ? c.name : `"${s.name}"`;
    add(found, c, rel, lineOf(text, needle) || lineOf(text, `"${s.name}"`));
  }
}

// Model ids in source and config text. -> [{component, line}]
export function modelsInText(text, file) {
  const out = [];
  const push = (c, idx) => { if (c) out.push({ component: c, line: text.slice(0, idx).split("\n").length }); };
  const name = basename(file);
  let m;

  // Python / JS calls that download a model
  const call = /\b(?:from_pretrained|AutoModel\w*\.from_pretrained|pipeline|hf_hub_download|snapshot_download|SentenceTransformer|CrossEncoder|HuggingFaceEmbeddings|HuggingFaceEndpoint|HuggingFacePipeline\.from_model_id|AutoTokenizer\.from_pretrained|load_model|Llama\.from_pretrained|LLM)\s*\(([^)]{0,600})\)/g;
  while ((m = call.exec(text))) {
    const argsText = m[1];
    const first = /^\s*(?:["']([^"'\s]+)["'])/.exec(argsText);
    const kw = /\b(?:repo_id|model|model_name|model_id|pretrained_model_name_or_path)\s*=\s*["']([^"'\s]+)["']/.exec(argsText);
    const rev = /\brevision\s*=\s*["']([^"'\s]+)["']/.exec(argsText);
    const id = (kw && kw[1]) || (first && first[1]);
    if (id && validHfRepo(id) && !PROVIDERS.has(id.split("/")[0].toLowerCase())) push(model("hf", id, rev ? rev[1] : null), m.index);
  }

  // ollama pull / run in scripts, Dockerfiles, compose files and docs
  const ol = /\bollama\s+(?:pull|run)\s+([A-Za-z0-9][\w.\-/:@]*)/g;
  while ((m = ol.exec(text))) { if (!m[1].startsWith("-")) push(ollama(m[1]), m.index); }

  // a Modelfile's FROM (a registry name, or hf.co/<owner>/<repo>; a local .gguf path is not checked here)
  if (/^Modelfile$|\.modelfile$/i.test(name)) {
    const from = /^\s*FROM\s+(\S+)/gim;
    while ((m = from.exec(text))) {
      const v = m[1];
      if (/^(?:\.{0,2}\/|~|[A-Za-z]:\\)|\.(?:gguf|bin|safetensors)$/i.test(v)) continue;
      if (/^(?:https?:\/\/)?hf\.co\//i.test(v)) push(parseRef(v.replace(/:[^/:]+$/, "")), m.index);
      else push(ollama(v), m.index);
    }
  }

  // model-like keys in config files: "model": "owner/name", model: owner/name, model = "owner/name"
  if (/\.(?:json|jsonc|ya?ml|toml|cfg|ini|env)$/i.test(name) || /^\.env/.test(name)) {
    const kv = new RegExp(`(?:^|[\\s{,"'])(?:${MODEL_KEYS})["']?\\s*[:=]\\s*["']?([A-Za-z0-9][\\w.-]*(?:/[\\w.:-]+){1,2})["']?`, "gim");
    while ((m = kv.exec(text))) {
      const v = m[1];
      const parts = v.split("/");
      const prefix = parts[0].toLowerCase();
      if (prefix === "ollama" || prefix === "ollama_chat") { push(ollama(parts.slice(1).join("/")), m.index); continue; }
      if (prefix === "huggingface" && parts.length === 3) { push(model("hf", `${parts[1]}/${parts[2]}`), m.index); continue; }
      if (parts.length !== 2 || PROVIDERS.has(prefix) || v.includes(":")) continue;
      push(model("hf", v), m.index);
    }
  }
  return out;
}

// .vscode/extensions.json, .devcontainer/devcontainer.json -> extension components
function extensionsIn(found, path, rel) {
  const text = readText(path);
  if (text == null) return;
  const j = parseJsonc(text);
  if (!j) return;
  const ids = [];
  if (Array.isArray(j.recommendations)) ids.push(...j.recommendations);
  const dc = j.customizations && j.customizations.vscode && j.customizations.vscode.extensions;
  if (Array.isArray(dc)) ids.push(...dc);
  if (Array.isArray(j.extensions)) ids.push(...j.extensions);
  for (const raw of ids) {
    if (typeof raw !== "string") continue;
    const at = raw.lastIndexOf("@");
    const c = at > 0 ? extension("vscode", raw.slice(0, at), raw.slice(at + 1)) : extension("vscode", raw);
    add(found, c, rel, lineOf(text, raw));
  }
}

// The user's own MCP configs (outside the project), read only with { user: true }.
export function userConfigPaths(home = homedir(), platform = process.platform, env = process.env) {
  const p = [];
  if (platform === "darwin") p.push(join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"));
  else if (platform === "win32") p.push(join(env.APPDATA || join(home, "AppData", "Roaming"), "Claude", "claude_desktop_config.json"));
  else p.push(join(env.XDG_CONFIG_HOME || join(home, ".config"), "Claude", "claude_desktop_config.json"));
  p.push(join(home, ".claude.json"), join(home, ".cursor", "mcp.json"), join(home, ".codeium", "windsurf", "mcp_config.json"), join(home, ".gemini", "settings.json"));
  const skills = join(home, ".claude", "skills");
  return { configs: p, skills };
}

// Walk a project. -> { root, components: [{component, sources}], files: n, truncated }
export function discover(root, { user = false, home = homedir() } = {}) {
  const found = new Map();
  let files = 0, truncated = false;
  const rel = (p) => relative(root, p).split(sep).join("/") || basename(p);

  const walk = (dir, depth) => {
    if (depth > MAX_DEPTH || truncated) return;
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (truncated) return;
      const p = join(dir, e.name);
      if (e.isSymbolicLink()) continue;   // never follow links out of the project
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(p, depth + 1); continue; }
      if (!e.isFile()) continue;
      if (++files > MAX_FILES) { truncated = true; return; }
      const r = rel(p);
      if (MCP_FILES.has(e.name) || MCP_PATHS.some((x) => r === x || r.endsWith(`/${x}`))) scanMcpConfig(found, p, r);
      if (/^skill\.md$/i.test(e.name)) { try { if (lstatSync(p).size <= 4 * MAX_FILE) add(found, { type: "skill", sha256: sha256File(p) }, r, null); } catch { /* unreadable */ } }
      if (e.name === "extensions.json" && basename(dir) === ".vscode") extensionsIn(found, p, r);
      if (e.name === "devcontainer.json" || e.name === ".devcontainer.json") extensionsIn(found, p, r);
      const dot = e.name.lastIndexOf(".");
      const ext = dot > 0 ? e.name.slice(dot).toLowerCase() : "";
      if (TEXT_EXT.has(ext) || TEXT_NAMES.has(e.name) || /\.modelfile$/i.test(e.name) || /^\.env/.test(e.name)) {
        if (e.name === "package-lock.json" || e.name === "yarn.lock" || e.name === "pnpm-lock.yaml" || /\.min\.js$/.test(e.name)) continue;
        const text = readText(p);
        if (text == null) continue;
        for (const { component, line } of modelsInText(text, e.name)) add(found, component, r, line);
      }
    }
  };

  const st = (() => { try { return statSync(root); } catch { return null; } })();
  if (!st) throw new Error(`no such file or folder: ${root}`);
  if (st.isFile()) {
    const name = basename(root);
    files = 1;
    if (/^skill\.md$/i.test(name)) add(found, { type: "skill", sha256: sha256File(root) }, name, null);
    else if (name === "extensions.json" || name === "devcontainer.json") extensionsIn(found, root, name);
    else {
      const text = readText(root) || "";
      if (mcpServersOf(parseJsonc(text)).length) scanMcpConfig(found, root, name);
      for (const { component, line } of modelsInText(text, name)) add(found, component, name, line);
    }
  } else walk(root, 0);

  if (user) {
    const u = userConfigPaths(home);
    for (const p of u.configs) if (existsSync(p)) scanMcpConfig(found, p, p.replace(home, "~"));
    if (existsSync(u.skills)) {
      try {
        for (const d of readdirSync(u.skills, { withFileTypes: true })) {
          const f = join(u.skills, d.name, "SKILL.md");
          if (d.isDirectory() && existsSync(f)) add(found, { type: "skill", sha256: sha256File(f) }, f.replace(home, "~"), null);
        }
      } catch { /* unreadable */ }
    }
  }
  return { root, components: [...found.values()], files, truncated };
}
