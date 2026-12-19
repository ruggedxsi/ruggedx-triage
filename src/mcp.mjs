// The ruggedx Triage MCP server: tools an AI agent calls before it adds an MCP server, installs a skill, pulls a model
// or installs an editor extension. Read-only: the tools look things up and read local files to hash or list them;
// they never install, download or run anything, and send only identifiers, versions and SHA-256 hashes.

import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { parseRef, mcp, skillFolder, skillText, model, ollama, modelFile, extension, commandToComponent, githubRef, componentId } from "./refs.mjs";
import { discover } from "./discover.mjs";
import { TriageClient, TriageError, Cache, VERSION, noKeyMessage, usageLine, SIGNUP_URL } from "./client.mjs";
import { checkComponents } from "./check.mjs";
import { explainVerdict } from "./explain.mjs";
import { ACTION_TEXT, RANK } from "./verdicts.mjs";

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };

const AFTER = "The answer gives the verdict (malicious, suspicious, insecure, caution, clean or unknown), the reason, a link to ruggedx Triage and a suggested action. Only names, versions and SHA-256 hashes are sent to ruggedx Triage; nothing is installed or run. Each lookup uses one of the API key's lookups (RUGGEDX_TRIAGE_KEY); without a key the answer says how to get a free one.";

function render(results, heading) {
  const lines = [heading];
  for (const r of results) {
    lines.push(`- ${r.verdict.toUpperCase()} ${r.component}${r.type !== "unsupported" && !r.pinned ? " (not pinned)" : ""}: ${r.reason}${r.url ? ` ${r.url}` : ""}${r.sources && r.sources.length ? ` [found in ${r.sources.map((s) => `${s.file}${s.line ? `:${s.line}` : ""}`).join(", ")}]` : ""}`);
    if (r.action && ACTION_TEXT[r.action] && r.type !== "unsupported") lines.push(`  What to do: ${ACTION_TEXT[r.action]}`);
  }
  if (!results.length) lines.push("Nothing to check was found.");
  return lines.join("\n");
}

function respond(results, heading, usage = null) {
  const worst = results.reduce((w, r) => (w === null || (RANK[r.verdict] ?? 3) > (RANK[w] ?? 3) ? r.verdict : w), null) || "unknown";
  const payload = { worst, results, ...(usage ? { usage } : {}) };
  const left = usageLine(usage);
  return {
    content: [{ type: "text", text: `${render(results, heading)}${left ? `\n${left}` : ""}\n\n${JSON.stringify(payload)}` }],
    structuredContent: payload,
  };
}
const fail = (message) => ({ isError: true, content: [{ type: "text", text: message }] });

export const badKeyMessage = () => `The RUGGEDX_TRIAGE_KEY set for this MCP server does not look like a ruggedx Triage key (rxs_live_...). ${noKeyMessage("mcp")}`;

// No API key (or one that is not a key): an ordinary answer, not an error, so the agent can pass it on to the user.
function needsKey(message) {
  const text = `${message}\nNothing was checked, so treat what you were about to add or install as unchecked: tell the user, and ask whether to go on without the check.`;
  return { content: [{ type: "text", text }], structuredContent: { worst: "unknown", needs_key: true, message, signup_url: SIGNUP_URL, results: [] } };
}

function hashFile(p) {
  const st = statSync(p);
  if (!st.isFile()) throw new Error(`not a file: ${p}`);
  if (st.size > 4 * 1024 * 1024) throw new Error("the file is larger than 4 MB; a skill file is not");
  return createHash("sha256").update(readFileSync(p)).digest("hex");
}

// The components a tool's arguments name. Exported for tests.
export const toComponent = {
  mcp({ package: pkg, ecosystem, version, command, args }) {
    if (command) return commandToComponent([command, ...(args || [])]);
    if (!pkg) return null;
    const s = String(pkg).trim();
    if (ecosystem) return mcp(ecosystem, s.replace(/@[^@/]+$/, (m) => (version ? "" : m)).replace(/^(npm|pypi):/i, ""), version ?? (s.match(/^(?:@[^/]+\/)?[^@]+@([^@/]+)$/) || s.match(/==(.+)$/) || [])[1] ?? null);
    const c = parseRef(s);
    if (c && (c.type === "mcp" || c.type === "unsupported")) return version && c.type === "mcp" ? mcp(c.ecosystem, c.name, version) : c;
    if (/^[a-z0-9][a-z0-9._~-]*(@[^@/]+)?$/.test(s)) { const at = s.lastIndexOf("@"); return at > 0 ? mcp("npm", s.slice(0, at), version || s.slice(at + 1)) : mcp("npm", s, version || null); }
    return null;
  },
  skill({ url, repo, path, commit, sha256, file_path }) {
    if (file_path) return skillText(hashFile(resolve(file_path)));
    if (sha256) return skillText(sha256);
    if (repo && path) return skillFolder(repo, path, commit || null);
    if (url) { const c = githubRef(url); return c && commit && !c.commit ? skillFolder(c.repo, c.path, commit) : c; }
    return null;
  },
  model({ model: name, hub, revision, sha256 }) {
    if (sha256) return modelFile(sha256);
    if (!name) return null;
    if (hub === "ollama") return ollama(name, revision || null);
    if (hub === "modelscope" || hub === "hf") return model(hub, String(name).replace(/^(hf|modelscope):/i, ""), revision || null);
    const c = parseRef(name);
    if (c && c.type === "model") return revision && c.hub !== "ollama" && c.repo ? model(c.hub, c.repo, revision) : c;
    if (/^[a-z0-9][a-z0-9._-]*(:[\w.-]+)?$/i.test(String(name))) return ollama(name, revision || null);   // "qwen3:8b": an Ollama name
    return null;
  },
  extension({ id, version, marketplace }) {
    const s = String(id || "").trim();
    const at = s.lastIndexOf("@");
    return extension(marketplace || "vscode", at > 0 ? s.slice(0, at) : s, version || (at > 0 ? s.slice(at + 1) : null));
  },
};

// The client: the key comes from RUGGEDX_TRIAGE_KEY, set in the MCP client's config ("env") for this server.
export function createServer({ client, keyProblem = null } = {}) {
  let c = client;
  if (!c) {
    try { c = new TriageClient({ cache: new Cache() }); } catch (e) {
      if (!(e instanceof TriageError) || e.code !== "usage" || !/key/.test(e.message)) throw e;
      keyProblem = badKeyMessage();
      c = new TriageClient({ key: null, cache: new Cache() });
    }
  }
  const missingKey = () => (keyProblem ? needsKey(keyProblem) : c.key ? null : needsKey(noKeyMessage("mcp")));
  const server = new McpServer({ name: "ruggedx-triage", version: VERSION }, {
    instructions: `Look up ruggedx Triage verdicts of AI components before they are added or installed: check_mcp_server for the package an MCP server runs from, check_skill for an agent skill, check_model for a model, check_extension for an editor extension, and check_project for everything a project folder uses. ${AFTER}`,
  });

  const run = async (component, heading) => {
    const nk = missingKey();
    if (nk) return nk;
    if (!component) return fail("Could not read that as a component ruggedx Triage rates. See the tool's description for the forms it takes.");
    const results = await checkComponents([{ component, sources: [] }], { client: c, where: "mcp" });
    return respond(results, heading, c.lastUsage);
  };

  server.registerTool("check_mcp_server", {
    title: "Check an MCP server with ruggedx Triage",
    description: `Look up the ruggedx Triage verdict of the npm or PyPI package an MCP server is launched from. Call it before adding an MCP server to any client config (claude mcp add, .mcp.json, Cursor, VS Code, Claude Desktop). Give the package ("@scope/name@1.2.3", "npm:name", "pypi:name==1.0"), or the launch command and args from the config ("npx" with ["-y", "@scope/name"], "uvx" with ["mcp-server-x"]). Pin a version for an exact answer; without one, the worst rated version answers. A remote (URL) server or a docker image has no package to check and comes back as unsupported. ${AFTER}`,
    inputSchema: {
      package: z.string().max(300).optional().describe('The package: "@scope/name", "name@1.2.3", "npm:name", "pypi:name==1.0", or a whole command line such as "npx -y @scope/name"'),
      ecosystem: z.enum(["npm", "pypi"]).optional().describe("npm or pypi, when the package name alone is ambiguous"),
      version: z.string().max(64).optional().describe("An exact version"),
      command: z.string().max(200).optional().describe('The "command" of an MCP config entry, e.g. "npx" or "uvx"'),
      args: z.array(z.string().max(300)).max(50).optional().describe('The "args" of the same entry'),
    },
    annotations: { title: "Check an MCP server", ...READ_ONLY },
  }, async (a) => run(toComponent.mcp(a), "ruggedx Triage: MCP server"));

  server.registerTool("check_skill", {
    title: "Check an agent skill with ruggedx Triage",
    description: `Look up the ruggedx Triage verdict of an agent skill before installing it or letting an agent read it. Give a GitHub skill folder (repo "owner/repo" and path "skills/name", or a github.com tree link; add a full 40-digit commit for an exact answer), or a local SKILL.md (file_path: the file is hashed here and only its SHA-256 is sent, never its text), or the SHA-256 itself. ${AFTER}`,
    inputSchema: {
      url: z.string().max(300).optional().describe("A github.com link to the skill folder or its SKILL.md, or owner/repo/path"),
      repo: z.string().max(140).optional().describe('"owner/repo" on GitHub'),
      path: z.string().max(255).optional().describe("The folder that holds SKILL.md, e.g. skills/pdf"),
      commit: z.string().max(100).optional().describe("A full 40-digit commit"),
      file_path: z.string().max(1000).optional().describe("A local SKILL.md: hashed locally, only the SHA-256 is sent"),
      sha256: z.string().max(80).optional().describe("The SHA-256 of a SKILL.md"),
    },
    annotations: { title: "Check a skill", ...READ_ONLY },
  }, async (a) => {
    const nk = missingKey();
    if (nk) return nk;
    try { return await run(toComponent.skill(a), "ruggedx Triage: skill"); } catch (e) { return fail(e.message); }
  });

  server.registerTool("check_model", {
    title: "Check a model with ruggedx Triage",
    description: `Look up the ruggedx Triage verdict of a model before pulling or loading it: a Hugging Face model ("owner/name", a huggingface.co link), a ModelScope model (hub "modelscope"), an Ollama model ("qwen3:8b", "ollama pull <name>", hub "ollama"), or one model file by its SHA-256. Give a full 40-digit commit (an Ollama manifest digest) as revision for an exact answer; a branch or tag can move, so without a pin the worst rated revision answers. ${AFTER}`,
    inputSchema: {
      model: z.string().max(300).optional().describe('The model: "owner/name", a link, "ollama:name:tag" or "ollama pull name"'),
      hub: z.enum(["hf", "modelscope", "ollama"]).optional().describe("Where it is published (Hugging Face by default)"),
      revision: z.string().max(100).optional().describe("A full commit (Hugging Face, ModelScope) or the manifest's sha256 digest (Ollama)"),
      sha256: z.string().max(80).optional().describe("The SHA-256 of one model file"),
    },
    annotations: { title: "Check a model", ...READ_ONLY },
  }, async (a) => run(toComponent.model(a), "ruggedx Triage: model"));

  server.registerTool("check_extension", {
    title: "Check an editor extension with ruggedx Triage",
    description: `Look up the ruggedx Triage verdict of an editor extension before installing it: a Visual Studio Marketplace or Open VSX extension ("publisher.name") or a JetBrains plugin id, at an exact version ("publisher.name@1.2.3"). ${AFTER}`,
    inputSchema: {
      id: z.string().max(200).describe('"publisher.name" or "publisher.name@1.2.3"'),
      version: z.string().max(64).optional().describe("An exact version"),
      marketplace: z.enum(["vscode", "openvsx", "jetbrains"]).optional().describe("vscode (default), openvsx or jetbrains"),
    },
    annotations: { title: "Check an editor extension", ...READ_ONLY },
  }, async (a) => run(toComponent.extension(a), "ruggedx Triage: editor extension"));

  server.registerTool("check_project", {
    title: "Check everything a project uses with ruggedx Triage",
    description: `Find the MCP servers (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, claude_desktop_config.json ...), agent skills (every SKILL.md, hashed locally), models (from_pretrained, ollama pull, Modelfile FROM, model ids in config files) and editor extensions (.vscode/extensions.json) in a folder, and look each up with ruggedx Triage. Files are only read here; only identifiers and hashes are sent. ${AFTER}`,
    inputSchema: {
      path: z.string().max(1000).describe("The project folder (or one file) to check"),
      include_user_configs: z.boolean().optional().describe("Also read the user's own MCP configs (Claude Desktop, Claude Code, Cursor, Windsurf) and ~/.claude/skills"),
    },
    annotations: { title: "Check a project", ...READ_ONLY },
  }, async ({ path, include_user_configs }) => {
    const nk = missingKey();
    if (nk) return nk;
    let d;
    try { d = discover(resolve(path), { user: !!include_user_configs }); } catch (e) { return fail(e.message); }
    const results = await checkComponents(d.components, { client: c, where: "mcp" });
    return respond(results, `ruggedx Triage: ${results.length} component(s) in ${path}${d.truncated ? " (the folder is large: only the first 20,000 files were read)" : ""}`, c.lastUsage);
  });

  server.registerTool("explain_verdict", {
    title: "Explain a ruggedx Triage verdict",
    description: "Explain what a ruggedx Triage verdict (malicious, suspicious, insecure, caution, clean, unknown, error) means and what to do about it, and, given finding classes from a result (such as pkg-install-script-remote or threat-3), what each one means in plain words.",
    inputSchema: {
      verdict: z.string().max(40).describe("The verdict"),
      findings: z.array(z.string().max(120)).max(50).optional().describe("Finding classes from the result, if any"),
    },
    annotations: { title: "Explain a verdict", ...READ_ONLY },
  }, async ({ verdict, findings }) => {
    const x = await explainVerdict({ verdict, findings: (findings || []).map((f) => ({ class: f })) }, { client: findings && findings.length ? c : null });
    const text = [`${x.verdict}: ${x.meaning}`, `What to do: ${x.what_to_do}`, ...x.findings.map((f) => `- ${f.class}: ${f.title}. ${f.meaning}`)].join("\n");
    return { content: [{ type: "text", text }], structuredContent: x };
  });

  return server;
}

export { componentId };
