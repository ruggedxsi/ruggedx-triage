import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { discover, parseJsonc, modelsInText, userConfigPaths } from "../src/discover.mjs";
import { componentId } from "../src/refs.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const FX = join(HERE, "fixtures", "project");
const ids = (r) => r.components.map((e) => componentId(e.component)).sort();
const byId = (r, id) => r.components.find((e) => componentId(e.component) === id);

test("finds every kind of component in the fixture project", () => {
  const r = discover(FX);
  const skillSha = createHash("sha256").update(readFileSync(join(FX, ".claude/skills/demo/SKILL.md"))).digest("hex");
  const want = [
    "npm:@acme/files-mcp@1.2.3", "pypi:mcp-thing==0.4.0", "npm:acme-mcp", "pypi:pkg-b==2.0.0", "npm:@acme/win-mcp@0.1.0",
    `skill-sha256:${skillSha}`,
    "hf:acme/tiny-model@0123456789abcdef0123456789abcdef01234567", "hf:acme/chat-model", "hf:acme/embedder", "hf:acme/hf-thing",
    "ollama:library/tinyllm:1b", "ollama:library/tinyllm",
    "vscode:acme.helper", "vscode:acme.pinned@1.0.0",
  ];
  for (const w of want) assert.ok(ids(r).includes(w), `missing ${w}; got ${ids(r).join(", ")}`);
});

test("remote, container and local servers are reported as not checkable", () => {
  const r = discover(FX);
  const un = r.components.filter((e) => e.component.type === "unsupported");
  assert.equal(un.length, 3);
  const remote = un.find((e) => /remote/.test(e.component.reason));
  assert.ok(remote);
  assert.ok(!remote.component.what.includes("token=abc"), "a URL's query (it may hold a token) is not kept");
  assert.ok(un.some((e) => /container image/.test(e.component.reason)));
  assert.ok(un.some((e) => /local code/.test(e.component.reason)));
});

test("skips provider ids, local folders and node_modules", () => {
  const all = ids(discover(FX)).join(" ");
  assert.ok(!all.includes("openai"), "openai/gpt-4o is a hosted API, not a download");
  assert.ok(!all.includes("checkpoints"), "a local folder is not a model id");
  assert.ok(!all.includes("models/local"));
  assert.ok(!all.includes("should-not-be-found"), "node_modules is skipped");
  assert.ok(!all.includes("weights.gguf"), "a Modelfile's local FROM is skipped");
});

test("records where each component was found", () => {
  const r = discover(FX);
  assert.deepEqual(byId(r, "npm:@acme/files-mcp@1.2.3").sources, [{ file: ".mcp.json", line: 3 }]);
  assert.deepEqual(byId(r, "ollama:library/tinyllm:1b").sources, [{ file: "scripts/setup.sh", line: 2 }]);
  assert.deepEqual(byId(r, "hf:acme/chat-model").sources, [{ file: "app.py", line: 4 }]);
  assert.equal(byId(r, "pypi:pkg-b==2.0.0").sources[0].file, ".vscode/mcp.json");
});

test("a single file can be checked", () => {
  const r = discover(join(FX, ".mcp.json"));
  assert.ok(ids(r).includes("npm:@acme/files-mcp@1.2.3"));
  const s = discover(join(FX, ".claude/skills/demo/SKILL.md"));
  assert.equal(s.components.length, 1);
  assert.ok(s.components[0].component.sha256);
});

test("user configs are read only when asked, from a given home", () => {
  const home = mkdtempSync(join(tmpdir(), "rxt-home-"));
  try {
    const p = userConfigPaths(home, "linux", {});
    mkdirSync(dirname(p.configs[0]), { recursive: true });
    writeFileSync(p.configs[0], JSON.stringify({ mcpServers: { u: { command: "npx", args: ["user-mcp@3.0.0"] } } }));
    mkdirSync(join(home, ".claude", "skills", "mine"), { recursive: true });
    writeFileSync(join(home, ".claude", "skills", "mine", "SKILL.md"), "# mine\n");
    const empty = mkdtempSync(join(tmpdir(), "rxt-proj-"));
    assert.equal(discover(empty, { home }).components.length, 0);
    const r = discover(empty, { user: true, home });
    assert.ok(ids(r).includes("npm:user-mcp@3.0.0"));
    assert.ok(r.components.every((e) => e.sources[0].file.startsWith("~")), "paths under the home are shown with ~");
    assert.equal(r.components.length, 2);
    rmSync(empty, { recursive: true, force: true });
  } finally { rmSync(home, { recursive: true, force: true }); }
});

test("JSONC with comments and trailing commas", () => {
  assert.deepEqual(parseJsonc('{ // c\n "a": [1, 2,], /* x */ "b": "//not a comment", }'), { a: [1, 2], b: "//not a comment" });
  assert.equal(parseJsonc("{ nope"), null);
});

test("model ids in text", () => {
  const t = 'snapshot_download(repo_id="acme/snap")\nSentenceTransformer("acme/st-model")\nLLM(model="acme/vllm-model")\n';
  const got = modelsInText(t, "x.py").map((x) => componentId(x.component));
  assert.deepEqual(got.sort(), ["hf:acme/snap", "hf:acme/st-model", "hf:acme/vllm-model"]);
  const ollamaYaml = modelsInText("model: ollama/tinyllm\n", "litellm.yaml").map((x) => componentId(x.component));
  assert.deepEqual(ollamaYaml, ["ollama:library/tinyllm"]);
  const hfFrom = modelsInText("FROM hf.co/acme/gguf-model:Q4_K_M\n", "Modelfile").map((x) => componentId(x.component));
  assert.deepEqual(hfFrom, ["hf:acme/gguf-model"]);
});
