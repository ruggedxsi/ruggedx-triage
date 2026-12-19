import { test } from "node:test";
import assert from "node:assert/strict";
import { parseRef, componentId, isPinned, commandToComponent, tokenize } from "../src/refs.mjs";

const id = (s) => { const c = parseRef(s); return c ? componentId(c) : null; };
const C40 = "0123456789abcdef0123456789abcdef01234567";
const S64 = "a".repeat(64);

test("MCP packages: prefixes, links and command lines", () => {
  assert.equal(id("npm:@acme/files-mcp@1.2.3"), "npm:@acme/files-mcp@1.2.3");
  assert.equal(id("npm:acme-mcp"), "npm:acme-mcp");
  assert.equal(id("@acme/files-mcp@1.2.3"), "npm:@acme/files-mcp@1.2.3");
  assert.equal(id("pypi:mcp-thing==0.4.0"), "pypi:mcp-thing==0.4.0");
  assert.equal(id("pip:mcp-thing"), "pypi:mcp-thing");
  assert.equal(id("npx -y @acme/files-mcp@1.2.3 /srv"), "npm:@acme/files-mcp@1.2.3");
  assert.equal(id("npx --package=@acme/x@2.0.0 x-cli"), "npm:@acme/x@2.0.0");
  assert.equal(id("pnpm dlx acme-mcp"), "npm:acme-mcp");
  assert.equal(id("bunx acme-mcp@1.0.0"), "npm:acme-mcp@1.0.0");
  assert.equal(id("uvx mcp-thing"), "pypi:mcp-thing");
  assert.equal(id("uvx --from mcp-thing==1.2.0 thing"), "pypi:mcp-thing==1.2.0");
  assert.equal(id("uvx mcp-thing@1.2.0"), "pypi:mcp-thing==1.2.0");
  assert.equal(id("pipx run --spec mcp-thing==3.0 thing"), "pypi:mcp-thing==3.0");
  assert.equal(id("claude mcp add files -- npx -y @acme/files-mcp@1.2.3"), "npm:@acme/files-mcp@1.2.3");
  assert.equal(id("claude mcp add --scope user files npx acme-mcp"), "npm:acme-mcp");
  assert.equal(id("https://www.npmjs.com/package/@acme/files-mcp/v/1.2.3"), "npm:@acme/files-mcp@1.2.3");
  assert.equal(id("https://pypi.org/project/mcp-thing/0.4.0/"), "pypi:mcp-thing==0.4.0");
});

test("versions that can move are not pins", () => {
  for (const s of ["npm:acme-mcp@latest", "npm:acme-mcp@^1.2.0", "npx acme-mcp@next", "pypi:mcp-thing>=1.0"]) {
    const c = parseRef(s);
    assert.equal(c.version, null, s);
    assert.equal(isPinned(c), false, s);
  }
  assert.equal(parseRef("npm:acme-mcp@latest").asked, "latest");
  assert.equal(isPinned(parseRef("npm:acme-mcp@1.0.0")), true);
});

test("invalid package names are refused", () => {
  assert.equal(parseRef("npm:Bad Name"), null);
  assert.equal(parseRef("npm:UPPER"), null);
  assert.equal(parseRef(""), null);
  assert.equal(parseRef("x".repeat(400)), null);
});

test("skills: GitHub folders, links and hashes", () => {
  assert.equal(id("github:acme/agent-skills/skills/pdf"), "github:acme/agent-skills/skills/pdf");
  assert.equal(id(`github:acme/agent-skills/skills/pdf@${C40}`), `github:acme/agent-skills/skills/pdf@${C40}`);
  assert.equal(id("acme/agent-skills/skills/pdf"), "github:acme/agent-skills/skills/pdf");
  assert.equal(id(`https://github.com/acme/agent-skills/tree/${C40}/skills/pdf`), `github:acme/agent-skills/skills/pdf@${C40}`);
  assert.equal(id("https://github.com/acme/agent-skills/blob/main/skills/pdf/SKILL.md"), "github:acme/agent-skills/skills/pdf");
  const branch = parseRef("https://github.com/acme/agent-skills/tree/main/skills/pdf");
  assert.equal(branch.commit, null);
  assert.equal(branch.asked, "main");
  assert.equal(id(S64), `skill-sha256:${S64}`);
  assert.equal(id(`skill-sha256:${S64.toUpperCase()}`), `skill-sha256:${S64}`);
  assert.equal(parseRef("github:acme/agent-skills"), null, "a whole repository is not a skill folder");
  assert.equal(parseRef("github:acme/agent-skills/../etc"), null);
});

test("models: Hugging Face, ModelScope, Ollama, file hashes", () => {
  assert.equal(id("acme/tiny-model"), "hf:acme/tiny-model");
  assert.equal(id(`hf:acme/tiny-model@${C40}`), `hf:acme/tiny-model@${C40}`);
  assert.equal(id("hf:acme/tiny-model@main"), "hf:acme/tiny-model");
  assert.equal(id(`https://huggingface.co/acme/tiny-model/tree/${C40}`), `hf:acme/tiny-model@${C40}`);
  assert.equal(id("https://huggingface.co/datasets/acme/data"), null);
  assert.equal(id("modelscope:acme/tiny-model"), "modelscope:acme/tiny-model");
  assert.equal(id("https://modelscope.cn/models/acme/tiny-model/files"), "modelscope:acme/tiny-model");
  assert.equal(id("ollama:tinyllm"), "ollama:library/tinyllm");
  assert.equal(id("ollama pull tinyllm:1b"), "ollama:library/tinyllm:1b");
  assert.equal(id("ollama run someone/model:q4"), "ollama:someone/model:q4");
  assert.equal(id(`ollama:tinyllm@sha256:${S64}`), `ollama:library/tinyllm@sha256:${S64}`);
  assert.equal(id("https://ollama.com/library/tinyllm"), "ollama:library/tinyllm");
  assert.equal(isPinned(parseRef("ollama pull tinyllm:1b")), false, "an Ollama tag can move");
  assert.equal(id(`model-sha256:${S64}`), `model-sha256:${S64}`);
});

test("editor extensions", () => {
  assert.equal(id("vscode:Acme.Helper@1.2.3"), "vscode:acme.helper@1.2.3");
  assert.equal(id("openvsx:acme.helper@1.0.0"), "openvsx:acme.helper@1.0.0");
  assert.equal(id("jetbrains:com.acme.Helper@2.0"), "jetbrains:com.acme.Helper@2.0");
  assert.equal(id("https://marketplace.visualstudio.com/items?itemName=acme.helper"), "vscode:acme.helper");
  assert.equal(parseRef("vscode:nodot"), null);
});

test("launch commands that are not packages", () => {
  assert.equal(commandToComponent(["docker", "run", "-i", "--rm", "example/img:1"]).type, "unsupported");
  assert.equal(commandToComponent(["node", "./server.js"]).type, "unsupported");
  assert.equal(commandToComponent(["npx", "./local-dir"]).type, "unsupported");
  assert.equal(commandToComponent(["npx", "github:acme/repo"]).type, "unsupported");
  assert.equal(componentId(commandToComponent(["cmd", "/c", "npx", "-y", "@acme/win@0.1.0"])), "npm:@acme/win@0.1.0");
  assert.equal(componentId(commandToComponent(["C:\\Program Files\\nodejs\\npx.cmd", "acme-mcp"])), "npm:acme-mcp");
});

test("tokenize keeps quoted words together and runs nothing", () => {
  assert.deepEqual(tokenize(`npx -y "a b" 'c d' e`), ["npx", "-y", "a b", "c d", "e"]);
  assert.deepEqual(tokenize("echo $(rm -rf /)"), ["echo", "$(rm", "-rf", "/)"]);
});
