# ruggedx-triage

Check the AI components a project or an agent is about to use against [ruggedx Triage](https://ruggedx.si/triage.html)
before they are installed: MCP servers, agent skills, models and editor extensions.

It comes in four forms, all from this one package:

- an **MCP server** (`ruggedx-triage-mcp`), so an AI agent can check a component itself before it adds or installs it;
- a **skill** (`skills/triage-before-install`) that tells the agent when to check and what to do with the verdict;
- a **command line** (`ruggedx-triage`) with JSON, SARIF and Markdown output and exit codes for CI;
- a **GitHub Action** that checks a repository, writes a job summary and can upload SARIF to code scanning.

## What it checks

| Component | How it is named | Found in a project |
|---|---|---|
| MCP servers | the npm or PyPI package the server is launched from (`npx`, `uvx`, `pipx`, `pnpm dlx` ...) | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json` and other MCP configs |
| Agent skills | a GitHub skill folder (`owner/repo/path`, optionally at a commit), or a `SKILL.md` by its SHA-256 | every `SKILL.md`, such as `.claude/skills/*/SKILL.md` |
| Models | Hugging Face and ModelScope models, Ollama models, or one model file by its SHA-256 | `from_pretrained("…")`, `pipeline(model=…)`, `hf_hub_download`, `ollama pull`, a Modelfile's `FROM`, model ids in JSON, YAML and TOML config files |
| Editor extensions | Visual Studio Marketplace and Open VSX extensions, JetBrains plugins, at a version | `.vscode/extensions.json`, `.devcontainer/devcontainer.json` |

Each result has the same shape:

```json
{
  "component": "npm:@scope/server-name@1.2.3",
  "verdict": "clean",
  "reason": "Clean by ruggedx Triage (scanned 2026-11-29). No check found anything in the files that were scanned.",
  "url": "https://ruggedx.si/triage-catalogue.html?service=mcp&q=%40scope%2Fserver-name",
  "scanned_at": "2026-11-29",
  "pinned": true
}
```

plus `state` (`rated`, `not_scanned`, `needs_key`, `invalid`, `unsupported`, `error`), `match` (`exact`, or
`worst-rated` when no version was pinned and the worst rated version answers), `action`, `findings` (with an API
key) and `sources` (the file and line where it was found).

Verdicts, worst first: **malicious** (do not install or use it), **suspicious** (needs a closer look before use),
**insecure** (a model not pinned to the commit that was scanned), **caution** (a notice, not known to be harmful),
**clean** (no check found anything). **unknown** means ruggedx Triage has not rated it yet, and **error** that the
lookup did not complete. A verdict is evidence, not a guarantee.

A remote MCP server (a URL), a container image or local code has no package to look up; those are listed as
`unsupported` so you can see they were not checked.

## Privacy

**Only names, versions and SHA-256 hashes are sent. Never code, file contents or prompts, and nothing is executed.**

A skill file is hashed on your machine and only the hash is sent. MCP server arguments, environment variables, remote
server URLs and paths on your machine are never sent. Nothing that is checked is downloaded, installed or run. Answers
are kept in a local cache for an hour (`~/.cache/ruggedx-triage`, or `RUGGEDX_TRIAGE_CACHE_DIR`; `--no-cache` turns
it off); the API key is never written to it. What ruggedx keeps is described on the
[privacy page](https://ruggedx.si/privacy.html).

## Limits, and getting a key

- **No key:** the free lookup of the public [Triage catalogue](https://ruggedx.si/triage-catalogue.html): up to 50
  components a call, 30 calls an hour and 200 a day per network. It answers with the verdict and the scan date. It
  covers MCP packages, skills and Hugging Face, ModelScope and Ollama models; editor extensions and model-file hashes
  need a key.
- **A free API key:** create a free account (e-mail sign-up) and issue a key there, as described on the
  [Triage API page](https://ruggedx.si/triage-api.html): 10 lookups a day, with the findings behind each verdict and
  editor extensions. Pass it as `--key` or in the `RUGGEDX_TRIAGE_KEY` variable.
- **More:** scans of things not yet rated, more volume, webhooks or the signed offline feed: write to
  [sales@ruggedx.si](mailto:sales@ruggedx.si).

With a key, the tool still uses the free lookup first and spends key lookups only where they add something: editor
extensions, model-file hashes, and the findings of anything flagged (`--no-details` turns that off, `--api` uses the
key for everything). On a 429 it waits for a short `Retry-After` and gives up on a long one instead of retrying.
See the [terms of use](https://ruggedx.si/terms.html).

## Install

Node.js 20 or later.

### Claude Code

```sh
claude mcp add ruggedx-triage -- npx -y ruggedx-triage@0.1.0 mcp
# with a key:
claude mcp add ruggedx-triage -e RUGGEDX_TRIAGE_KEY=rxs_live_... -- npx -y ruggedx-triage@0.1.0 mcp
```

And the skill, so Claude checks before it installs:

```sh
mkdir -p .claude/skills && cp -R node_modules/ruggedx-triage/skills/triage-before-install .claude/skills/
```

(or copy `skills/triage-before-install` from this repository into `.claude/skills/` or `~/.claude/skills/`).

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "ruggedx-triage": {
      "command": "npx",
      "args": ["-y", "ruggedx-triage@0.1.0", "mcp"],
      "env": { "RUGGEDX_TRIAGE_KEY": "" }
    }
  }
}
```

### VS Code (`.vscode/mcp.json`)

```json
{
  "servers": {
    "ruggedx-triage": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "ruggedx-triage@0.1.0", "mcp"]
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "ruggedx-triage": {
      "command": "npx",
      "args": ["-y", "ruggedx-triage@0.1.0", "mcp"]
    }
  }
}
```

### The MCP tools

| Tool | Use it before |
|---|---|
| `check_mcp_server` | adding an MCP server: give the package, or the config entry's `command` and `args` |
| `check_skill` | installing a skill: a GitHub folder (and commit), a local `SKILL.md` (hashed locally) or its SHA-256 |
| `check_model` | pulling or loading a model: Hugging Face, ModelScope, Ollama, or a model file's SHA-256 |
| `check_extension` | installing an editor extension (`publisher.name@version`; needs a key) |
| `check_project` | reviewing a project: finds everything above in a folder and checks it |
| `explain_verdict` | explaining a verdict and its finding classes in plain words |

All tools are read-only.

## Command line

```sh
npx ruggedx-triage check                       # the current project
npx ruggedx-triage check path/to/project --json
npx ruggedx-triage check npm:@scope/server-name pypi:server-name "uvx server-name"
npx ruggedx-triage check github:owner/repo/skills/name hf:owner/model-name "ollama pull model-name"
npx ruggedx-triage check vscode:publisher.name@1.2.3 --key "$RUGGEDX_TRIAGE_KEY"
npx ruggedx-triage check . --sarif results.sarif --fail-on suspicious
npx ruggedx-triage explain suspicious pkg-remote-code
npx ruggedx-triage scan npm:@scope/server-name   # ask for a scan (a key from sales)
```

| Option | |
|---|---|
| `--json`, `--markdown`, `--sarif [file]`, `--sarif-file <file>` | output format (text by default) |
| `--fail-on malicious\|suspicious\|caution\|none` | exit 1 when anything is rated this or worse (default `malicious`) |
| `--summary <file>` | append the Markdown table to a file, such as `$GITHUB_STEP_SUMMARY` |
| `--key <key>` | an API key (or `RUGGEDX_TRIAGE_KEY`) |
| `--user` | also read your own MCP configs (Claude Desktop, Claude Code, Cursor, Windsurf) and `~/.claude/skills` |
| `--allow-errors` | exit 0 even when Triage could not answer for some components |
| `--no-cache`, `--no-details`, `--api`, `--url <url>` | see `--help` |

Exit codes: `0` nothing at or above `--fail-on`; `1` something at or above it; `2` a usage error; `3` ruggedx Triage
could not answer for some components (rate limit, network), unless `--allow-errors`.

## GitHub Action

```yaml
name: AI supply chain
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # only for sarif: "true"

jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ORG/ruggedx-triage@v0.1.0
        with:
          fail-on: suspicious
          sarif: "true"
          key: ${{ secrets.RUGGEDX_TRIAGE_KEY }}   # optional
```

Inputs: `path` (default `.`), `fail-on` (default `malicious`), `fail-on-error` (default `false`), `sarif`
(default `false`), `sarif-file`, `key`, `node-version`. The job summary gets a table of every component with its
verdict. Hosted runners share their network addresses, so the free lookup's per-network limit is shared too; a key
makes CI runs dependable.

## As a library

```js
import { discover, checkComponents, TriageClient, parseRef } from "ruggedx-triage";

const client = new TriageClient({ key: process.env.RUGGEDX_TRIAGE_KEY });
const found = discover(".").components;
const results = await checkComponents([...found, { component: parseRef("npm:@scope/server-name") }], { client });
```

## Development

```sh
npm install
npm test            # offline: a local stand-in answers for ruggedx Triage
npm run test:live   # one call to the real free lookup
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## Licence

Apache-2.0. Copyright the ruggedx team. "ruggedx" and "ruggedx Triage" are names of the ruggedx team's products; the
licence does not grant rights to them.
