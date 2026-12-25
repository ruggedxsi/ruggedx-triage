# ruggedx-triage

Check the AI components a project or an agent is about to use against [ruggedx Triage](https://ruggedx.si/triage.html)
before they are installed: MCP servers, agent skills, models and editor extensions.

It needs a ruggedx Triage API key. **A free key gives 50 lookups a day:** sign up with your e-mail address at
[ruggedx.si/triage-account.html](https://ruggedx.si/triage-account.html), issue a key there, and set it as
`RUGGEDX_TRIAGE_KEY`.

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

plus `state` (`rated`, `not_scanned`, `invalid`, `unsupported`, `error`), `match` (`exact`, or `worst-rated` when
no version was pinned and the worst rated version answers), `action`, `findings` (the names of the checks that found
something, with severity and file) and `sources` (the file and line where it was found).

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

## Getting a key, and limits

- **A free API key (50 lookups a day, UTC):** create a free account at
  [ruggedx.si/triage-account.html](https://ruggedx.si/triage-account.html) (sign-in by an e-mailed link, no
  password) and issue a key there. Set it in the `RUGGEDX_TRIAGE_KEY` variable or pass `--key`; for the MCP server,
  put it in the server's `env` in your MCP client config; for the GitHub Action, store it as a secret. Without a key
  the tool checks nothing and says how to get one.
- **More:** more lookups, scans of things not yet rated, webhooks or the signed offline feed: write to
  [sales@ruggedx.si](mailto:sales@ruggedx.si).

Every lookup counts against the key's quota, so the tool spends as few as it can: each distinct component is looked
up once a run (an MCP server named in three configs is one lookup), answers are kept in the local cache for an hour,
and a remote MCP server, a container image or an extension without a version is never sent. After a check it shows
how many lookups are left today. When the quota is used up (HTTP 402) it stops asking and says when it resets
(midnight UTC); on a 429 it waits for a short `Retry-After` and gives up on a long one instead of retrying.
See the [terms of use](https://ruggedx.si/terms.html) and the [API documentation](https://ruggedx.si/triage-api.html).

## Hosted server: nothing to install

The same checks are a hosted MCP server (Streamable HTTP) at `https://ruggedx.si/mcp`. The first check opens a sign-in page
(a free account, no password), so there is no key to copy:

```bash
claude mcp add --transport http ruggedx-triage https://ruggedx.si/mcp
```

An agent that runs without a person sends a key in a header instead:

```json
{ "mcpServers": { "ruggedx-triage": { "url": "https://ruggedx.si/mcp", "headers": { "Authorization": "Bearer rxs_live_..." } } } }
```

More, and the OpenAPI description: [ruggedx.si/triage-agents.html](https://ruggedx.si/triage-agents.html).

## Install

Node.js 20 or later.

### Claude Code

```sh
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
      "env": { "RUGGEDX_TRIAGE_KEY": "rxs_live_..." }
    }
  }
}
```

### VS Code (`.vscode/mcp.json`)

```json
{
  "inputs": [
    { "type": "promptString", "id": "ruggedx-triage-key", "description": "ruggedx Triage API key", "password": true }
  ],
  "servers": {
    "ruggedx-triage": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "ruggedx-triage@0.1.0", "mcp"],
      "env": { "RUGGEDX_TRIAGE_KEY": "${input:ruggedx-triage-key}" }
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
      "args": ["-y", "ruggedx-triage@0.1.0", "mcp"],
      "env": { "RUGGEDX_TRIAGE_KEY": "rxs_live_..." }
    }
  }
}
```

Without a key the server still starts, and every check tool answers with how to get a free key, so the agent can
tell you.

### The MCP tools

| Tool | Use it before |
|---|---|
| `check_mcp_server` | adding an MCP server: give the package, or the config entry's `command` and `args` |
| `check_skill` | installing a skill: a GitHub folder (and commit), a local `SKILL.md` (hashed locally) or its SHA-256 |
| `check_model` | pulling or loading a model: Hugging Face, ModelScope, Ollama, or a model file's SHA-256 |
| `check_extension` | installing an editor extension (`publisher.name@version`) |
| `check_project` | reviewing a project: finds everything above in a folder and checks it |
| `explain_verdict` | explaining a verdict and its finding classes in plain words |

All tools are read-only.

## Command line

```sh
export RUGGEDX_TRIAGE_KEY=rxs_live_...         # free: https://ruggedx.si/triage-account.html
npx ruggedx-triage check                       # the current project
npx ruggedx-triage check path/to/project --json
npx ruggedx-triage check npm:@scope/server-name pypi:server-name "uvx server-name"
npx ruggedx-triage check github:owner/repo/skills/name hf:owner/model-name "ollama pull model-name"
npx ruggedx-triage check vscode:publisher.name@1.2.3
npx ruggedx-triage check . --sarif results.sarif --fail-on suspicious
npx ruggedx-triage explain suspicious pkg-remote-code
npx ruggedx-triage scan npm:@scope/server-name   # ask for a scan (a key from sales)
```

| Option | |
|---|---|
| `--json`, `--markdown`, `--sarif [file]`, `--sarif-file <file>` | output format (text by default) |
| `--fail-on malicious\|suspicious\|caution\|none` | exit 1 when anything is rated this or worse (default `malicious`) |
| `--summary <file>` | append the Markdown table to a file, such as `$GITHUB_STEP_SUMMARY` |
| `--key <key>` | your API key (or `RUGGEDX_TRIAGE_KEY`); required for `check` and `scan` |
| `--user` | also read your own MCP configs (Claude Desktop, Claude Code, Cursor, Windsurf) and `~/.claude/skills` |
| `--allow-errors` | exit 0 even when Triage could not answer for some components |
| `--no-cache`, `--url <url>` | see `--help` |

Exit codes: `0` nothing at or above `--fail-on`; `1` something at or above it; `2` a usage error, or no API key;
`3` ruggedx Triage could not answer for some components (rate limit, used-up quota, network), unless `--allow-errors`.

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
      - uses: ruggedxsi/ruggedx-triage@v0.1.0
        with:
          fail-on: suspicious
          sarif: "true"
          key: ${{ secrets.RUGGEDX_TRIAGE_KEY }}   # required
```

Store your key as a repository (or organization) secret named `RUGGEDX_TRIAGE_KEY` first: a free key from
[ruggedx.si/triage-account.html](https://ruggedx.si/triage-account.html) gives 50 lookups a day. Each run spends one lookup per
distinct component it finds (the action keeps no cache between runs). Without a key the action stops with a message saying how
to get one. Pull requests from forks get no secrets, so the check does not run for them.

Inputs: `key` (required), `path` (default `.`), `fail-on` (default `malicious`), `fail-on-error` (default `false`),
`sarif` (default `false`), `sarif-file`, `node-version`. The job summary gets a table of every component with its
verdict and how many lookups are left.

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
RUGGEDX_TRIAGE_KEY=rxs_live_... npm run test:live   # five lookups with your key against the real API
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## Licence

Apache-2.0. Copyright the ruggedx team. "ruggedx" and "ruggedx Triage" are names of the ruggedx team's products; the
licence does not grant rights to them.
