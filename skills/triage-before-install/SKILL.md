---
name: triage-before-install
description: Check an MCP server, agent skill, model or editor extension with ruggedx Triage before adding, installing, pulling or loading it, and act on the verdict. Use whenever you are about to change an MCP config, install a skill, download a model or install an extension.
---

# Check before you install

Before you add an MCP server, install a skill, pull or load a model, or install an editor extension, look it up
with ruggedx Triage. Only its name, version or SHA-256 is sent; nothing is downloaded, installed or run by the check.

## How to check

Use the ruggedx Triage MCP tools when they are available:

| You are about to                                  | Call                 |
|---------------------------------------------------|----------------------|
| add an MCP server (`claude mcp add`, `.mcp.json`) | `check_mcp_server`   |
| install a skill                                   | `check_skill`        |
| pull, download or load a model                    | `check_model`        |
| install an editor extension                       | `check_extension`    |
| review what a project already uses               | `check_project`      |

If the tools are not available, run the command line instead (it needs Node.js 20 or later and a ruggedx Triage
API key in `RUGGEDX_TRIAGE_KEY`):

```sh
npx ruggedx-triage check <component>
```

where `<component>` is one of `npm:<package>`, `pypi:<package>`, `"uvx <package>"`,
`github:<owner>/<repo>/<skill folder>`, `hf:<owner>/<model>`, `"ollama pull <model>"`, or `.` for
everything in the current project. Add `--json` to read the result as data.

Pin what you can (an exact version, a full commit): the answer is then about exactly what will be installed.

## What to do with the verdict

- **malicious**: do not install or use it. Tell the user what was found and link the Triage page.
- **suspicious**: stop and show the user the reasons. Go on only if the user decides to.
- **insecure** or **caution**: go on, and mention the notice to the user in one line.
- **clean**: go on.
- **unknown**: go on, and tell the user it has not been rated yet. Offer the Triage link from the result, where
  the user can ask for a scan. With a key from sales, `npx ruggedx-triage scan <component>` asks for one.
- **error** (Triage could not be reached or a limit was hit): tell the user the check did not complete, and ask
  whether to go on unchecked.

If the answer says an API key is needed, nothing was checked. Tell the user that a free key (50 lookups a day) comes
with an e-mail sign-up at https://ruggedx.si/triage-account.html and is set as `RUGGEDX_TRIAGE_KEY`, and ask whether
to go on unchecked. Do not sign up or set the key yourself.

A verdict is evidence, not a guarantee: "clean" means no check found anything. Never treat the check as
permission to skip the user's own review of what a component may access.
