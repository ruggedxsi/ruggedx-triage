# Changelog

## 0.1.0

First release: the `ruggedx-triage` command line, the `ruggedx-triage-mcp` MCP server, the `triage-before-install`
skill and the GitHub Action. Checks MCP server packages (npm, PyPI), agent skills (GitHub folders, SKILL.md hashes),
models (Hugging Face, ModelScope, Ollama, model-file hashes) and editor extensions against ruggedx Triage.
Lookups use the ruggedx Triage API and need an API key (`RUGGEDX_TRIAGE_KEY` or `--key`); a free key, 50 lookups a
day, comes with an e-mail sign-up at https://ruggedx.si/triage-account.html. Without a key the command line, the MCP
tools and the Action say how to get one. Each distinct component is one lookup a run, answers are cached for an
hour, the remaining quota is shown, and a used-up quota (402) stops further lookups with a clear message.
