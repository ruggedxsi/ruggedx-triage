#!/usr/bin/env node
// The ruggedx Triage MCP server over stdio. Needs RUGGEDX_TRIAGE_KEY (an API key; free with an e-mail sign-up at
// https://ruggedx.si/triage-account.html), set as "env" in the MCP client config. Optional: RUGGEDX_TRIAGE_URL.
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer } from "../src/mcp.mjs";

if (process.argv.includes("--help") || process.argv.includes("-h")) {
  process.stdout.write("ruggedx-triage-mcp: the ruggedx Triage MCP server (stdio). Add it to your MCP client; see the README.\n");
  process.exit(0);
}
const server = createServer();
await server.connect(new StdioServerTransport());
