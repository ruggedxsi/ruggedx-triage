# Contributing

Thank you for helping. Issues and pull requests are welcome at https://github.com/ruggedxsi/ruggedx-triage.

## Ground rules

- **Only identifiers, versions and hashes leave the machine.** A change must never send file contents, code,
  prompts, paths on the user's machine, environment variables or MCP server arguments to ruggedx Triage or anywhere
  else. `test/privacy.test.mjs` checks this; extend it when you add a new kind of component.
- **Nothing is executed.** Discovery reads files; it never runs, installs or downloads what it finds. No
  `child_process`, `eval` or dynamic code in `src/`.
- **Be polite to the service, and to the user's quota.** Every API lookup counts against the user's key (50 a day
  on the free tier): look each distinct item up once, keep the cache, stop at a 402, and never retry a 429 in a loop.
- **No new runtime dependencies** without a good reason. The CLI and the Action run on Node.js alone; only the MCP
  server needs `@modelcontextprotocol/sdk` and `zod`.

## Working on it

```sh
npm install
npm test             # offline, against a local stand-in for ruggedx Triage
RUGGEDX_TRIAGE_KEY=rxs_live_... npm run test:live    # five lookups with your own key against the real API; use sparingly
```

Tests use `node:test`. Add a fixture under `test/fixtures/` for a new config format or model id pattern, and a case
in the stub (`test/helpers/stub.mjs`) for a new API answer.

## Adding a client config or a model id pattern

Discovery lives in `src/discover.mjs`; reference parsing in `src/refs.mjs`. Keep the identifiers in the forms ruggedx
Triage accepts (see https://ruggedx.si/triage-api.html), and drop anything that can move (a branch, a tag, a range)
rather than sending it as a pin.

## Licence

By contributing you agree that your contribution is licensed under the Apache License 2.0.
