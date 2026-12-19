#!/usr/bin/env node
import { main } from "../src/cli.mjs";
main(process.argv.slice(2)).then((code) => { if (code !== null) process.exitCode = code; }, (e) => { process.stderr.write(`ruggedx-triage: ${e && e.message ? e.message : e}\n`); process.exitCode = 3; });
