import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { checkHost } from "./check.ts";
import { parseTargets, summary, toMarkdown } from "./report.ts";

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    file: { type: "string", short: "f" },
    json: { type: "boolean", default: false },
    timeout: { type: "string", default: "8000" },
  },
});

const targets = [...positionals, ...(values.file ? parseTargets(readFileSync(values.file, "utf8")) : [])];
if (targets.length === 0) {
  console.error("usage: pnpm check [--json] [--timeout ms] [-f domains.txt] [host[:port] ...]");
  process.exit(1);
}

// ponytail: all hosts in parallel; add a concurrency limit if you feed it thousands of domains.
const results = await Promise.all(targets.map((t) => checkHost(t, { timeoutMs: Number(values.timeout) })));

if (values.json) {
  const meta = { checkedAt: new Date().toISOString(), node: process.version, openssl: process.versions.openssl };
  console.log(JSON.stringify({ ...meta, results }, null, 2));
} else {
  console.log(toMarkdown(results));
  console.log(`\n${summary(results)}`);
}
