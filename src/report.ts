import type { CheckResult } from "./check.ts";

/** One target per line; `#` starts a comment; blank lines ignored. */
export function parseTargets(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*/, "").trim())
    .filter(Boolean);
}

const COLUMNS = ["Domain", "TLS", "Key exchange", "PQ", "Cipher", "Cert signature", "Cert key"];

function row(r: CheckResult): string[] {
  if (!r.ok) return [r.target, "-", "-", "error", r.error ?? "", "-", "-"];
  return [
    r.target,
    r.protocol?.replace("TLSv", "") ?? "-",
    r.group ?? "-",
    r.pq ? "yes" : "no",
    r.cipher ?? "-",
    r.certSignature ?? "-",
    r.certKey ?? "-",
  ];
}

/** Markdown table, padded so it is also readable in a terminal. */
export function toMarkdown(results: CheckResult[]): string {
  const rows = [COLUMNS, ...results.map(row)];
  const widths = COLUMNS.map((_, i) => Math.max(...rows.map((r) => r[i].length)));
  const line = (cells: string[]) => `| ${cells.map((c, i) => c.padEnd(widths[i])).join(" | ")} |`;
  return [line(rows[0]), line(widths.map((w) => "-".repeat(w))), ...rows.slice(1).map(line)].join("\n");
}

export function summary(results: CheckResult[]): string {
  const ok = results.filter((r) => r.ok);
  const pq = ok.filter((r) => r.pq).length;
  return `${pq}/${ok.length} reachable hosts negotiated a post-quantum hybrid key exchange` +
    (ok.length < results.length ? ` (${results.length - ok.length} failed)` : "");
}
