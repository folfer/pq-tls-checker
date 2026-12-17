import { mkdtempSync } from "node:fs";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { checkHost } from "../src/check.ts";
import { startDemoServer } from "../src/demo.ts";

// Real TLS handshakes against local servers: no network needed.
const certDir = mkdtempSync(join(tmpdir(), "pq-tls-"));
const hybrid = await startDemoServer({ certDir });
const classical = await startDemoServer({ certDir, groups: "X25519" });
afterAll(() => {
  hybrid.server.close();
  classical.server.close();
});

describe("local handshakes", () => {
  it("detects X25519MLKEM768 on a hybrid-only server", async () => {
    const r = await checkHost(`localhost:${hybrid.port}`, { ca: hybrid.cert });
    expect(r).toMatchObject({ ok: true, protocol: "TLSv1.3", group: "X25519MLKEM768", pq: true, certTrusted: true });
    expect(r.certSignature).toBe("ecdsa-with-SHA256");
    expect(r.certKey).toBe("EC P-256");
  });

  it("detects classical X25519 on a server without PQ support", async () => {
    const r = await checkHost(`localhost:${classical.port}`, { ca: classical.cert });
    expect(r).toMatchObject({ ok: true, group: "X25519", pq: false });
  });

  it("a classical-only client is rejected by the hybrid-only server", async () => {
    const r = await checkHost(`localhost:${hybrid.port}`, { ca: hybrid.cert, groups: "X25519" });
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/handshake failure/i);
  });

  it("Node's default client settings already offer X25519MLKEM768", async () => {
    const res = await fetchJson(hybrid.port, hybrid.cert);
    expect(res).toMatchObject({ protocol: "TLSv1.3", acceptedGroups: "X25519MLKEM768" });
  });
});

function fetchJson(port: number, ca: Buffer) {
  return new Promise((resolve, reject) => {
    https.get({ host: "localhost", port, ca }, (res) => {
      let d = "";
      res.on("data", (c) => (d += c)).on("end", () => resolve(JSON.parse(d)));
    }).on("error", reject);
  });
}
