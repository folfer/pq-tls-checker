import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import type { TLSSocket } from "node:tls";

export type CertAlg = "ec" | "mldsa65";

/**
 * Self-signed localhost certificate, generated once with the `openssl` CLI.
 * "ec" = ECDSA P-256 (what browsers accept today); "mldsa65" = ML-DSA-65 (needs OpenSSL >= 3.5 CLI).
 */
export function selfSignedCert(alg: CertAlg = "ec", dir = ".certs"): { key: Buffer; cert: Buffer; certPath: string } {
  const keyPath = join(dir, `${alg}-key.pem`);
  const certPath = join(dir, `${alg}-cert.pem`);
  if (!existsSync(certPath)) {
    mkdirSync(dir, { recursive: true });
    const newKey = alg === "ec" ? ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"] : ["-newkey", "mldsa65"];
    // ponytail: 365-day cert, never renewed; delete .certs/ to regenerate.
    execFileSync("openssl", [
      "req", "-x509", ...newKey, "-nodes", "-days", "365",
      "-keyout", keyPath, "-out", certPath,
      "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ], { stdio: "ignore" });
  }
  return { key: readFileSync(keyPath), cert: readFileSync(certPath), certPath };
}

/** HTTPS server that accepts ONLY the given TLS 1.3 groups (default: X25519MLKEM768). */
export function startDemoServer(opts: { port?: number; groups?: string; certAlg?: CertAlg; certDir?: string } = {}) {
  const groups = opts.groups ?? "X25519MLKEM768";
  const { key, cert, certPath } = selfSignedCert(opts.certAlg, opts.certDir);
  const server = https.createServer({ key, cert, ecdhCurve: groups, minVersion: "TLSv1.3" }, (req, res) => {
    const socket = req.socket as TLSSocket;
    res.setHeader("content-type", "application/json");
    // getEphemeralKeyInfo() is client-only; the server knows the group because it accepts just one.
    res.end(JSON.stringify({ protocol: socket.getProtocol(), cipher: socket.getCipher().standardName, acceptedGroups: groups }));
  });
  return new Promise<{ server: https.Server; port: number; certPath: string; cert: Buffer }>((resolve) =>
    server.listen(opts.port ?? 0, "127.0.0.1", () =>
      resolve({ server, port: (server.address() as AddressInfo).port, certPath, cert })),
  );
}
