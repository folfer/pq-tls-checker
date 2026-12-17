import { describe, expect, it } from "vitest";
import { describeKey, groupFrom } from "../src/check.ts";
import { parseTargets, summary, toMarkdown } from "../src/report.ts";

describe("groupFrom", () => {
  it("returns the IANA name for classical ECDH groups", () => {
    expect(groupFrom("TLSv1.3", { type: "ECDH", name: "X25519", size: 253 })).toBe("X25519");
    expect(groupFrom("TLSv1.3", { type: "ECDH", name: "prime256v1", size: 256 })).toBe("secp256r1");
  });
  it("infers X25519MLKEM768 when TLS 1.3 reports no (EC)DH key", () => {
    expect(groupFrom("TLSv1.3", {})).toBe("X25519MLKEM768");
  });
  it("does not infer a KEM on TLS 1.2", () => {
    expect(groupFrom("TLSv1.2", {})).toBe("RSA key transport");
    expect(groupFrom("TLSv1.2", { type: "DH", size: 2048 })).toBe("ffdhe2048");
  });
});

describe("describeKey", () => {
  it("formats EC and RSA keys", () => {
    expect(describeKey({ asymmetricKeyType: "ec", asymmetricKeyDetails: { namedCurve: "prime256v1" } })).toBe("EC P-256");
    expect(describeKey({ asymmetricKeyType: "rsa", asymmetricKeyDetails: { modulusLength: 2048 } })).toBe("RSA 2048");
    expect(describeKey({ asymmetricKeyType: "ml-dsa-65" })).toBe("ML-DSA-65");
  });
});

describe("report", () => {
  it("parses a domain list with comments and blank lines", () => {
    expect(parseTargets("# big tech\ngoogle.com\n\n  github.com  # code\r\nlocalhost:8443\n")).toEqual([
      "google.com", "github.com", "localhost:8443",
    ]);
  });

  const results = [
    { target: "a.com", ok: true, protocol: "TLSv1.3", group: "X25519MLKEM768", pq: true, cipher: "TLS_AES_128_GCM_SHA256", certSignature: "ecdsa-with-SHA256", certKey: "EC P-256" },
    { target: "b.com", ok: true, protocol: "TLSv1.3", group: "X25519", pq: false, cipher: "TLS_AES_256_GCM_SHA384", certSignature: "sha256WithRSAEncryption", certKey: "RSA 2048" },
    { target: "c.com", ok: false, error: "timeout after 8000 ms" },
  ];

  it("renders an aligned markdown table", () => {
    const lines = toMarkdown(results).split("\n");
    expect(lines).toHaveLength(5);
    expect(new Set(lines.map((l) => l.length)).size).toBe(1);
    expect(lines[2]).toMatch(/^\| a\.com +\| 1\.3 \| X25519MLKEM768 \| yes /);
    expect(lines[4]).toContain("| error |");
  });

  it("summarises PQ adoption among reachable hosts", () => {
    expect(summary(results)).toBe("1/2 reachable hosts negotiated a post-quantum hybrid key exchange (1 failed)");
  });
});
