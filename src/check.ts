import { isIP } from "node:net";
import tls from "node:tls";

/**
 * Groups we offer, in preference order. Exactly ONE of them is a KEM (X25519MLKEM768);
 * the rest are classical (EC)DH groups, so servers without PQ support still answer.
 */
export const OFFERED_GROUPS = "X25519MLKEM768:X25519:P-256:P-384:P-521";

export type CheckResult = {
  target: string;
  ok: boolean;
  error?: string;
  protocol?: string;
  cipher?: string;
  /** IANA name of the negotiated key-exchange group, e.g. X25519MLKEM768 or X25519. */
  group?: string;
  /** true when the key exchange is post-quantum hybrid. */
  pq?: boolean;
  /** Signature algorithm of the leaf certificate, e.g. ecdsa-with-SHA256. */
  certSignature?: string;
  /** Leaf certificate public key, e.g. "EC P-256" or "RSA 2048". */
  certKey?: string;
  certTrusted?: boolean;
};

const IANA_NAMES: Record<string, string> = { prime256v1: "secp256r1" };

/**
 * Node's getEphemeralKeyInfo() (OpenSSL SSL_get_peer_tmp_key) only describes (EC)DH keys:
 * for a KEM group it returns {}. Because we offer a single KEM group, an empty result on
 * TLS 1.3 can only mean X25519MLKEM768.
 * ponytail: inference by elimination; offer a second KEM group (e.g. SecP256r1MLKEM768)
 * and this needs a real group API (or `openssl s_client`) to tell them apart.
 */
export function groupFrom(protocol: string | null, info: Partial<tls.EphemeralKeyInfo>): string {
  if (info.name) return IANA_NAMES[info.name] ?? info.name;
  if (info.type === "DH") return `ffdhe${info.size}`;
  return protocol === "TLSv1.3" ? "X25519MLKEM768" : "RSA key transport";
}

export function describeKey(key: { asymmetricKeyType?: string; asymmetricKeyDetails?: { namedCurve?: string; modulusLength?: number } }): string {
  const t = key.asymmetricKeyType ?? "unknown";
  const d = key.asymmetricKeyDetails ?? {};
  if (t === "ec") return `EC ${d.namedCurve === "prime256v1" ? "P-256" : d.namedCurve === "secp384r1" ? "P-384" : d.namedCurve}`;
  if (t === "rsa") return `RSA ${d.modulusLength}`;
  return t.toUpperCase();
}

export function checkHost(
  target: string,
  opts: { groups?: string; timeoutMs?: number; ca?: string | Buffer } = {},
): Promise<CheckResult> {
  const [host, port = "443"] = target.split(":");
  const timeoutMs = opts.timeoutMs ?? 8000;
  return new Promise((resolve) => {
    const socket = tls.connect({
      host,
      port: Number(port),
      servername: isIP(host) ? undefined : host,
      ecdhCurve: opts.groups ?? OFFERED_GROUPS,
      ca: opts.ca,
      // We want to report on the key exchange even if the certificate chain is broken.
      rejectUnauthorized: false,
    });
    socket.setTimeout(timeoutMs, () => socket.destroy(new Error(`timeout after ${timeoutMs} ms`)));
    socket.once("error", (err: Error & { reason?: string; code?: string }) =>
      // AggregateError (e.g. ECONNREFUSED on IPv4 and IPv6) has an empty message.
      resolve({ target, ok: false, error: err.reason ?? (err.message || err.code) }),
    );
    socket.once("secureConnect", () => {
      const protocol = socket.getProtocol();
      const group = groupFrom(protocol, socket.getEphemeralKeyInfo() ?? {});
      const cert = socket.getPeerX509Certificate();
      resolve({
        target,
        ok: true,
        protocol: protocol ?? undefined,
        cipher: socket.getCipher().standardName,
        group,
        pq: group.includes("MLKEM"),
        certSignature: cert?.signatureAlgorithm,
        certKey: cert ? describeKey(cert.publicKey) : undefined,
        certTrusted: socket.authorized,
      });
      socket.end();
    });
  });
}
