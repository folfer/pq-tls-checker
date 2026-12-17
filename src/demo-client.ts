import https from "node:https";
import { checkHost } from "./check.ts";
import { selfSignedCert, type CertAlg } from "./demo.ts";

const port = Number(process.env.PORT ?? 8443);
const { cert } = selfSignedCert((process.env.CERT_ALG ?? "ec") as CertAlg);

// 1. A plain Node HTTPS request with default TLS settings: Node 24's OpenSSL 3.5 offers X25519MLKEM768 by default.
const body = await new Promise<string>((resolve, reject) => {
  https.get({ host: "localhost", port, ca: cert }, (res) => {
    let data = "";
    res.on("data", (c) => (data += c)).on("end", () => resolve(data));
  }).on("error", reject);
});
console.log("default Node client  ->", body);

// 2. The checker's view of the same server (hybrid + classical groups offered).
console.log("checker              ->", JSON.stringify(await checkHost(`localhost:${port}`, { ca: cert })));

// 3. A classical-only client (X25519) is refused by the hybrid-only server.
console.log("classical-only client ->", JSON.stringify(await checkHost(`localhost:${port}`, { ca: cert, groups: "X25519" })));
