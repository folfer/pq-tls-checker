import { startDemoServer, type CertAlg } from "./demo.ts";

const certAlg = (process.env.CERT_ALG ?? "ec") as CertAlg;
const { port, certPath } = await startDemoServer({ port: Number(process.env.PORT ?? 8443), certAlg });

console.log(`https://localhost:${port}  (TLS 1.3, key exchange: X25519MLKEM768 only, certificate: ${certAlg}, ${certPath})`);
console.log(`try:  pnpm demo:client   or   openssl s_client -connect localhost:${port} -groups X25519MLKEM768 -brief`);
