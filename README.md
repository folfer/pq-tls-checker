# pq-tls-checker
> Which sites already protect your traffic against "harvest now, decrypt later"? A zero-dependency Node 24 CLI that detects the hybrid post-quantum TLS group **X25519MLKEM768**, plus a local demo server that only accepts it.

[![CI](https://github.com/folfer/pq-tls-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/folfer/pq-tls-checker/actions/workflows/ci.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-blue) ![TypeScript](https://img.shields.io/badge/TypeScript-Node%2024-3178c6)

## What this demonstrates

- **Post-quantum TLS in practice**: how the hybrid key exchange X25519MLKEM768 (codepoint `0x11EC`, [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/)) shows up in a real TLS 1.3 handshake, and how to detect it from Node.
- **Working around a runtime gap**: `tlsSocket.getEphemeralKeyInfo()` returns `{}` for KEM groups, so detection works by elimination over a known list of offered groups. All 23 results were cross-checked against `openssl s_client`.
- **A key exchange that is PQ while certificates stay classical**: the report puts the key exchange next to the certificate algorithms, and the README explains why they move at different speeds.
- **A fully post-quantum handshake on localhost**: Node 24.13 serves an **ML-DSA-65 certificate** over an **X25519MLKEM768** key exchange.
- Offline tests that run real TLS handshakes against local servers, with no network or mocks.

## Architecture

```mermaid
flowchart LR
  L[domains.txt] --> CLI[cli.ts]
  CLI -->|"tls.connect(ecdhCurve =<br/>X25519MLKEM768:X25519:P-256:P-384:P-521)"| S[(HTTPS server :443)]
  S -->|ServerHello: chosen group| C[check.ts]
  C -->|"getEphemeralKeyInfo()<br/>{} on TLS 1.3 ⇒ X25519MLKEM768<br/>{name} ⇒ classical group"| R[report.ts]
  R --> T[Markdown table]
  R --> J[JSON]

  subgraph Local demo
    DS[demo-server.ts<br/>ecdhCurve = X25519MLKEM768 only<br/>cert: ECDSA P-256 or ML-DSA-65] <--> DC[demo-client.ts]
  end
```

## Quick start

```bash
pnpm install
pnpm check google.com github.com           # one-off check
pnpm check -f domains.txt                   # the list used in Results
pnpm check -f domains.txt --json > out.json

# Local demo: an HTTPS server that ONLY accepts X25519MLKEM768
pnpm demo:server                            # terminal 1 (generates a self-signed cert with the openssl CLI)
pnpm demo:client                            # terminal 2

# Fully post-quantum handshake: ML-KEM key exchange + ML-DSA-65 certificate (needs an OpenSSL >= 3.5 CLI)
CERT_ALG=mldsa65 pnpm demo:server
CERT_ALG=mldsa65 pnpm demo:client

pnpm test && pnpm typecheck
```

Requires Node >= 24 (it bundles OpenSSL 3.5, the first OpenSSL release with ML-KEM). The demo needs the `openssl` CLI to create the certificate.

## Configuration

| Variable / flag | Default | Description |
| --- | --- | --- |
| `--file`, `-f` | – | File with one `host[:port]` per line; `#` starts a comment |
| `--json` | `false` | Print JSON (with `checkedAt`, Node and OpenSSL versions) instead of a table |
| `--timeout` | `8000` | Per-host timeout in ms |
| `PORT` | `8443` | Demo server/client port |
| `CERT_ALG` | `ec` | Demo certificate: `ec` (ECDSA P-256) or `mldsa65` (ML-DSA-65) |

## How it works

- **`src/check.ts`** opens a TLS connection offering `X25519MLKEM768:X25519:P-256:P-384:P-521`. Servers without PQ support still answer with a classical group. Of those five groups, only X25519MLKEM768 is a KEM. Node's `getEphemeralKeyInfo()` wraps OpenSSL's `SSL_get_peer_tmp_key`, which only describes (EC)DH keys and returns `{}` for a KEM group. So an empty result on TLS 1.3 can only mean X25519MLKEM768. To check this, we re-ran the same 23 domains with `openssl s_client -groups …` (OpenSSL 4.1.0, which prints `Negotiated TLS1.3 group`), and the two methods agreed on every host. The file also reads the leaf certificate's signature algorithm and key through `getPeerX509Certificate()`.
- **`src/report.ts`** parses the domain list and renders a padded Markdown table, which reads fine in a terminal and pastes straight into a README.
- **`src/demo.ts`** creates a self-signed localhost certificate (ECDSA P-256 or ML-DSA-65) with the `openssl` CLI and starts an `https` server with `ecdhCurve: "X25519MLKEM768"` and `minVersion: "TLSv1.3"`. A client that offers no PQ group gets `handshake_failure` (alert 40).
- **`src/demo-client.ts`** makes three requests to the demo server. The first is a plain `https.get` with **default** settings, and it succeeds, which shows that Node 24's client offers X25519MLKEM768 out of the box. The second is the checker. The third is a classical-only client, which the server rejects.

### Why the key exchange is already PQ but the certificates are not

A TLS handshake does two separate jobs, and quantum computers threaten them in different ways:

| | Key exchange (confidentiality) | Certificate (authentication) |
| --- | --- | --- |
| Algorithms today | X25519MLKEM768 (hybrid) | RSA / ECDSA |
| Quantum threat | **Retroactive.** An attacker records the ciphertext today and decrypts it once a cryptographically relevant quantum computer (CRQC) exists. This is *harvest now, decrypt later*. | **Only live.** Forging a signature later does not let anyone impersonate a server in a handshake that already happened. |
| Cost of switching | About +1.2 KB in ClientHello (ML-KEM-768 encapsulation key 1184 B + X25519 32 B) and +1.1 KB in ServerHello. Only client and server need to agree. | ML-DSA-65 has a 1952 B public key and a 3309 B signature, compared with 65 B and ~72 B for ECDSA P-256. A real chain carries several signatures (leaf, intermediate, SCTs). CAs, root programs, HSMs and browsers all have to support it. |

So the industry moved the key exchange first. Anything sent today over a hybrid connection stays confidential even if X25519 falls later, because the session key also depends on ML-KEM-768. Authentication can migrate later, and work on making PQ certificates smaller (for example Merkle Tree Certificates) is still in progress. The local demo shows the size gap: our self-signed ECDSA P-256 certificate is **380 bytes** DER and the ML-DSA-65 one is **5505 bytes**, before any chain.

Why hybrid instead of pure ML-KEM: the shared secret combines X25519 and ML-KEM-768, so the connection stays secure as long as *either* algorithm holds. That hedges against an undiscovered flaw in a young lattice scheme or in its implementations.

## Results

Run on **2026-12-17** from a single client (macOS, Apple M3 Pro, Node v24.13.0 with bundled OpenSSL 3.5.4). Raw output is in [`results/2026-12-17.json`](results/2026-12-17.json).

| Domain               | TLS | Key exchange   | PQ  | Cipher                                | Cert signature          | Cert key |
| -------------------- | --- | -------------- | --- | ------------------------------------- | ----------------------- | -------- |
| google.com           | 1.3 | X25519MLKEM768 | yes | TLS_AES_256_GCM_SHA384                | sha256WithRSAEncryption | EC P-256 |
| youtube.com          | 1.3 | X25519MLKEM768 | yes | TLS_AES_256_GCM_SHA384                | sha256WithRSAEncryption | EC P-256 |
| cloudflare.com       | 1.3 | X25519MLKEM768 | yes | TLS_AES_256_GCM_SHA384                | ecdsa-with-SHA256       | EC P-256 |
| github.com           | 1.3 | X25519         | no  | TLS_AES_128_GCM_SHA256                | ecdsa-with-SHA256       | EC P-256 |
| microsoft.com        | 1.3 | X25519MLKEM768 | yes | TLS_AES_256_GCM_SHA384                | sha384WithRSAEncryption | RSA 2048 |
| apple.com            | 1.3 | X25519MLKEM768 | yes | TLS_AES_256_GCM_SHA384                | ecdsa-with-SHA256       | EC P-256 |
| amazon.com           | 1.3 | X25519         | no  | TLS_AES_256_GCM_SHA384                | sha256WithRSAEncryption | RSA 2048 |
| facebook.com         | 1.3 | X25519MLKEM768 | yes | TLS_CHACHA20_POLY1305_SHA256          | sha256WithRSAEncryption | EC P-256 |
| wikipedia.org        | 1.3 | X25519MLKEM768 | yes | TLS_AES_128_GCM_SHA256                | ecdsa-with-SHA384       | EC P-256 |
| openai.com           | 1.3 | X25519MLKEM768 | yes | TLS_AES_256_GCM_SHA384                | ecdsa-with-SHA256       | EC P-256 |
| netflix.com          | 1.3 | X25519         | no  | TLS_AES_256_GCM_SHA384                | ecdsa-with-SHA384       | EC P-256 |
| gov.br               | 1.3 | secp256r1      | no  | TLS_CHACHA20_POLY1305_SHA256          | sha256WithRSAEncryption | RSA 2048 |
| bcb.gov.br           | 1.3 | X25519MLKEM768 | yes | TLS_AES_256_GCM_SHA384                | sha256WithRSAEncryption | RSA 2048 |
| caixa.gov.br         | 1.3 | secp256r1      | no  | TLS_AES_256_GCM_SHA384                | sha256WithRSAEncryption | RSA 2048 |
| bb.com.br            | 1.3 | X25519MLKEM768 | yes | TLS_AES_256_GCM_SHA384                | sha256WithRSAEncryption | RSA 2048 |
| itau.com.br          | 1.3 | X25519MLKEM768 | yes | TLS_AES_256_GCM_SHA384                | ecdsa-with-SHA384       | EC P-256 |
| bradesco.com.br      | 1.3 | X25519MLKEM768 | yes | TLS_AES_256_GCM_SHA384                | sha256WithRSAEncryption | RSA 2048 |
| nubank.com.br        | 1.3 | X25519MLKEM768 | yes | TLS_AES_128_GCM_SHA256                | sha256WithRSAEncryption | RSA 2048 |
| mercadolivre.com.br  | 1.3 | X25519MLKEM768 | yes | TLS_AES_128_GCM_SHA256                | sha256WithRSAEncryption | RSA 2048 |
| magazineluiza.com.br | 1.3 | X25519MLKEM768 | yes | TLS_AES_128_GCM_SHA256                | sha256WithRSAEncryption | RSA 2048 |
| ifood.com.br         | 1.3 | X25519MLKEM768 | yes | TLS_AES_128_GCM_SHA256                | sha256WithRSAEncryption | RSA 2048 |
| globo.com            | 1.3 | X25519         | no  | TLS_AES_256_GCM_SHA384                | sha256WithRSAEncryption | RSA 2048 |
| uol.com.br           | 1.2 | secp256r1      | no  | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 | sha256WithRSAEncryption | RSA 2048 |

**16/23 hosts negotiated X25519MLKEM768.** A second run the same day gave the same 16/23. The `openssl s_client` cross-check (OpenSSL 4.1.0, same group list) agreed on all 23 hosts.

How to read it:
- **Cert signature** is the algorithm the *issuing CA* used to sign the leaf certificate. **Cert key** is the leaf's own key, which signs the handshake. google.com, for example, has an EC P-256 key signed by an RSA intermediate.
- Every certificate in the table is RSA or ECDSA. None of these sites has started the authentication migration, which matches the reasoning above.
- Most of the large Brazilian banks and retailers in the list already negotiate the PQ group. Several of them are probably inheriting it from their CDN or edge provider rather than from their own configuration; we did not verify which provider each one uses. `gov.br` and `caixa.gov.br` still use classical P-256, and `uol.com.br` still negotiates TLS 1.2.

## Where this breaks

- **One vantage point, one moment.** CDNs answer from different edges with different configurations, and results can change from one day or region to the next. Treat the table as a snapshot.
- **Inference by elimination.** If we ever offer a second KEM group (for example `SecP256r1MLKEM768`), `getEphemeralKeyInfo()` can no longer tell them apart. We would then need `openssl s_client` or a future Node API that exposes OpenSSL's `SSL_get_negotiated_group`.
- **We only check the apex host on port 443.** `www.`, API subdomains and mobile back ends can have entirely different TLS stacks.
- **We report what the server picks given our offer.** A browser with a different group list may see a different result.
- **The CLI connects to every host in parallel, with no retries or concurrency limit.** That is fine for a few dozen domains, not for thousands.
- **The demo certificates are self-signed and live in `.certs/`.** ML-DSA certificates are not accepted by browsers today, so the `mldsa65` mode only works with Node and OpenSSL clients.

## Project structure

```
src/
  check.ts         TLS probe + group detection
  report.ts        domain list parser, Markdown table, summary
  cli.ts           CLI entry point
  demo.ts          self-signed cert + hybrid-only HTTPS server
  demo-server.ts   runs the demo server
  demo-client.ts   default / checker / classical-only clients
test/
  report.test.ts   parsing, classification and formatting
  demo.test.ts     real local handshakes (hybrid-only, classical-only, rejection)
results/           raw JSON from the README run
domains.txt        list used in Results
```

## 🇧🇷 Resumo em português

**O que é:** uma CLI em TypeScript (Node 24, sem dependências de runtime) que verifica se um site já negocia a troca de chaves híbrida pós-quântica **X25519MLKEM768** no TLS 1.3. Para cada domínio ela mostra a versão do TLS, a cipher, o grupo negociado e o algoritmo do certificado. O projeto também traz um servidor HTTPS de demonstração que só aceita X25519MLKEM768 e pode usar um certificado **ML-DSA-65**, o que dá um handshake 100% pós-quântico em localhost.

**Como rodar:** `pnpm install && pnpm check -f domains.txt`. Para a demo, rode `pnpm demo:server` num terminal e `pnpm demo:client` em outro. Em 17/12/2026, **16 de 23** domínios testados negociaram X25519MLKEM768, incluindo bb.com.br, itau.com.br, bradesco.com.br, nubank.com.br e bcb.gov.br. gov.br e caixa.gov.br ainda usam P-256 clássico, e uol.com.br ainda usa TLS 1.2.

**O que demonstra:** como o ataque *harvest now, decrypt later* (gravar o tráfego hoje e decifrar quando existir um computador quântico relevante) obriga a migrar a **troca de chaves** primeiro, e por que os **certificados** continuam RSA/ECDSA: autenticação só precisa resistir no momento do handshake, e as assinaturas pós-quânticas são bem maiores. Mostra também como contornar uma limitação do Node (`getEphemeralKeyInfo()` devolve `{}` para grupos KEM), validando o resultado com `openssl s_client`.

## License

[MIT](LICENSE) © 2026 Victor Calazans
