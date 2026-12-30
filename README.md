# `@syzygy-pqc/aegis-sigil`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Faegis-sigil?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/aegis-sigil)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=20](https://img.shields.io/badge/node-%3E%3D20-3b82f6.svg)](https://nodejs.org)
[![Runtime Deps: 1 (@noble/post-quantum)](https://img.shields.io/badge/deps-1%20%28%40noble%2Fpost--quantum%29-0ea5e9.svg)](./package.json)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=aegis-sigil&cliff=cnsa2-cra-nis2-jan1&sku=syz-aegis-sigil-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Zero-Password Post-Quantum Authentication SDK, Express Middleware, CLI & HTTP Auth Gateway** — Apache-2.0 Open-Core (`v1.2.0`).

Maintained by **Syzygy Holdings B.V.** (Standalone EU Entity · Netherlands) & **Syzygy Defense, Inc.** (Independent Standalone US Entity).

---

## Cryptographic Stack (Single Audited Dependency: `@noble/post-quantum ^0.8.0`)

| Layer | Primitive | Standard & Exact Sizes |
| :--- | :--- | :--- |
| Session Token Signing (`syz-pq1.*`) | **FIPS 204 `ML-DSA-87`** | `pk=2,592 B` · `sk=4,896 B` · `sig=4,627 B` · CNSA 2.0 Cat-5 |
| Sender-Constrained HTTP DPoP (`X-SYZYGY-DPoP`) | **Classical ECDSA P-256 (`ES256`)** proof binding `ML-DSA-87` bearer token (`SHA-512` default or RFC 9449 `SHA-256` `ath`) | RFC 9449 §4.3 (`typ`, `kty/crv`, no `jwk.d`, finite `iat`, bounded `jti` replay cache, full `origin+path`, `timingSafeEqual`) |
| Emergency Vault Recovery | **Constant-Time Shamir `GF(256)` (`2 <= t <= n <= 255`) + Share Integrity MAC** + **FIPS 205 `SLH-DSA-SHAKE-256s`** | `pk=64 B` · `sk=128 B` · `sig=29,792 B` · NIST FIPS 205 |
| Dual-Family Domain Digest | **`SHA-512 \|\| SHA3-512`** | NIST FIPS 180-4 + FIPS 202 |
| Compliance Exporters | **OASIS SARIF 2.1.0 & OWASP CycloneDX 1.6 CBOM** | Built-in CLI & ESM exports |

> **Honest Cryptographic Note:** Bearer tokens (`syz-pq1.*`) and emergency recovery signatures (`SLH-DSA-SHAKE-256s`) are pure NIST post-quantum signatures. The HTTP DPoP header proof (`ES256`) uses classical ECDSA P-256 for browser/WebCrypto interoperability while binding the post-quantum `ML-DSA-87` access token hash (`ath`), full request origin+path (`htu`), and a single-use `jti` replay cache.

---

## Quick Start (`yarn` Only)

```bash
# Install
yarn add @syzygy-pqc/aegis-sigil

# Run full offline cryptographic selftest (+ optional SARIF 2.1.0 & CycloneDX 1.6 CBOM)
yarn aegis-sigil selftest --sarif ./aegis-sigil.sarif --cbom ./aegis-sigil.cdx.json

# Generate a FIPS 204 ML-DSA-87 server signing identity
yarn aegis-sigil keygen

# Start HTTP Auth Gateway (/health, /.well-known/aegis-sigil-jwks.json, /auth/challenge, /auth/verify, /auth/introspect)
# Set AEGIS_SIGIL_SEED_HEX (64 hex chars) in production to persist server signing identity across restarts
docker build -t syzygy-aegis-sigil .
docker run -p 8787:8787 syzygy-aegis-sigil
```

## Express Middleware Integration

```js
import express from 'express';
import {
  generateMlDsa87Identity,
  issueSovereignPqToken,
  createAegisSigilMiddleware,
} from '@syzygy-pqc/aegis-sigil';

const serverId = generateMlDsa87Identity();
const app = express();

app.get('/api/protected', createAegisSigilMiddleware({
  serverPublicKey: serverId.publicKey,
  requireDpop: true,
  expectedOrigin: 'https://api.example.eu',
}), (req, res) => {
  res.json({ ok: true, user: req.sigilUser });
});
```

---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This SDK & CLI are **€0 Forever (Apache-2.0)**. Enterprise OIDC Federation, WebAuthn L3 PRF ceremonies, FIPS 140-3 KMS/HSM custody (AWS KMS / Thales Luna 8), and DORA/NIS2/CNSA 2.0 compliance packs are available commercially via **Syzygy Holdings B.V.** (100% EU ITAR-Free) & **Syzygy Defense, Inc.**

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, pre-bundled GitHub Action, SARIF 2.1.0 & CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/aegis-sigil` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €299/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=aegis-sigil&cliff=cnsa2-cra-nis2-jan1&sku=syz-aegis-sigil-starter-mo) |
| **Enterprise Suite (`AEGIS-SIGIL Enterprise`)** | Multi-cluster SLA, WebAuthn L3 PRF, HSM custody, DORA Art. 28 exit escrow | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=aegis-sigil&cliff=cnsa2-cra-nis2-jan1&sku=syz-aegis-sigil-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu`
