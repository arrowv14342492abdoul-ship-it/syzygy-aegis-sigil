# `@syzygy-pqc/aegis-sigil`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Faegis-sigil?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/aegis-sigil)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=aegis-sigil&cliff=cnsa2-cra-nis2-jan1&sku=syz-aegis-sigil-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Zero-Password Mutual Post-Quantum Authentication SDK, Express Middleware, CLI & Docker Auth Gateway** — Apache-2.0 Open-Core.

Built by **Syzygy Holdings B.V.** (Standalone EU Entity · Netherlands) & **Syzygy Defense, Inc.** (Standalone US Entity).

> **Verified Timeline Advantage:** As of December 2026, legacy enterprise IAM vendors (Okta / Auth0) publicly project **Q4 2027** for post-quantum token signing (`ML-DSA`). `@syzygy-pqc/aegis-sigil` ships production **FIPS 204 `ML-DSA-87`** stateless session tokens (`syz-pq1.*`), **`PQ-DPoP`** sender-constrained request proofs, and **Shamir `2-of-3` FIPS 205 `SLH-DSA-SHAKE-256s`** emergency recovery **today — 12 months ahead of legacy IAM roadmaps**.

---

## Cryptographic Stack

| Layer | Primitive | Standard |
|---|---|---|
| Session Token Signing (`syz-pq1.*`) | **FIPS 204 `ML-DSA-87`** (4,627 B sig) | NIST FIPS 204 · CNSA 2.0 Cat-5 |
| Sender-Constrained HTTP Binding | **`PQ-DPoP` (`X-SYZYGY-DPoP`)** + `SHA-512` `ath` | RFC 9449 + FIPS 180-4 |
| Emergency Vault Recovery | **Shamir GF(256) `2-of-3`** + **FIPS 205 `SLH-DSA-SHAKE-256s`** | NIST FIPS 205 |
| Dual-Family Domain Digest | **`SHA-512 \|\| SHA3-512`** | NIST FIPS 180-4 + FIPS 202 |

---

## Quick Start

```bash
# Install
npm install @syzygy-pqc/aegis-sigil

# Run full offline cryptographic selftest
yarn aegis-sigil selftest

# Generate a FIPS 204 ML-DSA-87 server signing identity
yarn aegis-sigil keygen

# Start standalone Docker Auth Gateway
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
}), (req, res) => {
  res.json({ ok: true, user: req.sigilUser });
});
```

---

## Commercial Enterprise Edition

Enterprise OIDC Federation, HSM/KMS Backing (AWS KMS / Thales Luna 8 / Utimaco), Multi-Tenant RBAC, and EU DORA / NIS2 / CNSA 2.0 Compliance Packs are available commercially via **Syzygy Holdings B.V.** (100% EU ITAR-Free) & **Syzygy Defense, Inc.**

## License

Apache License 2.0

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/aegis-sigil` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €299/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=aegis-sigil&cliff=cnsa2-cra-nis2-jan1&sku=syz-aegis-sigil-starter-mo) |
| **Enterprise Suite (`AEGIS-SIGIL Enterprise`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=aegis-sigil&cliff=cnsa2-cra-nis2-jan1&sku=syz-aegis-sigil-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
