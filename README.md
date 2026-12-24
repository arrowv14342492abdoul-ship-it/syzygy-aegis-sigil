# `@syzygy-pqc/aegis-sigil`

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
npx @syzygy-pqc/aegis-sigil selftest

# Generate a FIPS 204 ML-DSA-87 server signing identity
npx @syzygy-pqc/aegis-sigil keygen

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
