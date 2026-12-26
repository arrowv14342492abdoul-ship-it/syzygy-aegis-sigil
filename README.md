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

## Standalone Auth Gateway (login + token checks)

`aegis-sigil serve` (or the Docker image) is a complete zero-password auth server. Each user/device holds an **ML-DSA-87 key pair**; the gateway stores only the public key. Login is a single-use challenge signed by the device, exchanged for a `syz-pq1.*` token.

```bash
# 1. Start the gateway (server key + users persist in the /data volume)
docker build -t syzygy-aegis-sigil .
docker run -d -p 8787:8787 -v sigil-data:/data \
  -e AEGIS_SIGIL_ENROLL_TOKEN="$(openssl rand -hex 32)" syzygy-aegis-sigil

# 2. On your device: create a key and enroll it (key file is written with mode 0600)
yarn aegis-sigil client-keygen --out founder.key.json
yarn aegis-sigil register --url https://auth.example.com --sub founder --role OWNER \
  --key-file founder.key.json --enroll-token "$AEGIS_SIGIL_ENROLL_TOKEN"
#    (or, on the gateway host without enrollment enabled:
#     aegis-sigil user add --sub founder --role OWNER --public-key <publicKeyB64Url>)

# 3. Log in and use the token
TOKEN=$(yarn -s aegis-sigil login --url https://auth.example.com --sub founder --key-file founder.key.json --token-only)
curl https://auth.example.com/auth/me -H "Authorization: Bearer $TOKEN"
```

| Endpoint | Purpose |
|---|---|
| `POST /auth/register` | Enroll `{sub, publicKey, signature, role?}`; needs `Authorization: Bearer $AEGIS_SIGIL_ENROLL_TOKEN` + proof-of-possession signature. Disabled (404) when no enroll token is set. Never overwrites an existing subject. |
| `POST /auth/challenge` | `{sub}` → single-use `{challengeId, nonce}` (120 s). Issued for unknown subjects too (no user enumeration). |
| `POST /auth/verify` | `{challengeId, sub, signature, dpopJkt?}` → `{access_token, token_type, expires_in}`. Passing `dpopJkt` binds the token to a P-256 key (`cnf.jkt`). |
| `GET /auth/me` | Check the caller's token (+ `X-SYZYGY-DPoP` if bound). |
| `GET /auth/check` | Forward-auth for nginx `auth_request` / Traefik `ForwardAuth` / Caddy `forward_auth`. Returns 200 + `X-Sigil-Sub`/`X-Sigil-Role`, else 401. DPoP binds to `X-Forwarded-Method` / `X-Forwarded-Uri`. |
| `POST /auth/introspect` | `{token, dpop?, method?, path?}` → `{active, ...claims}` for upstream services (protect with `AEGIS_SIGIL_INTROSPECT_KEY`). |
| `POST /auth/logout` | Revoke the caller's token (persisted JTI denylist). |
| `GET /.well-known/aegis-sigil.json` | Server ML-DSA-87 public key, so services can verify tokens offline with `createAegisSigilMiddleware`. |

Login transcript signed by the device (see `signLoginChallenge` / `verifyLoginSignature`):

```
AEGIS-SIGIL-LOGIN-V1\n<challengeId>\n<nonce>\n<sub>\n<dpopJkt or ->
```

Configuration: `PORT`, `AEGIS_SIGIL_DATA_DIR`, `AEGIS_SIGIL_SERVER_SEED`, `AEGIS_SIGIL_TOKEN_TTL`, `AEGIS_SIGIL_ENROLL_TOKEN`, `AEGIS_SIGIL_INTROSPECT_KEY`, `AEGIS_SIGIL_CORS_ORIGINS`, `AEGIS_SIGIL_TRUST_PROXY`, `AEGIS_SIGIL_RATE_LIMIT` — run `aegis-sigil --help` for details. Embed it in your own Node server with `import { createAegisSigilGateway } from '@syzygy-pqc/aegis-sigil/gateway'`.

> **Note:** Always run the gateway behind TLS. The user store is a single JSON file, intended for a single gateway instance; it is not shared across replicas.

---

## Commercial Enterprise Edition

Enterprise OIDC Federation, HSM/KMS Backing (AWS KMS / Thales Luna 8 / Utimaco), Multi-Tenant RBAC, and EU DORA / NIS2 / CNSA 2.0 Compliance Packs are available commercially via **Syzygy Holdings B.V.** (100% EU ITAR-Free) & **Syzygy Defense, Inc.**

## License

Apache License 2.0
