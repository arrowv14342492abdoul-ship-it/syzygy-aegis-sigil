# Security Policy — `@syzygy-pqc/aegis-sigil`

## Supported Versions

`@syzygy-pqc/aegis-sigil` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V. (Standalone EU Entity · Netherlands)** and **Syzygy Defense, Inc. (Independent Standalone US Entity)**.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.2.x` | Yes | Hardened release: FIPS 204 `ML-DSA-87` `syz-pq1.*` tokens, bounded DPoP replay cache & `timingSafeEqual`, constant-time Shamir `GF(256)` (`2 <= t <= n <= 255`) + share MAC, `/auth/challenge` & `/auth/verify` gateway, SARIF 2.1.0 & CycloneDX 1.6 CBOM |
| `< 1.2.0` | No | Upgrade to `1.2.0` or later (fixes DPoP `iat` `NaN`/replay, Shamir `shares >= 256` wrap, and token `exp` overwrite) |

## Cryptographic & Supply-Chain Transparency

1. **Single Audited PQC Dependency (`deps=1`)**: Depends strictly on `@noble/post-quantum` (`^0.8.0`) plus Node.js built-ins (`node:crypto`, `node:http`, `node:fs`, `node:path`) for portable NIST FIPS 204 (`ML-DSA-87`, `2,592 B` pk / `4,627 B` sig) and FIPS 205 (`SLH-DSA-SHAKE-256s`, `64 B` pk / `29,792 B` sig) across Node.js `>=20`.
2. **Sender-Constrained DPoP Scope**: `createDpopProof` / `verifyDpopProof` binds an `ML-DSA-87` bearer token to an HTTP request using a classical **ECDSA P-256 (`ES256`)** DPoP proof with RFC 9449 §4.3 validation (`typ`, `kty/crv`, private-key `d` rejection, finite `iat`, bounded `jti` replay cache, full `origin+path` binding, and `crypto.timingSafeEqual` on `ath` & `jkt`). Supports both `SHA-512` (SYZYGY default) and `SHA-256` (strict RFC 9449 §4.2 interop) `ath` hashes.
3. **Constant-Time Primitives**: `gfMul` uses branchless bitwise masks over `GF(256)` (`x^8 + x^4 + x^3 + x + 1`), and all digest/thumbprint comparisons use `crypto.timingSafeEqual`.
4. **Offline Operation**: Zero outbound telemetry or network calls during cryptographic verification.

## Reporting a Vulnerability

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syzygy-aegis-sigil/security/advisories/new`
   or email `security@syzygy-pqc.eu`.
3. Include affected `@syzygy-pqc/aegis-sigil` version, Node.js version, and a minimal sanitized reproduction (never include live signing keys or production tokens).
4. Target SLA: acknowledgment within **48 hours**; verified patch + regression tests within **7 days** for critical findings.
