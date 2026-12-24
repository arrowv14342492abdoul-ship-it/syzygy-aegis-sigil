# Security Policy

## Supported Versions

`@syzygy-pqc/case-verify` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V. (Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.0.x` | Yes | Current production release (36 statutory courtroom verification rules `CV-001`..`CV-036`, Dual-PQC digest & Merkle proof verification, OASIS SARIF 2.1.0) |
| `< 1.0` | No | Upgrade to `1.0.0` or later |

## Supply-Chain, Cleanroom & Lawful Verification Guarantees

1. **Zero Runtime Dependencies (`"dependencies": {}`)**: Uses strictly Node.js (>= 18) standard library built-ins (`node:crypto`, `node:fs`, `node:path`). There is zero third-party npm transitive dependency attack surface.
2. **100% Offline & Zero Telemetry**: All cryptographic digest recomputation (`SHA-512`, `SHA3-512`, dual-hash combiner, `SHA3-512` Merkle root) and statutory checks run locally and offline with zero outbound network calls, zero telemetry, and zero evidence exfiltration.
3. **Strict Lawful, Zero-Exploit Boundary**: `@syzygy-pqc/case-verify` performs **read-only, court-admissible verification** of warrant-authorized or consent-authorized UCO/CASE 1.3+ forensic evidence bundles. It contains zero device-access exploits, zero unauthorized access capabilities, and zero covert surveillance logic.
4. **Timing-Safe Cryptographic Comparisons**: All 512-bit digest comparisons (`SHA-512`, `SHA3-512`, dual-combiner, public-key/signature fingerprints, Merkle roots) use `crypto.timingSafeEqual`.
5. **Independent Defense & Judicial Auditability**: Because the verifier is free, open-core Apache-2.0 with zero dependencies, prosecutors, defense counsel, magistrates, and appellate courts can independently inspect and execute identical verification logic on air-gapped workstations.

## Reporting a Vulnerability

If you discover a security vulnerability, cryptographic verification bypass, false positive/false negative on any of the 36 statutory rules (`CV-001`..`CV-036`), or canonicalization bug:

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syzygy-case-verify/security/advisories/new`
3. Include:
   - Affected `@syzygy-pqc/case-verify` version and Node.js version
   - Affected rule ID(s) (`CV-001`..`CV-036`)
   - Minimal sanitized JSON reproduction bundle (never include real case evidence, PII, or privileged communications)
4. We aim to acknowledge reports within **48 hours** and release a verified patch with regression tests within **7 days** for critical findings.
