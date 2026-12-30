/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/aegis-sigil v1.2.0 — Zero-Password Post-Quantum Authentication SDK
 *
 * Implements (single audited PQC dependency: @noble/post-quantum ^0.8.0):
 *  - FIPS 204 `ML-DSA-87` Identity & Stateless `syz-pq1.<header>.<payload>.<sig>` Session Tokens
 *  - Sender-Constrained DPoP (`X-SYZYGY-DPoP`): classical ECDSA P-256 (`ES256`) HTTP proof binding
 *    the post-quantum `ML-DSA-87` access token hash (`ath`), full `origin+path` (`htu`), finite `iat`,
 *    RFC 9449 §4.3 JWK/private-key checks, bounded `jti` replay cache & `crypto.timingSafeEqual`
 *  - Constant-time Shamir `GF(256)` (`2 <= t <= n <= 255`) + share MAC + FIPS 205 `SLH-DSA-SHAKE-256s` recovery
 *  - Drop-in Express `createAegisSigilMiddleware()`, HTTP Auth Gateway handler (`/auth/challenge`,
 *    `/auth/verify`, `/auth/introspect`, `/.well-known/aegis-sigil-jwks.json`), SARIF 2.1.0 & CycloneDX 1.6 CBOM
 */

import crypto from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';

export const PACKAGE_VERSION = '1.2.0';
export const TOKEN_PREFIX = 'syz-pq1';
export const ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
export const ML_DSA_87_SECRET_KEY_BYTES = 4896;
export const ML_DSA_87_SIGNATURE_BYTES = 4627;
export const SLH_DSA_256S_PUBLIC_KEY_BYTES = 64;
export const SLH_DSA_256S_SECRET_KEY_BYTES = 128;
export const SLH_DSA_256S_SIGNATURE_BYTES = 29792;

function toB64Url(buf) {
  return Buffer.from(buf).toString('base64url');
}

function fromB64Url(str) {
  return Buffer.from(String(str), 'base64url');
}

/** Constant-time UTF-8 string equality check using `crypto.timingSafeEqual`. */
export function timingSafeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    // Compare dummy equal-length slice so timing does not short-circuit on mismatch
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export function dualHashV2(input, domain = 'AEGIS-SIGIL-V1') {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  const sha512Hex = crypto
    .createHash('sha512')
    .update(Buffer.from(`SYZYGY-V2-SHA2:${domain}:`, 'utf8'))
    .update(buf)
    .digest('hex');
  const sha3_512Hex = crypto
    .createHash('sha3-512')
    .update(Buffer.from(`SYZYGY-V2-SHA3:${domain}:`, 'utf8'))
    .update(buf)
    .digest('hex');
  return { algorithm: 'SHA-512||SHA3-512', domain, sha512Hex, sha3_512Hex, combinedHex: `${sha512Hex}${sha3_512Hex}` };
}

/** Compute RFC 7638 canonical SHA-256 JWK thumbprint for EC P-256 public keys. */
export function computeJwkThumbprint(jwk) {
  if (!jwk || typeof jwk !== 'object' || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new Error('INVALID_EC_P256_PUBLIC_JWK');
  }
  const canonicalJwk = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return crypto.createHash('sha256').update(canonicalJwk, 'utf8').digest('base64url');
}

/** Normalize DPoP HTTP target URI (`htu`) stripping query and fragment per RFC 9449 §4.2. */
export function normalizeDpopHtu(rawUrlOrPath) {
  const s = String(rawUrlOrPath || '/').trim();
  if (/^https?:\/\//i.test(s)) {
    const parsed = new URL(s);
    return `${parsed.protocol.toLowerCase()}//${parsed.host.toLowerCase()}${parsed.pathname || '/'}`;
  }
  return s.split('#')[0].split('?')[0] || '/';
}

/** Bounded LRU + TTL replay cache for DPoP `jti` values (RFC 9449 §4.3 step 11). */
export class DpopReplayCache {
  constructor({ maxEntries = 10_000, defaultTtlSec = 180 } = {}) {
    this.maxEntries = Math.max(64, Math.floor(maxEntries));
    this.defaultTtlSec = Math.max(10, Math.floor(defaultTtlSec));
    this._seen = new Map();
  }

  /** Returns `true` if `jti` is fresh and recorded; returns `false` if replayed. */
  consume(jti, ttlSec = this.defaultTtlSec, nowMs = Date.now()) {
    if (typeof jti !== 'string' || jti.length < 4 || jti.length > 256) return false;
    const existingExp = this._seen.get(jti);
    if (existingExp !== undefined && existingExp > nowMs) {
      return false;
    }
    if (existingExp !== undefined) {
      this._seen.delete(jti);
    }
    // Evict expired or oldest entries when at capacity
    if (this._seen.size >= this.maxEntries) {
      for (const [k, exp] of this._seen.entries()) {
        if (exp <= nowMs || this._seen.size >= this.maxEntries) {
          this._seen.delete(k);
        }
        if (this._seen.size < this.maxEntries) break;
      }
    }
    this._seen.set(jti, nowMs + Math.max(1, ttlSec) * 1000);
    return true;
  }

  size() {
    return this._seen.size;
  }
}

/** Generate a FIPS 204 ML-DSA-87 keypair (raw bytes + base64url). */
export function generateMlDsa87Identity(seed32) {
  let seed;
  if (seed32 !== undefined) {
    seed = new Uint8Array(seed32);
    if (seed.length !== 32) {
      throw new Error('ML-DSA-87 deterministic keygen requires exactly a 32-byte seed');
    }
  } else {
    seed = new Uint8Array(crypto.randomBytes(32));
  }
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  const kid = `sigil-${crypto.createHash('sha512').update(publicKey).digest('hex').slice(0, 12)}`;
  return {
    kid,
    algorithm: 'FIPS-204-ML-DSA-87',
    publicKey: new Uint8Array(publicKey),
    secretKey: new Uint8Array(secretKey),
    publicKeyB64Url: toB64Url(publicKey),
    secretKeyB64Url: toB64Url(secretKey),
  };
}

/**
 * Issue a stateless FIPS 204 ML-DSA-87 signed `syz-pq1.*` session token.
 * Security claims (`jti`, `iat`, `nbf`, `exp`, `iss`, `aud`) are applied AFTER caller `claims`
 * so untrusted custom claims can NEVER overwrite or erase expiry/issuer fields.
 */
export function issueSovereignPqToken(claims, serverIdentity, options = {}) {
  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const rawTtl = Number(options.ttlSec ?? 1800);
  if (!Number.isFinite(rawTtl) || rawTtl <= 0) {
    throw new Error('INVALID_TTL_SEC');
  }
  const ttlSec = Math.max(60, Math.min(86400, Math.floor(rawTtl)));
  const header = { alg: 'ML-DSA-87', typ: 'SYZ-PQ1', kid: serverIdentity.kid };

  const safeCustomClaims = claims && typeof claims === 'object' ? { ...claims } : {};
  delete safeCustomClaims.exp;
  delete safeCustomClaims.iat;
  delete safeCustomClaims.nbf;
  delete safeCustomClaims.jti;
  delete safeCustomClaims.iss;
  delete safeCustomClaims.aud;

  const payload = {
    ...safeCustomClaims,
    jti: options.jti || `jti_${crypto.randomBytes(12).toString('hex')}`,
    iat: nowSec,
    nbf: typeof options.nbf === 'number' && Number.isFinite(options.nbf) ? Math.floor(options.nbf) : nowSec,
    exp: nowSec + ttlSec,
    iss: options.issuer || 'syzygy-aegis-sigil-v1',
    ...(options.audience ? { aud: options.audience } : {}),
  };

  const hB64 = toB64Url(JSON.stringify(header));
  const pB64 = toB64Url(JSON.stringify(payload));
  const signingInput = `${TOKEN_PREFIX}.${hB64}.${pB64}`;
  const sig = ml_dsa87.sign(Buffer.from(signingInput, 'utf8'), serverIdentity.secretKey);
  return {
    token: `${signingInput}.${toB64Url(sig)}`,
    header,
    payload,
    signatureBytes: sig.length,
  };
}

/** Verify a `syz-pq1.*` session token offline using the server ML-DSA-87 public key. */
export function verifySovereignPqToken(token, serverPublicKey, options = {}) {
  if (typeof token !== 'string' || !token.startsWith(`${TOKEN_PREFIX}.`)) {
    return { valid: false, reason: 'INVALID_PREFIX', payload: null };
  }
  const parts = token.split('.');
  if (parts.length !== 4) {
    return { valid: false, reason: 'MALFORMED_TOKEN', payload: null };
  }
  const [, hB64, pB64, sB64] = parts;
  try {
    const header = JSON.parse(fromB64Url(hB64).toString('utf8'));
    const payload = JSON.parse(fromB64Url(pB64).toString('utf8'));
    if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') {
      return { valid: false, reason: 'MALFORMED_TOKEN_JSON', payload: null };
    }
    if (header.alg !== 'ML-DSA-87') {
      return { valid: false, reason: 'UNSUPPORTED_ALG', payload: null };
    }
    if (header.typ !== 'SYZ-PQ1') {
      return { valid: false, reason: 'INVALID_TOKEN_TYP', payload: null };
    }
    const pubBytes =
      typeof serverPublicKey === 'string'
        ? new Uint8Array(fromB64Url(serverPublicKey))
        : new Uint8Array(serverPublicKey);
    if (pubBytes.length !== ML_DSA_87_PUBLIC_KEY_BYTES) {
      return { valid: false, reason: 'INVALID_PUBLIC_KEY_LENGTH', payload: null };
    }
    const sigBytes = new Uint8Array(fromB64Url(sB64));
    if (sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES) {
      return { valid: false, reason: 'INVALID_SIGNATURE_LENGTH', payload: null };
    }
    const signingInput = Buffer.from(`${TOKEN_PREFIX}.${hB64}.${pB64}`, 'utf8');
    const ok = ml_dsa87.verify(sigBytes, signingInput, pubBytes);
    if (!ok) {
      return { valid: false, reason: 'INVALID_SIGNATURE', payload: null };
    }

    const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
    const clockSkewSec = Math.max(0, Math.min(300, Number(options.clockSkewSec ?? 30)));

    // Mandatory finite numeric exp
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
      return { valid: false, reason: 'MISSING_OR_INVALID_EXP', payload: null };
    }
    if (nowSec > payload.exp + clockSkewSec) {
      return { valid: false, reason: 'TOKEN_EXPIRED', payload: null };
    }

    // Mandatory finite numeric iat (reject future-dated tokens beyond clock skew)
    if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat)) {
      return { valid: false, reason: 'MISSING_OR_INVALID_IAT', payload: null };
    }
    if (payload.iat > nowSec + clockSkewSec) {
      return { valid: false, reason: 'TOKEN_IAT_IN_FUTURE', payload: null };
    }

    // Optional nbf validation
    if (payload.nbf !== undefined) {
      if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf)) {
        return { valid: false, reason: 'INVALID_NBF', payload: null };
      }
      if (nowSec + clockSkewSec < payload.nbf) {
        return { valid: false, reason: 'TOKEN_NOT_YET_VALID', payload: null };
      }
    }

    // Optional issuer & audience checks
    if (options.expectedIssuer && payload.iss !== options.expectedIssuer) {
      return { valid: false, reason: 'TOKEN_ISSUER_MISMATCH', payload: null };
    }
    if (options.expectedAudience) {
      const audList = Array.isArray(payload.aud) ? payload.aud : typeof payload.aud === 'string' ? [payload.aud] : [];
      if (!audList.includes(options.expectedAudience)) {
        return { valid: false, reason: 'TOKEN_AUDIENCE_MISMATCH', payload: null };
      }
    }

    if (options.isRevoked && typeof payload.jti === 'string' && options.isRevoked(payload.jti)) {
      return { valid: false, reason: 'TOKEN_REVOKED', payload: null };
    }
    return { valid: true, reason: 'OK', header, payload };
  } catch (err) {
    return { valid: false, reason: `PARSE_ERROR:${err instanceof Error ? err.message : String(err)}`, payload: null };
  }
}

/**
 * Create a sender-constrained HTTP DPoP proof (classical ECDSA P-256 `ES256` per RFC 9449)
 * binding HTTP method, normalized target URL (`origin+path`), single-use `jti`, and access token hash (`ath`).
 */
export function createDpopProof({
  method,
  url,
  urlPath,
  accessToken,
  privateKeyPem,
  publicJwk,
  athAlgorithm = 'sha512',
  nowMs,
}) {
  if (!publicJwk || publicJwk.kty !== 'EC' || publicJwk.crv !== 'P-256' || typeof publicJwk.x !== 'string' || typeof publicJwk.y !== 'string') {
    throw new Error('DPoP requires an EC P-256 public JWK (kty=EC, crv=P-256)');
  }
  const cleanPublicJwk = { kty: 'EC', crv: 'P-256', x: publicJwk.x, y: publicJwk.y };
  const hashAlg = athAlgorithm === 'sha256' ? 'sha256' : 'sha512';
  const ath = crypto.createHash(hashAlg).update(String(accessToken), 'utf8').digest('base64url');
  const header = { typ: 'dpop+jwt', alg: 'ES256', jwk: cleanPublicJwk };
  const payload = {
    jti: crypto.randomBytes(16).toString('hex'),
    htm: String(method || 'GET').toUpperCase(),
    htu: normalizeDpopHtu(url ?? urlPath ?? '/'),
    iat: Math.floor((nowMs ?? Date.now()) / 1000),
    ath,
  };
  const input = `${toB64Url(JSON.stringify(header))}.${toB64Url(JSON.stringify(payload))}`;
  const sig = crypto.sign('sha256', Buffer.from(input, 'utf8'), {
    key: privateKeyPem,
    dsaEncoding: 'ieee-p1363',
  });
  return `${input}.${toB64Url(sig)}`;
}

/**
 * Verify a sender-constrained ES256 DPoP proof per RFC 9449 §4.3 with:
 *   - Strict `typ` (`dpop+jwt` / `syz-dpop+jwt`), `alg === 'ES256'`, `jwk.kty === 'EC'`, `jwk.crv === 'P-256'`
 *   - Explicit rejection of embedded private key material (`jwk.d`)
 *   - Strict finite numeric `iat` validation (defeating `NaN` staleness bypass)
 *   - Mandatory non-empty `jti` + bounded `replayCache` rejection
 *   - Normalized full `origin+path` (`htu`) matching
 *   - Constant-time `crypto.timingSafeEqual` on `ath` & RFC 7638 `jkt` thumbprint
 */
export function verifyDpopProof(
  dpopJwt,
  {
    method,
    url,
    urlPath,
    accessToken,
    expectedThumbprint,
    maxSkewSec = 90,
    athAlgorithm = 'sha512',
    replayCache = null,
    nowMs,
  } = {},
) {
  try {
    const parts = String(dpopJwt || '').split('.');
    if (parts.length !== 3) return { valid: false, reason: 'MALFORMED_DPOP' };
    const header = JSON.parse(fromB64Url(parts[0]).toString('utf8'));
    const payload = JSON.parse(fromB64Url(parts[1]).toString('utf8'));
    const sig = fromB64Url(parts[2]);

    if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') {
      return { valid: false, reason: 'INVALID_DPOP_JSON' };
    }
    if (header.alg !== 'ES256') {
      return { valid: false, reason: 'INVALID_DPOP_ALG' };
    }
    if (header.typ !== 'dpop+jwt' && header.typ !== 'syz-dpop+jwt') {
      return { valid: false, reason: 'INVALID_DPOP_TYP' };
    }
    const jwk = header.jwk;
    if (!jwk || typeof jwk !== 'object') {
      return { valid: false, reason: 'MISSING_DPOP_JWK' };
    }
    if ('d' in jwk && jwk.d !== undefined) {
      return { valid: false, reason: 'DPOP_PRIVATE_KEY_LEAKED_IN_JWK' };
    }
    if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
      return { valid: false, reason: 'INVALID_DPOP_JWK_TYPE' };
    }
    if (sig.length !== 64) {
      return { valid: false, reason: 'INVALID_DPOP_SIG_LENGTH' };
    }

    const pubKey = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' });
    const ok = crypto.verify(
      'sha256',
      Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8'),
      { key: pubKey, dsaEncoding: 'ieee-p1363' },
      sig,
    );
    if (!ok) return { valid: false, reason: 'INVALID_DPOP_SIG' };

    if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat)) {
      return { valid: false, reason: 'INVALID_DPOP_IAT' };
    }
    const evalNowMs = nowMs ?? Date.now();
    const nowSec = Math.floor(evalNowMs / 1000);
    if (Math.abs(nowSec - payload.iat) > maxSkewSec) {
      return { valid: false, reason: 'DPOP_STALE' };
    }

    if (typeof payload.jti !== 'string' || payload.jti.trim().length < 8) {
      return { valid: false, reason: 'MISSING_DPOP_JTI' };
    }

    if (String(payload.htm || '').toUpperCase() !== String(method || '').toUpperCase()) {
      return { valid: false, reason: 'DPOP_METHOD_MISMATCH' };
    }

    const expectedHtu = normalizeDpopHtu(url ?? urlPath ?? '/');
    const actualHtu = normalizeDpopHtu(payload.htu ?? '');
    if (actualHtu !== expectedHtu) {
      return { valid: false, reason: 'DPOP_HTU_MISMATCH' };
    }

    const hashAlg = athAlgorithm === 'sha256' ? 'sha256' : 'sha512';
    const expectedAth = crypto.createHash(hashAlg).update(String(accessToken), 'utf8').digest('base64url');
    if (!timingSafeStringEqual(String(payload.ath || ''), expectedAth)) {
      return { valid: false, reason: 'DPOP_ATH_MISMATCH' };
    }

    const jkt = computeJwkThumbprint(jwk);
    if (expectedThumbprint && !timingSafeStringEqual(jkt, String(expectedThumbprint))) {
      return { valid: false, reason: 'DPOP_THUMBPRINT_MISMATCH' };
    }

    // Consume jti ONLY after all cryptographic checks pass (preventing unauthenticated cache-poisoning DoS)
    if (replayCache && typeof replayCache.consume === 'function') {
      const fresh = replayCache.consume(payload.jti, maxSkewSec * 2, evalNowMs);
      if (!fresh) {
        return { valid: false, reason: 'DPOP_REPLAY_DETECTED' };
      }
    }

    return { valid: true, reason: 'OK', jkt, payload };
  } catch (err) {
    return { valid: false, reason: `DPOP_ERR:${err instanceof Error ? err.message : String(err)}` };
  }
}

// ============================================================================
// Constant-Time Shamir Secret Sharing over GF(256) (2 <= t <= n <= 255)
// ============================================================================

/** Branchless constant-time multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11b). */
function gfMul(a, b) {
  let p = 0;
  let aa = a & 0xff;
  let bb = b & 0xff;
  for (let i = 0; i < 8; i++) {
    const bitMask = -(bb & 1) & 0xff;
    p ^= aa & bitMask;
    const hiMask = -((aa >> 7) & 1) & 0xff;
    aa = ((aa << 1) & 0xff) ^ (0x1b & hiMask);
    bb >>>= 1;
  }
  return p & 0xff;
}

function gfInv(a) {
  if ((a & 0xff) === 0) throw new Error('GF(256) division by zero');
  let res = 1;
  let base = a & 0xff;
  let exp = 254;
  for (let i = 0; i < 8; i++) {
    const bitMask = -(exp & 1) & 0xff;
    const mulRes = gfMul(res, base);
    res = (res & ~bitMask) | (mulRes & bitMask);
    base = gfMul(base, base);
    exp >>>= 1;
  }
  return res & 0xff;
}

function computeShareIntegrityMac(x, threshold, shareHex, commitmentHex) {
  return crypto
    .createHash('sha3-512')
    .update(`SYZ-SHAMIR-MAC-V1:${x}:${threshold}:${commitmentHex}:${shareHex}`, 'utf8')
    .digest('hex')
    .slice(0, 32);
}

/**
 * Split a secret into `shares` Shamir shares over GF(256) requiring `threshold` shares to reconstruct.
 * Enforces strict bounds: `secretBytes.length >= 1` and `2 <= threshold <= shares <= 255`
 * (preventing the `x = 256 mod 256 = 0` plaintext leak bug) and attaches a SHA3-512 share integrity MAC.
 */
export function splitSecretShamir(secretBytes, threshold = 2, shares = 3) {
  const secret = Uint8Array.from(secretBytes || []);
  if (secret.length === 0) {
    throw new Error('SHAMIR_EMPTY_SECRET');
  }
  if (!Number.isInteger(threshold) || !Number.isInteger(shares)) {
    throw new Error('SHAMIR_PARAMS_MUST_BE_INTEGERS');
  }
  if (threshold < 2 || shares < threshold || shares > 255) {
    throw new Error(`SHAMIR_INVALID_BOUNDS: require 2 <= threshold (${threshold}) <= shares (${shares}) <= 255`);
  }

  const out = Array.from({ length: shares }, (_, idx) => ({
    x: idx + 1,
    y: new Uint8Array(secret.length),
  }));

  for (let i = 0; i < secret.length; i++) {
    const coeffs = [secret[i]];
    const rnd = crypto.randomBytes(threshold - 1);
    for (let c = 1; c < threshold; c++) {
      coeffs.push(rnd[c - 1]);
    }
    for (let s = 0; s < shares; s++) {
      const x = s + 1;
      let y = 0;
      let xPow = 1;
      for (let c = 0; c < threshold; c++) {
        y ^= gfMul(coeffs[c], xPow);
        xPow = gfMul(xPow, x);
      }
      out[s].y[i] = y;
    }
  }

  // Commitment over secret allows integrity verification upon reconstruction without leaking secret bytes
  const saltHex = crypto.randomBytes(16).toString('hex');
  const commitmentHex = crypto
    .createHash('sha3-512')
    .update(`SYZ-SHAMIR-COMMIT-V1:${saltHex}:`, 'utf8')
    .update(secret)
    .digest('hex');

  return out.map((s) => {
    const shareHex = Buffer.from(s.y).toString('hex');
    return {
      x: s.x,
      threshold,
      shareHex,
      saltHex,
      commitmentHex,
      macHex: computeShareIntegrityMac(s.x, threshold, shareHex, commitmentHex),
    };
  });
}

/**
 * Reconstruct a secret from `>= 2` Shamir GF(256) shares with full validation:
 *   - Rejects invalid/out-of-range `x`, duplicate `x` coordinates, non-hex/odd-length shares,
 *     zero-length or mismatched share lengths, and share MAC/commitment mismatches.
 */
export function combineShamirShares(shares) {
  if (!Array.isArray(shares) || shares.length < 2) {
    throw new Error('SHAMIR_MIN_2_SHARES_REQUIRED');
  }
  const seenX = new Set();
  const parsed = [];
  for (const s of shares) {
    if (!s || typeof s !== 'object') throw new Error('SHAMIR_INVALID_SHARE_OBJECT');
    const x = Number(s.x);
    if (!Number.isInteger(x) || x < 1 || x > 255) {
      throw new Error(`SHAMIR_INVALID_X_COORDINATE:${String(s.x)}`);
    }
    if (seenX.has(x)) {
      throw new Error(`DUPLICATE_SHAMIR_X_COORDINATE:${x}`);
    }
    seenX.add(x);
    if (typeof s.shareHex !== 'string' || s.shareHex.length === 0 || s.shareHex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(s.shareHex)) {
      throw new Error('INVALID_SHAMIR_SHARE_HEX');
    }
    const y = Buffer.from(s.shareHex, 'hex');
    if (s.macHex && s.commitmentHex) {
      const expectedMac = computeShareIntegrityMac(x, s.threshold ?? shares.length, s.shareHex.toLowerCase(), s.commitmentHex);
      if (!timingSafeStringEqual(String(s.macHex).toLowerCase(), expectedMac)) {
        throw new Error(`SHAMIR_SHARE_INTEGRITY_FAILED:x=${x}`);
      }
    }
    parsed.push({
      x,
      y,
      saltHex: s.saltHex ?? null,
      commitmentHex: s.commitmentHex ?? null,
    });
  }

  const len = parsed[0].y.length;
  for (const item of parsed) {
    if (item.y.length !== len) {
      throw new Error('MISMATCHED_SHAMIR_SHARE_LENGTH');
    }
  }

  const result = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    let val = 0;
    for (let j = 0; j < parsed.length; j++) {
      let num = 1;
      let den = 1;
      for (let m = 0; m < parsed.length; m++) {
        if (m === j) continue;
        num = gfMul(num, parsed[m].x);
        den = gfMul(den, parsed[j].x ^ parsed[m].x);
      }
      val ^= gfMul(parsed[j].y[i], gfMul(num, gfInv(den)));
    }
    result[i] = val;
  }

  // If shares carry commitment metadata, verify reconstructed secret against commitment
  const withCommit = parsed.find((p) => p.commitmentHex && p.saltHex);
  if (withCommit) {
    const recomputed = crypto
      .createHash('sha3-512')
      .update(`SYZ-SHAMIR-COMMIT-V1:${withCommit.saltHex}:`, 'utf8')
      .update(result)
      .digest('hex');
    if (!timingSafeStringEqual(recomputed, withCommit.commitmentHex)) {
      throw new Error('SHAMIR_RECONSTRUCTED_COMMITMENT_MISMATCH');
    }
  }

  return result;
}

/** Derive deterministic FIPS 205 SLH-DSA-SHAKE-256s recovery keypair from 96-byte master seed. */
export function deriveSlhDsaRecoveryIdentity(seed96) {
  const s = new Uint8Array(seed96);
  if (s.length !== 96) throw new Error('SLH-DSA-SHAKE-256s requires a 96-byte seed');
  const { publicKey, secretKey } = slh_dsa_shake_256s.keygen(s);
  return {
    algorithm: 'FIPS-205-SLH-DSA-SHAKE-256s',
    publicKey: new Uint8Array(publicKey),
    secretKey: new Uint8Array(secretKey),
  };
}

export function signSlhDsaRecovery(message, secretKey) {
  const msg = Buffer.isBuffer(message) ? new Uint8Array(message) : new Uint8Array(Buffer.from(String(message), 'utf8'));
  return new Uint8Array(slh_dsa_shake_256s.sign(msg, new Uint8Array(secretKey)));
}

export function verifySlhDsaRecovery(signature, message, publicKey) {
  const sig = new Uint8Array(signature);
  const pub = new Uint8Array(publicKey);
  if (sig.length !== SLH_DSA_256S_SIGNATURE_BYTES || pub.length !== SLH_DSA_256S_PUBLIC_KEY_BYTES) {
    return false;
  }
  const msg = Buffer.isBuffer(message) ? new Uint8Array(message) : new Uint8Array(Buffer.from(String(message), 'utf8'));
  return slh_dsa_shake_256s.verify(sig, msg, pub);
}

/** Drop-in Express middleware enforcing `Authorization: Bearer syz-pq1.*` (+ optional ES256 DPoP with replay protection). */
export function createAegisSigilMiddleware({
  serverPublicKey,
  requireDpop = false,
  isRevoked,
  expectedIssuer,
  expectedAudience,
  expectedOrigin,
  athAlgorithm = 'sha512',
  replayCache = new DpopReplayCache(),
} = {}) {
  return (req, res, next) => {
    const auth = typeof req.headers?.authorization === 'string' ? req.headers.authorization.trim() : '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    const check = verifySovereignPqToken(token, serverPublicKey, {
      isRevoked,
      expectedIssuer,
      expectedAudience,
    });
    if (!check.valid) {
      res.status(401).json({ ok: false, code: check.reason, error: 'Invalid or expired AEGIS-SIGIL PQC token.' });
      return;
    }
    if (requireDpop || check.payload?.cnf?.jkt) {
      const dpop = typeof req.headers?.['x-syzygy-dpop'] === 'string' ? req.headers['x-syzygy-dpop'].trim() : '';
      const rawPath = (req.originalUrl || req.url || '/').split('?')[0];
      const host = typeof req.headers?.host === 'string' ? req.headers.host.trim() : '';
      const proto = (typeof req.headers?.['x-forwarded-proto'] === 'string' ? req.headers['x-forwarded-proto'].split(',')[0].trim() : null) || req.protocol || 'https';
      const targetUrl = expectedOrigin
        ? `${String(expectedOrigin).replace(/\/$/, '')}${rawPath}`
        : host
          ? `${proto}://${host}${rawPath}`
          : rawPath;
      const dpopCheck = verifyDpopProof(dpop, {
        method: req.method,
        url: targetUrl,
        accessToken: token,
        expectedThumbprint: check.payload?.cnf?.jkt,
        athAlgorithm,
        replayCache,
      });
      if (!dpopCheck.valid) {
        res.status(401).json({ ok: false, code: dpopCheck.reason, error: 'Missing or invalid DPoP request proof.' });
        return;
      }
    }
    req.sigilUser = check.payload;
    next();
  };
}

/**
 * Create a lightweight HTTP Auth Gateway request handler implementing:
 *   - GET  /health
 *   - GET  /.well-known/aegis-sigil-jwks.json
 *   - POST /auth/challenge  (issues 32B cryptographic challenge nonce with 120s TTL)
 *   - POST /auth/verify     (verifies client ML-DSA-87 signature over challenge & issues syz-pq1.* token)
 *   - POST /auth/introspect (verifies syz-pq1.* token offline)
 */
export function createAegisSigilGatewayHandler({ serverIdentity, maxChallenges = 5000, challengeTtlMs = 120_000 } = {}) {
  const id = serverIdentity || generateMlDsa87Identity();
  const challenges = new Map();

  function readJsonBody(req, maxBytes = 65_536) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      req.on('data', (chunk) => {
        total += chunk.length;
        if (total > maxBytes) {
          reject(new Error('PAYLOAD_TOO_LARGE'));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        try {
          const raw = Buffer.concat(chunks).toString('utf8').trim();
          resolve(raw ? JSON.parse(raw) : {});
        } catch {
          reject(new Error('INVALID_JSON'));
        }
      });
      req.on('error', reject);
    });
  }

  function sendJson(res, status, obj) {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(obj));
  }

  return async (req, res) => {
    const pathname = (req.url || '/').split('?')[0];
    if (req.method === 'GET' && pathname === '/health') {
      sendJson(res, 200, {
        status: 'ok',
        service: '@syzygy-pqc/aegis-sigil-gateway',
        version: PACKAGE_VERSION,
        algorithm: 'FIPS-204-ML-DSA-87',
        kid: id.kid,
        endpoints: ['/health', '/.well-known/aegis-sigil-jwks.json', '/auth/challenge', '/auth/verify', '/auth/introspect'],
      });
      return;
    }

    if (req.method === 'GET' && pathname === '/.well-known/aegis-sigil-jwks.json') {
      sendJson(res, 200, {
        keys: [
          {
            kid: id.kid,
            kty: 'PQ',
            alg: 'ML-DSA-87',
            use: 'sig',
            publicKeyB64Url: id.publicKeyB64Url,
            publicKeyBytes: id.publicKey.length,
          },
        ],
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/auth/challenge') {
      try {
        const body = await readJsonBody(req);
        const sub = typeof body.sub === 'string' && body.sub.trim() ? body.sub.trim().slice(0, 128) : 'anonymous';
        const now = Date.now();
        if (challenges.size >= maxChallenges) {
          for (const [k, v] of challenges.entries()) {
            if (v.expiresAtMs <= now || challenges.size >= maxChallenges) challenges.delete(k);
            if (challenges.size < maxChallenges) break;
          }
        }
        const challengeId = `ch_${crypto.randomBytes(12).toString('hex')}`;
        const nonceB64Url = toB64Url(crypto.randomBytes(32));
        const expiresAtMs = now + challengeTtlMs;
        challenges.set(challengeId, { sub, nonceB64Url, expiresAtMs });
        sendJson(res, 200, {
          ok: true,
          challengeId,
          nonceB64Url,
          signingInput: `AEGIS-SIGIL-CHALLENGE-V1:${challengeId}:${nonceB64Url}`,
          expiresAtIso: new Date(expiresAtMs).toISOString(),
        });
      } catch (err) {
        sendJson(res, err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { ok: false, error: err.message });
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/auth/verify') {
      try {
        const body = await readJsonBody(req);
        const ch = challenges.get(String(body.challengeId || ''));
        if (!ch || ch.expiresAtMs <= Date.now()) {
          challenges.delete(String(body.challengeId || ''));
          sendJson(res, 401, { ok: false, code: 'CHALLENGE_INVALID_OR_EXPIRED' });
          return;
        }
        // Single-use challenge consumption
        challenges.delete(String(body.challengeId));
        const clientPub = new Uint8Array(fromB64Url(body.clientPublicKeyB64Url || ''));
        const clientSig = new Uint8Array(fromB64Url(body.signatureB64Url || ''));
        if (clientPub.length !== ML_DSA_87_PUBLIC_KEY_BYTES || clientSig.length !== ML_DSA_87_SIGNATURE_BYTES) {
          sendJson(res, 401, { ok: false, code: 'INVALID_CLIENT_PQC_KEY_OR_SIG_LENGTH' });
          return;
        }
        const signingInput = Buffer.from(`AEGIS-SIGIL-CHALLENGE-V1:${body.challengeId}:${ch.nonceB64Url}`, 'utf8');
        if (!ml_dsa87.verify(clientSig, signingInput, clientPub)) {
          sendJson(res, 401, { ok: false, code: 'CLIENT_ML_DSA_87_SIG_INVALID' });
          return;
        }
        const cnf = body.dpopThumbprint ? { jkt: String(body.dpopThumbprint) } : undefined;
        const issued = issueSovereignPqToken({ sub: ch.sub, ...(cnf ? { cnf } : {}) }, id, { ttlSec: Number(body.ttlSec || 1800) });
        sendJson(res, 200, { ok: true, token: issued.token, header: issued.header, payload: issued.payload });
      } catch (err) {
        sendJson(res, err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { ok: false, error: err.message });
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/auth/introspect') {
      try {
        const body = await readJsonBody(req);
        const check = verifySovereignPqToken(String(body.token || ''), id.publicKey);
        sendJson(res, check.valid ? 200 : 401, { active: check.valid, reason: check.reason, payload: check.payload });
      } catch (err) {
        sendJson(res, err.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { ok: false, error: err.message });
      }
      return;
    }

    sendJson(res, 404, { ok: false, error: 'Not Found' });
  };
}

/** Run comprehensive offline self-test returning structured checks for CLI, SARIF & CBOM. */
export function runSelfTest() {
  const checks = [];
  const server = generateMlDsa87Identity();
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const pubJwk = publicKey.export({ format: 'jwk' });
  const jkt = computeJwkThumbprint(pubJwk);

  // 1. ML-DSA-87 token sign/verify + tamper + exp-overwrite immunity
  const issued = issueSovereignPqToken({ sub: 'founder', role: 'OWNER', cnf: { jkt }, exp: 'never' }, server, { ttlSec: 900 });
  const okTok = verifySovereignPqToken(issued.token, server.publicKey);
  const badTok = verifySovereignPqToken(`${issued.token.slice(0, -4)}AAAA`, server.publicKey);
  checks.push({
    ruleId: 'SIGIL-001',
    title: 'FIPS 204 ML-DSA-87 syz-pq1.* Token Integrity & Reserved Claim Protection',
    passed: issued.signatureBytes === ML_DSA_87_SIGNATURE_BYTES && okTok.valid && !badTok.valid && typeof issued.payload.exp === 'number',
    message: `ML-DSA-87 sig=${issued.signatureBytes} B, valid=${okTok.valid}, tamperRejected=${!badTok.valid}`,
  });

  // 2. Sender-constrained ES256 DPoP + bounded jti replay guard
  const replayCache = new DpopReplayCache();
  const dpop = createDpopProof({
    method: 'GET',
    url: 'https://api.syzygy-pqc.eu/api/protected',
    accessToken: issued.token,
    privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    publicJwk: pubJwk,
  });
  const dpopOk = verifyDpopProof(dpop, {
    method: 'GET',
    url: 'https://api.syzygy-pqc.eu/api/protected',
    accessToken: issued.token,
    expectedThumbprint: jkt,
    replayCache,
  });
  const dpopReplay = verifyDpopProof(dpop, {
    method: 'GET',
    url: 'https://api.syzygy-pqc.eu/api/protected',
    accessToken: issued.token,
    expectedThumbprint: jkt,
    replayCache,
  });
  checks.push({
    ruleId: 'SIGIL-002',
    title: 'RFC 9449 Sender-Constrained DPoP & Single-Use jti Replay Protection',
    passed: dpopOk.valid && !dpopReplay.valid && dpopReplay.reason === 'DPOP_REPLAY_DETECTED',
    message: `firstUse=${dpopOk.valid}, replayBlocked=${dpopReplay.reason}`,
  });

  // 3. Constant-time Shamir GF(256) 2-of-3 + Share MAC + FIPS 205 SLH-DSA-SHAKE-256s recovery
  const seed96 = crypto.randomBytes(96);
  const shares = splitSecretShamir(seed96, 2, 3);
  const recovered = combineShamirShares([shares[0], shares[2]]);
  const slh = deriveSlhDsaRecoveryIdentity(recovered);
  const slhSig = signSlhDsaRecovery('aegis-sigil-recovery-selftest', slh.secretKey);
  const slhOk = verifySlhDsaRecovery(slhSig, 'aegis-sigil-recovery-selftest', slh.publicKey);
  checks.push({
    ruleId: 'SIGIL-003',
    title: 'Constant-Time Shamir GF(256) 2-of-3 & FIPS 205 SLH-DSA-SHAKE-256s Recovery',
    passed: Buffer.from(recovered).equals(seed96) && slhSig.length === SLH_DSA_256S_SIGNATURE_BYTES && slhOk,
    message: `SLH-DSA-256s sig=${slhSig.length} B, recoveredExact=${Buffer.from(recovered).equals(seed96)}, verified=${slhOk}`,
  });

  const passedCount = checks.filter((c) => c.passed).length;
  return {
    ok: passedCount === checks.length,
    packageName: '@syzygy-pqc/aegis-sigil',
    version: PACKAGE_VERSION,
    evaluatedAtIso: new Date().toISOString(),
    passedCount,
    totalCount: checks.length,
    checks,
  };
}

/** Serialize self-test or audit verdict into OASIS SARIF 2.1.0 JSON. */
export function toSarif210(report) {
  const checks = Array.isArray(report?.checks) ? report.checks : [];
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@syzygy-pqc/aegis-sigil',
            version: PACKAGE_VERSION,
            informationUri: 'https://github.com/arrowv14342492abdoul-ship-it/syzygy-aegis-sigil',
            rules: checks.map((c) => ({
              id: c.ruleId,
              name: c.title,
              shortDescription: { text: c.title },
              defaultConfiguration: { level: 'error' },
            })),
          },
        },
        results: checks
          .filter((c) => !c.passed)
          .map((c) => ({
            ruleId: c.ruleId,
            level: 'error',
            message: { text: c.message },
          })),
        properties: {
          verdict: report?.ok ? 'PASS' : 'FAIL',
          passedCount: report?.passedCount ?? 0,
          totalCount: report?.totalCount ?? checks.length,
        },
      },
    ],
  };
}

/** Serialize cryptographic inventory into OWASP CycloneDX 1.6 CBOM JSON. */
export function toCycloneDx16Cbom(report = {}) {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: report.evaluatedAtIso || new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: '@syzygy-pqc/aegis-sigil',
            version: PACKAGE_VERSION,
            licenses: [{ license: { id: 'Apache-2.0' } }],
          },
        ],
      },
    },
    components: [
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto:ml-dsa-87',
        name: 'ML-DSA-87',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'signature',
            parameterSetIdentifier: 'FIPS-204-ML-DSA-87',
            nistQuantumSecurityLevel: 5,
          },
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto:slh-dsa-shake-256s',
        name: 'SLH-DSA-SHAKE-256s',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'signature',
            parameterSetIdentifier: 'FIPS-205-SLH-DSA-SHAKE-256s',
            nistQuantumSecurityLevel: 5,
          },
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto:ecdsa-p256-dpop',
        name: 'ECDSA-P256-DPoP',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'signature',
            parameterSetIdentifier: 'RFC-9449-ES256',
            classicalSecurityLevel: 128,
          },
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': 'crypto:sha512-sha3-512',
        name: 'SHA-512||SHA3-512',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'hash',
            parameterSetIdentifier: 'FIPS-180-4+FIPS-202',
            nistQuantumSecurityLevel: 5,
          },
        },
      },
    ],
  };
}
