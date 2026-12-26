/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/aegis-sigil — Zero-Password Mutual Post-Quantum Authentication SDK
 *
 * Implements:
 *  - FIPS 204 `ML-DSA-87` Identity & Challenge-Response Auth (CNSA 2.0 Category 5)
 *  - `syz-pq1.<header>.<payload>.<sig>` stateless Post-Quantum Session Tokens
 *  - `PQ-DPoP` (`X-SYZYGY-DPoP`) ECDSA P-256 sender-constrained HTTP request binding (RFC 9449 + SHA-512)
 *  - Shamir GF(256) `2-of-3` secret splitting + FIPS 205 `SLH-DSA-SHAKE-256s` Emergency Recovery
 *  - Drop-in Express `createAegisSigilMiddleware()` guard + offline `.syzygy-lic.json` verifier
 */

import crypto from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';

export const PACKAGE_VERSION = '1.1.0';
export const TOKEN_PREFIX = 'syz-pq1';

function toB64Url(buf) {
  return Buffer.from(buf).toString('base64url');
}

function fromB64Url(str) {
  return Buffer.from(String(str), 'base64url');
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

/** Generate a FIPS 204 ML-DSA-87 keypair (raw bytes + hex). */
export function generateMlDsa87Identity(seed32) {
  const seed = seed32 ? new Uint8Array(seed32) : new Uint8Array(crypto.randomBytes(32));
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

/** Issue a stateless FIPS 204 ML-DSA-87 signed `syz-pq1.*` session token. */
export function issueSovereignPqToken(claims, serverIdentity, options = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  const ttlSec = Math.max(60, Math.min(86400, Number(options.ttlSec || 1800)));
  const header = { alg: 'ML-DSA-87', typ: 'SYZ-PQ1', kid: serverIdentity.kid };
  const payload = {
    jti: options.jti || `jti_${crypto.randomBytes(12).toString('hex')}`,
    iat: nowSec,
    exp: nowSec + ttlSec,
    iss: options.issuer || 'syzygy-aegis-sigil-v1',
    ...claims,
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

/** Verify a `syz-pq1.*` session token purely offline using the server ML-DSA-87 public key. */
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
    if (header.alg !== 'ML-DSA-87') {
      return { valid: false, reason: 'UNSUPPORTED_ALG', payload: null };
    }
    const pubBytes =
      typeof serverPublicKey === 'string'
        ? new Uint8Array(fromB64Url(serverPublicKey))
        : new Uint8Array(serverPublicKey);
    const sigBytes = new Uint8Array(fromB64Url(sB64));
    const signingInput = Buffer.from(`${TOKEN_PREFIX}.${hB64}.${pB64}`, 'utf8');
    const ok = ml_dsa87.verify(sigBytes, signingInput, pubBytes);
    if (!ok) {
      return { valid: false, reason: 'INVALID_SIGNATURE', payload: null };
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp === 'number' && nowSec > payload.exp) {
      return { valid: false, reason: 'TOKEN_EXPIRED', payload: null };
    }
    if (options.isRevoked && typeof payload.jti === 'string' && options.isRevoked(payload.jti)) {
      return { valid: false, reason: 'TOKEN_REVOKED', payload: null };
    }
    return { valid: true, reason: 'OK', header, payload };
  } catch (err) {
    return { valid: false, reason: `PARSE_ERROR:${err instanceof Error ? err.message : String(err)}`, payload: null };
  }
}

/** Create & verify PQ-DPoP (sender-constrained HTTP proof binding method + path + access token hash). */
export function createDpopProof({ method, urlPath, accessToken, privateKeyPem, publicJwk }) {
  const ath = crypto.createHash('sha512').update(String(accessToken), 'utf8').digest('base64url');
  const header = { typ: 'syz-dpop+jwt', alg: 'ES256', jwk: publicJwk };
  const payload = {
    jti: crypto.randomBytes(12).toString('hex'),
    htm: String(method || 'GET').toUpperCase(),
    htu: String(urlPath || '/'),
    iat: Math.floor(Date.now() / 1000),
    ath,
  };
  const input = `${toB64Url(JSON.stringify(header))}.${toB64Url(JSON.stringify(payload))}`;
  const sig = crypto.sign('sha256', Buffer.from(input, 'utf8'), {
    key: privateKeyPem,
    dsaEncoding: 'ieee-p1363',
  });
  return `${input}.${toB64Url(sig)}`;
}

export function verifyDpopProof(dpopJwt, { method, urlPath, accessToken, expectedThumbprint, maxSkewSec = 90 }) {
  try {
    const parts = String(dpopJwt || '').split('.');
    if (parts.length !== 3) return { valid: false, reason: 'MALFORMED_DPOP' };
    const header = JSON.parse(fromB64Url(parts[0]).toString('utf8'));
    const payload = JSON.parse(fromB64Url(parts[1]).toString('utf8'));
    const sig = fromB64Url(parts[2]);
    if (header.alg !== 'ES256' || !header.jwk) return { valid: false, reason: 'INVALID_DPOP_HEADER' };
    const pubKey = crypto.createPublicKey({ key: header.jwk, format: 'jwk' });
    const ok = crypto.verify(
      'sha256',
      Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8'),
      { key: pubKey, dsaEncoding: 'ieee-p1363' },
      sig,
    );
    if (!ok) return { valid: false, reason: 'INVALID_DPOP_SIG' };
    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - Number(payload.iat || 0)) > maxSkewSec) {
      return { valid: false, reason: 'DPOP_STALE' };
    }
    if (String(payload.htm).toUpperCase() !== String(method).toUpperCase()) {
      return { valid: false, reason: 'DPOP_METHOD_MISMATCH' };
    }
    if (String(payload.htu) !== String(urlPath)) {
      return { valid: false, reason: 'DPOP_PATH_MISMATCH' };
    }
    const expectedAth = crypto.createHash('sha512').update(String(accessToken), 'utf8').digest('base64url');
    if (payload.ath !== expectedAth) {
      return { valid: false, reason: 'DPOP_ATH_MISMATCH' };
    }
    const canonicalJwk = JSON.stringify({ crv: header.jwk.crv, kty: header.jwk.kty, x: header.jwk.x, y: header.jwk.y });
    const jkt = crypto.createHash('sha256').update(canonicalJwk, 'utf8').digest('base64url');
    if (expectedThumbprint && jkt !== expectedThumbprint) {
      return { valid: false, reason: 'DPOP_THUMBPRINT_MISMATCH' };
    }
    return { valid: true, reason: 'OK', jkt, payload };
  } catch (err) {
    return { valid: false, reason: `DPOP_ERR:${err instanceof Error ? err.message : String(err)}` };
  }
}

// ============================================================================
// Shamir Secret Sharing over GF(256) (2-of-3 Emergency SLH-DSA-256s Recovery)
// ============================================================================

function gfMul(a, b) {
  let p = 0;
  let aa = a;
  let bb = b;
  for (let i = 0; i < 8; i++) {
    if (bb & 1) p ^= aa;
    const hi = aa & 0x80;
    aa = (aa << 1) & 0xff;
    if (hi) aa ^= 0x1b;
    bb >>= 1;
  }
  return p;
}

function gfInv(a) {
  if (a === 0) throw new Error('GF(256) division by zero');
  let res = 1;
  let base = a;
  let exp = 254;
  while (exp > 0) {
    if (exp & 1) res = gfMul(res, base);
    base = gfMul(base, base);
    exp >>= 1;
  }
  return res;
}

export function splitSecretShamir(secretBytes, threshold = 2, shares = 3) {
  const secret = Uint8Array.from(secretBytes);
  const out = Array.from({ length: shares }, (_, idx) => ({
    x: idx + 1,
    y: new Uint8Array(secret.length),
  }));
  for (let i = 0; i < secret.length; i++) {
    const coeffs = [secret[i]];
    for (let c = 1; c < threshold; c++) {
      coeffs.push(crypto.randomBytes(1)[0]);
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
  return out.map((s) => ({ x: s.x, shareHex: Buffer.from(s.y).toString('hex') }));
}

export function combineShamirShares(shares) {
  if (!Array.isArray(shares) || shares.length < 2) {
    throw new Error('At least 2 Shamir shares required');
  }
  const parsed = shares.map((s) => ({
    x: Number(s.x),
    y: Buffer.from(s.shareHex, 'hex'),
  }));
  const len = parsed[0].y.length;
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
  const msg = Buffer.isBuffer(message) ? new Uint8Array(message) : new Uint8Array(Buffer.from(String(message), 'utf8'));
  return slh_dsa_shake_256s.verify(new Uint8Array(signature), msg, new Uint8Array(publicKey));
}

// ============================================================================
// Zero-Password ML-DSA-87 Challenge-Response Login (used by the HTTP gateway)
// ============================================================================

export const LOGIN_DOMAIN = 'AEGIS-SIGIL-LOGIN-V1';
export const REGISTER_DOMAIN = 'AEGIS-SIGIL-REGISTER-V1';
export const SUBJECT_PATTERN = /^[A-Za-z0-9._@-]{1,128}$/;

/** RFC 7638-style SHA-256 thumbprint of an EC P-256 JWK (matches `verifyDpopProof`). */
export function computeJwkThumbprint(jwk) {
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

/** Canonical, newline-delimited login transcript signed by the client device key. */
export function buildLoginMessage({ challengeId, nonce, sub, dpopJkt }) {
  for (const [name, v] of Object.entries({ challengeId, nonce, sub })) {
    if (typeof v !== 'string' || v.length === 0 || /[\r\n]/.test(v)) {
      throw new Error(`Invalid login transcript field: ${name}`);
    }
  }
  if (dpopJkt !== undefined && dpopJkt !== null && (typeof dpopJkt !== 'string' || /[\r\n]/.test(dpopJkt))) {
    throw new Error('Invalid login transcript field: dpopJkt');
  }
  return Buffer.from([LOGIN_DOMAIN, challengeId, nonce, sub, dpopJkt || '-'].join('\n'), 'utf8');
}

/** Canonical registration proof-of-possession transcript. */
export function buildRegisterMessage({ sub, publicKeyB64Url }) {
  return Buffer.from([REGISTER_DOMAIN, String(sub), String(publicKeyB64Url)].join('\n'), 'utf8');
}

function toKeyBytes(key) {
  return typeof key === 'string' ? new Uint8Array(fromB64Url(key)) : new Uint8Array(key);
}

/**
 * Client side: sign a gateway challenge (from `POST /auth/challenge`) with the device's
 * ML-DSA-87 secret key. Returns the JSON body for `POST /auth/verify`.
 */
export function signLoginChallenge({ challenge, sub, secretKey, dpopJkt }) {
  const msg = buildLoginMessage({ challengeId: challenge.challengeId, nonce: challenge.nonce, sub, dpopJkt });
  const sig = ml_dsa87.sign(msg, toKeyBytes(secretKey));
  return {
    challengeId: challenge.challengeId,
    sub,
    signature: toB64Url(sig),
    ...(dpopJkt ? { dpopJkt } : {}),
  };
}

/** Server side: verify an ML-DSA-87 login signature against a registered device public key. */
export function verifyLoginSignature({ challengeId, nonce, sub, dpopJkt, signature, publicKey }) {
  try {
    const msg = buildLoginMessage({ challengeId, nonce, sub, dpopJkt });
    return ml_dsa87.verify(toKeyBytes(signature), msg, toKeyBytes(publicKey));
  } catch {
    return false;
  }
}

/** Client side: proof-of-possession signature for `POST /auth/register`. */
export function signRegistration({ sub, publicKeyB64Url, secretKey }) {
  return toB64Url(ml_dsa87.sign(buildRegisterMessage({ sub, publicKeyB64Url }), toKeyBytes(secretKey)));
}

export function verifyRegistration({ sub, publicKeyB64Url, signature }) {
  try {
    return ml_dsa87.verify(
      toKeyBytes(signature),
      buildRegisterMessage({ sub, publicKeyB64Url }),
      toKeyBytes(publicKeyB64Url),
    );
  } catch {
    return false;
  }
}

/** Drop-in Express middleware enforcing `Authorization: Bearer syz-pq1.*` (+ optional PQ-DPoP). */
export function createAegisSigilMiddleware({ serverPublicKey, requireDpop = false, isRevoked } = {}) {
  return (req, res, next) => {
    const auth = typeof req.headers?.authorization === 'string' ? req.headers.authorization.trim() : '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    const check = verifySovereignPqToken(token, serverPublicKey, { isRevoked });
    if (!check.valid) {
      res.status(401).json({ ok: false, code: check.reason, error: 'Invalid or expired AEGIS-SIGIL PQC token.' });
      return;
    }
    if (requireDpop || check.payload?.cnf?.jkt) {
      const dpop = typeof req.headers?.['x-syzygy-dpop'] === 'string' ? req.headers['x-syzygy-dpop'].trim() : '';
      const dpopCheck = verifyDpopProof(dpop, {
        method: req.method,
        urlPath: (req.originalUrl || req.url || '/').split('?')[0],
        accessToken: token,
        expectedThumbprint: check.payload?.cnf?.jkt,
      });
      if (!dpopCheck.valid) {
        res.status(401).json({ ok: false, code: dpopCheck.reason, error: 'Missing or invalid PQ-DPoP request proof.' });
        return;
      }
    }
    req.sigilUser = check.payload;
    next();
  };
}
