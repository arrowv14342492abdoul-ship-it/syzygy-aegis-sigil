/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/aegis-sigil — Standalone HTTP Auth Gateway
 *
 * Zero-password login + token checks over plain `node:http` (no framework):
 *
 *   POST /auth/register     Enroll a device ML-DSA-87 public key (needs AEGIS_SIGIL_ENROLL_TOKEN)
 *   POST /auth/challenge    Get a single-use login challenge for a subject
 *   POST /auth/verify       Exchange an ML-DSA-87 challenge signature for a `syz-pq1.*` token
 *   GET  /auth/me           Check the caller's own token (+ PQ-DPoP if bound)
 *   GET  /auth/check        Forward-auth for reverse proxies (nginx auth_request / Traefik / Caddy)
 *   POST /auth/introspect   RFC 7662-style token check for upstream services
 *   POST /auth/logout       Revoke the caller's token (JTI denylist, persisted)
 *   GET  /.well-known/aegis-sigil.json   Public ML-DSA-87 verification key for offline checks
 *   GET  /health
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  PACKAGE_VERSION,
  SUBJECT_PATTERN,
  TOKEN_PREFIX,
  generateMlDsa87Identity,
  issueSovereignPqToken,
  verifyDpopProof,
  verifyLoginSignature,
  verifyRegistration,
  verifySovereignPqToken,
} from './index.mjs';

const MAX_BODY_BYTES = 64 * 1024;
const ML_DSA87_PUBLIC_KEY_BYTES = 2592;
const ROLE_PATTERN = /^[A-Za-z0-9_-]{1,32}$/;
const JKT_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const MAX_PENDING_CHALLENGES = 10_000;
const DPOP_REPLAY_WINDOW_SEC = 180;

// ----------------------------------------------------------------------------
// Helpers
// ----------------------------------------------------------------------------

export function parseServerSeed(value) {
  const s = String(value || '').trim();
  if (!s) return null;
  const bytes = /^[0-9a-fA-F]{64}$/.test(s) ? Buffer.from(s, 'hex') : Buffer.from(s, 'base64url');
  if (bytes.length !== 32) {
    throw new Error('AEGIS_SIGIL_SERVER_SEED must be 32 bytes (64 hex chars or base64url)');
  }
  return bytes;
}

function safeEqual(a, b) {
  const ha = crypto.createHash('sha512').update(String(a), 'utf8').digest();
  const hb = crypto.createHash('sha512').update(String(b), 'utf8').digest();
  return crypto.timingSafeEqual(ha, hb);
}

function writeFileAtomic(file, data) {
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, data, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

function isNonEmptyString(v, max = 16_384) {
  return typeof v === 'string' && v.length > 0 && v.length <= max;
}

/** JSON file-backed (or in-memory when `dataDir` is null) user + revocation store. */
export class SigilStore {
  constructor(dataDir) {
    this.dataDir = dataDir || null;
    this.file = this.dataDir ? path.join(this.dataDir, 'store.json') : null;
    this.state = { users: {}, revoked: {} };
    if (this.file && fs.existsSync(this.file)) {
      const parsed = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      this.state.users = parsed.users && typeof parsed.users === 'object' ? parsed.users : {};
      this.state.revoked = parsed.revoked && typeof parsed.revoked === 'object' ? parsed.revoked : {};
    }
  }

  save() {
    if (!this.file) return;
    const nowSec = Math.floor(Date.now() / 1000);
    for (const [jti, exp] of Object.entries(this.state.revoked)) {
      if (typeof exp !== 'number' || exp < nowSec) delete this.state.revoked[jti];
    }
    fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    writeFileAtomic(this.file, JSON.stringify(this.state, null, 2));
  }

  getUser(sub) {
    return Object.prototype.hasOwnProperty.call(this.state.users, sub) ? this.state.users[sub] : null;
  }

  listUsers() {
    return Object.values(this.state.users).map(({ sub, role, kid, createdAt }) => ({ sub, role, kid, createdAt }));
  }

  addUser({ sub, role = 'USER', publicKeyB64Url }) {
    if (!SUBJECT_PATTERN.test(String(sub))) throw new Error('Invalid subject (allowed: A-Z a-z 0-9 . _ @ -, max 128)');
    if (!ROLE_PATTERN.test(String(role))) throw new Error('Invalid role (allowed: A-Z a-z 0-9 _ -, max 32)');
    const pub = Buffer.from(String(publicKeyB64Url || ''), 'base64url');
    if (pub.length !== ML_DSA87_PUBLIC_KEY_BYTES) {
      throw new Error(`Public key must be a ${ML_DSA87_PUBLIC_KEY_BYTES}-byte ML-DSA-87 key (base64url)`);
    }
    if (this.getUser(sub)) throw new Error(`Subject already registered: ${sub}`);
    const kid = `dev-${crypto.createHash('sha512').update(pub).digest('hex').slice(0, 12)}`;
    const user = { sub, role, kid, publicKeyB64Url: pub.toString('base64url'), createdAt: new Date().toISOString() };
    this.state.users[sub] = user;
    this.save();
    return user;
  }

  removeUser(sub) {
    if (!this.getUser(sub)) return false;
    delete this.state.users[sub];
    this.save();
    return true;
  }

  revoke(jti, exp) {
    this.state.revoked[jti] = exp;
    this.save();
  }

  isRevoked(jti) {
    return Object.prototype.hasOwnProperty.call(this.state.revoked, jti);
  }
}

/** Load the server signing identity: explicit seed > `<dataDir>/server-seed` > freshly generated (persisted). */
export function loadServerIdentity({ serverSeed, dataDir } = {}) {
  const explicit = serverSeed ? (Buffer.isBuffer(serverSeed) ? serverSeed : parseServerSeed(serverSeed)) : null;
  if (explicit) return { identity: generateMlDsa87Identity(explicit), persistent: true, source: 'seed' };
  if (dataDir) {
    const seedFile = path.join(dataDir, 'server-seed');
    if (fs.existsSync(seedFile)) {
      return {
        identity: generateMlDsa87Identity(parseServerSeed(fs.readFileSync(seedFile, 'utf8'))),
        persistent: true,
        source: 'file',
      };
    }
    const seed = crypto.randomBytes(32);
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    writeFileAtomic(seedFile, seed.toString('base64url'));
    return { identity: generateMlDsa87Identity(seed), persistent: true, source: 'generated' };
  }
  return { identity: generateMlDsa87Identity(), persistent: false, source: 'ephemeral' };
}

// ----------------------------------------------------------------------------
// Gateway
// ----------------------------------------------------------------------------

/**
 * Create the gateway request handler. Pass the result's `handler` to `http.createServer()`.
 *
 * @param {object} [options]
 * @param {string|null} [options.dataDir]       Directory for `server-seed` + `store.json` (null = memory only)
 * @param {string|Buffer} [options.serverSeed]  32-byte seed for a stable ML-DSA-87 server key
 * @param {number} [options.tokenTtlSec=1800]
 * @param {number} [options.challengeTtlSec=120]
 * @param {string} [options.enrollToken]        Enables POST /auth/register when set
 * @param {string} [options.introspectKey]      Required `X-Aegis-Introspect-Key` for /auth/introspect when set
 * @param {string} [options.issuer]
 * @param {string[]} [options.corsOrigins]      Browser origins allowed to call the gateway
 * @param {boolean} [options.trustProxy=false]  Use X-Forwarded-For for rate limiting
 * @param {number} [options.rateLimitPerMin=30] Per-IP limit for /auth/challenge, /auth/verify, /auth/register
 */
export function createAegisSigilGateway(options = {}) {
  const dataDir = options.dataDir ?? null;
  const tokenTtlSec = Math.max(60, Math.min(86400, Number(options.tokenTtlSec || 1800)));
  const challengeTtlSec = Math.max(30, Math.min(600, Number(options.challengeTtlSec || 120)));
  const issuer = options.issuer || 'syzygy-aegis-sigil-gateway';
  const enrollToken = options.enrollToken || '';
  const introspectKey = options.introspectKey || '';
  const corsOrigins = new Set((options.corsOrigins || []).filter(Boolean));
  const trustProxy = Boolean(options.trustProxy);
  const rateLimitPerMin = Math.max(1, Number(options.rateLimitPerMin || 30));
  const log = options.logger || (() => {});

  const { identity: serverId, persistent, source } = loadServerIdentity({ serverSeed: options.serverSeed, dataDir });
  const store = options.store || new SigilStore(dataDir);

  const challenges = new Map(); // challengeId -> { sub, nonce, expMs }
  const rate = new Map(); // ip -> { count, windowStartMs }
  const seenDpopJtis = new Map(); // jti -> expMs

  function prune(now) {
    for (const [id, c] of challenges) if (c.expMs < now) challenges.delete(id);
    for (const [jti, exp] of seenDpopJtis) if (exp < now) seenDpopJtis.delete(jti);
    for (const [ip, r] of rate) if (now - r.windowStartMs > 60_000) rate.delete(ip);
  }

  function clientIp(req) {
    if (trustProxy) {
      const xff = req.headers['x-forwarded-for'];
      if (typeof xff === 'string' && xff.trim()) return xff.split(',')[0].trim();
    }
    return req.socket?.remoteAddress || 'unknown';
  }

  function rateLimited(req) {
    const now = Date.now();
    const ip = clientIp(req);
    const r = rate.get(ip);
    if (!r || now - r.windowStartMs > 60_000) {
      rate.set(ip, { count: 1, windowStartMs: now });
      if (rate.size > 50_000) prune(now);
      return false;
    }
    r.count += 1;
    return r.count > rateLimitPerMin;
  }

  function send(res, status, body, extraHeaders = {}) {
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    });
    res.end(JSON.stringify(body));
  }

  function readJson(req) {
    return new Promise((resolve, reject) => {
      let size = 0;
      let tooLarge = false;
      const chunks = [];
      req.on('data', (c) => {
        size += c.length;
        if (size > MAX_BODY_BYTES) {
          tooLarge = true;
          chunks.length = 0;
          if (size > 16 * MAX_BODY_BYTES) req.destroy(); // abusive upload: cut the connection
          return;
        }
        chunks.push(c);
      });
      req.on('end', () => {
        if (tooLarge) return reject(Object.assign(new Error('Request body too large'), { status: 413 }));
        if (size === 0) return resolve({});
        try {
          const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not an object');
          resolve(parsed);
        } catch {
          reject(Object.assign(new Error('Body must be a JSON object'), { status: 400 }));
        }
      });
      req.on('error', reject);
      req.on('close', () => {
        if (!req.complete) reject(Object.assign(new Error('Request aborted'), { status: 400 }));
      });
    });
  }

  /** Core token check shared by /auth/me, /auth/check, /auth/logout and /auth/introspect. */
  function checkToken({ token, dpop, method, urlPath }) {
    if (!isNonEmptyString(token, 32_768)) return { active: false, code: 'MISSING_TOKEN' };
    const v = verifySovereignPqToken(token, serverId.publicKey, { isRevoked: (jti) => store.isRevoked(jti) });
    if (!v.valid) return { active: false, code: v.reason };
    if (v.payload?.cnf?.jkt) {
      const d = verifyDpopProof(typeof dpop === 'string' ? dpop.trim() : '', {
        method: method || 'GET',
        urlPath: String(urlPath || '/').split('?')[0],
        accessToken: token,
        expectedThumbprint: v.payload.cnf.jkt,
      });
      if (!d.valid) return { active: false, code: d.reason };
      const jti = d.payload?.jti;
      if (typeof jti !== 'string' || seenDpopJtis.has(jti)) return { active: false, code: 'DPOP_REPLAY' };
      seenDpopJtis.set(jti, Date.now() + DPOP_REPLAY_WINDOW_SEC * 1000);
    }
    return { active: true, payload: v.payload };
  }

  function bearerFrom(req) {
    const auth = typeof req.headers.authorization === 'string' ? req.headers.authorization.trim() : '';
    const m = /^(Bearer|DPoP)\s+(\S+)$/i.exec(auth);
    return m ? m[2] : '';
  }

  function applyCors(req, res) {
    const origin = req.headers.origin;
    if (typeof origin === 'string' && corsOrigins.has(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, X-SYZYGY-DPoP');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Max-Age', '600');
      return true;
    }
    return false;
  }

  const routes = {
    'GET /health': async (req, res) =>
      send(res, 200, {
        status: 'ok',
        service: '@syzygy-pqc/aegis-sigil-gateway',
        version: PACKAGE_VERSION,
        algorithm: 'FIPS-204-ML-DSA-87',
        kid: serverId.kid,
        publicKeyB64Url: serverId.publicKeyB64Url,
        persistentServerKey: persistent,
        enrollmentEnabled: Boolean(enrollToken),
        registeredSubjects: store.listUsers().length,
      }),

    'GET /.well-known/aegis-sigil.json': async (req, res) =>
      send(res, 200, {
        issuer,
        algorithm: 'ML-DSA-87',
        tokenPrefix: TOKEN_PREFIX,
        kid: serverId.kid,
        publicKeyB64Url: serverId.publicKeyB64Url,
        dpopHeader: 'X-SYZYGY-DPoP',
        endpoints: {
          register: '/auth/register',
          challenge: '/auth/challenge',
          verify: '/auth/verify',
          me: '/auth/me',
          check: '/auth/check',
          introspect: '/auth/introspect',
          logout: '/auth/logout',
        },
      }),

    'POST /auth/register': async (req, res) => {
      if (!enrollToken) return send(res, 404, { ok: false, code: 'ENROLLMENT_DISABLED' });
      if (rateLimited(req)) return send(res, 429, { ok: false, code: 'RATE_LIMITED' });
      if (!safeEqual(bearerFrom(req), enrollToken)) return send(res, 401, { ok: false, code: 'INVALID_ENROLL_TOKEN' });
      const body = await readJson(req);
      const { sub, publicKey, signature } = body;
      const role = body.role === undefined ? 'USER' : body.role;
      if (!isNonEmptyString(sub, 128) || !isNonEmptyString(publicKey) || !isNonEmptyString(signature)) {
        return send(res, 400, { ok: false, code: 'BAD_REQUEST', error: 'sub, publicKey and signature are required strings' });
      }
      if (typeof role !== 'string') return send(res, 400, { ok: false, code: 'BAD_REQUEST', error: 'role must be a string' });
      if (!verifyRegistration({ sub, publicKeyB64Url: publicKey, signature })) {
        return send(res, 400, { ok: false, code: 'INVALID_PROOF_OF_POSSESSION' });
      }
      try {
        const user = store.addUser({ sub, role, publicKeyB64Url: publicKey });
        log(`[REGISTER] ${user.sub} role=${user.role} kid=${user.kid}`);
        return send(res, 201, { ok: true, sub: user.sub, role: user.role, kid: user.kid });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return send(res, msg.startsWith('Subject already registered') ? 409 : 400, { ok: false, code: 'REGISTER_FAILED', error: msg });
      }
    },

    'POST /auth/challenge': async (req, res) => {
      if (rateLimited(req)) return send(res, 429, { ok: false, code: 'RATE_LIMITED' });
      const { sub } = await readJson(req);
      if (typeof sub !== 'string' || !SUBJECT_PATTERN.test(sub)) {
        return send(res, 400, { ok: false, code: 'BAD_REQUEST', error: 'sub must match [A-Za-z0-9._@-]{1,128}' });
      }
      const now = Date.now();
      if (challenges.size >= MAX_PENDING_CHALLENGES) prune(now);
      if (challenges.size >= MAX_PENDING_CHALLENGES) return send(res, 503, { ok: false, code: 'BUSY' });
      // Challenges are issued for unknown subjects too, so responses do not reveal who is registered.
      const challengeId = `ch_${crypto.randomBytes(16).toString('hex')}`;
      const nonce = crypto.randomBytes(32).toString('base64url');
      const expMs = now + challengeTtlSec * 1000;
      challenges.set(challengeId, { sub, nonce, expMs });
      return send(res, 200, {
        ok: true,
        challengeId,
        nonce,
        sub,
        expiresAt: new Date(expMs).toISOString(),
        transcript: 'AEGIS-SIGIL-LOGIN-V1\\n<challengeId>\\n<nonce>\\n<sub>\\n<dpopJkt or ->',
      });
    },

    'POST /auth/verify': async (req, res) => {
      if (rateLimited(req)) return send(res, 429, { ok: false, code: 'RATE_LIMITED' });
      const { challengeId, sub, signature, dpopJkt } = await readJson(req);
      if (!isNonEmptyString(challengeId, 64) || !isNonEmptyString(sub, 128) || !isNonEmptyString(signature)) {
        return send(res, 400, { ok: false, code: 'BAD_REQUEST', error: 'challengeId, sub and signature are required strings' });
      }
      if (dpopJkt !== undefined && (typeof dpopJkt !== 'string' || !JKT_PATTERN.test(dpopJkt))) {
        return send(res, 400, { ok: false, code: 'BAD_REQUEST', error: 'dpopJkt must be a base64url SHA-256 JWK thumbprint' });
      }
      const ch = challenges.get(challengeId);
      challenges.delete(challengeId); // single use, even on failure
      const user = store.getUser(sub);
      const ok =
        ch &&
        ch.expMs >= Date.now() &&
        ch.sub === sub &&
        user &&
        verifyLoginSignature({ challengeId, nonce: ch.nonce, sub, dpopJkt, signature, publicKey: user.publicKeyB64Url });
      if (!ok) {
        log(`[LOGIN-FAIL] sub=${sub} ip=${clientIp(req)}`);
        return send(res, 401, { ok: false, code: 'INVALID_LOGIN', error: 'Challenge expired, unknown, or signature invalid.' });
      }
      const issued = issueSovereignPqToken(
        { sub: user.sub, role: user.role, dev: user.kid, amr: ['ml-dsa-87'], ...(dpopJkt ? { cnf: { jkt: dpopJkt } } : {}) },
        serverId,
        { ttlSec: tokenTtlSec, issuer },
      );
      log(`[LOGIN] sub=${user.sub} jti=${issued.payload.jti}${dpopJkt ? ' dpop-bound' : ''}`);
      return send(res, 200, {
        ok: true,
        access_token: issued.token,
        token_type: dpopJkt ? 'DPoP' : 'Bearer',
        expires_in: tokenTtlSec,
        sub: user.sub,
        role: user.role,
        jti: issued.payload.jti,
      });
    },

    'GET /auth/me': async (req, res) => {
      const r = checkToken({ token: bearerFrom(req), dpop: req.headers['x-syzygy-dpop'], method: 'GET', urlPath: '/auth/me' });
      return r.active ? send(res, 200, { ok: true, active: true, ...r.payload }) : send(res, 401, { ok: false, active: false, code: r.code });
    },

    'GET /auth/check': async (req, res) => {
      // Forward-auth: the proxy passes the original method/URI so PQ-DPoP proofs bind to the real request.
      const fwdMethod = req.headers['x-forwarded-method'] || req.headers['x-original-method'] || 'GET';
      const fwdUri = req.headers['x-forwarded-uri'] || req.headers['x-original-uri'] || '/';
      const r = checkToken({
        token: bearerFrom(req),
        dpop: req.headers['x-syzygy-dpop'],
        method: String(fwdMethod),
        urlPath: String(fwdUri),
      });
      if (!r.active) return send(res, 401, { ok: false, active: false, code: r.code });
      return send(res, 200, { ok: true, active: true, sub: r.payload.sub, role: r.payload.role }, {
        'X-Sigil-Sub': String(r.payload.sub),
        'X-Sigil-Role': String(r.payload.role || ''),
        'X-Sigil-Jti': String(r.payload.jti || ''),
      });
    },

    'POST /auth/introspect': async (req, res) => {
      if (introspectKey && !safeEqual(req.headers['x-aegis-introspect-key'] || '', introspectKey)) {
        return send(res, 401, { ok: false, code: 'INVALID_INTROSPECT_KEY' });
      }
      const { token, dpop, method, path: urlPath } = await readJson(req);
      if (typeof token !== 'string') return send(res, 400, { ok: false, code: 'BAD_REQUEST', error: 'token must be a string' });
      if ((dpop !== undefined && typeof dpop !== 'string') || (method !== undefined && typeof method !== 'string') ||
          (urlPath !== undefined && typeof urlPath !== 'string')) {
        return send(res, 400, { ok: false, code: 'BAD_REQUEST', error: 'dpop, method and path must be strings' });
      }
      const r = checkToken({ token, dpop, method, urlPath });
      return send(res, 200, r.active ? { active: true, ...r.payload } : { active: false, code: r.code });
    },

    'POST /auth/logout': async (req, res) => {
      const token = bearerFrom(req);
      const r = checkToken({ token, dpop: req.headers['x-syzygy-dpop'], method: 'POST', urlPath: '/auth/logout' });
      if (!r.active) return send(res, 401, { ok: false, code: r.code });
      store.revoke(r.payload.jti, r.payload.exp);
      log(`[LOGOUT] sub=${r.payload.sub} jti=${r.payload.jti}`);
      return send(res, 200, { ok: true, revoked: r.payload.jti });
    },
  };

  async function handler(req, res) {
    try {
      const hasCors = applyCors(req, res);
      if (req.method === 'OPTIONS') {
        res.writeHead(hasCors ? 204 : 403);
        return res.end();
      }
      const urlPath = String(req.url || '/').split('?')[0];
      const route = routes[`${req.method} ${urlPath}`];
      if (!route) return send(res, 404, { ok: false, error: `Not Found: ${req.method} ${urlPath}` });
      await route(req, res);
    } catch (err) {
      const status = err && typeof err.status === 'number' ? err.status : 500;
      if (!res.headersSent) {
        send(res, status, { ok: false, code: status === 500 ? 'INTERNAL_ERROR' : 'BAD_REQUEST', error: status === 500 ? 'Internal error' : err.message });
      }
      if (status === 500) log(`[ERROR] ${err instanceof Error ? err.stack : String(err)}`);
    }
  }

  return { handler, serverId, store, persistentServerKey: persistent, serverKeySource: source };
}
