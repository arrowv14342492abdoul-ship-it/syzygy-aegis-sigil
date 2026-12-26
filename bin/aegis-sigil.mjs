#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/aegis-sigil CLI & Standalone HTTP Auth Gateway
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {
  PACKAGE_VERSION,
  combineShamirShares,
  createDpopProof,
  deriveSlhDsaRecoveryIdentity,
  generateMlDsa87Identity,
  issueSovereignPqToken,
  signLoginChallenge,
  signRegistration,
  signSlhDsaRecovery,
  splitSecretShamir,
  verifyDpopProof,
  verifySlhDsaRecovery,
  verifySovereignPqToken,
} from '../src/index.mjs';

const args = process.argv.slice(2);
const cmd = args[0] || '--help';

if (cmd === '-v' || cmd === '--version') {
  console.log(PACKAGE_VERSION);
  process.exit(0);
}

if (cmd === 'keygen') {
  const id = generateMlDsa87Identity();
  console.log(
    JSON.stringify(
      {
        kid: id.kid,
        algorithm: id.algorithm,
        publicKeyBytes: id.publicKey.length,
        secretKeyBytes: id.secretKey.length,
        publicKeyB64Url: id.publicKeyB64Url,
        secretKeyB64Url: id.secretKeyB64Url,
      },
      null,
      2,
    ),
  );
  process.exit(0);
}

if (cmd === 'selftest') {
  const server = generateMlDsa87Identity();
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const pubJwk = publicKey.export({ format: 'jwk' });
  const jkt = crypto
    .createHash('sha256')
    .update(JSON.stringify({ crv: pubJwk.crv, kty: pubJwk.kty, x: pubJwk.x, y: pubJwk.y }))
    .digest('base64url');
  const issued = issueSovereignPqToken({ sub: 'founder', role: 'OWNER', cnf: { jkt } }, server, { ttlSec: 900 });
  const ok = verifySovereignPqToken(issued.token, server.publicKey);
  const bad = verifySovereignPqToken(`${issued.token.slice(0, -4)}AAAA`, server.publicKey);
  const dpop = createDpopProof({
    method: 'GET',
    urlPath: '/api/protected',
    accessToken: issued.token,
    privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    publicJwk: pubJwk,
  });
  const dpopOk = verifyDpopProof(dpop, {
    method: 'GET',
    urlPath: '/api/protected',
    accessToken: issued.token,
    expectedThumbprint: jkt,
  });
  const seed96 = crypto.randomBytes(96);
  const shares = splitSecretShamir(seed96, 2, 3);
  const recovered = combineShamirShares([shares[0], shares[2]]);
  const slh = deriveSlhDsaRecoveryIdentity(recovered);
  const slhSig = signSlhDsaRecovery('aegis-sigil-recovery-selftest', slh.secretKey);
  const slhOk = verifySlhDsaRecovery(slhSig, 'aegis-sigil-recovery-selftest', slh.publicKey);

  if (ok.valid && !bad.valid && dpopOk.valid && slhOk) {
    console.log(
      `[PASS] @syzygy-pqc/aegis-sigil v${PACKAGE_VERSION} selftest PASSED (ML-DSA-87 syz-pq1 token + PQ-DPoP + Shamir 2-of-3 SLH-DSA-256s recovery).`,
    );
    process.exit(0);
  }
  console.error('[FAIL] AEGIS-SIGIL selftest failed');
  process.exit(1);
}

function flag(name, fallback) {
  const i = args.indexOf(`--${name}`);
  if (i === -1) return fallback;
  const v = args[i + 1];
  if (v === undefined || v.startsWith('--')) return true;
  return v;
}

function fail(msg) {
  console.error(`[FAIL] ${msg}`);
  process.exit(1);
}

function defaultDataDir() {
  return path.resolve(process.env.AEGIS_SIGIL_DATA_DIR || '.aegis-sigil');
}

function readClientKey(file) {
  if (!file || file === true) fail('--key-file <path> is required');
  const k = JSON.parse(fs.readFileSync(String(file), 'utf8'));
  if (k?.format !== 'AEGIS-SIGIL-CLIENT-KEY-V1' || !k.secretKeyB64Url || !k.publicKeyB64Url) {
    fail(`${file} is not an AEGIS-SIGIL client key file (run: aegis-sigil client-keygen --out <file>)`);
  }
  return k;
}

async function postJson(url, body, headers = {}) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('application/json') ? await res.json() : { error: await res.text() };
  return { status: res.status, ok: res.ok, data };
}

if (cmd === 'serve') {
  const port = Number(process.env.PORT || 8787);
  const { createAegisSigilGateway } = await import('../src/gateway.mjs');
  const gw = createAegisSigilGateway({
    dataDir: process.env.AEGIS_SIGIL_DATA_DIR === 'memory' ? null : defaultDataDir(),
    serverSeed: process.env.AEGIS_SIGIL_SERVER_SEED || undefined,
    tokenTtlSec: Number(process.env.AEGIS_SIGIL_TOKEN_TTL || 1800),
    enrollToken: process.env.AEGIS_SIGIL_ENROLL_TOKEN || '',
    introspectKey: process.env.AEGIS_SIGIL_INTROSPECT_KEY || '',
    issuer: process.env.AEGIS_SIGIL_ISSUER || undefined,
    corsOrigins: (process.env.AEGIS_SIGIL_CORS_ORIGINS || '').split(',').map((s) => s.trim()),
    trustProxy: process.env.AEGIS_SIGIL_TRUST_PROXY === '1' || process.env.AEGIS_SIGIL_TRUST_PROXY === 'true',
    rateLimitPerMin: Number(process.env.AEGIS_SIGIL_RATE_LIMIT || 30),
    logger: (m) => console.log(`${new Date().toISOString()} ${m}`),
  });
  const srv = http.createServer(gw.handler);
  srv.listen(port, '0.0.0.0', () => {
    console.log(
      `AEGIS-SIGIL PQC Auth Gateway v${PACKAGE_VERSION} listening on :${port} ` +
        `(kid=${gw.serverId.kid}, serverKey=${gw.serverKeySource}, users=${gw.store.listUsers().length}, ` +
        `enrollment=${process.env.AEGIS_SIGIL_ENROLL_TOKEN ? 'on' : 'off'})`,
    );
    if (!gw.persistentServerKey) {
      console.warn('[WARN] Ephemeral server key: all tokens become invalid on restart. Set AEGIS_SIGIL_DATA_DIR or AEGIS_SIGIL_SERVER_SEED.');
    }
  });
  const shutdown = () => srv.close(() => process.exit(0));
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
} else if (cmd === 'client-keygen') {
  const out = flag('out', 'aegis-sigil-client-key.json');
  if (fs.existsSync(String(out))) fail(`${out} already exists (refusing to overwrite a device key)`);
  const id = generateMlDsa87Identity();
  fs.writeFileSync(
    String(out),
    JSON.stringify(
      { format: 'AEGIS-SIGIL-CLIENT-KEY-V1', kid: id.kid, publicKeyB64Url: id.publicKeyB64Url, secretKeyB64Url: id.secretKeyB64Url },
      null,
      2,
    ),
    { mode: 0o600 },
  );
  console.log(JSON.stringify({ written: path.resolve(String(out)), kid: id.kid, publicKeyB64Url: id.publicKeyB64Url }, null, 2));
} else if (cmd === 'register') {
  const url = String(flag('url', process.env.AEGIS_SIGIL_URL || 'http://localhost:8787')).replace(/\/+$/, '');
  const sub = flag('sub');
  const enroll = flag('enroll-token', process.env.AEGIS_SIGIL_ENROLL_TOKEN);
  if (!sub || sub === true) fail('--sub <subject> is required');
  if (!enroll || enroll === true) fail('--enroll-token <token> or AEGIS_SIGIL_ENROLL_TOKEN is required');
  const key = readClientKey(flag('key-file'));
  const role = flag('role');
  const r = await postJson(
    `${url}/auth/register`,
    {
      sub,
      publicKey: key.publicKeyB64Url,
      signature: signRegistration({ sub, publicKeyB64Url: key.publicKeyB64Url, secretKey: key.secretKeyB64Url }),
      ...(role && role !== true ? { role } : {}),
    },
    { Authorization: `Bearer ${enroll}` },
  );
  console.log(JSON.stringify(r.data, null, 2));
  process.exit(r.ok ? 0 : 1);
} else if (cmd === 'login') {
  const url = String(flag('url', process.env.AEGIS_SIGIL_URL || 'http://localhost:8787')).replace(/\/+$/, '');
  const sub = flag('sub');
  if (!sub || sub === true) fail('--sub <subject> is required');
  const key = readClientKey(flag('key-file'));
  const ch = await postJson(`${url}/auth/challenge`, { sub });
  if (!ch.ok) fail(`challenge failed (${ch.status}): ${JSON.stringify(ch.data)}`);
  const v = await postJson(`${url}/auth/verify`, signLoginChallenge({ challenge: ch.data, sub, secretKey: key.secretKeyB64Url }));
  if (!v.ok) fail(`login failed (${v.status}): ${JSON.stringify(v.data)}`);
  if (flag('token-only')) console.log(v.data.access_token);
  else console.log(JSON.stringify(v.data, null, 2));
} else if (cmd === 'user') {
  const sub = args[1];
  const { SigilStore } = await import('../src/gateway.mjs');
  const dataDir = flag('data-dir') && flag('data-dir') !== true ? path.resolve(String(flag('data-dir'))) : defaultDataDir();
  const store = new SigilStore(dataDir);
  if (sub === 'add') {
    const s = flag('sub');
    if (!s || s === true) fail('--sub <subject> is required');
    let pub = flag('public-key');
    if (!pub || pub === true) pub = readClientKey(flag('key-file')).publicKeyB64Url;
    const role = flag('role', 'USER');
    try {
      const u = store.addUser({ sub: s, role: String(role), publicKeyB64Url: String(pub) });
      console.log(JSON.stringify({ added: u.sub, role: u.role, kid: u.kid, dataDir }, null, 2));
    } catch (err) {
      fail(err instanceof Error ? err.message : String(err));
    }
  } else if (sub === 'list') {
    console.log(JSON.stringify({ dataDir, users: store.listUsers() }, null, 2));
  } else if (sub === 'remove') {
    const s = flag('sub');
    if (!s || s === true) fail('--sub <subject> is required');
    console.log(JSON.stringify({ removed: store.removeUser(String(s)), sub: s }, null, 2));
  } else {
    fail('usage: aegis-sigil user add|list|remove [--sub S] [--role R] [--key-file F | --public-key B64] [--data-dir D]');
  }
} else {
  console.log(`@syzygy-pqc/aegis-sigil v${PACKAGE_VERSION} (Apache-2.0 Zero-Password PQC Auth)
Usage:
  aegis-sigil keygen          Generate a FIPS 204 ML-DSA-87 signing identity
  aegis-sigil selftest        Run full ML-DSA-87 + PQ-DPoP + Shamir 2-of-3 SLH-DSA-256s test
  aegis-sigil serve           Start the PQC Auth Gateway (login + token checks, PORT=8787)

Gateway admin (runs on the gateway host, edits <data-dir>/store.json):
  aegis-sigil user add --sub <S> (--key-file <F> | --public-key <B64>) [--role R] [--data-dir D]
  aegis-sigil user list [--data-dir D]
  aegis-sigil user remove --sub <S> [--data-dir D]

Client:
  aegis-sigil client-keygen [--out aegis-sigil-client-key.json]
  aegis-sigil register --url <U> --sub <S> --key-file <F> --enroll-token <T> [--role R]
  aegis-sigil login    --url <U> --sub <S> --key-file <F> [--token-only]

Gateway environment:
  PORT                        Listen port (default 8787)
  AEGIS_SIGIL_DATA_DIR        server-seed + store.json location (default ./.aegis-sigil, "memory" = none)
  AEGIS_SIGIL_SERVER_SEED     32-byte seed (hex/base64url) for a fixed server key (overrides data dir)
  AEGIS_SIGIL_TOKEN_TTL       Token lifetime in seconds (60-86400, default 1800)
  AEGIS_SIGIL_ENROLL_TOKEN    Enables POST /auth/register for holders of this secret
  AEGIS_SIGIL_INTROSPECT_KEY  Requires X-Aegis-Introspect-Key on POST /auth/introspect
  AEGIS_SIGIL_CORS_ORIGINS    Comma-separated browser origins allowed to call the gateway
  AEGIS_SIGIL_TRUST_PROXY     "1" to rate-limit by X-Forwarded-For (behind a trusted proxy only)
  AEGIS_SIGIL_RATE_LIMIT      Per-IP auth requests per minute (default 30)
`);
}
