import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  computeJwkThumbprint,
  createDpopProof,
  generateMlDsa87Identity,
  signLoginChallenge,
  signRegistration,
} from '../src/index.mjs';
import { createAegisSigilGateway, SigilStore } from '../src/gateway.mjs';

const ENROLL = 'test-enroll-secret-0123456789';

async function startGateway(opts = {}) {
  const dataDir = opts.dataDir === undefined ? fs.mkdtempSync(path.join(os.tmpdir(), 'sigil-')) : opts.dataDir;
  const gw = createAegisSigilGateway({ dataDir, enrollToken: ENROLL, rateLimitPerMin: 1000, ...opts, ...(opts.dataDir === undefined ? { dataDir } : {}) });
  const srv = http.createServer(gw.handler);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const call = async (method, p, body, headers = {}) => {
    const res = await fetch(base + p, {
      method,
      headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers },
      body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
    });
    return { status: res.status, headers: res.headers, data: await res.json().catch(() => null) };
  };
  return { gw, srv, base, call, dataDir, close: () => new Promise((r) => srv.close(r)) };
}

async function register(call, sub, device, role) {
  return call(
    'POST',
    '/auth/register',
    {
      sub,
      publicKey: device.publicKeyB64Url,
      signature: signRegistration({ sub, publicKeyB64Url: device.publicKeyB64Url, secretKey: device.secretKey }),
      ...(role ? { role } : {}),
    },
    { Authorization: `Bearer ${ENROLL}` },
  );
}

async function login(call, sub, device, dpopJkt) {
  const ch = await call('POST', '/auth/challenge', { sub });
  assert.equal(ch.status, 200);
  return call('POST', '/auth/verify', signLoginChallenge({ challenge: ch.data, sub, secretKey: device.secretKey, dpopJkt }));
}

test('gateway: register -> challenge -> verify -> /auth/me -> logout revokes', async () => {
  const g = await startGateway();
  try {
    const device = generateMlDsa87Identity();
    const reg = await register(g.call, 'founder', device, 'OWNER');
    assert.equal(reg.status, 201);
    assert.equal(reg.data.role, 'OWNER');

    const v = await login(g.call, 'founder', device);
    assert.equal(v.status, 200);
    assert.equal(v.data.token_type, 'Bearer');
    assert.ok(v.data.access_token.startsWith('syz-pq1.'));

    const auth = { Authorization: `Bearer ${v.data.access_token}` };
    const me = await g.call('GET', '/auth/me', undefined, auth);
    assert.equal(me.status, 200);
    assert.equal(me.data.sub, 'founder');
    assert.equal(me.data.role, 'OWNER');

    const check = await g.call('GET', '/auth/check', undefined, auth);
    assert.equal(check.status, 200);
    assert.equal(check.headers.get('x-sigil-sub'), 'founder');

    const intro = await g.call('POST', '/auth/introspect', { token: v.data.access_token });
    assert.equal(intro.data.active, true);

    const out = await g.call('POST', '/auth/logout', undefined, auth);
    assert.equal(out.status, 200);
    const after = await g.call('GET', '/auth/me', undefined, auth);
    assert.equal(after.status, 401);
    assert.equal(after.data.code, 'TOKEN_REVOKED');
  } finally {
    await g.close();
  }
});

test('gateway: wrong key, replayed challenge, unknown subject and wrong subject all fail with 401', async () => {
  const g = await startGateway();
  try {
    const device = generateMlDsa87Identity();
    const attacker = generateMlDsa87Identity();
    assert.equal((await register(g.call, 'alice', device)).status, 201);

    assert.equal((await login(g.call, 'alice', attacker)).status, 401);
    assert.equal((await login(g.call, 'nobody', attacker)).status, 401);

    // Unknown subjects still receive a challenge (no user enumeration).
    const unk = await g.call('POST', '/auth/challenge', { sub: 'ghost' });
    assert.equal(unk.status, 200);

    const ch = await g.call('POST', '/auth/challenge', { sub: 'alice' });
    const body = signLoginChallenge({ challenge: ch.data, sub: 'alice', secretKey: device.secretKey });
    assert.equal((await g.call('POST', '/auth/verify', body)).status, 200);
    const replay = await g.call('POST', '/auth/verify', body);
    assert.equal(replay.status, 401, 'challenge must be single-use');

    const ch2 = await g.call('POST', '/auth/challenge', { sub: 'alice' });
    const swapped = { ...signLoginChallenge({ challenge: ch2.data, sub: 'alice', secretKey: device.secretKey }), sub: 'bob' };
    assert.equal((await g.call('POST', '/auth/verify', swapped)).status, 401);
  } finally {
    await g.close();
  }
});

test('gateway: PQ-DPoP bound token requires a fresh proof for the exact request and blocks replay', async () => {
  const g = await startGateway();
  try {
    const device = generateMlDsa87Identity();
    await register(g.call, 'ops', device);
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const jwk = publicKey.export({ format: 'jwk' });
    const pem = privateKey.export({ format: 'pem', type: 'pkcs8' });
    const v = await login(g.call, 'ops', device, computeJwkThumbprint(jwk));
    assert.equal(v.data.token_type, 'DPoP');
    const token = v.data.access_token;

    const noProof = await g.call('GET', '/auth/me', undefined, { Authorization: `DPoP ${token}` });
    assert.equal(noProof.status, 401);

    const proof = createDpopProof({ method: 'GET', urlPath: '/auth/me', accessToken: token, privateKeyPem: pem, publicJwk: jwk });
    const ok = await g.call('GET', '/auth/me', undefined, { Authorization: `DPoP ${token}`, 'X-SYZYGY-DPoP': proof });
    assert.equal(ok.status, 200);
    const replay = await g.call('GET', '/auth/me', undefined, { Authorization: `DPoP ${token}`, 'X-SYZYGY-DPoP': proof });
    assert.equal(replay.status, 401);
    assert.equal(replay.data.code, 'DPOP_REPLAY');

    // Forward-auth binds the proof to the proxied request, not to /auth/check.
    const fwd = createDpopProof({ method: 'POST', urlPath: '/api/vault', accessToken: token, privateKeyPem: pem, publicJwk: jwk });
    const fa = await g.call('GET', '/auth/check', undefined, {
      Authorization: `DPoP ${token}`,
      'X-SYZYGY-DPoP': fwd,
      'X-Forwarded-Method': 'POST',
      'X-Forwarded-Uri': '/api/vault?x=1',
    });
    assert.equal(fa.status, 200);
  } finally {
    await g.close();
  }
});

test('gateway: enrollment, introspection key, input types and body limits are enforced', async () => {
  const g = await startGateway({ introspectKey: 'intro-key' });
  try {
    const device = generateMlDsa87Identity();
    const badEnroll = await g.call('POST', '/auth/register', { sub: 'x', publicKey: device.publicKeyB64Url, signature: 'AA' }, { Authorization: 'Bearer wrong' });
    assert.equal(badEnroll.status, 401);

    const other = generateMlDsa87Identity();
    const noPop = await g.call(
      'POST',
      '/auth/register',
      { sub: 'x', publicKey: device.publicKeyB64Url, signature: signRegistration({ sub: 'x', publicKeyB64Url: device.publicKeyB64Url, secretKey: other.secretKey }) },
      { Authorization: `Bearer ${ENROLL}` },
    );
    assert.equal(noPop.status, 400);
    assert.equal(noPop.data.code, 'INVALID_PROOF_OF_POSSESSION');

    assert.equal((await register(g.call, 'x', device)).status, 201);
    assert.equal((await register(g.call, 'x', device)).status, 409, 'no silent key overwrite');

    for (const sub of [123, true, [], {}, 'bad sub\n']) {
      assert.equal((await g.call('POST', '/auth/challenge', { sub })).status, 400);
    }
    assert.equal((await g.call('POST', '/auth/challenge', 'not json')).status, 400);
    assert.equal((await g.call('POST', '/auth/challenge', 'x'.repeat(70_000))).status, 413);

    assert.equal((await g.call('POST', '/auth/introspect', { token: 'syz-pq1.a.b.c' })).status, 401);
    const intro = await g.call('POST', '/auth/introspect', { token: 'syz-pq1.a.b.c' }, { 'X-Aegis-Introspect-Key': 'intro-key' });
    assert.equal(intro.status, 200);
    assert.equal(intro.data.active, false);

    assert.equal((await g.call('GET', '/nope')).status, 404);
  } finally {
    await g.close();
  }
});

test('gateway: enrollment disabled without token; rate limit returns 429', async () => {
  const g = await startGateway({ enrollToken: '', rateLimitPerMin: 3 });
  try {
    const device = generateMlDsa87Identity();
    assert.equal((await register(g.call, 'x', device)).status, 404);
    const codes = [];
    for (let i = 0; i < 4; i++) codes.push((await g.call('POST', '/auth/challenge', { sub: 'a' })).status);
    assert.deepEqual(codes, [200, 200, 200, 429]);
  } finally {
    await g.close();
  }
});

test('gateway: server key and users persist across restarts; tokens stay valid', async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sigil-persist-'));
  const device = generateMlDsa87Identity();
  const g1 = await startGateway({ dataDir });
  await register(g1.call, 'founder', device, 'OWNER');
  const v = await login(g1.call, 'founder', device);
  const kid1 = g1.gw.serverId.kid;
  await g1.close();
  assert.equal((fs.statSync(path.join(dataDir, 'server-seed')).mode & 0o777).toString(8), '600');

  const g2 = await startGateway({ dataDir });
  try {
    assert.equal(g2.gw.serverId.kid, kid1);
    const me = await g2.call('GET', '/auth/me', undefined, { Authorization: `Bearer ${v.data.access_token}` });
    assert.equal(me.status, 200);
    assert.equal(new SigilStore(dataDir).listUsers()[0].sub, 'founder');
  } finally {
    await g2.close();
  }
});

test('gateway: CORS only for configured origins', async () => {
  const g = await startGateway({ corsOrigins: ['https://app.example'] });
  try {
    const ok = await fetch(`${g.base}/auth/challenge`, { method: 'OPTIONS', headers: { Origin: 'https://app.example' } });
    assert.equal(ok.status, 204);
    assert.equal(ok.headers.get('access-control-allow-origin'), 'https://app.example');
    const bad = await fetch(`${g.base}/auth/challenge`, { method: 'OPTIONS', headers: { Origin: 'https://evil.example' } });
    assert.equal(bad.status, 403);
  } finally {
    await g.close();
  }
});
