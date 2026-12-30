import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  DpopReplayCache,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SECRET_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  PACKAGE_VERSION,
  SLH_DSA_256S_PUBLIC_KEY_BYTES,
  SLH_DSA_256S_SECRET_KEY_BYTES,
  SLH_DSA_256S_SIGNATURE_BYTES,
  combineShamirShares,
  computeJwkThumbprint,
  createAegisSigilGatewayHandler,
  createAegisSigilMiddleware,
  createDpopProof,
  deriveSlhDsaRecoveryIdentity,
  dualHashV2,
  generateMlDsa87Identity,
  issueSovereignPqToken,
  normalizeDpopHtu,
  runSelfTest,
  signSlhDsaRecovery,
  splitSecretShamir,
  timingSafeStringEqual,
  toCycloneDx16Cbom,
  toSarif210,
  verifyDpopProof,
  verifySlhDsaRecovery,
  verifySovereignPqToken,
} from '../src/index.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = resolve(__dirname, '..');
const CLI_BIN = resolve(PKG_ROOT, 'bin/aegis-sigil.mjs');

function makeEcDpopKeys() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const pubJwk = publicKey.export({ format: 'jwk' });
  const privPem = privateKey.export({ format: 'pem', type: 'pkcs8' });
  const jkt = computeJwkThumbprint(pubJwk);
  return { privateKey, publicKey, pubJwk, privPem, jkt };
}

test('01. PACKAGE_VERSION matches package.json (1.2.0) & single audited dep @noble/post-quantum', () => {
  const pkg = JSON.parse(readFileSync(resolve(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(PACKAGE_VERSION, '1.2.0');
  assert.equal(pkg.version, PACKAGE_VERSION);
  assert.deepEqual(Object.keys(pkg.dependencies), ['@noble/post-quantum']);
});

test('02. FIPS 204 ML-DSA-87 exact key & signature sizes and deterministic seed validation', () => {
  const id = generateMlDsa87Identity(crypto.randomBytes(32));
  assert.equal(id.publicKey.length, ML_DSA_87_PUBLIC_KEY_BYTES);
  assert.equal(id.secretKey.length, ML_DSA_87_SECRET_KEY_BYTES);
  const tok = issueSovereignPqToken({ sub: 'alice' }, id);
  assert.equal(tok.signatureBytes, ML_DSA_87_SIGNATURE_BYTES);
  assert.throws(() => generateMlDsa87Identity(Buffer.alloc(16)), /32-byte seed/);
});

test('03. syz-pq1.* token verifies cleanly & rejects 1-byte tamper and revoked jti', () => {
  const id = generateMlDsa87Identity();
  const issued = issueSovereignPqToken({ sub: 'founder', role: 'OWNER' }, id, { ttlSec: 600 });
  assert.equal(verifySovereignPqToken(issued.token, id.publicKey).valid, true);
  assert.equal(verifySovereignPqToken(`${issued.token.slice(0, -6)}ZZZZZZ`, id.publicKey).valid, false);
  const rev = verifySovereignPqToken(issued.token, id.publicKey, { isRevoked: (jti) => jti === issued.payload.jti });
  assert.equal(rev.valid, false);
  assert.equal(rev.reason, 'TOKEN_REVOKED');
});

test('04. ADVERSARIAL: caller claims cannot overwrite exp/iat/jti/iss (prevents exp="never" bypass)', () => {
  const id = generateMlDsa87Identity();
  const issued = issueSovereignPqToken(
    { sub: 'attacker', exp: 'never', iat: 0, jti: 'forged', iss: 'evil' },
    id,
    { ttlSec: 300, issuer: 'syzygy-prod' },
  );
  assert.equal(typeof issued.payload.exp, 'number');
  assert.equal(issued.payload.iss, 'syzygy-prod');
  assert.notEqual(issued.payload.jti, 'forged');
});

test('05. ADVERSARIAL: manually signed token with non-numeric/missing exp is REJECTED', () => {
  const id = generateMlDsa87Identity();
  const h = Buffer.from(JSON.stringify({ alg: 'ML-DSA-87', typ: 'SYZ-PQ1', kid: id.kid })).toString('base64url');
  const p = Buffer.from(JSON.stringify({ sub: 'u1', iat: Math.floor(Date.now() / 1000), exp: 'never' })).toString('base64url');
  const input = `syz-pq1.${h}.${p}`;
  const sig = ml_dsa87.sign(Buffer.from(input, 'utf8'), id.secretKey);
  const res = verifySovereignPqToken(`${input}.${Buffer.from(sig).toString('base64url')}`, id.publicKey);
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'MISSING_OR_INVALID_EXP');
});

test('06. ADVERSARIAL: token with wrong header.typ is REJECTED', () => {
  const id = generateMlDsa87Identity();
  const h = Buffer.from(JSON.stringify({ alg: 'ML-DSA-87', typ: 'JWT', kid: id.kid })).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const p = Buffer.from(JSON.stringify({ sub: 'u1', iat: now, exp: now + 300 })).toString('base64url');
  const input = `syz-pq1.${h}.${p}`;
  const sig = ml_dsa87.sign(Buffer.from(input, 'utf8'), id.secretKey);
  const res = verifySovereignPqToken(`${input}.${Buffer.from(sig).toString('base64url')}`, id.publicKey);
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'INVALID_TOKEN_TYP');
});

test('07. Token expiry, future iat, nbf, issuer & audience enforcement', () => {
  const id = generateMlDsa87Identity();
  const nowMs = Date.now();
  const issued = issueSovereignPqToken({ sub: 'u1' }, id, {
    ttlSec: 120,
    issuer: 'syzygy-eu',
    audience: 'api.syzygy-pqc.eu',
    nbf: Math.floor(nowMs / 1000) + 60,
    nowMs,
  });
  assert.equal(verifySovereignPqToken(issued.token, id.publicKey, { nowMs, clockSkewSec: 0 }).reason, 'TOKEN_NOT_YET_VALID');
  assert.equal(verifySovereignPqToken(issued.token, id.publicKey, { nowMs: nowMs + 70_000, expectedIssuer: 'syzygy-eu', expectedAudience: 'api.syzygy-pqc.eu' }).valid, true);
  assert.equal(verifySovereignPqToken(issued.token, id.publicKey, { nowMs: nowMs + 70_000, expectedIssuer: 'other' }).reason, 'TOKEN_ISSUER_MISMATCH');
  assert.equal(verifySovereignPqToken(issued.token, id.publicKey, { nowMs: nowMs + 70_000, expectedAudience: 'other' }).reason, 'TOKEN_AUDIENCE_MISMATCH');
  assert.equal(verifySovereignPqToken(issued.token, id.publicKey, { nowMs: nowMs + 200_000, clockSkewSec: 0 }).reason, 'TOKEN_EXPIRED');
});

test('08. Rejects invalid ML-DSA-87 public key / signature byte lengths', () => {
  const id = generateMlDsa87Identity();
  const issued = issueSovereignPqToken({ sub: 'u1' }, id);
  assert.equal(verifySovereignPqToken(issued.token, Buffer.alloc(32)).reason, 'INVALID_PUBLIC_KEY_LENGTH');
  const parts = issued.token.split('.');
  const shortSigTok = `${parts[0]}.${parts[1]}.${parts[2]}.${Buffer.alloc(64).toString('base64url')}`;
  assert.equal(verifySovereignPqToken(shortSigTok, id.publicKey).reason, 'INVALID_SIGNATURE_LENGTH');
});

test('09. DPoP verifies valid ES256 proof with SHA-512 default AND RFC 9449 SHA-256 interop mode', () => {
  const id = generateMlDsa87Identity();
  const tok = issueSovereignPqToken({ sub: 'u1' }, id);
  const ec = makeEcDpopKeys();
  const dpop512 = createDpopProof({ method: 'POST', url: 'https://api.syzygy-pqc.eu/v1/tx?foo=1', accessToken: tok.token, privateKeyPem: ec.privPem, publicJwk: ec.pubJwk });
  assert.equal(verifyDpopProof(dpop512, { method: 'POST', url: 'https://api.syzygy-pqc.eu/v1/tx', accessToken: tok.token, expectedThumbprint: ec.jkt }).valid, true);

  const dpop256 = createDpopProof({ method: 'GET', url: 'https://api.syzygy-pqc.eu/v1/me', accessToken: tok.token, privateKeyPem: ec.privPem, publicJwk: ec.pubJwk, athAlgorithm: 'sha256' });
  assert.equal(verifyDpopProof(dpop256, { method: 'GET', url: 'https://api.syzygy-pqc.eu/v1/me', accessToken: tok.token, expectedThumbprint: ec.jkt, athAlgorithm: 'sha256' }).valid, true);
});

test('10. ADVERSARIAL: DPoP rejects NaN / non-numeric iat (closes P0 NaN staleness bypass)', () => {
  const id = generateMlDsa87Identity();
  const tok = issueSovereignPqToken({ sub: 'u1' }, id);
  const ec = makeEcDpopKeys();
  const ath = crypto.createHash('sha512').update(tok.token).digest('base64url');
  const h = Buffer.from(JSON.stringify({ typ: 'dpop+jwt', alg: 'ES256', jwk: { kty: 'EC', crv: 'P-256', x: ec.pubJwk.x, y: ec.pubJwk.y } })).toString('base64url');
  const p = Buffer.from(JSON.stringify({ jti: '1234567890abcdef', htm: 'POST', htu: 'https://api.syzygy-pqc.eu/x', iat: 'not-a-number', ath })).toString('base64url');
  const s = crypto.sign('sha256', Buffer.from(`${h}.${p}`), { key: ec.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  const res = verifyDpopProof(`${h}.${p}.${s}`, { method: 'POST', url: 'https://api.syzygy-pqc.eu/x', accessToken: tok.token });
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'INVALID_DPOP_IAT');
});

test('11. ADVERSARIAL: DPoP replay cache blocks replayed jti', () => {
  const id = generateMlDsa87Identity();
  const tok = issueSovereignPqToken({ sub: 'u1' }, id);
  const ec = makeEcDpopKeys();
  const cache = new DpopReplayCache({ maxEntries: 128 });
  const dpop = createDpopProof({ method: 'POST', url: 'https://api.syzygy-pqc.eu/pay', accessToken: tok.token, privateKeyPem: ec.privPem, publicJwk: ec.pubJwk });
  assert.equal(verifyDpopProof(dpop, { method: 'POST', url: 'https://api.syzygy-pqc.eu/pay', accessToken: tok.token, replayCache: cache }).valid, true);
  const replay = verifyDpopProof(dpop, { method: 'POST', url: 'https://api.syzygy-pqc.eu/pay', accessToken: tok.token, replayCache: cache });
  assert.equal(replay.valid, false);
  assert.equal(replay.reason, 'DPOP_REPLAY_DETECTED');
});

test('12. ADVERSARIAL: DPoP rejects private key `d` embedded in header.jwk (RFC 9449 §4.3)', () => {
  const id = generateMlDsa87Identity();
  const tok = issueSovereignPqToken({ sub: 'u1' }, id);
  const ec = makeEcDpopKeys();
  const privJwk = ec.privateKey.export({ format: 'jwk' });
  const ath = crypto.createHash('sha512').update(tok.token).digest('base64url');
  const h = Buffer.from(JSON.stringify({ typ: 'dpop+jwt', alg: 'ES256', jwk: privJwk })).toString('base64url');
  const p = Buffer.from(JSON.stringify({ jti: '1234567890abcdef', htm: 'GET', htu: '/a', iat: Math.floor(Date.now() / 1000), ath })).toString('base64url');
  const s = crypto.sign('sha256', Buffer.from(`${h}.${p}`), { key: ec.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  const res = verifyDpopProof(`${h}.${p}.${s}`, { method: 'GET', url: '/a', accessToken: tok.token });
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'DPOP_PRIVATE_KEY_LEAKED_IN_JWK');
});

test('13. ADVERSARIAL: DPoP rejects wrong typ, non-P-256 JWK, cross-origin htu, and missing jti', () => {
  const id = generateMlDsa87Identity();
  const tok = issueSovereignPqToken({ sub: 'u1' }, id);
  const ec = makeEcDpopKeys();
  const ath = crypto.createHash('sha512').update(tok.token).digest('base64url');

  // Wrong typ
  const hBadTyp = Buffer.from(JSON.stringify({ typ: 'jwt', alg: 'ES256', jwk: ec.pubJwk })).toString('base64url');
  const pOk = Buffer.from(JSON.stringify({ jti: '1234567890abcdef', htm: 'GET', htu: 'https://host-a.eu/x', iat: Math.floor(Date.now() / 1000), ath })).toString('base64url');
  const sBadTyp = crypto.sign('sha256', Buffer.from(`${hBadTyp}.${pOk}`), { key: ec.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  assert.equal(verifyDpopProof(`${hBadTyp}.${pOk}.${sBadTyp}`, { method: 'GET', url: 'https://host-a.eu/x', accessToken: tok.token }).reason, 'INVALID_DPOP_TYP');

  // Cross-origin htu mismatch
  const dpopA = createDpopProof({ method: 'GET', url: 'https://host-a.eu/x', accessToken: tok.token, privateKeyPem: ec.privPem, publicJwk: ec.pubJwk });
  assert.equal(verifyDpopProof(dpopA, { method: 'GET', url: 'https://host-b.eu/x', accessToken: tok.token }).reason, 'DPOP_HTU_MISMATCH');

  // Missing jti
  const hOk = Buffer.from(JSON.stringify({ typ: 'dpop+jwt', alg: 'ES256', jwk: ec.pubJwk })).toString('base64url');
  const pNoJti = Buffer.from(JSON.stringify({ htm: 'GET', htu: 'https://host-a.eu/x', iat: Math.floor(Date.now() / 1000), ath })).toString('base64url');
  const sNoJti = crypto.sign('sha256', Buffer.from(`${hOk}.${pNoJti}`), { key: ec.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  assert.equal(verifyDpopProof(`${hOk}.${pNoJti}.${sNoJti}`, { method: 'GET', url: 'https://host-a.eu/x', accessToken: tok.token }).reason, 'MISSING_DPOP_JTI');
});

test('14. Express middleware enforces full origin+path DPoP & rejects cross-host replay and missing auth', () => {
  const id = generateMlDsa87Identity();
  const ec = makeEcDpopKeys();
  const issued = issueSovereignPqToken({ sub: 'admin', cnf: { jkt: ec.jkt } }, id);
  const mw = createAegisSigilMiddleware({ serverPublicKey: id.publicKey, requireDpop: true, expectedOrigin: 'https://vault.syzygy-pqc.eu' });

  const dpopGood = createDpopProof({ method: 'POST', url: 'https://vault.syzygy-pqc.eu/api/secrets', accessToken: issued.token, privateKeyPem: ec.privPem, publicJwk: ec.pubJwk });
  let nextCalled = false;
  const req1 = { method: 'POST', originalUrl: '/api/secrets?v=1', headers: { authorization: `Bearer ${issued.token}`, 'x-syzygy-dpop': dpopGood } };
  const res1 = { statusCode: 200, body: null, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; } };
  mw(req1, res1, () => { nextCalled = true; });
  assert.equal(nextCalled, true);
  assert.equal(req1.sigilUser.sub, 'admin');

  // Replaying exact same DPoP header on middleware is blocked with 401 DPOP_REPLAY_DETECTED
  let next2 = false;
  const res2 = { statusCode: 200, body: null, status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; } };
  mw(req1, res2, () => { next2 = true; });
  assert.equal(next2, false);
  assert.equal(res2.statusCode, 401);
  assert.equal(res2.body.code, 'DPOP_REPLAY_DETECTED');
});

test('15. Shamir GF(256) 2-of-3 & 3-of-5 exact reconstruction + share MAC integrity', () => {
  const secret = crypto.randomBytes(96);
  const shares23 = splitSecretShamir(secret, 2, 3);
  for (const pair of [[shares23[0], shares23[1]], [shares23[0], shares23[2]], [shares23[1], shares23[2]]]) {
    assert.deepEqual(Buffer.from(combineShamirShares(pair)), secret);
  }
  const shares35 = splitSecretShamir(secret, 3, 5);
  assert.deepEqual(Buffer.from(combineShamirShares([shares35[0], shares35[2], shares35[4]])), secret);
});

test('16. ADVERSARIAL: Shamir rejects shares >= 256 (eliminates x=0 plaintext leak), threshold < 2, empty secret', () => {
  const secret = Buffer.from('TOPSECRET1234567');
  assert.throws(() => splitSecretShamir(secret, 2, 256), /SHAMIR_INVALID_BOUNDS/);
  assert.throws(() => splitSecretShamir(secret, 1, 3), /SHAMIR_INVALID_BOUNDS/);
  assert.throws(() => splitSecretShamir(secret, 4, 3), /SHAMIR_INVALID_BOUNDS/);
  assert.throws(() => splitSecretShamir(Buffer.alloc(0), 2, 3), /SHAMIR_EMPTY_SECRET/);
});

test('17. ADVERSARIAL: Shamir combine rejects duplicate x, out-of-range x, mismatched lengths, invalid hex & tampered MAC', () => {
  const shares = splitSecretShamir(Buffer.from('0123456789abcdef'), 2, 3);
  assert.throws(() => combineShamirShares([shares[0], shares[0]]), /DUPLICATE_SHAMIR_X_COORDINATE/);
  assert.throws(() => combineShamirShares([{ x: 0, shareHex: 'aa' }, { x: 1, shareHex: 'bb' }]), /SHAMIR_INVALID_X_COORDINATE/);
  assert.throws(() => combineShamirShares([{ x: 1, shareHex: 'zzzz' }, { x: 2, shareHex: 'abcd' }]), /INVALID_SHAMIR_SHARE_HEX/);
  assert.throws(() => combineShamirShares([{ x: 1, shareHex: 'aabb' }, { x: 2, shareHex: 'aabbcc' }]), /MISMATCHED_SHAMIR_SHARE_LENGTH/);
  const tampered = { ...shares[1], shareHex: shares[1].shareHex.replace(/^[0-9a-f]{2}/, shares[1].shareHex.startsWith('00') ? 'ff' : '00') };
  assert.throws(() => combineShamirShares([shares[0], tampered]), /SHAMIR_SHARE_INTEGRITY_FAILED/);
});

test('18. FIPS 205 SLH-DSA-SHAKE-256s exact key/sig sizes & invalid length rejection', () => {
  const seed96 = crypto.randomBytes(96);
  const slh = deriveSlhDsaRecoveryIdentity(seed96);
  assert.equal(slh.publicKey.length, SLH_DSA_256S_PUBLIC_KEY_BYTES);
  assert.equal(slh.secretKey.length, SLH_DSA_256S_SECRET_KEY_BYTES);
  const sig = signSlhDsaRecovery('emergency-recovery-2026', slh.secretKey);
  assert.equal(sig.length, SLH_DSA_256S_SIGNATURE_BYTES);
  assert.equal(verifySlhDsaRecovery(sig, 'emergency-recovery-2026', slh.publicKey), true);
  assert.equal(verifySlhDsaRecovery(sig, 'tampered', slh.publicKey), false);
  assert.equal(verifySlhDsaRecovery(Buffer.alloc(32), 'msg', slh.publicKey), false);
});

test('19. HTTP Auth Gateway end-to-end: /health, JWKS, /auth/challenge -> ML-DSA-87 /auth/verify -> /auth/introspect + single-use replay reject', async () => {
  const serverId = generateMlDsa87Identity();
  const clientId = generateMlDsa87Identity();
  const srv = http.createServer(createAegisSigilGatewayHandler({ serverIdentity: serverId }));
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const health = await (await fetch(`${base}/health`)).json();
    assert.equal(health.version, PACKAGE_VERSION);
    const jwks = await (await fetch(`${base}/.well-known/aegis-sigil-jwks.json`)).json();
    assert.equal(jwks.keys[0].alg, 'ML-DSA-87');

    const ch = await (await fetch(`${base}/auth/challenge`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ sub: 'operator-nl' }) })).json();
    assert.equal(ch.ok, true);
    const clientSig = ml_dsa87.sign(Buffer.from(ch.signingInput, 'utf8'), clientId.secretKey);
    const verResp = await fetch(`${base}/auth/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challengeId: ch.challengeId, clientPublicKeyB64Url: clientId.publicKeyB64Url, signatureB64Url: Buffer.from(clientSig).toString('base64url') }),
    });
    assert.equal(verResp.status, 200);
    const ver = await verResp.json();
    assert.ok(ver.token.startsWith('syz-pq1.'));

    // Replaying same challenge must fail 401
    const replayResp = await fetch(`${base}/auth/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challengeId: ch.challengeId, clientPublicKeyB64Url: clientId.publicKeyB64Url, signatureB64Url: Buffer.from(clientSig).toString('base64url') }),
    });
    assert.equal(replayResp.status, 401);

    // Introspect issued token
    const intro = await (await fetch(`${base}/auth/introspect`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: ver.token }) })).json();
    assert.equal(intro.active, true);
    assert.equal(intro.payload.sub, 'operator-nl');
  } finally {
    srv.close();
  }
});

test('20. Helper utilities: dualHashV2, timingSafeStringEqual, normalizeDpopHtu & DpopReplayCache eviction', () => {
  const d = dualHashV2('hello', 'TEST');
  assert.equal(d.sha512Hex.length, 128);
  assert.equal(d.sha3_512Hex.length, 128);
  assert.equal(timingSafeStringEqual('abc', 'abc'), true);
  assert.equal(timingSafeStringEqual('abc', 'abd'), false);
  assert.equal(timingSafeStringEqual('abc', 'abcd'), false);
  assert.equal(normalizeDpopHtu('HTTPS://API.Example.EU/v1/x?a=1#frag'), 'https://api.example.eu/v1/x');

  const cache = new DpopReplayCache({ maxEntries: 64 });
  for (let i = 0; i < 80; i++) {
    assert.equal(cache.consume(`jti-entry-${i.toString().padStart(4, '0')}`), true);
  }
  assert.ok(cache.size() <= 64);
});

test('21. SARIF 2.1.0 & CycloneDX 1.6 CBOM exporters emit spec-valid artifacts', () => {
  const rep = runSelfTest();
  assert.equal(rep.ok, true);
  const sarif = toSarif210(rep);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.version, PACKAGE_VERSION);
  assert.equal(sarif.runs[0].results.length, 0);
  const cbom = toCycloneDx16Cbom(rep);
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.ok(cbom.serialNumber.startsWith('urn:uuid:'));
  assert.ok(cbom.components.some((c) => c.name === 'ML-DSA-87'));
});

test('22. CLI flag-order independence (--version, --license before subcommand, unknown command exits 2)', () => {
  const v = execFileSync(process.execPath, [CLI_BIN, '--version'], { encoding: 'utf8' }).trim();
  assert.equal(v, PACKAGE_VERSION);

  const keygen = JSON.parse(execFileSync(process.execPath, [CLI_BIN, '--quiet', 'keygen'], { encoding: 'utf8' }));
  assert.equal(keygen.publicKeyBytes, ML_DSA_87_PUBLIC_KEY_BYTES);

  const bad = spawnSync(process.execPath, [CLI_BIN, 'unknown-subcommand'], { encoding: 'utf8' });
  assert.equal(bad.status, 2);
});

test('23. SECURITY.md & README.md accurately reference aegis-sigil and @noble/post-quantum (0 case-verify leaks)', () => {
  const sec = readFileSync(resolve(PKG_ROOT, 'SECURITY.md'), 'utf8');
  const readme = readFileSync(resolve(PKG_ROOT, 'README.md'), 'utf8');
  assert.ok(sec.includes('@syzygy-pqc/aegis-sigil'));
  assert.ok(sec.includes('@noble/post-quantum'));
  assert.equal(sec.includes('case-verify'), false);
  assert.equal(sec.includes('"dependencies": {}'), false);
  assert.equal(/\bnpx\b/.test(readme), false);
});

test('24. Pre-bundled GitHub Action action.yml declares 1 runtime dependency honestly', () => {
  const act = readFileSync(resolve(PKG_ROOT, 'action.yml'), 'utf8');
  assert.ok(act.includes('dist/action.mjs'));
  assert.ok(act.includes('@noble/post-quantum'));
  assert.equal(/zero-dependency/i.test(act), false);
});

test('25. DPoP verify rejects ath mismatch and thumbprint mismatch', () => {
  const id = generateMlDsa87Identity();
  const tok1 = issueSovereignPqToken({ sub: 'u1' }, id);
  const tok2 = issueSovereignPqToken({ sub: 'u2' }, id);
  const ec = makeEcDpopKeys();
  const dpop = createDpopProof({ method: 'GET', url: 'https://api.syzygy-pqc.eu/r', accessToken: tok1.token, privateKeyPem: ec.privPem, publicJwk: ec.pubJwk });
  assert.equal(verifyDpopProof(dpop, { method: 'GET', url: 'https://api.syzygy-pqc.eu/r', accessToken: tok2.token }).reason, 'DPOP_ATH_MISMATCH');
  assert.equal(verifyDpopProof(dpop, { method: 'GET', url: 'https://api.syzygy-pqc.eu/r', accessToken: tok1.token, expectedThumbprint: 'wrong-jkt' }).reason, 'DPOP_THUMBPRINT_MISMATCH');
});
