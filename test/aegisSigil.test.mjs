import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  combineShamirShares,
  createAegisSigilMiddleware,
  createDpopProof,
  deriveSlhDsaRecoveryIdentity,
  generateMlDsa87Identity,
  issueSovereignPqToken,
  signSlhDsaRecovery,
  splitSecretShamir,
  verifyDpopProof,
  verifySlhDsaRecovery,
  verifySovereignPqToken,
} from '../src/index.mjs';

test('ML-DSA-87 syz-pq1.* token verifies cleanly and rejects 1-byte tamper & revoked JTI', () => {
  const server = generateMlDsa87Identity();
  const issued = issueSovereignPqToken({ sub: 'founder', role: 'OWNER' }, server, { ttlSec: 600 });
  assert.ok(issued.token.startsWith('syz-pq1.'));
  assert.equal(issued.signatureBytes, 4627);

  const ok = verifySovereignPqToken(issued.token, server.publicKey);
  assert.equal(ok.valid, true);
  assert.equal(ok.payload.sub, 'founder');

  const tampered = verifySovereignPqToken(`${issued.token.slice(0, -6)}ZZZZZZ`, server.publicKey);
  assert.equal(tampered.valid, false);

  const revoked = verifySovereignPqToken(issued.token, server.publicKey, {
    isRevoked: (jti) => jti === issued.payload.jti,
  });
  assert.equal(revoked.valid, false);
  assert.equal(revoked.reason, 'TOKEN_REVOKED');
});

test('PQ-DPoP binds HTTP method, path & access token and blocks stolen-token replay', () => {
  const server = generateMlDsa87Identity();
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const pubJwk = publicKey.export({ format: 'jwk' });
  const jkt = crypto
    .createHash('sha256')
    .update(JSON.stringify({ crv: pubJwk.crv, kty: pubJwk.kty, x: pubJwk.x, y: pubJwk.y }))
    .digest('base64url');
  const issued = issueSovereignPqToken({ sub: 'admin', cnf: { jkt } }, server);
  const dpop = createDpopProof({
    method: 'POST',
    urlPath: '/api/vault',
    accessToken: issued.token,
    privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    publicJwk: pubJwk,
  });

  const ok = verifyDpopProof(dpop, {
    method: 'POST',
    urlPath: '/api/vault',
    accessToken: issued.token,
    expectedThumbprint: jkt,
  });
  assert.equal(ok.valid, true);

  const wrongPath = verifyDpopProof(dpop, {
    method: 'POST',
    urlPath: '/api/delete-all',
    accessToken: issued.token,
    expectedThumbprint: jkt,
  });
  assert.equal(wrongPath.valid, false);

  // Middleware check
  const mw = createAegisSigilMiddleware({ serverPublicKey: server.publicKey, requireDpop: true });
  let nextCalled = false;
  const req = {
    method: 'POST',
    originalUrl: '/api/vault',
    headers: { authorization: `Bearer ${issued.token}`, 'x-syzygy-dpop': dpop },
  };
  const res = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json() {} };
  mw(req, res, () => { nextCalled = true; });
  assert.equal(nextCalled, true);
  assert.equal(req.sigilUser.sub, 'admin');
});

test('Shamir GF(256) 2-of-3 splits & reconstructs 96-byte FIPS 205 SLH-DSA-SHAKE-256s recovery key', () => {
  const seed96 = crypto.randomBytes(96);
  const shares = splitSecretShamir(seed96, 2, 3);
  for (const pair of [[shares[0], shares[1]], [shares[0], shares[2]], [shares[1], shares[2]]]) {
    const rec = combineShamirShares(pair);
    assert.deepEqual(Buffer.from(rec), seed96);
  }
  const slh = deriveSlhDsaRecoveryIdentity(combineShamirShares([shares[1], shares[2]]));
  const sig = signSlhDsaRecovery('emergency-recovery-2026', slh.secretKey);
  assert.equal(verifySlhDsaRecovery(sig, 'emergency-recovery-2026', slh.publicKey), true);
  assert.equal(verifySlhDsaRecovery(sig, 'tampered', slh.publicKey), false);
});
