#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'aegis-sigil', starterSkuId: 'syz-aegis-sigil-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/aegis-sigil CLI & Standalone HTTP Auth Gateway
 */

import crypto from 'node:crypto';
import http from 'node:http';
import {
  PACKAGE_VERSION,
  combineShamirShares,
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

if (cmd === 'serve') {
  const port = Number(process.env.PORT || 8787);
  const serverId = generateMlDsa87Identity();
  const srv = http.createServer((req, res) => {
    if (req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'ok',
          service: '@syzygy-pqc/aegis-sigil-gateway',
          version: PACKAGE_VERSION,
          algorithm: 'FIPS-204-ML-DSA-87',
          kid: serverId.kid,
          publicKeyB64Url: serverId.publicKeyB64Url,
        }),
      );
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not Found' }));
  });
  srv.listen(port, '0.0.0.0', () => {
    console.log(`AEGIS-SIGIL PQC Auth Gateway listening on :${port} (kid=${serverId.kid})`);
  });
} else {
  console.log(`@syzygy-pqc/aegis-sigil v${PACKAGE_VERSION} (Apache-2.0 Zero-Password PQC Auth)
Usage:
  aegis-sigil keygen     Generate a FIPS 204 ML-DSA-87 signing identity
  aegis-sigil selftest   Run full ML-DSA-87 + PQ-DPoP + Shamir 2-of-3 SLH-DSA-256s test
  aegis-sigil serve      Start lightweight PQC Auth Gateway HTTP server (PORT=8787)
`);
}
