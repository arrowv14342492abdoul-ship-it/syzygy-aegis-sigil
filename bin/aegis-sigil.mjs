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
 * @syzygy-pqc/aegis-sigil v1.2.0 CLI & HTTP Auth Gateway
 */

import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {
  PACKAGE_VERSION,
  createAegisSigilGatewayHandler,
  generateMlDsa87Identity,
  runSelfTest,
  toCycloneDx16Cbom,
  toSarif210,
} from '../src/index.mjs';

const VALUE_FLAGS = new Set(['--license', '--crl', '--sarif', '--cbom', '--port']);

function parseCliArgs(argv) {
  const flags = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok === '-h' || tok === '--help') {
      flags.help = true;
    } else if (tok === '-v' || tok === '--version') {
      flags.version = true;
    } else if (tok === '--json') {
      flags.json = true;
    } else if (tok === '--quiet') {
      flags.quiet = true;
    } else if (VALUE_FLAGS.has(tok) && i + 1 < argv.length) {
      flags[tok.slice(2)] = argv[++i];
    } else if (tok.startsWith('--') && tok.includes('=')) {
      const eqIdx = tok.indexOf('=');
      flags[tok.slice(2, eqIdx)] = tok.slice(eqIdx + 1);
    } else if (!tok.startsWith('-')) {
      positionals.push(tok);
    }
  }
  return { cmd: positionals[0] || null, flags };
}

function writeJsonFile(outPath, obj) {
  const abs = path.resolve(outPath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
}

function printUsage() {
  console.log(`@syzygy-pqc/aegis-sigil v${PACKAGE_VERSION} (Apache-2.0 Post-Quantum Auth SDK & HTTP Gateway)
Usage:
  aegis-sigil keygen                                Generate a FIPS 204 ML-DSA-87 signing identity
  aegis-sigil selftest [--sarif <f>] [--cbom <f>]   Run offline ML-DSA-87 + ES256 DPoP + Shamir SLH-DSA-256s test
  aegis-sigil serve [--port 8787]                   Start HTTP Auth Gateway (/health, /auth/challenge, /auth/verify, /auth/introspect)
  aegis-sigil --version                             Print package version
`);
}

const { cmd, flags } = parseCliArgs(process.argv.slice(2));

if (flags.version) {
  console.log(PACKAGE_VERSION);
  process.exit(0);
}

if (flags.help || !cmd) {
  printUsage();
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
  const report = runSelfTest();
  if (flags.sarif) writeJsonFile(flags.sarif, toSarif210(report));
  if (flags.cbom) writeJsonFile(flags.cbom, toCycloneDx16Cbom(report));
  if (flags.json) {
    console.log(JSON.stringify(report, null, 2));
  } else if (report.ok) {
    console.log(
      `[PASS] @syzygy-pqc/aegis-sigil v${PACKAGE_VERSION} selftest PASSED (${report.passedCount}/${report.totalCount}: ML-DSA-87 syz-pq1 + ES256 DPoP replay guard + Shamir 2-of-3 SLH-DSA-256s).`,
    );
  } else {
    console.error(`[FAIL] @syzygy-pqc/aegis-sigil v${PACKAGE_VERSION} selftest FAILED`);
  }
  process.exit(report.ok ? 0 : 1);
}

if (cmd === 'serve') {
  const port = Number(flags.port || process.env.PORT || 8787);
  const seedHex = (process.env.AEGIS_SIGIL_SEED_HEX || '').trim();
  const serverId =
    /^[0-9a-fA-F]{64}$/.test(seedHex)
      ? generateMlDsa87Identity(Buffer.from(seedHex, 'hex'))
      : generateMlDsa87Identity();
  const handler = createAegisSigilGatewayHandler({ serverIdentity: serverId });
  const srv = http.createServer(handler);
  srv.listen(port, '0.0.0.0', () => {
    console.log(`AEGIS-SIGIL PQC Auth Gateway v${PACKAGE_VERSION} listening on :${port} (kid=${serverId.kid}, persistentKey=${/^[0-9a-fA-F]{64}$/.test(seedHex)})`);
  });
} else {
  console.error(`[ERROR] Unknown command: "${cmd}"`);
  printUsage();
  process.exit(2);
}
