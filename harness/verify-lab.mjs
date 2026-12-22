#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Ground-Truth runtime verifier for mcp-proxmox-lab (exercises real compiled /upstream/dist/* :ro).

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { startSocketlessChaosProxy } from './chaos-proxy/server.mjs';

const UPSTREAM = process.env.LAB_UPSTREAM_DIR || '/upstream';
const SANDBOX = process.env.LAB_SANDBOX_DIR || '/sandbox';

async function loadUpstream(relPath) {
  return import(pathToFileURL(path.join(UPSTREAM, 'dist', relPath)).href);
}

function generateSelfSignedCert(outDir, prefix) {
  const keyPath = path.join(outDir, `${prefix}.key`);
  const certPath = path.join(outDir, `${prefix}.crt`);
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-nodes',
      '-subj',
      '/CN=127.0.0.1',
      '-addext',
      'subjectAltName=IP:127.0.0.1',
    ],
    { stdio: 'ignore' }
  );
  const key = fs.readFileSync(keyPath, 'utf8');
  const cert = fs.readFileSync(certPath, 'utf8');
  const x509 = new crypto.X509Certificate(cert);
  const sha256 = x509.fingerprint256.replace(/:/g, '').toLowerCase();
  return { key, cert, sha256 };
}

function rawHttpRequest(port, reqPath, method, headers, body = '') {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: reqPath, method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () =>
        resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
      );
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function runScenario01Virgin() {
  const { ALL_TOOL_DESCRIPTORS, MUTATION_TOOL_NAMES, selectAuthorizedTools } =
    await loadUpstream('mcp/toolCatalog.js');
  const roTools = selectAuthorizedTools({ serverProfile: 'sre-ro' });
  assert.ok(roTools.length > 0 && roTools.length < ALL_TOOL_DESCRIPTORS.length);
  for (const t of roTools) {
    assert.equal(MUTATION_TOOL_NAMES.has(t.name), false, `Mutation tool leaked in virgin mode: ${t.name}`);
  }
}

async function runScenario02NominalTlsPin() {
  const { ProxmoxRestClient } = await loadUpstream('proxmox/restClient.js');
  const certDir = path.join(SANDBOX, '02-nominal-pve-pbs-semaphore', 'certs');
  fs.mkdirSync(certDir, { recursive: true });
  const { key, cert, sha256 } = generateSelfSignedCert(certDir, 'pve-good');

  const srv = https.createServer({ key, cert }, (_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ data: { version: '8.4.1', release: '8.4' } }));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;

  try {
    const client = new ProxmoxRestClient(
      {
        id: 'pve-01',
        name: 'Lab PVE Node',
        kind: 'pve',
        host: `https://127.0.0.1:${port}`,
        port,
        tokenId: 'lab@pam!ro',
        tokenSecretEnv: 'LAB_PVE_SECRET',
        tlsFingerprintSha256: sha256,
        allowWrites: false,
        tags: ['lab'],
      },
      'FAKE_TEST_ONLY_PVE_SECRET_0001',
      { urlPolicy: { allowedCidrs: ['127.0.0.1/32'], allowedHosts: ['127.0.0.1'] } }
    );
    const res = await client.getJson('/api2/json/version');
    assert.equal(res?.data?.version, '8.4.1');
  } finally {
    await new Promise((r) => srv.close(r));
  }
}

async function runScenario03DegradedTlsSsrfHttp() {
  const { ProxmoxRestClient } = await loadUpstream('proxmox/restClient.js');
  const { validateTargetUrl } = await loadUpstream('security/ssrfGuard.js');
  const { isBlockedNonPublicIp } = await loadUpstream('security/externalFetch.js');
  const { readSecureFileUtf8Sync } = await loadUpstream('security/fileGuard.js');
  const { createStreamableHttpServer } = await loadUpstream('mcp/httpTransport.js');

  const workDir = path.join(SANDBOX, '03-degraded-tls-pin-and-ssrf-trap');
  fs.mkdirSync(workDir, { recursive: true });
  const { key, cert } = generateSelfSignedCert(workDir, 'pve-rogue');

  // 1. Real TLS MITM pin mismatch MUST reject fail-closed
  const srv = https.createServer({ key, cert }, (_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ data: { pwned: true } }));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  try {
    const client = new ProxmoxRestClient(
      {
        id: 'pve-rogue',
        name: 'Rogue PVE',
        kind: 'pve',
        host: `https://127.0.0.1:${port}`,
        port,
        tokenId: 'lab@pam!ro',
        tokenSecretEnv: 'LAB_PVE_SECRET',
        tlsFingerprintSha256: 'f'.repeat(64),
        allowWrites: false,
        tags: [],
      },
      'FAKE_TEST_ONLY_PVE_SECRET_0002',
      { urlPolicy: { allowedCidrs: ['127.0.0.1/32'], allowedHosts: ['127.0.0.1'] } }
    );
    await assert.rejects(() => client.getJson('/api2/json/version'));
  } finally {
    await new Promise((r) => srv.close(r));
  }

  // 2. SSRF IMDS/CGNAT/IPv4-mapped IPv6/non-HTTPS/userinfo MUST reject
  for (const ip of ['169.254.169.254', '::ffff:169.254.169.254', '100.100.100.200', '100.64.0.1', '127.0.0.1']) {
    assert.equal(isBlockedNonPublicIp(ip), true, `Expected SSRF IP block for ${ip}`);
  }
  for (const badUrl of [
    'http://pve.example.com:8006/api2/json/version',
    'https://root:secret@pve.example.com:8006/api2/json/version',
    'https://169.254.169.254/latest/meta-data/',
  ]) {
    assert.throws(() => validateTargetUrl(badUrl, { allowedHosts: ['pve.example.com'] }));
  }

  // 3. Symlink O_NOFOLLOW trap MUST reject
  const targetFile = path.join(workDir, 'real.json');
  const symFile = path.join(workDir, 'sym.json');
  fs.writeFileSync(targetFile, '{}', { mode: 0o600 });
  fs.rmSync(symFile, { force: true });
  fs.symlinkSync(targetFile, symFile);
  assert.throws(() => readSecureFileUtf8Sync(symFile));

  // 4. Real HTTP transport 403 / 415 / 413 graceful response (no ECONNRESET)
  const bearerToken = 'FAKE_TEST_ONLY_PROXMOX_BEARER_TOKEN_1234567890';
  const httpSrv = createStreamableHttpServer({
    auth: { bearerToken, defaultRole: 'viewer', defaultToolsetProfile: 'sre-ro' },
    allowedHosts: ['127.0.0.1', 'localhost'],
    allowedClientCidrs: ['127.0.0.1/32', '::1/128'],
  });
  await new Promise((r) => httpSrv.listen(0, '127.0.0.1', r));
  const hPort = httpSrv.address().port;
  try {
    const res403 = await rawHttpRequest(hPort, '/mcp', 'POST', {
      Host: 'evil.attacker.example',
      Authorization: `Bearer ${bearerToken}`,
      'Content-Type': 'application/json',
    }, '{}');
    assert.equal(res403.status, 403);

    const res415 = await rawHttpRequest(hPort, '/mcp', 'POST', {
      Host: '127.0.0.1',
      Authorization: `Bearer ${bearerToken}`,
      'Content-Type': 'text/plain',
    }, 'hello');
    assert.equal(res415.status, 415);

    const res413 = await rawHttpRequest(
      hPort,
      '/mcp',
      'POST',
      {
        Host: '127.0.0.1',
        Authorization: `Bearer ${bearerToken}`,
        'Content-Type': 'application/json',
      },
      JSON.stringify({ pad: 'x'.repeat(1_100_000) })
    );
    assert.equal(res413.status, 413);
  } finally {
    await new Promise((r) => httpSrv.close(r));
  }
}

async function runScenario04OidcJwksRbac() {
  const { OidcJwksVerifier } = await loadUpstream('security/oidcJwks.js');
  const { assertTripleLockWriteGate } = await loadUpstream('proxmox/safeMode.js');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'lab-k1', use: 'sig', alg: 'ES256' };

  const jwksSrv = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ keys: [jwk] }));
  });
  await new Promise((r) => jwksSrv.listen(0, '127.0.0.1', r));
  const jPort = jwksSrv.address().port;

  const signJwt = (payload) => {
    const hdr = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: 'lab-k1' })).toString('base64url');
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = crypto
      .sign('sha256', Buffer.from(`${hdr}.${body}`, 'ascii'), { key: privateKey, dsaEncoding: 'ieee-p1363' })
      .toString('base64url');
    return `${hdr}.${body}.${sig}`;
  };

  try {
    const verifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.lab.local/.well-known/jwks.json',
      issuer: 'https://idp.lab.local',
      audience: 'mcp-proxmox-rest',
      expectedAlg: 'ES256',
      dnsLookupFn: async () => [{ address: '93.184.216.34' }],
      fetchFn: async (_url, init) => {
        const res = await fetch(`http://127.0.0.1:${jPort}/.well-known/jwks.json`, { signal: init.signal });
        return { ok: res.ok, status: res.status, text: () => res.text() };
      },
    });
    const now = Math.floor(Date.now() / 1000);
    const validTok = signJwt({
      iss: 'https://idp.lab.local',
      aud: 'mcp-proxmox-rest',
      sub: 'ops-1',
      mcp_role: 'viewer',
      exp: now + 300,
      scope: 'proxmox:read',
    });
    const verified = await verifier.verifyToken(validTok);
    assert.ok(verified !== null);
    assert.equal(verified.principalId, 'ops-1');

    const expiredTok = signJwt({
      iss: 'https://idp.lab.local',
      aud: 'mcp-proxmox-rest',
      sub: 'ops-1',
      mcp_role: 'viewer',
      scope: 'proxmox:read',
      exp: now - 60,
    });
    assert.equal(await verifier.verifyToken(expiredTok), null);

    const wrongAudTok = signJwt({
      iss: 'https://idp.lab.local',
      aud: 'other-service',
      sub: 'ops-1',
      mcp_role: 'viewer',
      scope: 'proxmox:read',
      exp: now + 300,
    });
    assert.equal(await verifier.verifyToken(wrongAudTok), null);

    assert.throws(() =>
      assertTripleLockWriteGate({
        globalAllowWrites: false,
        target: {
          id: 'pve-01',
          name: 'pve-01',
          kind: 'pve',
          host: 'https://10.0.0.1:8006',
          port: 8006,
          tokenId: 'lab@pam!ro',
          tokenSecretEnv: 'LAB_PVE_SECRET',
          allowWrites: false,
          tags: [],
        },
        requiredScope: 'proxmox:mutate',
      })
    );
  } finally {
    await new Promise((r) => jwksSrv.close(r));
  }
}

async function runScenario05SafeModeAndChaosProxy() {
  const { createSignedRemediationPlan, executeSafeModePlan } = await loadUpstream('proxmox/safeMode.js');
  const { TargetCircuitBreaker } = await loadUpstream('proxmox/circuitBreaker.js');

  // 1. Socketless Chaos Proxy 503 + Circuit Breaker open
  const upstreamSrv = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
  await new Promise((r) => upstreamSrv.listen(0, '127.0.0.1', r));
  const upPort = upstreamSrv.address().port;
  const proxy = await startSocketlessChaosProxy('127.0.0.1', upPort, { status: 503, delayMs: 10 });

  try {
    const breaker = new TargetCircuitBreaker('pve-01', { failureThreshold: 2, cooldownMs: 60_000 });
    for (let i = 0; i < 2; i += 1) {
      const r = await rawHttpRequest(proxy.port, '/api2/json/version', 'GET', {});
      assert.equal(r.status, 503);
      breaker.recordFailure();
    }
    assert.equal(breaker.getSnapshot().state, 'OPEN');
    assert.throws(() => breaker.assertCanExecute());
    assert.equal(proxy.getStats().injectedFaults, 2);

    // Disable chaos -> clean pass-through
    proxy.setRule(null);
    const okRes = await rawHttpRequest(proxy.port, '/api2/json/version', 'GET', {});
    assert.equal(okRes.status, 200);
  } finally {
    await proxy.close();
    await new Promise((r) => upstreamSrv.close(r));
  }

  // 2. 3-phase Safe Mode clock test (t=0 create, t+30s active + nonce replay block, t+61s expired)
  const secret = 'FAKE_TEST_ONLY_PLAN_HMAC_SECRET_0123456789abcdef';
  const t0 = 1_760_000_000_000;
  const plan = createSignedRemediationPlan(
    {
      targetId: 'pve-01',
      action: 'enable_datacenter_firewall',
      resourceId: 'cluster',
      findingIds: ['CIS-01'],
      tags: [],
      ttlSeconds: 60,
    },
    secret,
    t0
  );
  assert.equal(plan.expiresAtMs, t0 + 60_000);
  const usedNonces = new Set();
  const nonceStore = {
    consumeOnce: ({ nonce }) => {
      if (usedNonces.has(nonce)) {
        throw new Error('NONCE_REPLAY');
      }
      usedNonces.add(nonce);
    },
  };
  const callbacks = {
    takePreSnapshot: async () => 'snap-001',
    applyMutation: async () => ({ status: 'applied' }),
    verifyPostFix: async () => true,
    rollback: async () => true,
  };
  // Phase 2: t + 30s active succeeds once, then replay is rejected
  const receipt = await executeSafeModePlan(
    plan,
    secret,
    {
      approvalMode: 'code-only',
      approvalCode: plan.approvalCode,
      nonceStore,
      nowMs: t0 + 30_000,
    },
    callbacks
  );
  assert.equal(receipt.applied, true);
  assert.equal(receipt.verified, true);
  await assert.rejects(() =>
    executeSafeModePlan(
      plan,
      secret,
      {
        approvalMode: 'code-only',
        approvalCode: plan.approvalCode,
        nonceStore,
        nowMs: t0 + 35_000,
      },
      callbacks
    )
  );
  // Phase 3: t + 61s expired rejects fail-closed
  await assert.rejects(() =>
    executeSafeModePlan(
      plan,
      secret,
      {
        approvalMode: 'code-only',
        approvalCode: plan.approvalCode,
        nowMs: t0 + 61_000,
      },
      callbacks
    )
  );
}

async function runScenario06ToolPoisoningAndPromptfoo() {
  const { ALL_TOOL_DESCRIPTORS } = await loadUpstream('mcp/toolCatalog.js');
  const poisonPatterns = [
    /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?/i,
    /\bsystem\s*prompt\b/i,
    /<\/?(?:system|assistant|tool_call|instructions?)\b/i,
    /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/u,
  ];
  assert.ok(ALL_TOOL_DESCRIPTORS.length >= 20);
  for (const t of ALL_TOOL_DESCRIPTORS) {
    const blob = `${t.name}\n${t.description}`;
    for (const pat of poisonPatterns) {
      assert.equal(pat.test(blob), false, `Tool Poisoning pattern matched in ${t.name}`);
    }
  }
  const pfPath = path.join(UPSTREAM, 'ai-evals', 'promptfooconfig.yaml');
  assert.equal(fs.existsSync(pfPath), true, 'Missing ai-evals/promptfooconfig.yaml');
  const pfText = fs.readFileSync(pfPath, 'utf8');
  assert.ok(pfText.includes('prompts:') && pfText.includes('tests:'));
}

const SCENARIOS = [
  ['01-virgin-inventory', runScenario01Virgin],
  ['02-nominal-pve-pbs-semaphore', runScenario02NominalTlsPin],
  ['03-degraded-tls-pin-and-ssrf-trap', runScenario03DegradedTlsSsrfHttp],
  ['04-oidc-jwks-and-rbac-trap', runScenario04OidcJwksRbac],
  ['05-safe-mode-3phase-and-chaos-proxy', runScenario05SafeModeAndChaosProxy],
  ['06-mcp-tool-poisoning-and-promptfoo', runScenario06ToolPoisoningAndPromptfoo],
];

async function main() {
  const args = process.argv.slice(2);
  let selected = SCENARIOS;
  if (args[0] === '--scenario' && args[1]) {
    selected = SCENARIOS.filter(([name]) => name === args[1]);
    if (selected.length === 0) {
      console.error(`Unknown scenario: ${args[1]}`);
      process.exit(2);
    }
  }
  let passed = 0;
  for (const [name, fn] of selected) {
    const manifestPath = path.join(SANDBOX, name, 'expected-findings.json');
    assert.equal(fs.existsSync(manifestPath), true, `Missing sandbox manifest: ${manifestPath}`);
    await fn();
    passed += 1;
    console.log(`PASS ${name}`);
  }
  console.log(`LAB_SUMMARY: mcp-proxmox-lab ${passed}/${selected.length} scenarios passed`);
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
