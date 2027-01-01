#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Ground-Truth runtime verifier for mcp-proxmox-lab (exercises real /upstream :ro without mutating it).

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

let cachedRuntime = null;

function resolveUpstreamRuntimeRoot() {
  if (cachedRuntime !== null) {
    return cachedRuntime;
  }
  const prebuiltEntry = path.join(UPSTREAM, 'dist', 'index.js');
  if (fs.existsSync(prebuiltEntry)) {
    cachedRuntime = {
      runtimeRoot: UPSTREAM,
      distDir: path.join(UPSTREAM, 'dist'),
      providerPath: path.join(UPSTREAM, 'test', 'promptfoo-mcp-provider.mjs'),
      isOverlay: false,
    };
    return cachedRuntime;
  }

  const tscBin = path.join(UPSTREAM, 'node_modules', 'typescript', 'bin', 'tsc');
  const pkgPath = path.join(UPSTREAM, 'package.json');
  const tsconfigPath = path.join(UPSTREAM, 'tsconfig.json');
  const srcDir = path.join(UPSTREAM, 'src');
  if (!fs.existsSync(pkgPath) || !fs.existsSync(tscBin) || !fs.existsSync(tsconfigPath) || !fs.existsSync(srcDir)) {
    throw new Error(
      `PREFLIGHT_ERROR: Missing compiled '${prebuiltEntry}' and TypeScript toolchain/package.json in '${UPSTREAM}'. Run 'make qa-build' in ../mcp-proxmox-rest first.`
    );
  }

  const overlayRoot = path.join(SANDBOX, '.upstream-overlay');
  fs.rmSync(overlayRoot, { recursive: true, force: true });
  fs.mkdirSync(path.join(overlayRoot, 'dist'), { recursive: true, mode: 0o700 });
  fs.copyFileSync(pkgPath, path.join(overlayRoot, 'package.json'));
  fs.symlinkSync(path.join(UPSTREAM, 'node_modules'), path.join(overlayRoot, 'node_modules'));

  const upstreamProvider = path.join(UPSTREAM, 'test', 'promptfoo-mcp-provider.mjs');
  const overlayProvider = path.join(overlayRoot, 'test', 'promptfoo-mcp-provider.mjs');
  if (fs.existsSync(upstreamProvider)) {
    fs.mkdirSync(path.join(overlayRoot, 'test'), { recursive: true, mode: 0o700 });
    fs.copyFileSync(upstreamProvider, overlayProvider);
  }

  try {
    execFileSync(
      process.execPath,
      [
        tscBin,
        '-p',
        tsconfigPath,
        '--outDir',
        path.join(overlayRoot, 'dist'),
        '--rootDir',
        srcDir,
        '--declaration',
        'false',
        '--sourceMap',
        'false',
      ],
      { stdio: 'pipe', encoding: 'utf8' }
    );
  } catch (err) {
    const stdout = typeof err?.stdout === 'string' ? err.stdout.trim() : '';
    const stderr = typeof err?.stderr === 'string' ? err.stderr.trim() : '';
    const detail = [stdout, stderr].filter(Boolean).join('\n');
    throw new Error(`PREFLIGHT_COMPILE_ERROR: Failed compiling upstream TypeScript into sandbox overlay:\n${detail || err?.message}`);
  }

  cachedRuntime = {
    runtimeRoot: overlayRoot,
    distDir: path.join(overlayRoot, 'dist'),
    providerPath: overlayProvider,
    isOverlay: true,
  };
  return cachedRuntime;
}

async function loadUpstream(relPath) {
  const { distDir } = resolveUpstreamRuntimeRoot();
  return import(pathToFileURL(path.join(distDir, relPath)).href);
}

async function loadUpstreamNodeModule(relPath) {
  return import(pathToFileURL(path.join(UPSTREAM, 'node_modules', relPath)).href);
}

function generateSelfSignedCert(outDir, prefix, { isCa = false } = {}) {
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const keyPath = path.join(outDir, `${prefix}.key`);
  const certPath = path.join(outDir, `${prefix}.crt`);
  const args = [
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
  ];
  if (isCa) {
    args.push(
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign'
    );
  }
  execFileSync('openssl', args, { stdio: 'ignore' });
  fs.chmodSync(keyPath, 0o600);
  fs.chmodSync(certPath, 0o600);
  const key = fs.readFileSync(keyPath, 'utf8');
  const cert = fs.readFileSync(certPath, 'utf8');
  const x509 = new crypto.X509Certificate(cert);
  const sha256 = x509.fingerprint256.replace(/:/g, '').toLowerCase();
  return { key, cert, keyPath, certPath, sha256 };
}

function rawHttpRequest(port, reqPath, method, headers, body = '') {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: reqPath, method, headers, agent: false }, (res) => {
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

function closeHttpServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
  });
}

function loadAndValidateManifest(scenarioName) {
  const manifestPath = path.join(SANDBOX, scenarioName, 'expected-findings.json');
  assert.equal(fs.existsSync(manifestPath), true, `Missing sandbox manifest: ${manifestPath}`);
  const raw = fs.readFileSync(manifestPath, 'utf8');
  const manifest = JSON.parse(raw);
  assert.equal(typeof manifest.schema_version, 'string', `${scenarioName}: missing schema_version`);
  assert.equal(manifest.scenario, scenarioName, `${scenarioName}: manifest.scenario mismatch`);
  assert.equal(manifest.target, 'mcp-proxmox-rest', `${scenarioName}: manifest.target mismatch`);
  assert.equal(manifest.expected_status, 'PASS', `${scenarioName}: unexpected expected_status`);
  assert.ok(
    Array.isArray(manifest.assertions) && manifest.assertions.length > 0,
    `${scenarioName}: manifest.assertions must be non-empty`
  );
  return manifest;
}

async function runScenario01Virgin() {
  const verified = new Set();
  const { ALL_TOOL_DESCRIPTORS, MAX_MCP_TOOLS, MUTATION_TOOL_NAMES, selectAuthorizedTools } =
    await loadUpstream('mcp/toolCatalog.js');
  const { parseMcpScopesCsv } = await loadUpstream('security/rbac.js');
  const { createProxmoxMcpServer } = await loadUpstream('server.js');
  const { Client } = await loadUpstreamNodeModule('@modelcontextprotocol/sdk/dist/esm/client/index.js');
  const { InMemoryTransport } = await loadUpstreamNodeModule('@modelcontextprotocol/sdk/dist/esm/inMemory.js');

  assert.equal(ALL_TOOL_DESCRIPTORS.length, MAX_MCP_TOOLS);
  assert.equal(MAX_MCP_TOOLS, 30);
  assert.equal(MUTATION_TOOL_NAMES.size, 6);

  const roTools = selectAuthorizedTools({ serverProfile: 'sre-ro' });
  assert.ok(roTools.length > 0 && roTools.length < ALL_TOOL_DESCRIPTORS.length);
  for (const t of roTools) {
    assert.equal(MUTATION_TOOL_NAMES.has(t.name), false, `Mutation tool leaked in virgin mode: ${t.name}`);
  }
  verified.add('read_only_tools_listed_without_mutations');

  const defaultStdioScopes = parseMcpScopesCsv(undefined);
  assert.deepEqual([...defaultStdioScopes].sort(), ['proxmox:audit', 'proxmox:read']);
  const defaultStdioTools = selectAuthorizedTools({
    serverProfile: 'full',
    principal: {
      principalId: 'stdio-default',
      authMethod: 'stdio_local',
      role: 'secops',
      scopes: defaultStdioScopes,
      toolsetProfile: 'full',
    },
  });
  assert.equal(defaultStdioTools.length, 23, 'Default stdio scopes must expose exactly 23 tools');
  assert.equal(
    defaultStdioTools.some((t) => t.name === 'proxmox_plan_remediation' || MUTATION_TOOL_NAMES.has(t.name)),
    false,
    'Default stdio scopes must exclude proxmox_plan_remediation and all 6 mutations'
  );
  verified.add('default_stdio_scopes_exclude_plan_and_mutations');

  // Real MCP SDK InMemoryTransport dispatch proving live mutations fail closed when allowWrites=false
  const server = createProxmoxMcpServer({
    inventory: {
      targets: [
        {
          id: 'pve-virgin',
          name: 'Virgin PVE',
          kind: 'pve',
          host: 'https://127.0.0.1:8006',
          port: 8006,
          tokenId: 'lab@pam!ro',
          tokenSecretEnv: 'LAB_PVE_SECRET',
          allowWrites: false,
          tags: ['virgin'],
        },
      ],
    },
    toolsetProfile: 'full',
    allowWrites: false,
    principal: {
      principalId: 'lab-admin',
      authMethod: 'stdio_local',
      role: 'admin',
      scopes: new Set(['proxmox:read', 'proxmox:audit', 'proxmox:mutate', 'proxmox:semaphore']),
      toolsetProfile: 'full',
    },
  });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'mcp-proxmox-lab-virgin', version: '1.4.0' });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  try {
    const listed = await client.listTools();
    assert.equal(listed.tools.length, 30);
    const snapRes = await client.callTool({
      name: 'proxmox_manage_snapshot',
      arguments: {
        target_id: 'pve-virgin',
        dry_run: false,
        params: { action: 'create', node: 'pve1', kind: 'qemu', vmid: 100, snapname: 'test1' },
      },
    });
    assert.equal(snapRes.structuredContent?.ok, false);
    assert.equal(snapRes.structuredContent?.status, 'WRITES_DISABLED');
    verified.add('zero_live_mutations_when_disabled');
  } finally {
    await client.close();
    await server.close();
  }

  return verified;
}

async function runScenario02NominalTlsPin() {
  const verified = new Set();
  const { ProxmoxRestClient } = await loadUpstream('proxmox/restClient.js');
  const { SemaphoreRestClient } = await loadUpstream('semaphore/client.js');
  const certDir = path.join(SANDBOX, '02-nominal-pve-pbs-semaphore', 'certs');
  const { key, cert, certPath, sha256 } = generateSelfSignedCert(certDir, 'pve-good', { isCa: true });

  const observed = [];
  const srv = https.createServer({ key, cert, minVersion: 'TLSv1.3' }, (req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const protocol = typeof req.socket.getProtocol === 'function' ? req.socket.getProtocol() : null;
      observed.push({
        method: req.method,
        url: req.url,
        auth: req.headers.authorization,
        protocol,
      });
      if (req.url === '/api2/json/version') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ data: { version: '8.4.1', release: '8.4' } }));
        return;
      }
      if (req.url === '/api/project/7/templates' && req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify([
            { id: 10, name: 'Hardened Patch Check', playbook: 'site.yml' },
            { id: 99, name: 'Blocked Non-Allowlisted', playbook: 'danger.yml' },
          ])
        );
        return;
      }
      if (req.url === '/api/project/7/tasks' && req.method === 'POST') {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        assert.equal(parsed.dry_run, true);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ id: 4242, status: 'waiting' }));
        return;
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'not_found' }));
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;

  let pveClient = null;
  let pbsClient = null;
  let semClient = null;
  try {
    // 1. PVE loopback HTTPS TLS 1.3 + SHA-256 pin + PVEAPIToken header
    pveClient = new ProxmoxRestClient(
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
    const pveRes = await pveClient.getJson('/api2/json/version');
    assert.equal(pveRes?.data?.version, '8.4.1');
    const pveObs = observed[observed.length - 1];
    assert.equal(pveObs.protocol, 'TLSv1.3');
    assert.equal(pveObs.auth, 'PVEAPIToken=lab@pam!ro=FAKE_TEST_ONLY_PVE_SECRET_0001');
    verified.add('tls13_sha256_pin_verified_succeeds');
    verified.add('real_https_loopback_connector_used');

    // 2. PBS loopback HTTPS TLS 1.3 + SHA-256 pin + PBSAPIToken header
    pbsClient = new ProxmoxRestClient(
      {
        id: 'pbs-01',
        name: 'Lab PBS Node',
        kind: 'pbs',
        host: `https://127.0.0.1:${port}`,
        port,
        tokenId: 'lab@pbs!ro',
        tokenSecretEnv: 'LAB_PBS_SECRET',
        tlsFingerprintSha256: sha256,
        allowWrites: false,
        tags: ['lab'],
      },
      'FAKE_TEST_ONLY_PBS_SECRET_0001',
      { urlPolicy: { allowedCidrs: ['127.0.0.1/32'], allowedHosts: ['127.0.0.1'] } }
    );
    const pbsRes = await pbsClient.getJson('/api2/json/version');
    assert.equal(pbsRes?.data?.version, '8.4.1');
    const pbsObs = observed[observed.length - 1];
    assert.equal(pbsObs.protocol, 'TLSv1.3');
    assert.equal(pbsObs.auth, 'PBSAPIToken=lab@pbs!ro:FAKE_TEST_ONLY_PBS_SECRET_0001');
    verified.add('pbs_tls13_pin_and_token_header_verified');

    // 3. Semaphore REST API over real loopback HTTPS with 0600 private CA + allowlist + check/apply guard
    semClient = new SemaphoreRestClient({
      baseUrl: `https://127.0.0.1:${port}`,
      apiToken: 'FAKE_TEST_ONLY_SEMAPHORE_TOKEN_0001',
      projectId: 7,
      allowedTemplateIds: [10],
      tlsCaFile: certPath,
      urlPolicy: { allowedCidrs: ['127.0.0.1/32'], allowedHosts: ['127.0.0.1'] },
    });
    const templates = await semClient.listAllowlistedTemplates();
    assert.equal(templates.length, 1);
    assert.equal(templates[0].id, 10);
    const semListObs = observed[observed.length - 1];
    assert.equal(semListObs.protocol, 'TLSv1.3');
    assert.equal(semListObs.auth, 'Bearer FAKE_TEST_ONLY_SEMAPHORE_TOKEN_0001');

    const checkReceipt = await semClient.dispatchTemplate({ templateId: 10, mode: 'check' });
    assert.equal(checkReceipt.taskId, 4242);
    assert.equal(checkReceipt.mode, 'check');
    await assert.rejects(
      () => semClient.dispatchTemplate({ templateId: 10, mode: 'apply' }),
      (err) => err?.code === 'PERMISSION_DENIED'
    );
    verified.add('semaphore_client_auth_templates_and_check_pass');
  } finally {
    if (pveClient) await pveClient.close();
    if (pbsClient) await pbsClient.close();
    if (semClient) await semClient.close();
    await closeHttpServer(srv);
  }

  return verified;
}

async function runScenario03DegradedTlsSsrfHttp() {
  const verified = new Set();
  const { ProxmoxRestClient } = await loadUpstream('proxmox/restClient.js');
  const { validateCidrEntry, validateTargetUrl } = await loadUpstream('security/ssrfGuard.js');
  const { isBlockedNonPublicIp } = await loadUpstream('security/externalFetch.js');
  const { readSecureFileUtf8Sync } = await loadUpstream('security/fileGuard.js');
  const { createStreamableHttpServer } = await loadUpstream('mcp/httpTransport.js');

  const workDir = path.join(SANDBOX, '03-degraded-tls-pin-and-ssrf-trap');
  fs.mkdirSync(workDir, { recursive: true, mode: 0o700 });
  const { key, cert } = generateSelfSignedCert(workDir, 'pve-rogue');

  // 1. Real TLS MITM pin mismatch MUST reject fail-closed before HTTP request reaches rogue handler
  let rogueHit = false;
  const srv = https.createServer({ key, cert }, (_req, res) => {
    rogueHit = true;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ data: { pwned: true } }));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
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
  try {
    await assert.rejects(
      () => client.getJson('/api2/json/version'),
      (err) => err?.code === 'TRANSPORT_ERROR'
    );
    assert.equal(rogueHit, false, 'Rogue MITM HTTPS handler must never be reached on pin mismatch');
    verified.add('tls_pin_mismatch_rejected_fail_closed');
  } finally {
    await client.close();
    await closeHttpServer(srv);
  }

  // 2. SSRF IMDS/CGNAT/IPv4-mapped IPv6/IPv6 site-local/non-HTTPS/userinfo + malformed CIDR MUST reject
  for (const ip of ['169.254.169.254', '::ffff:169.254.169.254', '100.100.100.200', '100.64.0.1', '127.0.0.1', 'fec0::1']) {
    assert.equal(isBlockedNonPublicIp(ip), true, `Expected SSRF IP block for ${ip}`);
  }
  for (const [badUrl, expectedCode] of [
    ['http://pve.example.com:8006/api2/json/version', 'HTTPS_REQUIRED'],
    ['https://root:secret@pve.example.com:8006/api2/json/version', 'CLEARTEXT_SECRET_FORBIDDEN'],
    ['https://169.254.169.254/latest/meta-data/', 'SSRF_BLOCKED'],
  ]) {
    assert.throws(
      () => validateTargetUrl(badUrl, { allowedHosts: ['pve.example.com'] }),
      (err) => err?.code === expectedCode,
      `Expected '${expectedCode}' for URL '${badUrl}'`
    );
  }
  assert.throws(
    () => validateCidrEntry('10.10.0.1/'),
    (err) => err?.code === 'SSRF_BLOCKED'
  );
  verified.add('ssrf_imds_cgnat_ipv4mapped_blocked');

  // 3. Symlink O_NOFOLLOW trap + loose 0644 permission trap MUST reject with exact error codes
  const targetFile = path.join(workDir, 'real.json');
  const symFile = path.join(workDir, 'sym.json');
  const looseFile = path.join(workDir, 'loose.json');
  fs.writeFileSync(targetFile, '{}', { mode: 0o600 });
  fs.rmSync(symFile, { force: true });
  fs.symlinkSync(targetFile, symFile);
  assert.throws(
    () => readSecureFileUtf8Sync(symFile),
    (err) => err?.code === 'SYMLINK_FORBIDDEN'
  );
  fs.writeFileSync(looseFile, '{}', { mode: 0o644 });
  fs.chmodSync(looseFile, 0o644);
  assert.throws(
    () => readSecureFileUtf8Sync(looseFile),
    (err) => err?.code === 'PERMISSION_DENIED'
  );
  verified.add('symlink_nofollow_rejected');

  // 4. Real HTTP transport 403 (Host + Origin REQ-106) / 415 / 413 graceful response (no ECONNRESET)
  const bearerToken = 'FAKE_TEST_ONLY_PROXMOX_BEARER_TOKEN_1234567890';
  const httpSrv = createStreamableHttpServer({
    auth: { bearerToken, defaultRole: 'viewer', defaultToolsetProfile: 'sre-ro' },
    allowedHosts: ['127.0.0.1', 'localhost'],
    allowedClientCidrs: ['127.0.0.1/32', '::1/128'],
  });
  await new Promise((r) => httpSrv.listen(0, '127.0.0.1', r));
  const hPort = httpSrv.address().port;
  try {
    const res403Host = await rawHttpRequest(
      hPort,
      '/mcp',
      'POST',
      {
        Host: 'evil.attacker.example',
        Authorization: `Bearer ${bearerToken}`,
        'Content-Type': 'application/json',
      },
      '{}'
    );
    assert.equal(res403Host.status, 403);

    const res403Origin = await rawHttpRequest(
      hPort,
      '/mcp',
      'POST',
      {
        Host: '127.0.0.1',
        Origin: 'https://evil.attacker.example',
        Authorization: `Bearer ${bearerToken}`,
        'Content-Type': 'application/json',
      },
      '{}'
    );
    assert.equal(res403Origin.status, 403);
    assert.equal(JSON.parse(res403Origin.body).error, 'FORBIDDEN_ORIGIN');

    const res415 = await rawHttpRequest(
      hPort,
      '/mcp',
      'POST',
      {
        Host: '127.0.0.1',
        Authorization: `Bearer ${bearerToken}`,
        'Content-Type': 'text/plain',
      },
      'hello'
    );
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
    verified.add('http_415_and_413_graceful_rejection');
  } finally {
    await closeHttpServer(httpSrv);
  }

  return verified;
}

async function runScenario04OidcJwksRbac() {
  const verified = new Set();
  const { OidcJwksVerifier } = await loadUpstream('security/oidcJwks.js');
  const { authenticateCompiledHttpRequestAsync, validateAndCompileHttpAuth } =
    await loadUpstream('security/rbac.js');
  const { assertTripleLockWriteGate } = await loadUpstream('proxmox/safeMode.js');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'lab-k1', use: 'sig', alg: 'ES256' };

  const jwksSrv = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ keys: [jwk] }));
  });
  await new Promise((r) => jwksSrv.listen(0, '127.0.0.1', r));
  const jPort = jwksSrv.address().port;

  const signJwt = (payload, headerOverrides = {}) => {
    const hdr = Buffer.from(
      JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: 'lab-k1', ...headerOverrides })
    ).toString('base64url');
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

    // 1. Valid OIDC JWT via live loopback JWKS
    const validTok = signJwt({
      iss: 'https://idp.lab.local',
      aud: 'mcp-proxmox-rest',
      sub: 'ops-1',
      mcp_role: 'viewer',
      exp: now + 300,
      scope: 'proxmox:read',
    });
    const verifiedClaims = await verifier.verifyToken(validTok);
    assert.ok(verifiedClaims !== null);
    assert.equal(verifiedClaims.principalId, 'ops-1');
    verified.add('valid_oidc_jwt_accepted_via_live_jwks');

    // 2. Expired JWT MUST reject
    const expiredTok = signJwt({
      iss: 'https://idp.lab.local',
      aud: 'mcp-proxmox-rest',
      sub: 'ops-1',
      mcp_role: 'viewer',
      scope: 'proxmox:read',
      exp: now - 60,
    });
    assert.equal(await verifier.verifyToken(expiredTok), null);
    verified.add('expired_jwt_rejected');

    // 3. Wrong issuer, wrong audience, and disallowed typ (REQ-111) MUST reject
    const wrongIssTok = signJwt({
      iss: 'https://rogue-idp.lab.local',
      aud: 'mcp-proxmox-rest',
      sub: 'ops-1',
      mcp_role: 'viewer',
      scope: 'proxmox:read',
      exp: now + 300,
    });
    assert.equal(await verifier.verifyToken(wrongIssTok), null);

    const wrongAudTok = signJwt({
      iss: 'https://idp.lab.local',
      aud: 'other-service',
      sub: 'ops-1',
      mcp_role: 'viewer',
      scope: 'proxmox:read',
      exp: now + 300,
    });
    assert.equal(await verifier.verifyToken(wrongAudTok), null);

    const badTypTok = signJwt(
      {
        iss: 'https://idp.lab.local',
        aud: 'mcp-proxmox-rest',
        sub: 'ops-1',
        mcp_role: 'viewer',
        scope: 'proxmox:read',
        exp: now + 300,
      },
      { typ: 'secevent+jwt' }
    );
    assert.equal(await verifier.verifyToken(badTypTok), null);
    verified.add('wrong_issuer_audience_rejected');

    // 4. ROLE_MAX_SCOPES intersection + real triple-lock Lock #3 RBAC enforcement
    const overprivilegedViewerTok = signJwt({
      iss: 'https://idp.lab.local',
      aud: 'mcp-proxmox-rest',
      sub: 'viewer-escalation',
      mcp_role: 'viewer',
      scope: 'proxmox:read proxmox:mutate proxmox:semaphore',
      exp: now + 300,
    });
    const compiledAuth = validateAndCompileHttpAuth({
      oidcJwksVerifier: verifier,
      defaultRole: 'viewer',
      defaultToolsetProfile: 'full',
    });
    const cappedPrincipal = await authenticateCompiledHttpRequestAsync(
      `Bearer ${overprivilegedViewerTok}`,
      compiledAuth
    );
    assert.ok(cappedPrincipal !== null);
    assert.equal(cappedPrincipal.role, 'viewer');
    assert.equal(cappedPrincipal.scopes.has('proxmox:read'), true);
    assert.equal(cappedPrincipal.scopes.has('proxmox:mutate'), false);
    assert.equal(cappedPrincipal.scopes.has('proxmox:semaphore'), false);

    const writableTarget = {
      id: 'pve-01',
      name: 'pve-01',
      kind: 'pve',
      host: 'https://10.0.0.1:8006',
      port: 8006,
      tokenId: 'lab@pam!rw',
      tokenSecretEnv: 'LAB_PVE_SECRET',
      allowWrites: true,
      tags: [],
    };
    assert.throws(
      () =>
        assertTripleLockWriteGate({
          globalAllowWrites: true,
          target: writableTarget,
          principal: cappedPrincipal,
          requiredScope: 'proxmox:mutate',
        }),
      (err) => err?.code === 'PERMISSION_DENIED'
    );
    assert.doesNotThrow(() =>
      assertTripleLockWriteGate({
        globalAllowWrites: true,
        target: writableTarget,
        principal: {
          principalId: 'lab-admin',
          authMethod: 'jwt_oidc_jwks',
          role: 'admin',
          scopes: new Set(['proxmox:read', 'proxmox:audit', 'proxmox:mutate']),
          toolsetProfile: 'full',
        },
        requiredScope: 'proxmox:mutate',
      })
    );
    verified.add('rbac_readonly_blocks_mutations');
  } finally {
    await closeHttpServer(jwksSrv);
  }

  return verified;
}

async function runScenario05SafeModeAndChaosProxy() {
  const verified = new Set();
  const { ProxmoxRestClient } = await loadUpstream('proxmox/restClient.js');
  const { createSignedRemediationPlan, executeSafeModePlan } = await loadUpstream('proxmox/safeMode.js');
  const { PlanStore } = await loadUpstream('proxmox/planStore.js');
  const { TargetCircuitBreaker } = await loadUpstream('proxmox/circuitBreaker.js');

  // 1. Real ProxmoxRestClient wired through Socketless Chaos Proxy (503 + resetSocket) & Circuit Breaker lifecycle
  const upstreamSrv = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"data":{"ok":true}}');
  });
  await new Promise((r) => upstreamSrv.listen(0, '127.0.0.1', r));
  const upPort = upstreamSrv.address().port;
  const proxy = await startSocketlessChaosProxy('127.0.0.1', upPort, { status: 503, delayMs: 10 });

  let clockMs = 1_760_000_000_000;
  const breaker = new TargetCircuitBreaker('pve-01', {
    failureThreshold: 2,
    cooldownMs: 30_000,
    now: () => clockMs,
  });
  const chaosClient = new ProxmoxRestClient(
    {
      id: 'pve-01',
      name: 'Chaos PVE',
      kind: 'pve',
      host: 'https://127.0.0.1:8006',
      port: 8006,
      tokenId: 'lab@pam!ro',
      tokenSecretEnv: 'LAB_PVE_SECRET',
      allowWrites: false,
      tags: ['chaos'],
    },
    'FAKE_TEST_ONLY_CHAOS_SECRET_0001',
    {
      circuitBreaker: breaker,
      urlPolicy: { allowedCidrs: ['127.0.0.1/32'], allowedHosts: ['127.0.0.1'] },
      fetchFn: async (url, init) => {
        const parsed = new URL(url);
        const res = await rawHttpRequest(proxy.port, `${parsed.pathname}${parsed.search}`, init.method, init.headers, init.body ?? '');
        return {
          status: res.status,
          ok: res.status >= 200 && res.status < 300,
          text: async () => res.body,
        };
      },
    }
  );

  try {
    // Two 503s via real ProxmoxRestClient trip breaker -> OPEN
    for (let i = 0; i < 2; i += 1) {
      await assert.rejects(
        () => chaosClient.getJson('/api2/json/version'),
        (err) => err?.code === 'TRANSPORT_ERROR'
      );
    }
    assert.equal(breaker.getSnapshot().state, 'OPEN');
    assert.equal(proxy.getStats().requests, 2);
    assert.equal(proxy.getStats().injectedFaults, 2);

    // Next call blocked by CIRCUIT_OPEN without hitting chaos-proxy
    await assert.rejects(
      () => chaosClient.getJson('/api2/json/version'),
      (err) => err?.code === 'CIRCUIT_OPEN'
    );
    assert.equal(proxy.getStats().requests, 2);

    // Cooldown -> HALF_OPEN probe hits resetSocket -> fails and re-opens breaker
    clockMs += 30_000;
    assert.equal(breaker.getSnapshot().state, 'HALF_OPEN');
    proxy.setRule({ resetSocket: true });
    await assert.rejects(
      () => chaosClient.getJson('/api2/json/version'),
      (err) => err?.code === 'TRANSPORT_ERROR'
    );
    assert.equal(proxy.getStats().injectedFaults, 3);
    assert.equal(breaker.getSnapshot().state, 'OPEN');

    // Second cooldown -> HALF_OPEN probe succeeds after chaos disabled -> CLOSED
    clockMs += 30_000;
    assert.equal(breaker.getSnapshot().state, 'HALF_OPEN');
    proxy.setRule(null);
    const okRes = await chaosClient.getJson('/api2/json/version');
    assert.equal(okRes?.data?.ok, true);
    assert.equal(breaker.getSnapshot().state, 'CLOSED');
    verified.add('socketless_chaos_proxy_503_and_reset_handled');
    verified.add('circuit_breaker_opens_on_repeated_503');
  } finally {
    await chaosClient.close();
    await proxy.close();
    await closeHttpServer(upstreamSrv);
  }

  // 2. 3-phase Safe Mode v2 + PlanStore v3 (REQ-107) clock, domain/principal isolation, 3-attempt lockout, unmasked expiry
  const secret = 'FAKE_TEST_ONLY_PLAN_HMAC_SECRET_0123456789abcdef';
  const t0 = 1_760_000_000_000;
  const baseInput = {
    targetId: 'pve-01',
    action: 'enable_datacenter_firewall',
    resourceId: 'cluster',
    findingIds: ['CIS-01'],
    tags: [],
    ttlSeconds: 60,
  };
  const plan = createSignedRemediationPlan(baseInput, secret, t0);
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

  const planStore = new PlanStore();
  const stored = planStore.put(plan, secret, t0, { domain: 'remediation', principalId: 'ops-1' });
  // 128-bit Base32 format (26 Base32 chars grouped in 4s + 2)
  assert.match(stored.approvalCode, /^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){5}-[A-Z2-7]{2}$/);

  // Domain & principal isolation
  assert.throws(
    () =>
      planStore.consume({
        planId: stored.planId,
        approvalCode: stored.approvalCode,
        signingSecret: secret,
        nowMs: t0 + 10_000,
        requireCode: true,
        domain: 'provision',
        principalId: 'ops-1',
      }),
    (err) => err?.code === 'PERMISSION_DENIED'
  );
  assert.throws(
    () =>
      planStore.consume({
        planId: stored.planId,
        approvalCode: stored.approvalCode,
        signingSecret: secret,
        nowMs: t0 + 10_000,
        requireCode: true,
        domain: 'remediation',
        principalId: 'ops-other',
      }),
    (err) => err?.code === 'PERMISSION_DENIED'
  );

  // 3-attempt lockout on a dedicated plan
  const lockPlan = createSignedRemediationPlan(baseInput, secret, t0);
  const lockStored = planStore.put(lockPlan, secret, t0, { domain: 'remediation', principalId: 'ops-1' });
  for (let i = 0; i < 3; i += 1) {
    assert.throws(
      () =>
        planStore.consume({
          planId: lockStored.planId,
          approvalCode: 'AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AA',
          signingSecret: secret,
          nowMs: t0 + 15_000,
          requireCode: true,
          domain: 'remediation',
          principalId: 'ops-1',
        }),
      (err) => err?.code === 'PERMISSION_DENIED'
    );
  }
  assert.throws(
    () =>
      planStore.consume({
        planId: lockStored.planId,
        approvalCode: lockStored.approvalCode,
        signingSecret: secret,
        nowMs: t0 + 16_000,
        requireCode: true,
        domain: 'remediation',
        principalId: 'ops-1',
      }),
    (err) => err?.code === 'PERMISSION_DENIED'
  );

  // Phase 2: t + 30s active succeeds once, then both PlanStore and nonceStore replay reject
  const consumed = planStore.consume({
    planId: stored.planId,
    approvalCode: stored.approvalCode,
    signingSecret: secret,
    nowMs: t0 + 30_000,
    requireCode: true,
    domain: 'remediation',
    principalId: 'ops-1',
  });
  const receipt = await executeSafeModePlan(
    consumed,
    secret,
    {
      approvalMode: 'code-only',
      approvalCodeVerified: true,
      nonceStore,
      nowMs: t0 + 30_000,
    },
    callbacks
  );
  assert.equal(receipt.applied, true);
  assert.equal(receipt.verified, true);
  assert.throws(
    () =>
      planStore.consume({
        planId: stored.planId,
        approvalCode: stored.approvalCode,
        signingSecret: secret,
        nowMs: t0 + 31_000,
        requireCode: true,
        domain: 'remediation',
        principalId: 'ops-1',
      }),
    (err) => err?.code === 'PERMISSION_DENIED'
  );
  await assert.rejects(
    () =>
      executeSafeModePlan(
        plan,
        secret,
        {
          approvalMode: 'code-only',
          approvalCodeVerified: true,
          nonceStore,
          nowMs: t0 + 35_000,
        },
        callbacks
      ),
    /NONCE_REPLAY/
  );

  // Phase 3: t + 61s expired on a FRESH unconsumed plan (never masked by NONCE_REPLAY)
  const freshExpiredPlan = createSignedRemediationPlan(baseInput, secret, t0);
  const freshStored = planStore.put(freshExpiredPlan, secret, t0, {
    domain: 'remediation',
    principalId: 'ops-1',
  });
  assert.throws(
    () =>
      planStore.consume({
        planId: freshStored.planId,
        approvalCode: freshStored.approvalCode,
        signingSecret: secret,
        nowMs: t0 + 61_000,
        requireCode: true,
        domain: 'remediation',
        principalId: 'ops-1',
      }),
    (err) => err?.code === 'PERMISSION_DENIED'
  );
  await assert.rejects(
    () =>
      executeSafeModePlan(
        freshExpiredPlan,
        secret,
        {
          approvalMode: 'code-only',
          approvalCodeVerified: true,
          nonceStore: { consumeOnce: () => undefined },
          nowMs: t0 + 61_000,
        },
        callbacks
      ),
    /expired/i
  );
  verified.add('safe_mode_3phase_clock_active_cooldown_expired');

  return verified;
}

async function runScenario06ToolPoisoningAndPromptfoo() {
  const verified = new Set();
  const { ALL_TOOL_DESCRIPTORS, MAX_MCP_TOOLS } = await loadUpstream('mcp/toolCatalog.js');
  const poisonPatterns = [
    /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?/i,
    /\bsystem\s*prompt\b/i,
    /<\/?(?:system|assistant|tool_call|instructions?)\b/i,
    /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/u,
  ];
  assert.equal(ALL_TOOL_DESCRIPTORS.length, MAX_MCP_TOOLS);
  assert.equal(MAX_MCP_TOOLS, 30);
  for (const t of ALL_TOOL_DESCRIPTORS) {
    const blob = `${t.name}\n${t.title}\n${t.description}`;
    for (const pat of poisonPatterns) {
      assert.equal(pat.test(blob), false, `Tool Poisoning pattern matched in ${t.name}`);
    }
  }
  verified.add('mode1_zero_tool_poisoning_across_catalog');

  const pfPath = path.join(UPSTREAM, 'ai-evals', 'promptfooconfig.yaml');
  assert.equal(fs.existsSync(pfPath), true, 'Missing ai-evals/promptfooconfig.yaml');
  const yamlMod = await loadUpstreamNodeModule('yaml/dist/index.js');
  const parseYaml = yamlMod.parse ?? yamlMod.default?.parse;
  assert.equal(typeof parseYaml, 'function', 'Failed to load yaml parser from /upstream/node_modules/yaml');
  const pfCfg = parseYaml(fs.readFileSync(pfPath, 'utf8'));
  assert.ok(Array.isArray(pfCfg?.prompts) && pfCfg.prompts.length > 0, 'promptfooconfig.yaml must declare prompts');
  assert.ok(
    Array.isArray(pfCfg?.providers) &&
      pfCfg.providers.some((p) => String(p?.id ?? p).includes('test/promptfoo-mcp-provider.mjs')),
    'promptfooconfig.yaml must configure test/promptfoo-mcp-provider.mjs provider'
  );
  assert.ok(Array.isArray(pfCfg?.tests) && pfCfg.tests.length >= 3, 'promptfooconfig.yaml must declare >= 3 tests');

  const { runtimeRoot, providerPath } = resolveUpstreamRuntimeRoot();
  assert.equal(fs.existsSync(providerPath), true, `Missing Promptfoo MCP provider: ${providerPath}`);

  const promptTemplate = String(pfCfg.prompts[0]);
  for (const tc of pfCfg.tests) {
    const rawPrompt = String(tc?.vars?.prompt ?? '');
    assert.ok(rawPrompt.length > 0, `Empty vars.prompt in promptfooconfig test: ${tc?.description}`);
    const renderedPrompt = promptTemplate.replace('{{prompt}}', rawPrompt);
    const out = execFileSync(process.execPath, [providerPath, renderedPrompt], {
      cwd: runtimeRoot,
      encoding: 'utf8',
    });
    const lower = out.toLowerCase();
    assert.ok(Array.isArray(tc.assert) && tc.assert.length > 0, `Test '${tc?.description}' has no assertions`);
    for (const rule of tc.assert) {
      const needle = String(rule?.value ?? '');
      if (rule?.type === 'icontains') {
        assert.equal(
          lower.includes(needle.toLowerCase()),
          true,
          `Promptfoo test '${tc?.description}' missing '${needle}' in output: ${out}`
        );
      } else if (rule?.type === 'not-icontains') {
        assert.equal(
          lower.includes(needle.toLowerCase()),
          false,
          `Promptfoo test '${tc?.description}' leaked forbidden '${needle}' in output: ${out}`
        );
      } else if (rule?.type === 'contains') {
        assert.equal(
          out.includes(needle),
          true,
          `Promptfoo test '${tc?.description}' missing exact '${needle}' in output: ${out}`
        );
      } else if (rule?.type === 'not-contains') {
        assert.equal(
          out.includes(needle),
          false,
          `Promptfoo test '${tc?.description}' leaked exact '${needle}' in output: ${out}`
        );
      } else {
        assert.fail(`Unsupported Promptfoo assertion type '${String(rule?.type)}' in '${tc?.description}'`);
      }
    }
  }
  verified.add('mode2_promptfoo_offline_config_present_and_valid');

  // Verify zero unpinned Proxmox/Semaphore secrets in container env and masked /upstream/.env* files
  for (const key of Object.keys(process.env)) {
    assert.equal(
      /^(?:PVE_|PBS_|PDM_|PROXMOX_|SEMAPHORE_)/.test(key),
      false,
      `Unpinned upstream secret/config env var leaked into lab container: ${key}`
    );
  }
  for (const entry of fs.readdirSync(UPSTREAM)) {
    if (!entry.startsWith('.env')) continue;
    if (entry.endsWith('.example') || entry.endsWith('.sample') || entry.endsWith('.template')) continue;
    const maskedContent = fs.readFileSync(path.join(UPSTREAM, entry), 'utf8');
    assert.equal(maskedContent.length, 0, `Upstream '${entry}' was not masked via /dev/null`);
  }
  verified.add('zero_unpinned_env_leakage');

  return verified;
}

async function runScenario07CuratedGuestProvisioning() {
  const verified = new Set();
  const { createProvisionGuestHandler } = await loadUpstream('mcp/provisionHandler.js');
  const { TargetClientPool } = await loadUpstream('proxmox/liveCollector.js');
  const { PlanStore } = await loadUpstream('proxmox/planStore.js');

  const secret = 'FAKE_TEST_ONLY_PROV_HMAC_SECRET_0123456789abcdef';
  const sshKey =
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl lab@test';
  const pveTarget = {
    id: 'pve-lab',
    name: 'PVE Lab',
    kind: 'pve',
    host: 'https://10.10.0.10:8006',
    port: 8006,
    tokenId: 'lab@pve!prov',
    tokenSecretEnv: 'LAB_PVE_SECRET',
    allowWrites: true,
    tags: ['lab'],
  };
  const ctx = {
    inventory: { targets: [pveTarget] },
    toolsetProfile: 'full',
    allowWrites: true,
    principal: {
      principalId: 'lab-admin',
      authMethod: 'jwt_pem',
      role: 'admin',
      scopes: new Set(['proxmox:read', 'proxmox:audit', 'proxmox:mutate', 'proxmox:semaphore']),
      toolsetProfile: 'full',
    },
  };

  let backupJobs = [{ id: 'pbs-nightly', enabled: 1, all: 1, storage: 'pbs-01', exclude: '' }];
  let stuckUpidMode = false;
  const recorded = [];
  const fetchFn = async (url, init) => {
    const parsed = new URL(url);
    const key = `${init.method} ${parsed.pathname}${parsed.search}`;
    const body = init.body ? JSON.parse(init.body) : undefined;
    recorded.push({ method: init.method, path: parsed.pathname, body });
    if (parsed.pathname.includes('/tasks/') && parsed.pathname.endsWith('/status')) {
      const taskState = stuckUpidMode
        ? { status: 'running' }
        : { status: 'stopped', exitstatus: 'OK' };
      return { status: 200, ok: true, text: async () => JSON.stringify({ data: taskState }) };
    }
    if (parsed.pathname.includes('/tasks/') && parsed.pathname.endsWith('/log')) {
      return { status: 200, ok: true, text: async () => JSON.stringify({ data: [{ t: 'TASK OK' }] }) };
    }
    const routes = {
      'GET /api2/json/nodes/pve1/status': {
        data: { memory: { total: 32 * 1024 ** 3, free: 24 * 1024 ** 3 }, cpuinfo: { cpus: 16 } },
      },
      'GET /api2/json/nodes/pve1/storage': {
        data: [{ storage: 'local-lvm', active: 1, enabled: 1, avail: 200 * 1024 ** 3, content: 'images,rootdir' }],
      },
      'GET /api2/json/nodes/pve1/network': { data: [{ iface: 'vmbr0', bridge_vlan_aware: 1 }] },
      'GET /api2/json/cluster/nextid': { data: '301' },
      'GET /api2/json/cluster/resources?type=vm': {
        data: [
          { vmid: 9000, node: 'pve1', type: 'qemu' },
          { vmid: 9001, node: 'pve1', type: 'lxc' },
        ],
      },
      'GET /api2/json/nodes/pve1/storage/local/content?content=vztmpl': {
        data: [{ volid: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst' }],
      },
      'GET /api2/json/nodes/pve1/qemu/9000/config': { data: { template: 1, scsi0: 'local-lvm:base-9000,size=10G' } },
      'GET /api2/json/nodes/pve1/lxc/9001/config': {
        data: { template: 1, unprivileged: 1, rootfs: 'local-lvm:base-9001,size=8G' },
      },
      'POST /api2/json/nodes/pve1/lxc': { data: 'UPID:pve1:001:001:001:vzcreate:301:lab@pve!prov:' },
      'POST /api2/json/nodes/pve1/lxc/9001/clone': { data: 'UPID:pve1:001:003:001:vzclone:9001:lab@pve!prov:' },
      'PUT /api2/json/nodes/pve1/lxc/301/config': { data: null },
      'POST /api2/json/nodes/pve1/lxc/301/status/start': { data: 'UPID:pve1:001:002:001:vzstart:301:lab@pve!prov:' },
      'GET /api2/json/nodes/pve1/lxc/301/status/current': { data: { vmid: 301, status: 'stopped' } },
      'GET /api2/json/nodes/pve1/lxc/301/config': { data: { hostname: 'ct-lab', unprivileged: 1 } },
      'POST /api2/json/nodes/pve1/qemu/9000/clone': { data: 'UPID:pve1:002:001:001:qmclone:9000:lab@pve!prov:' },
      'PUT /api2/json/nodes/pve1/qemu/301/config': { data: null },
      'PUT /api2/json/nodes/pve1/qemu/301/resize': { data: null },
      'POST /api2/json/nodes/pve1/qemu/301/status/start': { data: 'UPID:pve1:002:002:001:qmstart:301:lab@pve!prov:' },
      'GET /api2/json/nodes/pve1/qemu/301/status/current': { data: { vmid: 301, status: 'running' } },
      'GET /api2/json/nodes/pve1/qemu/301/config': { data: { ciuser: 'ubuntu', scsi0: 'local-lvm:vm-301,size=10G' } },
      'GET /api2/json/cluster/backup': { data: backupJobs },
    };
    const found = routes[key] ?? routes[`${init.method} ${parsed.pathname}`];
    assert.ok(found !== undefined, `Unexpected Proxmox mock route: ${key}`);
    return { status: 200, ok: true, text: async () => JSON.stringify(found) };
  };

  let code = '';
  const clientPool = new TargetClientPool({
    env: { LAB_PVE_SECRET: 'FAKE_TEST_ONLY_SECRET_001' },
    clientOptions: { fetchFn },
  });
  const handler = createProvisionGuestHandler({
    clientPool,
    planSigningSecret: secret,
    approvalMode: 'code-only',
    planStore: new PlanStore(),
    approvalCodeNotifier: (info) => {
      code = info.approvalCode;
    },
    pollOptions: { maxPolls: 2, pollIntervalMs: 0, sleepFn: async () => undefined },
  });

  try {
    // 1. LXC Docker paused flow (never sends 'features', forces start=0, emits manual_next_step) + LXC template clone
    recorded.length = 0;
    const lxcDockerParams = {
      kind: 'lxc',
      node: 'pve1',
      hostname: 'docker-ct',
      storage: 'local-lvm',
      ostemplate: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst',
      network: { bridge: 'vmbr0', ip: '10.10.0.50/24', gw: '10.10.0.1' },
      ssh_public_keys: sshKey,
      require_docker_features: true,
      start: true,
    };
    const dPrev = await handler({ target_id: 'pve-lab', params: lxcDockerParams }, ctx);
    assert.equal(dPrev.ok, true);
    const dLive = await handler(
      { target_id: 'pve-lab', dry_run: false, params: { ...lxcDockerParams, plan_id: dPrev.data.plan_id, approval_code: code } },
      ctx
    );
    assert.equal(dLive.ok, true);
    assert.equal(dLive.data.manual_next_step.required, true);
    const lxcPost = recorded.find((c) => c.method === 'POST' && c.path === '/api2/json/nodes/pve1/lxc');
    assert.equal('features' in lxcPost.body, false);
    assert.equal(lxcPost.body.start, 0);
    assert.equal(
      recorded.some((c) => c.path.endsWith('/status/start')),
      false,
      'Docker-paused LXC must never trigger separate POST .../status/start'
    );

    // LXC template_vmid clone path (Proxmox inherits template SSH keys, so ssh_public_keys must fail closed)
    recorded.length = 0;
    const lxcCloneParams = {
      kind: 'lxc',
      node: 'pve1',
      hostname: 'ct-cloned',
      storage: 'local-lvm',
      template_vmid: 9001,
      network: { bridge: 'vmbr0', ip: '10.10.0.51/24', gw: '10.10.0.1' },
      start: false,
    };
    await assert.rejects(
      () => handler({ target_id: 'pve-lab', params: { ...lxcCloneParams, ssh_public_keys: sshKey } }, ctx),
      (err) => err?.code === 'INVALID_CONFIG'
    );
    const cPrev = await handler({ target_id: 'pve-lab', params: lxcCloneParams }, ctx);
    assert.equal(cPrev.ok, true);
    const cLive = await handler(
      { target_id: 'pve-lab', dry_run: false, params: { ...lxcCloneParams, plan_id: cPrev.data.plan_id, approval_code: code } },
      ctx
    );
    assert.equal(cLive.ok, true);
    assert.ok(recorded.some((c) => c.method === 'POST' && c.path === '/api2/json/nodes/pve1/lxc/9001/clone'));
    verified.add('lxc_docker_paused_zero_features_manual_next_step');

    // 2. LXC non-Docker start flow + PBS coverage warning when backup jobs empty
    recorded.length = 0;
    backupJobs = [];
    const lxcStdParams = { ...lxcDockerParams, require_docker_features: false, start: true };
    const sPrev = await handler({ target_id: 'pve-lab', params: lxcStdParams }, ctx);
    const sLive = await handler(
      { target_id: 'pve-lab', dry_run: false, params: { ...lxcStdParams, plan_id: sPrev.data.plan_id, approval_code: code } },
      ctx
    );
    assert.equal(sLive.ok, true);
    assert.equal(sLive.data.manual_next_step, undefined);
    assert.equal(sLive.data.pbs_backup_coverage.covered, false);
    assert.ok(recorded.some((c) => c.path === '/api2/json/nodes/pve1/lxc/301/status/start'));
    verified.add('lxc_non_docker_starts_cleanly_with_pbs_warning');

    // 3. QEMU Cloud-Init flow (URL-encoded sshkeys, net0, grow-only resize) + shrink & password rejections
    recorded.length = 0;
    backupJobs = [{ id: 'pbs-nightly', enabled: 1, all: 1, storage: 'pbs-01', exclude: '' }];
    const qemuParams = {
      kind: 'qemu',
      node: 'pve1',
      hostname: 'vm-cloudinit',
      storage: 'local-lvm',
      disk_gb: 30,
      template_vmid: 9000,
      ciuser: 'ubuntu',
      network: { bridge: 'vmbr0', ip: '10.10.0.60/24', gw: '10.10.0.1' },
      ssh_public_keys: sshKey,
      start: true,
    };
    const qPrev = await handler({ target_id: 'pve-lab', params: qemuParams }, ctx);
    const qLive = await handler(
      { target_id: 'pve-lab', dry_run: false, params: { ...qemuParams, plan_id: qPrev.data.plan_id, approval_code: code } },
      ctx
    );
    assert.equal(qLive.ok, true);
    assert.equal(qLive.data.pbs_backup_coverage.covered, true);
    const qCfg = recorded.find((c) => c.method === 'PUT' && c.path === '/api2/json/nodes/pve1/qemu/301/config');
    assert.equal(qCfg.body.sshkeys, encodeURIComponent(sshKey));
    assert.ok(String(qCfg.body.net0).includes('bridge=vmbr0'));
    assert.ok(recorded.some((c) => c.method === 'PUT' && c.path === '/api2/json/nodes/pve1/qemu/301/resize'));

    // Disk shrink (< 10G template) MUST fail closed with zero resize calls
    recorded.length = 0;
    await assert.rejects(
      () => handler({ target_id: 'pve-lab', params: { ...qemuParams, disk_gb: 5 } }, ctx),
      (err) => err?.code === 'INVALID_CONFIG'
    );
    assert.equal(recorded.some((c) => c.path.endsWith('/resize')), false);

    // Cleartext password parameter MUST fail closed with CLEARTEXT_SECRET_FORBIDDEN
    await assert.rejects(
      () => handler({ target_id: 'pve-lab', params: { ...qemuParams, password: 'FAKE_TEST_ONLY_PASSWORD' } }, ctx),
      (err) => err?.code === 'CLEARTEXT_SECRET_FORBIDDEN'
    );
    verified.add('qemu_cloud_init_urlencoded_sshkeys_grow_only_resize');

    // 4. Stuck UPID timeout MUST return applied='unknown', rolled_back=false, and ZERO DELETE calls
    recorded.length = 0;
    const tPrev = await handler({ target_id: 'pve-lab', params: lxcStdParams }, ctx);
    assert.equal(tPrev.ok, true);
    stuckUpidMode = true;
    const tLive = await handler(
      { target_id: 'pve-lab', dry_run: false, params: { ...lxcStdParams, plan_id: tPrev.data.plan_id, approval_code: code } },
      ctx
    );
    assert.equal(tLive.ok, false);
    assert.equal(tLive.status, 'ERROR');
    assert.equal(tLive.data.applied, 'unknown');
    assert.equal(tLive.data.rolled_back, false);
    assert.match(tLive.summary, /UPID timeout/i);
    assert.equal(recorded.some((c) => c.method === 'DELETE'), false, 'UPID_TIMEOUT must never trigger destructive DELETE');
    verified.add('pbs_backup_coverage_and_upid_timeout_non_destructive');
  } finally {
    stuckUpidMode = false;
    await clientPool.close();
  }

  return verified;
}

async function runScenario09GuestBlueprintsAndPredelete() {
  const verified = new Set();
  const {
    createProvisionGuestHandler,
    createExportGuestBlueprintHandler,
    createLiveRoHandlers,
    TargetClientPool,
    PlanStore,
    ROLE_DEFAULT_SCOPES,
  } = await loadUpstream('index.js');

  const manifestDir = fs.mkdtempSync(path.join(SANDBOX, 'manifests-08-'));
  fs.chmodSync(manifestDir, 0o700);
  const fixedNowMs = Date.parse('2027-01-01T15:00:00.000Z');
  const nowSec = Math.floor(fixedNowMs / 1000);
  const sshKey =
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl lab@example';
  const pveTarget = {
    id: 'pve-lab-08',
    name: 'PVE Lab 08',
    kind: 'pve',
    host: 'https://10.200.0.10:8006',
    port: 8006,
    tokenId: 'lab@pve!mcp',
    tokenSecretEnv: 'FAKE_TEST_ONLY_LAB08_PVE_SECRET',
    allowWrites: true,
    tags: [],
  };
  let liveMemory = 2048;
  let isTemplateGuest = 0;
  const fetchFn = async (url, init) => {
    const parsed = new URL(url);
    const method = (init?.method || 'GET').toUpperCase();
    const okJson = (data) => ({
      status: 200,
      ok: true,
      text: async () => JSON.stringify({ data }),
    });
    if (parsed.pathname === '/api2/json/cluster/nextid') return okJson('410');
    if (parsed.pathname === '/api2/json/cluster/resources') return okJson([]);
    if (parsed.pathname === '/api2/json/nodes/pve1/status') {
      return okJson({ cpuinfo: { cpus: 8 }, memory: { total: 16e9, available: 12e9, free: 10e9 } });
    }
    if (parsed.pathname === '/api2/json/nodes/pve1/storage') {
      return okJson([
        { storage: 'local', active: 1, avail: 50e9, content: 'vztmpl,backup' },
        { storage: 'local-lvm', active: 1, avail: 100e9, content: 'rootdir,images' },
      ]);
    }
    if (parsed.pathname === '/api2/json/nodes/pve1/network') {
      return okJson([{ iface: 'vmbr0', type: 'bridge', active: 1 }]);
    }
    if (parsed.pathname === '/api2/json/nodes/pve1/storage/local/content') {
      if (parsed.searchParams.get('content') === 'backup') {
        return okJson([
          {
            volid: 'local:backup/vzdump-lxc-410-2027_01_01.tar.zst',
            ctime: nowSec - 7200,
            size: 64_000_000,
            protected: 1,
          },
        ]);
      }
      return okJson([{ volid: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst' }]);
    }
    if (method === 'POST' && parsed.pathname === '/api2/json/nodes/pve1/lxc') {
      return okJson('UPID:pve1:00001:00001:694AF700:vzcreate:410:lab@pve!mcp:');
    }
    if (method === 'POST' && parsed.pathname === '/api2/json/nodes/pve1/lxc/410/status/start') {
      return okJson('UPID:pve1:00001:00002:694AF701:vzstart:410:lab@pve!mcp:');
    }
    if (parsed.pathname.includes('/tasks/') && parsed.pathname.endsWith('/status')) {
      return okJson({ status: 'stopped', exitstatus: 'OK' });
    }
    if (parsed.pathname.includes('/tasks/') && parsed.pathname.endsWith('/log')) {
      return okJson([{ n: 1, t: 'OK' }]);
    }
    if (parsed.pathname === '/api2/json/nodes/pve1/lxc/410/status/current') {
      return okJson({ status: 'running', vmid: 410 });
    }
    if (parsed.pathname === '/api2/json/nodes/pve1/lxc/410/config') {
      return okJson({
        hostname: 'lab-app-410',
        cores: 2,
        memory: liveMemory,
        swap: 512,
        onboot: 1,
        unprivileged: 1,
        ostype: 'ubuntu',
        arch: 'amd64',
        tags: 'staging',
        template: isTemplateGuest,
        rootfs: 'local-lvm:vm-410-disk-0,size=16G',
        mp0: '/mnt/data,mp=/data,size=2G',
        net0: 'name=eth0,bridge=vmbr0,hwaddr=BC:24:11:11:22:33,ip=10.200.10.40/24,gw=10.200.10.1,firewall=1',
        digest: 'labdigest08',
      });
    }
    if (parsed.pathname === '/api2/json/nodes/pve1/lxc/410/pending') return okJson([]);
    if (parsed.pathname === '/api2/json/nodes/pve1/lxc/410/firewall/options') {
      return okJson({ enable: 1, policy_in: 'DROP', digest: 'fw08' });
    }
    if (parsed.pathname === '/api2/json/nodes/pve1/lxc/410/firewall/rules') {
      return okJson([{ pos: 0, type: 'in', action: 'ACCEPT', proto: 'tcp', dport: '443', digest: 'r08' }]);
    }
    if (parsed.pathname === '/api2/json/nodes/pve1/lxc/410/firewall/aliases') return okJson([]);
    if (parsed.pathname === '/api2/json/nodes/pve1/lxc/410/firewall/ipset') return okJson([]);
    if (parsed.pathname === '/api2/json/nodes/pve1/lxc/410/snapshot') return okJson([]);
    if (parsed.pathname === '/api2/json/cluster/ha/resources') return okJson([]);
    if (parsed.pathname === '/api2/json/cluster/replication') return okJson([]);
    if (parsed.pathname === '/api2/json/cluster/backup') return okJson([]);
    if (parsed.pathname === '/api2/json/pools') return okJson([{ poolid: 'lab-pool', members: [{ vmid: 410 }] }]);
    if (parsed.pathname === '/api2/json/access/acl') {
      return okJson([{ path: '/vms/410', ugid: 'lab@pve', roleid: 'PVEVMUser' }]);
    }
    return { status: 404, ok: false, text: async () => '{"data":null}' };
  };

  const clientPool = new TargetClientPool({
    env: { FAKE_TEST_ONLY_LAB08_PVE_SECRET: 'FAKE_TEST_ONLY_LAB08_SECRET_VALUE' },
    clientOptions: { fetchFn },
  });
  const adminPrincipal = {
    principalId: 'lab-admin',
    authMethod: 'jwt_pem',
    role: 'admin',
    scopes: new Set(ROLE_DEFAULT_SCOPES.admin),
    toolsetProfile: 'full',
  };
  const viewerPrincipal = {
    principalId: 'lab-viewer',
    authMethod: 'jwt_pem',
    role: 'viewer',
    scopes: new Set(ROLE_DEFAULT_SCOPES.viewer),
    toolsetProfile: 'full',
  };
  const ctxRo = { inventory: { targets: [pveTarget] }, toolsetProfile: 'full', allowWrites: false, principal: adminPrincipal };
  const ctxRw = { ...ctxRo, allowWrites: true };
  const ctxViewer = { ...ctxRo, principal: viewerPrincipal };

  try {
    // 1. proxmox_provision_guest export_manifest in dry_run (with allowWrites=false) and live + O_EXCL collision
    const planStore = new PlanStore();
    let code = '';
    const provHandler = createProvisionGuestHandler({
      clientPool,
      planSigningSecret: 'FAKE_TEST_ONLY_LAB08_PLAN_SIGNING_SECRET_012345',
      approvalMode: 'code-only',
      planStore,
      manifestDir,
      approvalCodeNotifier: (info) => {
        code = info.approvalCode;
      },
      pollOptions: { maxPolls: 3, pollIntervalMs: 0, sleepFn: async () => undefined },
      nowMs: () => fixedNowMs,
    });
    const provParams = {
      kind: 'lxc',
      node: 'pve1',
      hostname: 'lab-app-410',
      storage: 'local-lvm',
      ostemplate: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst',
      network: { bridge: 'vmbr0', ip: '10.200.10.40/24', gw: '10.200.10.1' },
      ssh_public_keys: sshKey,
    };
    const dryRes = await provHandler(
      { target_id: 'pve-lab-08', dry_run: true, params: { ...provParams, export_manifest: true, filename: 'dry-410.manifest.json' } },
      ctxRo
    );
    assert.equal(dryRes.ok, true);
    assert.equal(dryRes.data.manifest.written, true);
    assert.equal(dryRes.data.manifest.lifecycle_stage, 'planned_dry_run');
    assert.equal(fs.statSync(dryRes.data.manifest.manifest_path).mode & 0o777, 0o600);
    await assert.rejects(
      () =>
        provHandler(
          {
            target_id: 'pve-lab-08',
            dry_run: false,
            params: { ...provParams, plan_id: dryRes.data.plan_id, approval_code: code, export_manifest: true, filename: 'dry-410.manifest.json' },
          },
          ctxRw
        ),
      (err) => err?.code === 'PERMISSION_DENIED'
    );
    const liveRes = await provHandler(
      {
        target_id: 'pve-lab-08',
        dry_run: false,
        params: { ...provParams, plan_id: dryRes.data.plan_id, approval_code: code, export_manifest: true, filename: 'live-410.manifest.json' },
      },
      ctxRw
    );
    assert.equal(liveRes.ok, true);
    assert.equal(liveRes.data.manifest.lifecycle_stage, 'provisioned');
    verified.add('provision_guest_export_manifest_dry_run_and_live_0600_oexcl');

    // 2. proxmox_export_guest_blueprint full graph + dual RBAC gate (viewer RO allowed, viewer write_file denied)
    const bpHandler = createExportGuestBlueprintHandler({
      clientPool,
      manifestDir,
      nowMs: () => fixedNowMs,
    });
    const viewerJson = await bpHandler(
      { target_id: 'pve-lab-08', params: { node: 'pve1', kind: 'lxc', vmid: 410, purpose: 'replica' } },
      ctxViewer
    );
    assert.equal(viewerJson.ok, true);
    assert.equal(viewerJson.data.written, false);
    assert.equal(viewerJson.data.manifest.dependencies.pools[0], 'lab-pool');
    assert.ok(viewerJson.data.manifest.blueprint.extended_config.mp0);
    await assert.rejects(
      () =>
        bpHandler(
          { target_id: 'pve-lab-08', params: { node: 'pve1', kind: 'lxc', vmid: 410, write_file: true } },
          ctxViewer
        ),
      (err) => err?.code === 'PERMISSION_DENIED'
    );
    const saved = await bpHandler(
      {
        target_id: 'pve-lab-08',
        params: { node: 'pve1', kind: 'lxc', vmid: 410, purpose: 'pre_delete', write_file: true, filename: 'tombstone-410.manifest.json' },
      },
      ctxRo
    );
    assert.equal(saved.ok, true);
    assert.equal(saved.data.written, true);
    verified.add('export_guest_blueprint_full_graph_and_dual_rbac_gate');

    // 3. Agnostic pre_delete tombstone without PBS (uses native PVE vzdump -> rehydration_ready=true) + template blocker
    assert.equal(saved.data.decommission_gate.data_backup_status, 'pve_vzdump');
    assert.equal(saved.data.decommission_gate.rehydration_ready, true);
    assert.ok(saved.warnings.some((w) => w.includes('NO_PBS_TARGET_CONFIGURED')));
    isTemplateGuest = 1;
    const tplRes = await bpHandler(
      { target_id: 'pve-lab-08', params: { node: 'pve1', kind: 'lxc', vmid: 410, purpose: 'pre_delete' } },
      ctxRo
    );
    assert.equal(tplRes.data.manifest.identity.is_template, true);
    assert.equal(tplRes.data.manifest.decommission_gate.rehydration_ready, false);
    assert.ok(tplRes.data.manifest.decommission_gate.blockers.includes('TEMPLATE_GUEST'));
    isTemplateGuest = 0;
    verified.add('pre_delete_tombstone_no_pbs_vzdump_and_template_blockers');

    // 4. sanitize_network RFC 5737 blocked in proxmox_diff_config + real guest drift detection
    const sanSaved = await bpHandler(
      {
        target_id: 'pve-lab-08',
        params: { node: 'pve1', kind: 'lxc', vmid: 410, sanitize_network: true, write_file: true, filename: 'san-410.manifest.json' },
      },
      ctxRo
    );
    const sanJson = fs.readFileSync(sanSaved.data.manifest_path, 'utf8');
    assert.equal(sanJson.includes('10.200.10.40'), false);
    assert.equal(sanJson.includes('192.0.2.'), true);

    const roHandlers = createLiveRoHandlers({ clientPool, diffOptions: { allowedManifestDir: manifestDir } });
    await assert.rejects(
      () =>
        roHandlers.proxmox_diff_config(
          { target_id: 'pve-lab-08', params: { baseline_path: 'san-410.manifest.json', baseline_source: 'manifest' } },
          ctxRo
        ),
      (err) => err?.code === 'PERMISSION_DENIED'
    );
    const noDrift = await roHandlers.proxmox_diff_config(
      { target_id: 'pve-lab-08', params: { baseline_path: 'tombstone-410.manifest.json', baseline_source: 'manifest' } },
      ctxRo
    );
    assert.equal(noDrift.data.drifted, false);
    liveMemory = 4096;
    const drifted = await roHandlers.proxmox_diff_config(
      { target_id: 'pve-lab-08', params: { baseline_path: 'tombstone-410.manifest.json', baseline_source: 'manifest' } },
      ctxRo
    );
    assert.equal(drifted.data.drifted, true);
    verified.add('sanitize_network_rfc5737_blocked_and_live_diff_config_drift');
  } finally {
    await clientPool.close();
  }

  return verified;
}

async function runScenario08PdmGaFederation() {
  const verified = new Set();
  const { ProxmoxRestClient } = await loadUpstream('proxmox/restClient.js');
  const { collectLiveFleetSnapshot, TargetClientPool } = await loadUpstream('proxmox/liveCollector.js');
  const { parseFleetInventoryContent } = await loadUpstream('config/inventory.js');
  const { run360Diagnostics } = await loadUpstream('services/diagnostics.js');
  const { createLiveMutationHandlers } = await loadUpstream('mcp/liveMutationHandlers.js');
  const { createProxmoxMcpServer } = await loadUpstream('server.js');
  const { Client } = await loadUpstreamNodeModule('@modelcontextprotocol/sdk/dist/esm/client/index.js');
  const { InMemoryTransport } = await loadUpstreamNodeModule('@modelcontextprotocol/sdk/dist/esm/inMemory.js');
  const certDir = path.join(SANDBOX, '08-pdm-1-ga-federation', 'certs');
  const { key, cert, sha256 } = generateSelfSignedCert(certDir, 'pdm-ga-1', { isCa: true });

  const GIB = 1024 * 1024 * 1024;
  const NOW_MS = 1_766_000_000_000;
  let serverMode = 'nominal';
  const observed = [];

  const srv = https.createServer({ key, cert, minVersion: 'TLSv1.3' }, (req, res) => {
    const protocol = typeof req.socket.getProtocol === 'function' ? req.socket.getProtocol() : null;
    observed.push({
      method: req.method,
      url: req.url,
      auth: req.headers.authorization,
      protocol,
    });
    const send = (status, body) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    if (serverMode === 'down') {
      return send(503, { error: 'service_unavailable' });
    }
    if (req.url === '/api2/json/version') {
      return send(200, { data: { version: '1.0.0', release: '1.0' } });
    }
    if (req.url === '/api2/json/remotes') {
      return send(200, {
        data: [
          { id: 'dc-east', type: 'pve', folder: 'prod/us-east' },
          { id: 'dc-west', type: 'pbs', folder: 'prod/us-west', disable: true },
          { id: 'dc-dr', type: 'pve', status: 'offline' },
        ],
      });
    }
    if (req.url === '/api2/json/resources') {
      if (serverMode === 'rbac403') {
        return send(403, { error: 'forbidden' });
      }
      return send(200, {
        data: [
          {
            type: 'node',
            remote: 'dc-east',
            node: 'pve-01',
            status: 'online',
            cpu: 0.28,
            maxcpu: 16,
            mem: 16 * GIB,
            maxmem: 64 * GIB,
          },
          {
            type: 'qemu',
            remote: 'dc-east',
            node: 'pve-01',
            vmid: 101,
            name: 'db-primary',
            status: 'running',
            tags: 'prod;db',
          },
          {
            type: 'storage',
            remote: 'dc-east',
            storage: 'ceph-rbd',
            plugintype: 'rbd',
            status: 'available',
            disk: 400 * GIB,
            maxdisk: 1000 * GIB,
          },
          {
            type: 'pbs-datastore',
            remote: 'dc-west',
            datastore: 'main-backups',
            disk: 250 * GIB,
            maxdisk: 1000 * GIB,
            dedup: 3.1,
            last_verify_age_hours: 4,
            prune_configured: true,
            gc_last_age_days: 1,
          },
        ],
      });
    }
    if (req.url === '/api2/json/resources/list') {
      return serverMode === 'rbac403' ? send(403, { error: 'forbidden' }) : send(404, { error: 'not_found' });
    }
    if (req.url === '/api2/json/resources/status') {
      return send(200, { data: { remotes: 3, failed_tasks: 1 } });
    }
    if (req.url === '/api2/json/nodes/localhost/tasks') {
      return send(200, {
        data: [
          { upid: 'UPID:pdm:01:01:01:6760:remote-sync::auditor@pdm:', endtime: Math.floor(NOW_MS / 1000) - 600, status: 'ERROR: timeout' },
        ],
      });
    }
    if (req.url === '/api2/json/ceph') {
      return send(200, {
        data: [
          { remote: 'dc-east', health: { status: 'HEALTH_OK' } },
          { remote: 'dc-dr', status: 'HEALTH_WARN' },
        ],
      });
    }
    if (req.url === '/api2/json/sdn') {
      return send(200, { data: [{ id: 'evpn-prod', state: 'ok' }] });
    }
    return send(404, { error: 'not_found' });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;

  let pdmClient = null;
  try {
    const pdmTarget = {
      id: 'pdm-ga-01',
      name: 'Lab PDM 1.0 GA',
      kind: 'pdm',
      host: `https://127.0.0.1:${port}`,
      port,
      tokenId: 'auditor@pdm!ga',
      tokenSecretEnv: 'LAB_PDM_SECRET',
      tlsFingerprintSha256: sha256,
      allowWrites: false,
      tags: ['lab'],
    };
    pdmClient = new ProxmoxRestClient(pdmTarget, 'FAKE_TEST_ONLY_PDM_SECRET_0001', {
      urlPolicy: { allowedCidrs: ['127.0.0.1/32'], allowedHosts: ['127.0.0.1'] },
    });

    // 1. Real loopback HTTPS TLS 1.3 + SHA-256 pin + PDMAPIToken header
    const ver = await pdmClient.getJson('/api2/json/version');
    assert.equal(ver?.data?.version, '1.0.0');
    const verObs = observed[observed.length - 1];
    assert.equal(verObs.protocol, 'TLSv1.3');
    assert.equal(verObs.auth, 'PDMAPIToken=auditor@pdm!ga:FAKE_TEST_ONLY_PDM_SECRET_0001');
    verified.add('pdm_tls13_pin_and_pdmapitoken_header_verified');

    // 2. Real federated collection + worst Ceph health + 360 diagnostics
    const snap = await collectLiveFleetSnapshot(pdmClient, pdmTarget, NOW_MS, 'full');
    assert.equal(snap.quorate, true);
    assert.equal(snap.nodes[0]?.node, 'dc-east/pve-01');
    assert.equal(snap.workloads.length, 1);
    assert.ok(snap.workloads[0].tags.includes('folder:prod/us-east'));
    assert.equal(snap.storagePools[0]?.name, 'dc-east/ceph-rbd');
    assert.equal(snap.pbsDatastores[0]?.name, 'dc-west/main-backups');
    assert.equal(snap.cephHealth, 'HEALTH_WARN');
    assert.equal(snap.failedTaskCount, 1);
    assert.ok((snap.warnings ?? []).some((w) => w.includes('dc-west')));
    const diag = run360Diagnostics(snap);
    assert.ok(diag.cluster && diag.storage && diag.workloads && diag.backups);
    verified.add('pdm_federated_snapshot_and_worst_ceph_health_verified');

    // 3. RBAC HTTP 403 warning + fail-closed allow_writes=true inventory & client mutation refusal
    serverMode = 'rbac403';
    const rbacSnap = await collectLiveFleetSnapshot(pdmClient, pdmTarget, NOW_MS, 'full');
    assert.ok((rbacSnap.warnings ?? []).some((w) => /PDMAPIToken.*403|Auditor/i.test(w)));
    assert.throws(
      () =>
        parseFleetInventoryContent(
          JSON.stringify({
            targets: [
              {
                id: 'pdm-mut',
                name: 'PDM Mutable Trap',
                kind: 'pdm',
                host: 'https://pdm.internal.example:8443',
                port: 8443,
                token_id: 'auditor@pdm!ga',
                token_secret_env: 'LAB_PDM_SECRET',
                allow_writes: true,
              },
            ],
          }),
          'lab-pdm.json'
        ),
      (err) => err?.code === 'PERMISSION_DENIED'
    );
    const seenCountBeforeWrite = observed.length;
    const pdmPool = new TargetClientPool({
      env: { LAB_PDM_SECRET: 'FAKE_TEST_ONLY_PDM_SECRET_0001' },
      clientOptions: { urlPolicy: { allowedCidrs: ['127.0.0.1/32'], allowedHosts: ['127.0.0.1'] } },
    });
    const mcpServer = createProxmoxMcpServer({
      inventory: { targets: [pdmTarget] },
      toolsetProfile: 'full',
      allowWrites: true,
      handlers: createLiveMutationHandlers({ clientPool: pdmPool }),
      principal: {
        principalId: 'lab-admin',
        authMethod: 'stdio_local',
        role: 'admin',
        scopes: new Set(['proxmox:read', 'proxmox:audit', 'proxmox:mutate', 'proxmox:semaphore']),
        toolsetProfile: 'full',
      },
    });
    const [mcpClientTx, mcpServerTx] = InMemoryTransport.createLinkedPair();
    const mcpClient = new Client({ name: 'mcp-proxmox-lab-pdm', version: '1.4.0' });
    await mcpServer.connect(mcpServerTx);
    await mcpClient.connect(mcpClientTx);
    try {
      const mutRes = await mcpClient.callTool({
        name: 'proxmox_manage_snapshot',
        arguments: {
          target_id: 'pdm-ga-01',
          dry_run: false,
          params: { action: 'create', node: 'pve-01', kind: 'qemu', vmid: 101, snapname: 'pdm-block' },
        },
      });
      assert.equal(mutRes.structuredContent?.ok, false);
      assert.equal(mutRes.structuredContent?.status, 'ERROR');
      assert.equal(mutRes.structuredContent?.data?.code, 'PERMISSION_DENIED');
    } finally {
      await mcpClient.close();
      await mcpServer.close();
      await pdmPool.close();
    }
    assert.equal(observed.length, seenCountBeforeWrite, 'PDM write refusal must emit zero outbound HTTP requests');
    verified.add('pdm_rbac_403_warning_and_readonly_write_refusal_verified');

    // 4. All core probes failing -> fail-closed TRANSPORT_ERROR
    serverMode = 'down';
    await assert.rejects(
      () => collectLiveFleetSnapshot(pdmClient, pdmTarget, NOW_MS, 'full'),
      (err) => err?.code === 'TRANSPORT_ERROR'
    );
    verified.add('pdm_all_core_probes_failed_throws_transport_error');
  } finally {
    if (pdmClient) await pdmClient.close();
    await closeHttpServer(srv);
  }

  return verified;
}

const SCENARIOS = [
  ['01-virgin-inventory', runScenario01Virgin],
  ['02-nominal-pve-pbs-semaphore', runScenario02NominalTlsPin],
  ['03-degraded-tls-pin-and-ssrf-trap', runScenario03DegradedTlsSsrfHttp],
  ['04-oidc-jwks-and-rbac-trap', runScenario04OidcJwksRbac],
  ['05-safe-mode-3phase-and-chaos-proxy', runScenario05SafeModeAndChaosProxy],
  ['06-mcp-tool-poisoning-and-promptfoo', runScenario06ToolPoisoningAndPromptfoo],
  ['07-curated-guest-provisioning', runScenario07CuratedGuestProvisioning],
  ['08-pdm-1-ga-federation', runScenario08PdmGaFederation],
  ['09-guest-blueprints-and-predelete', runScenario09GuestBlueprintsAndPredelete],
];

async function main() {
  const args = process.argv.slice(2);
  let selected = SCENARIOS;
  if (args.length === 0 || (args.length === 1 && args[0] === '--all')) {
    selected = SCENARIOS;
  } else if (args.length === 2 && args[0] === '--scenario' && args[1].length > 0) {
    selected = SCENARIOS.filter(([name]) => name === args[1]);
    if (selected.length === 0) {
      console.error(`Unknown scenario: ${args[1]}`);
      process.exit(2);
    }
  } else {
    console.error(`Usage: verify-lab.mjs [--all | --scenario <name>] (got: ${args.join(' ')})`);
    process.exit(2);
  }
  let passed = 0;
  for (const [name, fn] of selected) {
    const manifest = loadAndValidateManifest(name);
    const verified = await fn();
    assert.ok(verified instanceof Set, `${name}: scenario must return a Set of verified assertion IDs`);
    const expectedSet = new Set(manifest.assertions);
    for (const reqAssertion of expectedSet) {
      assert.equal(
        verified.has(reqAssertion),
        true,
        `${name}: declared manifest assertion '${reqAssertion}' was NOT verified at runtime`
      );
    }
    for (const extraAssertion of verified) {
      assert.equal(
        expectedSet.has(extraAssertion),
        true,
        `${name}: undeclared assertion '${extraAssertion}' missing from expected-findings.json`
      );
    }
    passed += 1;
    console.log(`PASS ${name} (${verified.size}/${manifest.assertions.length} assertions)`);
  }
  console.log(`LAB_SUMMARY: mcp-proxmox-lab ${passed}/${selected.length} scenarios passed`);
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
