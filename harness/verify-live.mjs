#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Opt-in live Proxmox VE/PBS verifier for mcp-proxmox-lab (exercises real /upstream :ro against a live target).
// Strictly read-only by default; reversible mutations require explicit --allow-writes --test-vmid <int>=100.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';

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

function parseCliArgs(argv) {
  const opts = {
    inventory: '',
    envFile: '',
    caFile: '',
    targetId: '',
    allowedCidrs: '',
    allowWrites: false,
    testVmid: null,
    testNode: '',
    testKind: '',
    ephemeralCloneFrom: null,
    onlineExternal: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      i += 1;
      if (i >= argv.length || !argv[i]) {
        throw new CliUsageError(`Flag '${arg}' requires a non-empty value.`);
      }
      return argv[i];
    };
    switch (arg) {
      case '--inventory':
        opts.inventory = next();
        break;
      case '--env-file':
        opts.envFile = next();
        break;
      case '--ca-file':
        opts.caFile = next();
        break;
      case '--target':
        opts.targetId = next();
        break;
      case '--allowed-cidrs':
        opts.allowedCidrs = next();
        break;
      case '--allow-writes':
        opts.allowWrites = true;
        break;
      case '--test-vmid': {
        const raw = next();
        if (!/^\d+$/.test(raw)) {
          throw new CliUsageError(`Invalid --test-vmid '${raw}'; expected integer >= 100.`);
        }
        const n = Number(raw);
        if (!Number.isSafeInteger(n) || n < 100 || n > 999_999_999) {
          throw new CliUsageError(`Invalid --test-vmid '${raw}'; expected integer in [100, 999999999].`);
        }
        opts.testVmid = n;
        break;
      }
      case '--test-node':
        opts.testNode = next();
        break;
      case '--test-kind': {
        const k = next();
        if (k !== 'qemu' && k !== 'lxc') {
          throw new CliUsageError(`Invalid --test-kind '${k}'; expected 'qemu' or 'lxc'.`);
        }
        opts.testKind = k;
        break;
      }
      case '--ephemeral-clone-from': {
        const raw = next();
        if (!/^\d+$/.test(raw)) {
          throw new CliUsageError(`Invalid --ephemeral-clone-from '${raw}'; expected integer >= 100.`);
        }
        const n = Number(raw);
        if (!Number.isSafeInteger(n) || n < 100 || n > 999_999_999) {
          throw new CliUsageError(`Invalid --ephemeral-clone-from '${raw}'; expected integer in [100, 999999999].`);
        }
        opts.ephemeralCloneFrom = n;
        break;
      }
      case '--online-external':
        opts.onlineExternal = true;
        break;
      default:
        throw new CliUsageError(`Unknown argument '${arg}'.`);
    }
  }

  if (!opts.inventory) {
    throw new CliUsageError('Missing required --inventory <0600-path>.');
  }
  if (opts.allowWrites && opts.testVmid === null) {
    throw new CliUsageError('--allow-writes requires --test-vmid <int>=100.');
  }
  if (!opts.allowWrites && (opts.testVmid !== null || opts.testNode !== '' || opts.testKind !== '' || opts.ephemeralCloneFrom !== null)) {
    throw new CliUsageError('--test-vmid/--test-node/--test-kind/--ephemeral-clone-from require explicit --allow-writes.');
  }
  if (opts.ephemeralCloneFrom !== null && opts.ephemeralCloneFrom === opts.testVmid) {
    throw new CliUsageError(`--ephemeral-clone-from (${opts.ephemeralCloneFrom}) cannot equal --test-vmid (${opts.testVmid}).`);
  }
  return opts;
}

class CliUsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CliUsageError';
  }
}

function readSecureEnvFile(envFilePath) {
  const st = fs.lstatSync(envFilePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`SEC-01: env file '${envFilePath}' must be a regular non-symlink file.`);
  }
  if ((st.mode & 0o077) !== 0) {
    throw new Error(`SEC-01: env file '${envFilePath}' has insecure permissions ${(st.mode & 0o777).toString(8)}; expected 0600 or 0400.`);
  }
  const raw = fs.readFileSync(envFilePath, 'utf8');
  const out = {};
  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }
    const line = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed;
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) {
      continue;
    }
    const key = line.slice(0, eqIdx).trim();
    if (!/^[A-Z_][A-Z0-9_]*$/.test(key)) {
      continue;
    }
    let val = line.slice(eqIdx + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    out[key] = val;
  }
  return out;
}

function createSecretScanner(envMap, inventory) {
  const needles = new Set();
  const secretKeyRe = /(SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY)/i;
  for (const [k, v] of Object.entries(envMap)) {
    if (typeof v === 'string' && v.length >= 6 && secretKeyRe.test(k)) {
      needles.add(v);
    }
  }
  for (const t of inventory.targets) {
    const secret = envMap[t.tokenSecretEnv];
    if (typeof secret === 'string' && secret.length >= 6) {
      needles.add(secret);
      needles.add(`PVEAPIToken=${t.tokenId}=${secret}`);
      needles.add(`PBSAPIToken=${t.tokenId}:${secret}`);
    }
  }
  const rawHeaderRe = /\b(?:PVEAPIToken|PBSAPIToken)=[^=\s:"']+=[0-9a-fA-F-]{16,}/;

  return function assertNoSecretLeak(label, payload) {
    const text = typeof payload === 'string' ? payload : JSON.stringify(payload ?? '');
    assert.equal(
      rawHeaderRe.test(text),
      false,
      `SEC-06 SECRET LEAK in '${label}': raw API token header detected in output.`
    );
    for (const needle of needles) {
      assert.equal(
        text.includes(needle),
        false,
        `SEC-06 SECRET LEAK in '${label}': live credential value appeared in output.`
      );
    }
  };
}

function flipFirstHexChar(hex64) {
  const first = hex64[0]?.toLowerCase() === 'a' ? 'b' : 'a';
  return `${first}${hex64.slice(1)}`;
}

function parseEnvelopeFromToolResult(res, label, assertNoSecretLeak) {
  const rawText = res?.content?.[0]?.text ?? '';
  assertNoSecretLeak(`${label}:text`, rawText);
  if (res?.structuredContent && typeof res.structuredContent === 'object') {
    assertNoSecretLeak(`${label}:structured`, res.structuredContent);
    return { envelope: res.structuredContent, rawText };
  }
  assert.ok(rawText.length > 0, `${label}: empty tool response`);
  const parsed = JSON.parse(rawText);
  assertNoSecretLeak(`${label}:parsed`, parsed);
  return { envelope: parsed, rawText };
}

async function callMcpTool(client, name, args, assertNoSecretLeak) {
  const res = await client.callTool({ name, arguments: args });
  return parseEnvelopeFromToolResult(res, name, assertNoSecretLeak);
}

function buildEffectiveInventory(rawInventory, caFile) {
  if (!caFile) {
    return rawInventory;
  }
  return {
    targets: rawInventory.targets.map((t) => ({
      ...t,
      tlsCaFile: caFile,
    })),
  };
}

function writeRewrittenInventory0600(filePath, inventory) {
  const raw = {
    targets: inventory.targets.map((t) => ({
      id: t.id,
      name: t.name,
      kind: t.kind,
      host: t.host,
      port: t.port,
      token_id: t.tokenId,
      token_secret_env: t.tokenSecretEnv,
      ...(t.tlsFingerprintSha256 ? { tls_fingerprint_sha256: t.tlsFingerprintSha256 } : {}),
      ...(t.tlsCaFile ? { tls_ca_file: t.tlsCaFile } : {}),
      allow_writes: t.allowWrites,
      tags: [...t.tags],
    })),
  };
  fs.writeFileSync(filePath, `${JSON.stringify(raw, null, 2)}\n`, { mode: 0o600 });
  fs.chmodSync(filePath, 0o600);
}

function selectPrimaryTarget(inventory, requestedId) {
  if (requestedId) {
    const found = inventory.targets.find((t) => t.id === requestedId);
    if (!found) {
      throw new Error(`PREFLIGHT_ERROR: Target '${requestedId}' not found in inventory.`);
    }
    if (found.kind !== 'pve') {
      throw new Error(
        `PREFLIGHT_ERROR: Primary live target '${found.id}' must have kind 'pve' (got '${found.kind}'); PBS targets in inventory are automatically probed.`
      );
    }
    return found;
  }
  const firstPve = inventory.targets.find((t) => t.kind === 'pve');
  if (!firstPve) {
    throw new Error('PREFLIGHT_ERROR: No PVE target found in inventory (pass --target <id> or include a pve target).');
  }
  return firstPve;
}

const SNAPSHOT_UNSUPPORTED_RE =
  /snapshot feature is not available|does not support snapshots|snapshots? (?:are|is) not supported/i;

const APPROVAL_CODE_RE = /approval code:\s*([A-Z2-7]+(?:-[A-Z2-7]+)*)\b/;

async function captureStderrDuring(fn) {
  const chunks = [];
  const origWrite = process.stderr.write.bind(process.stderr);
  process.stderr.write = (chunk, encoding, cb) => {
    chunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
    if (typeof encoding === 'function') {
      encoding();
    } else if (typeof cb === 'function') {
      cb();
    }
    return true;
  };
  try {
    const result = await fn();
    return { result, stderr: chunks.join('') };
  } finally {
    process.stderr.write = origWrite;
  }
}

async function runLiveSuite(opts) {
  const [
    upstream,
    policyMod,
    inMemMod,
    clientMod,
  ] = await Promise.all([
    loadUpstream('index.js'),
    loadUpstream('security/policy.js'),
    loadUpstreamNodeModule('@modelcontextprotocol/sdk/dist/esm/inMemory.js'),
    loadUpstreamNodeModule('@modelcontextprotocol/sdk/dist/esm/client/index.js'),
  ]);

  const {
    loadFleetInventoryFile,
    resolveTargetSecret,
    ProxmoxRestClient,
    TargetClientPool,
    collectLiveFleetSnapshot,
    startMcpRuntime,
    runDoctorAsync,
    saveGoldenSnapshot0600,
    pollUpidTask,
    MAX_MCP_TOOLS,
    ProxmoxSecurityError,
  } = upstream;
  const { assertNotProtectedTags, parseProxmoxTagsString } = policyMod;
  const { InMemoryTransport } = inMemMod;
  const { Client } = clientMod;

  const liveRunDir = path.join(SANDBOX, `live-run-${process.pid}-${Date.now()}`);
  const exportDir = path.join(liveRunDir, 'exports');
  const baselineDir = path.join(liveRunDir, 'baselines');
  fs.mkdirSync(exportDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(baselineDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(liveRunDir, 0o700);
  fs.chmodSync(exportDir, 0o700);
  fs.chmodSync(baselineDir, 0o700);

  const results = [];
  const recordPass = (id, detail = '') => {
    results.push({ id, status: 'PASS', detail });
    console.log(`PASS ${id}${detail ? ` (${detail})` : ''}`);
  };
  const recordSkip = (id, reason) => {
    results.push({ id, status: 'SKIP', detail: reason });
    console.log(`SKIP ${id} (${reason})`);
  };

  try {
    // 1. Load live env & inventory
    const loadedEnv = opts.envFile ? readSecureEnvFile(opts.envFile) : {};
    const rawInventory = loadFleetInventoryFile(opts.inventory);
    const inventory = buildEffectiveInventory(rawInventory, opts.caFile);
    const target = selectPrimaryTarget(inventory, opts.targetId);

    const effectiveInventoryPath = opts.caFile
      ? path.join(liveRunDir, 'inventory.json')
      : opts.inventory;
    if (opts.caFile) {
      writeRewrittenInventory0600(effectiveInventoryPath, inventory);
    }

    const effectiveCidrs = opts.allowedCidrs || loadedEnv.PROXMOX_ALLOWED_CIDRS || '';
    const allowedCidrs = effectiveCidrs
      ? effectiveCidrs.split(',').map((s) => s.trim()).filter(Boolean)
      : undefined;

    const liveEnv = {
      ...loadedEnv,
      PROXMOX_INVENTORY_FILE: effectiveInventoryPath,
      PROXMOX_OFFLINE: opts.onlineExternal ? 'false' : 'true',
      PROXMOX_NVD_ENABLED: opts.onlineExternal && loadedEnv.PROXMOX_NVD_ENABLED === 'true' ? 'true' : 'false',
      PROXMOX_ALLOW_WRITES: 'false',
      PROXMOX_TOOLSET_PROFILE: 'full',
      PROXMOX_EXPORT_DIR: exportDir,
      PROXMOX_BASELINE_DIR: baselineDir,
      ...(effectiveCidrs ? { PROXMOX_ALLOWED_CIDRS: effectiveCidrs } : {}),
    };

    // Fail closed immediately if secret env for primary target is missing
    const primarySecret = resolveTargetSecret(target, liveEnv);
    assert.ok(primarySecret.length > 0, `PREFLIGHT_ERROR: Missing secret env '${target.tokenSecretEnv}'`);
    const assertNoSecretLeak = createSecretScanner(liveEnv, inventory);
    recordPass('live_01_inventory_preflight', `target=${target.id} kind=${target.kind} targets=${inventory.targets.length}`);

    // 2. CLI doctor --live
    {
      const stdoutChunks = [];
      const stderrChunks = [];
      const doctorArgs = opts.onlineExternal ? ['--live'] : ['--live', '--offline'];
      const rc = await runDoctorAsync(
        doctorArgs,
        {
          stdout: (c) => stdoutChunks.push(c),
          stderr: (c) => stderrChunks.push(c),
        },
        liveEnv
      );
      const outStr = stdoutChunks.join('');
      const errStr = stderrChunks.join('');
      assertNoSecretLeak('doctor_stdout', outStr);
      assertNoSecretLeak('doctor_stderr', errStr);
      assert.equal(rc, 0, `doctor --live exited ${rc}: ${errStr || outStr}`);
      const report = JSON.parse(outStr);
      assert.equal(report.status, 'OK', `doctor --live status=${report.status}`);
      const probe = (report.live_probes || []).find((p) => p.id === target.id);
      assert.ok(probe?.reachable === true, `doctor --live did not reach target '${target.id}'`);
      recordPass('live_02_cli_doctor', `reachable=${probe.reachable} kind=${probe.kind}`);
    }

    // 3. Negative live TLS pinning mismatch check (zero mutation)
    {
      const badPin = target.tlsFingerprintSha256
        ? flipFirstHexChar(target.tlsFingerprintSha256)
        : '0'.repeat(64);
      const badTarget = { ...target, tlsFingerprintSha256: badPin };
      const badClient = new ProxmoxRestClient(badTarget, primarySecret, {
        timeoutMs: 8000,
        urlPolicy: {
          offlineMode: false,
          ...(allowedCidrs ? { allowedCidrs } : {}),
        },
      });
      try {
        let rejected = false;
        try {
          await badClient.getJson('/api2/json/version');
        } catch (err) {
          rejected = true;
          assert.ok(err instanceof ProxmoxSecurityError, `Expected ProxmoxSecurityError on bad TLS pin, got ${err?.constructor?.name}: ${err?.message}`);
          assert.ok(
            err.code === 'TLS_PIN_MISMATCH' || err.code === 'TRANSPORT_ERROR',
            `Unexpected error code on bad TLS pin: ${err.code}`
          );
          assertNoSecretLeak('tls_pin_mismatch_err', err.message);
        }
        assert.equal(rejected, true, 'Bad TLS SHA-256 pin MUST fail closed against live server');
      } finally {
        await badClient.close();
      }
      recordPass('live_03_tls_pin_mismatch_negative', 'bad pin fail-closed');
    }

    // 4..21. Full Read-Only MCP Sweep over real startMcpRuntime + InMemoryTransport + Client (allowWrites: false)
    const roRuntimeConfig = {
      inventory,
      toolsetProfile: 'full',
      allowWrites: false,
      approvalMode: 'code-only',
      offline: !opts.onlineExternal,
      nvdEnabled: false,
      stdioScopes: new Set(['proxmox:read', 'proxmox:audit', 'proxmox:mutate', 'proxmox:semaphore']),
      exportDir,
      baselineDir,
      ...(allowedCidrs ? { allowedCidrs } : {}),
      planSigningSecret: crypto.randomBytes(32).toString('hex'),
      httpHost: '127.0.0.1',
      httpPort: 0,
    };
    const [roClientTransport, roServerTransport] = InMemoryTransport.createLinkedPair();
    const roRuntime = await startMcpRuntime({
      mode: 'stdio',
      config: roRuntimeConfig,
      deps: { env: liveEnv },
      stdioTransport: roServerTransport,
    });
    const roClient = new Client({ name: 'mcp-proxmox-lab-live-ro', version: '1.3.0' });
    await roClient.connect(roClientTransport);

    try {
      // 4. Catalog + proxmox_list_targets
      const listed = await roClient.listTools();
      assert.equal(listed.tools.length, MAX_MCP_TOOLS, `Expected ${MAX_MCP_TOOLS} MCP tools, got ${listed.tools.length}`);
      const targetsRes = await callMcpTool(roClient, 'proxmox_list_targets', {}, assertNoSecretLeak);
      assert.equal(targetsRes.envelope.ok, true, targetsRes.envelope.summary);
      const foundTarget = (targetsRes.envelope.data.targets || []).find((t) => t.id === target.id);
      assert.ok(foundTarget, `Target '${target.id}' missing from proxmox_list_targets`);
      assert.equal(foundTarget.circuit_state, 'CLOSED');
      recordPass('live_04_mcp_catalog_and_targets', `${listed.tools.length} tools`);

      // 5. Cluster health
      const health = await callMcpTool(roClient, 'proxmox_get_cluster_health', { target_id: target.id }, assertNoSecretLeak);
      assert.equal(health.envelope.ok, true, health.envelope.summary);
      assert.ok(Array.isArray(health.envelope.data.nodes) && health.envelope.data.nodes.length >= 1, 'Expected >= 1 live node');
      recordPass('live_05_cluster_health', `nodes=${health.envelope.data.nodes.length}`);

      // 6. Storage & Ceph
      const storage = await callMcpTool(
        roClient,
        'proxmox_inspect_storage_and_ceph',
        { target_id: target.id, limit: 20 },
        assertNoSecretLeak
      );
      assert.equal(storage.envelope.ok, true, storage.envelope.summary);
      recordPass('live_06_storage_and_ceph');

      // 7. Workloads
      const workloads = await callMcpTool(
        roClient,
        'proxmox_inspect_workloads',
        { target_id: target.id, limit: 20 },
        assertNoSecretLeak
      );
      assert.equal(workloads.envelope.ok, true, workloads.envelope.summary);
      recordPass('live_07_workloads', `total=${workloads.envelope.data.total ?? 'ok'}`);

      // 8. Network & Firewall
      const network = await callMcpTool(
        roClient,
        'proxmox_inspect_network_and_firewall',
        { target_id: target.id, limit: 20 },
        assertNoSecretLeak
      );
      assert.equal(network.envelope.ok, true, network.envelope.summary);
      recordPass('live_08_network_and_firewall');

      // 9. HA & Replication
      const ha = await callMcpTool(
        roClient,
        'proxmox_inspect_ha_and_replication',
        { target_id: target.id },
        assertNoSecretLeak
      );
      assert.equal(ha.envelope.ok, true, ha.envelope.summary);
      recordPass('live_09_ha_and_replication');

      // 10. 360 Diagnostics
      const diag360 = await callMcpTool(
        roClient,
        'proxmox_run_360_diagnostics',
        { target_id: target.id, limit: 20 },
        assertNoSecretLeak
      );
      assert.equal(diag360.envelope.ok, true, diag360.envelope.summary);
      recordPass('live_10_360_diagnostics');

      // 11. Query Readonly (positive GET /api2/json/version + negative denylist /api2/json/access/ticket)
      const qPos = await callMcpTool(
        roClient,
        'proxmox_query_readonly',
        { target_id: target.id, params: { path: '/api2/json/version', method: 'GET' } },
        assertNoSecretLeak
      );
      assert.equal(qPos.envelope.ok, true, qPos.envelope.summary);
      assert.ok(qPos.envelope.data?.payload?.data?.version, 'Expected live PVE version in query_readonly payload');
      const qNeg = await callMcpTool(
        roClient,
        'proxmox_query_readonly',
        { target_id: target.id, params: { path: '/api2/json/access/ticket', method: 'GET' } },
        assertNoSecretLeak
      );
      assert.equal(qNeg.envelope.ok, false, 'Denylisted /api2/json/access/ticket MUST be blocked');
      recordPass('live_11_query_readonly_pos_and_neg', `pve=${qPos.envelope.data.payload.data.version}`);

      // 12. Backup coverage + snapshots & orphans
      const backupCov = await callMcpTool(
        roClient,
        'proxmox_audit_backup_coverage',
        { target_id: target.id },
        assertNoSecretLeak
      );
      assert.equal(backupCov.envelope.ok, true, backupCov.envelope.summary);
      const snapsOrphans = await callMcpTool(
        roClient,
        'proxmox_inspect_snapshots_and_orphans',
        { target_id: target.id },
        assertNoSecretLeak
      );
      assert.equal(snapsOrphans.envelope.ok, true, snapsOrphans.envelope.summary);
      recordPass('live_12_backup_coverage_and_snapshots');

      // 13. Task logs
      const taskLogs = await callMcpTool(
        roClient,
        'proxmox_get_task_logs',
        { target_id: target.id, limit: 5 },
        assertNoSecretLeak
      );
      assert.equal(taskLogs.envelope.ok, true, taskLogs.envelope.summary);
      recordPass('live_13_task_logs');

      // 14. CIS Audit (30 directives)
      const cis = await callMcpTool(roClient, 'proxmox_run_cis_audit', { target_id: target.id }, assertNoSecretLeak);
      assert.equal(cis.envelope.ok, true, cis.envelope.summary);
      assert.equal(cis.envelope.data.totalDirectives, 30, 'Expected 30 CIS directives');
      recordPass('live_14_cis_audit', `score=${cis.envelope.data.scorePercent}%`);

      // 15. Fleet CVEs
      const cves = await callMcpTool(roClient, 'proxmox_check_fleet_cves', { target_id: target.id }, assertNoSecretLeak);
      assert.equal(cves.envelope.ok, true, cves.envelope.summary);
      assert.ok(Number(cves.envelope.data.checkedComponents) >= 1, 'Expected >= 1 checked component');
      recordPass('live_15_fleet_cves', `checked=${cves.envelope.data.checkedComponents}`);

      // 16. Blast radius
      const blast = await callMcpTool(
        roClient,
        'proxmox_evaluate_change_blast_radius',
        { target_id: target.id, params: { action: 'firewall_change' } },
        assertNoSecretLeak
      );
      assert.equal(blast.envelope.ok, true, blast.envelope.summary);
      assert.ok(typeof blast.envelope.data.riskLevel === 'string' && blast.envelope.data.riskLevel.length > 0);
      recordPass('live_16_blast_radius', `risk=${blast.envelope.data.riskLevel}`);

      // 17. Docs grounding (local node apidoc.js or offline index)
      const docSearch = await callMcpTool(
        roClient,
        'proxmox_search_docs',
        { target_id: target.id, query: 'version', product: 'pve', kind: 'api', method: 'GET', max_results: 3 },
        assertNoSecretLeak
      );
      assert.equal(docSearch.envelope.ok, true, docSearch.envelope.summary);
      const firstDocPath = docSearch.envelope.data?.results?.[0]?.path || '/version';
      const docTopic = await callMcpTool(
        roClient,
        'proxmox_get_doc_topic',
        { target_id: target.id, doc_path_or_url: firstDocPath, product: 'pve', method: 'GET' },
        assertNoSecretLeak
      );
      assert.equal(docTopic.envelope.ok, true, docTopic.envelope.summary);
      recordPass('live_17_docs_grounding', `source=${docSearch.envelope.data.source ?? 'ok'}`);

      // 18. SARIF 2.1.0 export (0600 + sha256 + 0 leak) & remediation bundle
      const sarifRes = await callMcpTool(
        roClient,
        'proxmox_export_compliance_sarif',
        { target_id: target.id, params: { output_dir: exportDir } },
        assertNoSecretLeak
      );
      assert.equal(sarifRes.envelope.ok, true, sarifRes.envelope.summary);
      const sarifPath = sarifRes.envelope.data.sarifPath;
      const sarifShaPath = sarifRes.envelope.data.sarifSha256Path;
      assert.ok(typeof sarifPath === 'string' && fs.existsSync(sarifPath), 'SARIF file missing');
      assert.equal(fs.statSync(sarifPath).mode & 0o777, 0o600, 'SARIF file must be mode 0600');
      assert.equal(fs.statSync(sarifShaPath).mode & 0o777, 0o600, 'SARIF .sha256 must be mode 0600');
      const sarifContent = fs.readFileSync(sarifPath, 'utf8');
      assertNoSecretLeak('exported_sarif_file', sarifContent);
      const sarifJson = JSON.parse(sarifContent);
      assert.equal(sarifJson.version, '2.1.0');
      const actualSha = crypto.createHash('sha256').update(sarifContent, 'utf8').digest('hex');
      const expectedSha = fs.readFileSync(sarifShaPath, 'utf8').trim();
      assert.equal(actualSha, expectedSha, 'SARIF .sha256 digest mismatch');

      const remBundle = await callMcpTool(
        roClient,
        'proxmox_export_remediation_bundle',
        { target_id: target.id },
        assertNoSecretLeak
      );
      assert.equal(remBundle.envelope.ok, true, remBundle.envelope.summary);
      recordPass('live_18_sarif_and_remediation_export', 'SARIF 2.1.0 0600 verified');

      // 19. Config diff against live baseline
      {
        const diffPool = new TargetClientPool({
          env: liveEnv,
          clientOptions: {
            urlPolicy: { offlineMode: false, ...(allowedCidrs ? { allowedCidrs } : {}) },
          },
        });
        try {
          const liveSnap = await collectLiveFleetSnapshot(diffPool.getClient(target), target);
          const baselinePath = path.join(baselineDir, 'live-baseline.json');
          const saved = saveGoldenSnapshot0600(baselinePath, liveSnap);
          const diffRes = await callMcpTool(
            roClient,
            'proxmox_diff_config',
            {
              target_id: target.id,
              params: {
                baseline_path: baselinePath,
                expected_sha256: saved.sha256,
              },
            },
            assertNoSecretLeak
          );
          assert.equal(diffRes.envelope.ok, true, diffRes.envelope.summary);
          assert.equal(diffRes.envelope.data.baselineSha256, saved.sha256);
        } finally {
          await diffPool.close();
        }
        recordPass('live_19_config_diff');
      }

      // 20. Optional PBS datastore check if inventory includes a PBS target
      const pbsTarget = inventory.targets.find((t) => t.kind === 'pbs');
      if (pbsTarget) {
        const pbsRes = await callMcpTool(
          roClient,
          'proxmox_inspect_pbs_datastores',
          { target_id: pbsTarget.id },
          assertNoSecretLeak
        );
        assert.equal(pbsRes.envelope.ok, true, pbsRes.envelope.summary);
        recordPass('live_20_pbs_datastores', `target=${pbsTarget.id}`);
      } else {
        recordSkip('live_20_pbs_datastores', 'no pbs target in inventory');
      }

      // 21. Read-Only write locks (plan succeeds in memory; apply & live snapshot fail closed with WRITES_DISABLED)
      {
        const planAttempt = await captureStderrDuring(() =>
          callMcpTool(
            roClient,
            'proxmox_plan_remediation',
            {
              target_id: target.id,
              params: {
                action: 'ro_lock_verification_noop',
                resource_id: 'cluster',
                method: 'PUT',
                endpoint: '/api2/json/cluster/firewall/options',
                body: { enable: 1 },
              },
            },
            assertNoSecretLeak
          )
        );
        assert.equal(planAttempt.result.envelope.ok, true, planAttempt.result.envelope.summary);
        const planId = planAttempt.result.envelope.data.plan_id;
        assert.ok(typeof planId === 'string' && planId.length > 0);

        const applyLocked = await callMcpTool(
          roClient,
          'proxmox_apply_planned_change',
          { target_id: target.id, params: { plan_id: planId } },
          assertNoSecretLeak
        );
        assert.equal(applyLocked.envelope.ok, false);
        assert.equal(applyLocked.envelope.status, 'WRITES_DISABLED');

        const snapLocked = await callMcpTool(
          roClient,
          'proxmox_manage_snapshot',
          {
            target_id: target.id,
            dry_run: false,
            params: { action: 'create', node: health.envelope.data.nodes[0].node, kind: 'qemu', vmid: 999999, snapname: 'blocked_snap' },
          },
          assertNoSecretLeak
        );
        assert.equal(snapLocked.envelope.ok, false);
        assert.equal(snapLocked.envelope.status, 'WRITES_DISABLED');
        recordPass('live_21_ro_write_locks', 'WRITES_DISABLED enforced');
      }
    } finally {
      await roClient.close();
      await roRuntime.close();
    }

    // Phase 3: Opt-In Reversible Mutations (--allow-writes --test-vmid <id> ONLY)
    if (!opts.allowWrites) {
      recordSkip('live_22_write_preflight_guest_guard', 'read-only mode; pass --allow-writes --test-vmid <id> to opt in');
      recordSkip('live_23_write_snapshot_lifecycle', 'read-only mode');
      recordSkip('live_24_write_safemode_apply_autorollback', 'read-only mode');
    } else {
      assert.equal(
        target.allowWrites,
        true,
        `WRITE_PREFLIGHT_ERROR: Target '${target.id}' has allow_writes=false in inventory.`
      );
      const writeEnv = {
        ...liveEnv,
        PROXMOX_ALLOW_WRITES: 'true',
      };
      const writeSecret = crypto.randomBytes(32).toString('hex');
      const writePool = new TargetClientPool({
        env: writeEnv,
        clientOptions: {
          urlPolicy: { offlineMode: false, ...(allowedCidrs ? { allowedCidrs } : {}) },
        },
      });

      let guestNode = '';
      let guestKind = '';
      let ephemeralCreated = false;
      try {
        const client = writePool.getClient(target);
        const resourcesPayload = await client.getJson('/api2/json/cluster/resources?type=vm');
        const resources = Array.isArray(resourcesPayload?.data) ? resourcesPayload.data : [];
        const existingGuest = resources.find((r) => Number(r?.vmid) === opts.testVmid);

        // Boot real writable MCP runtime over InMemoryTransport
        const rwRuntimeConfig = {
          inventory,
          toolsetProfile: 'full',
          allowWrites: true,
          approvalMode: 'code-only',
          offline: !opts.onlineExternal,
          nvdEnabled: false,
          stdioScopes: new Set(['proxmox:read', 'proxmox:audit', 'proxmox:mutate', 'proxmox:semaphore']),
          exportDir,
          baselineDir,
          ...(allowedCidrs ? { allowedCidrs } : {}),
          planSigningSecret: writeSecret,
          httpHost: '127.0.0.1',
          httpPort: 0,
        };
        const [rwClientTransport, rwServerTransport] = InMemoryTransport.createLinkedPair();
        const rwRuntime = await startMcpRuntime({
          mode: 'stdio',
          config: rwRuntimeConfig,
          deps: { env: writeEnv },
          stdioTransport: rwServerTransport,
        });
        const rwClient = new Client({ name: 'mcp-proxmox-lab-live-rw', version: '1.3.0' });
        await rwClient.connect(rwClientTransport);

        try {
          // 22. Locate existing --test-vmid OR provision ephemeral clone from --ephemeral-clone-from
          if (opts.ephemeralCloneFrom !== null) {
            assert.equal(
              existingGuest,
              undefined,
              `WRITE_PREFLIGHT_ERROR: --test-vmid ${opts.testVmid} already exists on target '${target.id}'; refusing to overwrite or destroy a pre-existing guest.`
            );
            const tplRes = resources.find((r) => Number(r?.vmid) === opts.ephemeralCloneFrom);
            assert.ok(
              tplRes,
              `WRITE_PREFLIGHT_ERROR: --ephemeral-clone-from template VMID ${opts.ephemeralCloneFrom} was not found on target '${target.id}'.`
            );
            assert.equal(
              Number(tplRes.template),
              1,
              `WRITE_PREFLIGHT_ERROR: VMID ${opts.ephemeralCloneFrom} is not a template (template=1 required).`
            );
            guestNode = String(tplRes.node || '').trim();
            guestKind = tplRes.type === 'lxc' ? 'lxc' : 'qemu';
            assert.ok(guestNode.length > 0, `WRITE_PREFLIGHT_ERROR: Could not resolve node for template VMID ${opts.ephemeralCloneFrom}.`);
            if (opts.testNode) {
              assert.equal(guestNode, opts.testNode, `Template lives on '${guestNode}', expected --test-node '${opts.testNode}'.`);
            }
            if (opts.testKind) {
              assert.equal(guestKind, opts.testKind, `Template is '${guestKind}', expected --test-kind '${opts.testKind}'.`);
            }

            const tplCfgPayload = await client.getJson(
              `/api2/json/nodes/${encodeURIComponent(guestNode)}/${guestKind}/${opts.ephemeralCloneFrom}/config`
            );
            const tplCfg = tplCfgPayload?.data || {};
            const rawDiskSpec = String(tplCfg.rootfs || tplCfg.scsi0 || tplCfg.virtio0 || tplCfg.sata0 || tplCfg.ide0 || '');
            let storageName = rawDiskSpec.includes(':') ? rawDiskSpec.split(':')[0].trim() : '';
            if (!storageName) {
              const stListPayload = await client.getJson(`/api2/json/nodes/${encodeURIComponent(guestNode)}/storage`);
              const stList = Array.isArray(stListPayload?.data) ? stListPayload.data : [];
              const reqContent = guestKind === 'lxc' ? 'rootdir' : 'images';
              const activeSt = stList.find(
                (s) => s?.active !== 0 && s?.enabled !== 0 && String(s?.content || '').toLowerCase().includes(reqContent)
              );
              storageName = String(activeSt?.storage || '').trim();
            }
            assert.ok(storageName.length > 0, `WRITE_PREFLIGHT_ERROR: Could not resolve compatible storage on node '${guestNode}'.`);

            const net0Str = String(tplCfg.net0 || '');
            const bridgeMatch = /(?:^|,)bridge=([A-Za-z0-9._-]+)/.exec(net0Str);
            let bridgeName = bridgeMatch ? bridgeMatch[1] : '';
            if (!bridgeName) {
              const netListPayload = await client.getJson(`/api2/json/nodes/${encodeURIComponent(guestNode)}/network`);
              const netList = Array.isArray(netListPayload?.data) ? netListPayload.data : [];
              const activeBr = netList.find((n) => n?.type === 'bridge' && n?.active !== 0);
              bridgeName = String(activeBr?.iface || 'vmbr0');
            }

            const provParams = {
              kind: guestKind,
              node: guestNode,
              vmid: opts.testVmid,
              hostname: `lab-ephemeral-${opts.testVmid}`,
              template_vmid: opts.ephemeralCloneFrom,
              cores: 1,
              memory_mb: 512,
              storage: storageName,
              network: { bridge: bridgeName, ip: 'dhcp' },
              tags: ['lab-ephemeral'],
              start: false,
              ...(guestKind === 'qemu'
                ? {
                    disk_gb: 20,
                    ssh_public_keys: [
                      'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestPublicKeyBlob0123456789ABCDEF lab@mcp-proxmox-lab',
                    ],
                  }
                : {}),
            };

            // Step A: dry_run=true -> signed plan + 128-bit Base32 approval code on stderr
            const provDry = await captureStderrDuring(() =>
              callMcpTool(
                rwClient,
                'proxmox_provision_guest',
                { target_id: target.id, dry_run: true, params: provParams },
                assertNoSecretLeak
              )
            );
            assert.equal(provDry.result.envelope.ok, true, provDry.result.envelope.summary);
            assert.equal(provDry.result.envelope.data.dry_run, true);
            const provPlanId = provDry.result.envelope.data.plan_id;
            assert.ok(typeof provPlanId === 'string' && provPlanId.length > 0, 'Missing provision plan_id');
            const provCodeMatch = APPROVAL_CODE_RE.exec(provDry.stderr);
            assert.ok(provCodeMatch && provCodeMatch[1], 'Expected 128-bit Base32 provision approval code on stderr');
            const provCode = provCodeMatch[1];
            assert.equal(provCode.replaceAll('-', '').length, 26);

            // Step B (negative): wrong approval code must be rejected
            const provWrong = await callMcpTool(
              rwClient,
              'proxmox_provision_guest',
              {
                target_id: target.id,
                dry_run: false,
                params: { ...provParams, plan_id: provPlanId, approval_code: 'AAAAAAAAAAAAAAAAAAAAAAAAAA' },
              },
              assertNoSecretLeak
            );
            assert.equal(provWrong.envelope.ok, false, 'Wrong provision approval_code MUST fail closed');

            // Step C (positive): apply real clone (mark ephemeralCreated BEFORE call so finally always destroys it)
            ephemeralCreated = true;
            const provLive = await callMcpTool(
              rwClient,
              'proxmox_provision_guest',
              {
                target_id: target.id,
                dry_run: false,
                params: { ...provParams, plan_id: provPlanId, approval_code: provCode },
              },
              assertNoSecretLeak
            );
            assert.equal(provLive.envelope.ok, true, provLive.envelope.summary);
            assert.equal(provLive.envelope.data.applied, true);
            assert.equal(Number(provLive.envelope.data.vmid), opts.testVmid);

            // Verify live guest config exists & has zero protected tags
            const newCfgPayload = await client.getJson(
              `/api2/json/nodes/${encodeURIComponent(guestNode)}/${guestKind}/${opts.testVmid}/config`
            );
            assertNotProtectedTags(parseProxmoxTagsString(newCfgPayload?.data?.tags), false);
            recordPass(
              'live_22_write_ephemeral_provision',
              `cloned ${guestKind}/${opts.ephemeralCloneFrom}->${opts.testVmid}@${guestNode} (${storageName}/${bridgeName})`
            );
          } else {
            assert.ok(
              existingGuest,
              `WRITE_PREFLIGHT_ERROR: --test-vmid ${opts.testVmid} was not found on target '${target.id}'.`
            );
            guestNode = String(existingGuest.node || '').trim();
            guestKind = existingGuest.type === 'lxc' ? 'lxc' : 'qemu';
            assert.ok(guestNode.length > 0, `WRITE_PREFLIGHT_ERROR: Could not resolve node for VMID ${opts.testVmid}.`);
            if (opts.testNode) {
              assert.equal(
                guestNode,
                opts.testNode,
                `WRITE_PREFLIGHT_ERROR: VMID ${opts.testVmid} lives on node '${guestNode}', expected --test-node '${opts.testNode}'.`
              );
            }
            if (opts.testKind) {
              assert.equal(
                guestKind,
                opts.testKind,
                `WRITE_PREFLIGHT_ERROR: VMID ${opts.testVmid} is '${guestKind}', expected --test-kind '${opts.testKind}'.`
              );
            }
            const cfgPayload = await client.getJson(
              `/api2/json/nodes/${encodeURIComponent(guestNode)}/${guestKind}/${opts.testVmid}/config`
            );
            const liveTags = parseProxmoxTagsString(cfgPayload?.data?.tags);
            assertNotProtectedTags(liveTags, false);
            recordPass('live_22_write_preflight_guest_guard', `${guestKind}/${opts.testVmid}@${guestNode} unprotected`);
          }
          // 23. Reversible snapshot lifecycle (dry_run -> create -> verify -> delete -> verify)
          {
            const snapName = `lab_live_${String(Date.now()).slice(-8)}`;
            const snapDry = await callMcpTool(
              rwClient,
              'proxmox_manage_snapshot',
              {
                target_id: target.id,
                dry_run: true,
                params: { action: 'create', node: guestNode, kind: guestKind, vmid: opts.testVmid, snapname: snapName },
              },
              assertNoSecretLeak
            );
            assert.equal(snapDry.envelope.ok, true, snapDry.envelope.summary);
            assert.equal(snapDry.envelope.data.dry_run, true);

            const snapCreate = await callMcpTool(
              rwClient,
              'proxmox_manage_snapshot',
              {
                target_id: target.id,
                dry_run: false,
                params: { action: 'create', node: guestNode, kind: guestKind, vmid: opts.testVmid, snapname: snapName },
              },
              assertNoSecretLeak
            );
            if (!snapCreate.envelope.ok && SNAPSHOT_UNSUPPORTED_RE.test(snapCreate.envelope.summary || '')) {
              recordSkip('live_23_write_snapshot_lifecycle', 'guest storage does not support native snapshots');
            } else {
              assert.equal(snapCreate.envelope.ok, true, snapCreate.envelope.summary);
              const snapListPath = `/api2/json/nodes/${encodeURIComponent(guestNode)}/${guestKind}/${opts.testVmid}/snapshot`;
              try {
                const afterCreate = await client.getJson(snapListPath);
                const snapItems = Array.isArray(afterCreate?.data) ? afterCreate.data : [];
                assert.equal(
                  snapItems.some((s) => s?.name === snapName),
                  true,
                  `Created snapshot '${snapName}' not found on ${guestKind}/${opts.testVmid}`
                );
              } finally {
                const snapDel = await callMcpTool(
                  rwClient,
                  'proxmox_manage_snapshot',
                  {
                    target_id: target.id,
                    dry_run: false,
                    params: { action: 'delete', node: guestNode, kind: guestKind, vmid: opts.testVmid, snapname: snapName },
                  },
                  assertNoSecretLeak
                );
                assert.equal(snapDel.envelope.ok, true, `Failed deleting temp snapshot '${snapName}': ${snapDel.envelope.summary}`);
              }
              const afterDelete = await client.getJson(snapListPath);
              const remainItems = Array.isArray(afterDelete?.data) ? afterDelete.data : [];
              assert.equal(
                remainItems.some((s) => s?.name === snapName),
                false,
                `Temporary snapshot '${snapName}' still present after delete`
              );
              recordPass('live_23_write_snapshot_lifecycle', `created+verified+deleted ${snapName}`);
            }
          }

          // 24. Reversible Safe Mode 3-Phase Plan -> Wrong Code Reject -> Apply Disabled FW Probe -> Auto-Rollback
          {
            const ts = Date.now();
            const probeComment = `mcp-proxmox-lab-live-${ts}`;
            const fwEndpoint = `/api2/json/nodes/${encodeURIComponent(guestNode)}/${guestKind}/${opts.testVmid}/firewall/rules`;
            try {
              const planned = await captureStderrDuring(() =>
                callMcpTool(
                  rwClient,
                  'proxmox_plan_remediation',
                  {
                    target_id: target.id,
                    params: {
                      action: 'lab_live_fw_probe_rollback',
                      resource_id: `${guestKind}/${opts.testVmid}`,
                      guest: { node: guestNode, kind: guestKind, vmid: opts.testVmid },
                      method: 'POST',
                      endpoint: fwEndpoint,
                      body: {
                        type: 'in',
                        action: 'ACCEPT',
                        enable: 0,
                        comment: probeComment,
                      },
                      verify_endpoint: fwEndpoint,
                      verify_field: 'comment',
                      verify_expected: `force-rollback-mismatch-${ts}`,
                      ttlSeconds: 120,
                    },
                  },
                  assertNoSecretLeak
                )
              );
              assert.equal(planned.result.envelope.ok, true, planned.result.envelope.summary);
              const planId = planned.result.envelope.data.plan_id;
              const codeMatch = APPROVAL_CODE_RE.exec(planned.stderr);
              assert.ok(codeMatch && codeMatch[1], 'Expected 128-bit Base32 approval code on stderr');
              const realApprovalCode = codeMatch[1];
              assert.equal(realApprovalCode.replaceAll('-', '').length, 26, 'Expected 26 Base32 chars in approval code');

              // Negative check: wrong approval code must be rejected without mutating server
              const wrongCodeRes = await callMcpTool(
                rwClient,
                'proxmox_apply_planned_change',
                {
                  target_id: target.id,
                  params: {
                    plan_id: planId,
                    approval_code: 'AAAAAAAAAAAAAAAAAAAAAAAAAA',
                  },
                },
                assertNoSecretLeak
              );
              assert.equal(wrongCodeRes.envelope.ok, false, 'Wrong approval_code MUST be rejected');

              // Positive Safe Mode apply -> deliberate post-verify mismatch -> automatic rollback!
              const applied = await callMcpTool(
                rwClient,
                'proxmox_apply_planned_change',
                {
                  target_id: target.id,
                  params: {
                    plan_id: planId,
                    approval_code: realApprovalCode,
                  },
                },
                assertNoSecretLeak
              );
              assert.equal(applied.envelope.ok, false, 'Intentional verify mismatch should trigger rollback');
              assert.equal(applied.envelope.data.applied, false);
              assert.equal(applied.envelope.data.rolledBack, true, `Expected rolledBack=true, got ${JSON.stringify(applied.envelope.data)}`);
              assert.match(applied.envelope.summary, /Rolled back plan/i);

              // Independent live GET verification: zero probe rule left behind
              const afterRulesPayload = await client.getJson(fwEndpoint);
              const afterRules = Array.isArray(afterRulesPayload?.data) ? afterRulesPayload.data : [];
              assert.equal(
                afterRules.some((r) => r?.comment === probeComment),
                false,
                `Safe Mode probe rule '${probeComment}' remained after automatic rollback!`
              );
              recordPass('live_24_write_safemode_apply_autorollback', 'plan+wrong-code+apply+rollback verified');
            } finally {
              // Best-effort safety net cleanup in case an unexpected mid-test error left the disabled probe rule
              try {
                const checkPayload = await client.getJson(fwEndpoint);
                const rules = Array.isArray(checkPayload?.data) ? checkPayload.data : [];
                for (const rule of rules) {
                  if (rule?.comment === probeComment && typeof rule?.pos === 'number') {
                    await client.deleteJson(`${fwEndpoint}/${rule.pos}`);
                  }
                }
              } catch {
                // Ignore best-effort cleanup errors
              }
            }
          }
        } finally {
          await rwClient.close();
          await rwRuntime.close();
          if (ephemeralCreated && guestNode && guestKind) {
            const checkPayload = await client.getJson('/api2/json/cluster/resources?type=vm');
            const checkList = Array.isArray(checkPayload?.data) ? checkPayload.data : [];
            const stillPresent = checkList.some((r) => Number(r?.vmid) === opts.testVmid);
            if (stillPresent) {
              const ephCfgPath = `/api2/json/nodes/${encodeURIComponent(guestNode)}/${guestKind}/${opts.testVmid}/config`;
              const ephCfgPayload = await client.getJson(ephCfgPath);
              if (Number(ephCfgPayload?.data?.protection) === 1) {
                await client.putJson(ephCfgPath, { protection: 0 });
              }
              const delPath = `/api2/json/nodes/${encodeURIComponent(guestNode)}/${guestKind}/${opts.testVmid}?purge=1&force=1`;
              const delRes = await client.deleteJson(delPath);
              const delUpid = typeof delRes?.data === 'string' ? delRes.data : '';
              if (delUpid) {
                await pollUpidTask(client, guestNode, delUpid);
              }
              const afterDestroyPayload = await client.getJson('/api2/json/cluster/resources?type=vm');
              const afterDestroyList = Array.isArray(afterDestroyPayload?.data) ? afterDestroyPayload.data : [];
              assert.equal(
                afterDestroyList.some((r) => Number(r?.vmid) === opts.testVmid),
                false,
                `Ephemeral guest ${guestKind}/${opts.testVmid}@${guestNode} was NOT removed during cleanup!`
              );
              recordPass('live_25_write_ephemeral_cleanup', `destroyed+verified absent ${guestKind}/${opts.testVmid}@${guestNode}`);
            }
          }
        }
      } finally {
        await writePool.close();
      }
    }

    const passed = results.filter((r) => r.status === 'PASS').length;
    const skipped = results.filter((r) => r.status === 'SKIP').length;
    const modeLabel = opts.allowWrites
      ? opts.ephemeralCloneFrom !== null
        ? `rw:clone=${opts.ephemeralCloneFrom}->${opts.testVmid}`
        : `rw:vmid=${opts.testVmid}`
      : 'ro';
    console.log(
      `LAB_SUMMARY: mcp-proxmox-lab live (${modeLabel}) ${passed}/${results.length} checks passed (${skipped} skipped) on target=${target.id}`
    );
  } finally {
    fs.rmSync(liveRunDir, { recursive: true, force: true });
  }
}

async function main() {
  let opts;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    if (err instanceof CliUsageError) {
      console.error(`ERROR: ${err.message}`);
      process.exit(2);
    }
    throw err;
  }
  await runLiveSuite(opts);
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
