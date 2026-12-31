#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Offline loopback TLS 1.3 end-to-end self-test for harness/verify-live.mjs (RO, protected refusal, and reversible writes).

import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const LAB_ROOT = path.resolve(HERE, '..');
const VERIFY_LIVE_MJS = path.join(LAB_ROOT, 'harness', 'verify-live.mjs');
const UPSTREAM = process.env.LAB_UPSTREAM_DIR || path.resolve(LAB_ROOT, '..', 'mcp-proxmox-rest');

function generateLoopbackCert(outDir) {
  const keyPath = path.join(outDir, 'pve.key');
  const certPath = path.join(outDir, 'pve.crt');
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
    { stdio: 'pipe' }
  );
  const keyPem = fs.readFileSync(keyPath, 'utf8');
  const certPem = fs.readFileSync(certPath, 'utf8');
  const x509 = new crypto.X509Certificate(certPem);
  const fpHex = x509.fingerprint256.replaceAll(':', '').toLowerCase();
  return { keyPem, certPem, certPath, fpHex };
}

function readRequestBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

function parseBody(raw, contentType) {
  if (!raw) return {};
  if ((contentType || '').includes('application/json')) {
    return JSON.parse(raw);
  }
  const params = new URLSearchParams(raw);
  const out = {};
  for (const [k, v] of params.entries()) {
    out[k] = /^\d+$/.test(v) ? Number(v) : v;
  }
  return out;
}

function runNodeScriptAsync(scriptPath, args, env) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      cwd: LAB_ROOT,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const out = [];
    const err = [];
    child.stdout.on('data', (c) => out.push(c));
    child.stderr.on('data', (c) => err.push(c));
    child.on('close', (code) => {
      resolve({
        status: code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
  });
}

async function main() {
  assert.ok(fs.existsSync(UPSTREAM), `Missing upstream dir '${UPSTREAM}' for live-e2e-selftest`);
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'live-e2e-selftest-'));
  fs.chmodSync(tmpBase, 0o700);
  const sandboxDir = path.join(tmpBase, 'sandbox');
  fs.mkdirSync(sandboxDir, { recursive: true, mode: 0o700 });

  const { keyPem, certPem, fpHex } = generateLoopbackCert(tmpBase);
  const tokenId = 'mcp-lab@pve!live-selftest';
  const tokenSecret = 'FAKE_TEST_ONLY_LIVE_SELFTEST_SECRET_9911223344';
  const expectedAuth = `PVEAPIToken=${tokenId}=${tokenSecret}`;

  // Stateful mock Proxmox VE 8.3 API over real TLS 1.3 loopback
  const state = {
    ephemeralGuests: new Map(),
    snapshots: {
      901: [{ name: 'current', description: 'You are here!' }],
    },
    firewallRules: {
      901: [{ pos: 0, type: 'in', action: 'ACCEPT', enable: 1, comment: 'existing-ssh', digest: 'a'.repeat(40) }],
    },
    mutationsCount: 0,
  };

  const server = https.createServer({ key: keyPem, cert: certPem, minVersion: 'TLSv1.3' }, async (req, res) => {
    const u = new URL(req.url || '/', 'https://127.0.0.1');
    const p = u.pathname;
    const method = (req.method || 'GET').toUpperCase();

    if (p === '/pve-docs/api-viewer/apidoc.js') {
      res.writeHead(200, { 'content-type': 'application/javascript' });
      res.end(
        `const apiSchema = [{"path":"/version","text":"version","info":{"GET":{"method":"GET","description":"API version details"}}}];`
      );
      return;
    }

    if (req.headers.authorization !== expectedAuth) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ data: null }));
      return;
    }

    const sendJson = (status, body) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };

    const rawBody = await readRequestBody(req);
    const body = parseBody(rawBody, req.headers['content-type']);

    if (method === 'GET' && p === '/api2/json/version') {
      return sendJson(200, { data: { version: '8.3.2', release: '8.3', repoid: 'abc12345' } });
    }
    if (method === 'GET' && p === '/api2/json/cluster/status') {
      return sendJson(200, {
        data: [
          { type: 'cluster', name: 'lab-cluster', quorate: 1, nodes: 1 },
          { type: 'node', name: 'pve1', online: 1, local: 1 },
        ],
      });
    }
    if (method === 'GET' && p === '/api2/json/nodes') {
      return sendJson(200, {
        data: [
          {
            node: 'pve1',
            status: 'online',
            cpu: 0.12,
            maxcpu: 8,
            mem: 4 * 1024 ** 3,
            maxmem: 32 * 1024 ** 3,
            uptime: 12345,
          },
        ],
      });
    }
    if (method === 'GET' && p === '/api2/json/cluster/resources') {
      const type = u.searchParams.get('type');
      const all = [
        { type: 'node', node: 'pve1', status: 'online', cpu: 0.12, maxcpu: 8, mem: 4 * 1024 ** 3, maxmem: 32 * 1024 ** 3 },
        { type: 'storage', node: 'pve1', storage: 'local-zfs', plugintype: 'zfspool', status: 'available', disk: 20 * 1024 ** 3, maxdisk: 200 * 1024 ** 3 },
        { type: 'lxc', node: 'pve1', vmid: 100, name: 'plantilla', template: 1, status: 'stopped', maxmem: 1024 ** 3, mem: 0, maxcpu: 2 },
        { type: 'qemu', node: 'pve1', vmid: 101, name: 'prod-db', status: 'running', tags: 'prod;critical', maxmem: 4 * 1024 ** 3, mem: 2 * 1024 ** 3, maxcpu: 2 },
        { type: 'qemu', node: 'pve1', vmid: 901, name: 'lab-disposable', status: 'stopped', tags: 'lab', maxmem: 2 * 1024 ** 3, mem: 0, maxcpu: 2 },
        ...state.ephemeralGuests.values(),
      ];
      const filtered = type === 'vm' ? all.filter((r) => r.type === 'qemu' || r.type === 'lxc') : all;
      return sendJson(200, { data: filtered });
    }
    if (method === 'GET' && p === '/api2/json/nodes/pve1/status') {
      return sendJson(200, {
        data: {
          memory: { total: 32 * 1024 ** 3, used: 4 * 1024 ** 3, free: 28 * 1024 ** 3 },
          cpuinfo: { cpus: 8 },
        },
      });
    }
    if (method === 'GET' && p === '/api2/json/nodes/pve1/storage') {
      return sendJson(200, {
        data: [
          { storage: 'local-zfs', active: 1, enabled: 1, content: 'rootdir,images', avail: 180 * 1024 ** 3 },
        ],
      });
    }
    if (method === 'GET' && p === '/api2/json/cluster/backup') {
      return sendJson(200, { data: [] });
    }
    if (method === 'GET' && p === '/api2/json/nodes/pve1/lxc/100/config') {
      return sendJson(200, {
        data: {
          hostname: 'plantilla',
          template: 1,
          protection: 1,
          unprivileged: 1,
          features: 'keyctl=1,nesting=1',
          rootfs: 'local-zfs:subvol-100-disk-0,size=10G',
          net0: 'name=eth0,bridge=vmbr0,ip=dhcp',
        },
      });
    }
    if (method === 'POST' && p === '/api2/json/nodes/pve1/lxc/100/clone') {
      state.mutationsCount += 1;
      const newid = Number(body.newid);
      state.ephemeralGuests.set(newid, {
        type: 'lxc',
        node: 'pve1',
        vmid: newid,
        name: String(body.hostname || `ct-${newid}`),
        template: 0,
        protection: 1, // Real PVE inherits protection=1 from protected templates!
        status: 'stopped',
        tags: 'lab-ephemeral',
        maxmem: 512 * 1024 ** 2,
        mem: 0,
        maxcpu: 1,
      });
      state.snapshots[newid] = [{ name: 'current', description: 'You are here!' }];
      state.firewallRules[newid] = [];
      return sendJson(200, { data: `UPID:pve1:00001010:00000010:67000010:vzclone:${newid}:mcp-lab@pve:` });
    }
    if (method === 'GET' && p === '/api2/json/nodes/pve1/qemu/101/config') {
      return sendJson(200, { data: { name: 'prod-db', tags: 'prod;critical', cores: 2, memory: 4096 } });
    }
    if (method === 'GET' && p === '/api2/json/nodes/pve1/qemu/901/config') {
      return sendJson(200, { data: { name: 'lab-disposable', tags: 'lab', cores: 2, memory: 2048 } });
    }
    const ephLxcMatch = /^\/api2\/json\/nodes\/pve1\/lxc\/(\d+)(\/.*)?$/.exec(p);
    if (ephLxcMatch && state.ephemeralGuests.has(Number(ephLxcMatch[1]))) {
      const vmid = Number(ephLxcMatch[1]);
      const sub = ephLxcMatch[2] || '';
      if (method === 'GET' && sub === '/config') {
        const g = state.ephemeralGuests.get(vmid);
        return sendJson(200, { data: { hostname: g.name, tags: g.tags, protection: g.protection, cores: 1, memory: 512 } });
      }
      if (method === 'PUT' && sub === '/config') {
        state.mutationsCount += 1;
        const g = state.ephemeralGuests.get(vmid);
        if (typeof body.tags === 'string') g.tags = body.tags;
        if (body.protection !== undefined) g.protection = Number(body.protection);
        return sendJson(200, { data: null });
      }
      if (method === 'GET' && sub === '/status/current') {
        return sendJson(200, { data: { status: 'stopped', vmid } });
      }
      if (method === 'DELETE' && sub === '') {
        const g = state.ephemeralGuests.get(vmid);
        if (Number(g?.protection) === 1) {
          return sendJson(500, { message: `can't remove CT ${vmid} - protection mode enabled\n`, data: null });
        }
        state.mutationsCount += 1;
        state.ephemeralGuests.delete(vmid);
        delete state.snapshots[vmid];
        delete state.firewallRules[vmid];
        return sendJson(200, { data: `UPID:pve1:00001020:00000020:67000020:vzdestroy:${vmid}:mcp-lab@pve:` });
      }
      if (method === 'GET' && sub === '/snapshot') {
        return sendJson(200, { data: state.snapshots[vmid] || [] });
      }
      if (method === 'POST' && sub === '/snapshot') {
        state.mutationsCount += 1;
        state.snapshots[vmid].push({ name: String(body.snapname || ''), snaptime: Math.floor(Date.now() / 1000) });
        return sendJson(200, { data: `UPID:pve1:00001030:00000030:67000030:vzsnapshot:${vmid}:mcp-lab@pve:` });
      }
      if (method === 'DELETE' && sub.startsWith('/snapshot/')) {
        state.mutationsCount += 1;
        const snapname = decodeURIComponent(sub.split('/').pop() || '');
        state.snapshots[vmid] = (state.snapshots[vmid] || []).filter((s) => s.name !== snapname);
        return sendJson(200, { data: `UPID:pve1:00001031:00000031:67000031:vzdelsnapshot:${vmid}:mcp-lab@pve:` });
      }
      if (method === 'GET' && sub === '/firewall/rules') {
        return sendJson(200, { data: state.firewallRules[vmid] || [] });
      }
      if (method === 'POST' && sub === '/firewall/rules') {
        state.mutationsCount += 1;
        const cur = state.firewallRules[vmid] || [];
        const nextRule = {
          pos: 0,
          type: String(body.type || 'in'),
          action: String(body.action || 'ACCEPT'),
          enable: Number(body.enable ?? 0),
          comment: String(body.comment || ''),
          digest: 'b'.repeat(40),
        };
        state.firewallRules[vmid] = [nextRule, ...cur.map((r, idx) => ({ ...r, pos: idx + 1, digest: 'b'.repeat(40) }))];
        return sendJson(200, { data: null });
      }
      if (method === 'DELETE' && sub.startsWith('/firewall/rules/')) {
        state.mutationsCount += 1;
        const pos = Number(sub.split('/').pop());
        state.firewallRules[vmid] = (state.firewallRules[vmid] || [])
          .filter((r) => r.pos !== pos)
          .map((r, idx) => ({ ...r, pos: idx, digest: 'c'.repeat(40) }));
        return sendJson(200, { data: null });
      }
    }
    if (method === 'GET' && p === '/api2/json/nodes/pve1/qemu/901/snapshot') {
      return sendJson(200, { data: state.snapshots[901] });
    }
    if (method === 'POST' && p === '/api2/json/nodes/pve1/qemu/901/snapshot') {
      state.mutationsCount += 1;
      const snapname = String(body.snapname || '');
      state.snapshots[901].push({ name: snapname, snaptime: Math.floor(Date.now() / 1000) });
      return sendJson(200, { data: 'UPID:pve1:00001000:00000001:67000001:qmsnapshot:901:mcp-lab@pve:' });
    }
    if (method === 'DELETE' && p.startsWith('/api2/json/nodes/pve1/qemu/901/snapshot/')) {
      state.mutationsCount += 1;
      const snapname = decodeURIComponent(p.split('/').pop() || '');
      state.snapshots[901] = state.snapshots[901].filter((s) => s.name !== snapname);
      return sendJson(200, { data: 'UPID:pve1:00001001:00000002:67000002:qmdelsnapshot:901:mcp-lab@pve:' });
    }
    if (method === 'GET' && p === '/api2/json/nodes/pve1/qemu/901/firewall/rules') {
      return sendJson(200, { data: state.firewallRules[901] });
    }
    if (method === 'POST' && p === '/api2/json/nodes/pve1/qemu/901/firewall/rules') {
      state.mutationsCount += 1;
      const nextRule = {
        pos: 0,
        type: String(body.type || 'in'),
        action: String(body.action || 'ACCEPT'),
        enable: Number(body.enable ?? 0),
        comment: String(body.comment || ''),
        digest: 'b'.repeat(40),
      };
      state.firewallRules[901] = [
        nextRule,
        ...state.firewallRules[901].map((r, idx) => ({ ...r, pos: idx + 1, digest: 'b'.repeat(40) })),
      ];
      return sendJson(200, { data: null });
    }
    if (method === 'DELETE' && p.startsWith('/api2/json/nodes/pve1/qemu/901/firewall/rules/')) {
      state.mutationsCount += 1;
      const pos = Number(p.split('/').pop());
      state.firewallRules[901] = state.firewallRules[901]
        .filter((r) => r.pos !== pos)
        .map((r, idx) => ({ ...r, pos: idx, digest: 'c'.repeat(40) }));
      return sendJson(200, { data: null });
    }
    if (method === 'GET' && p.includes('/tasks/') && p.endsWith('/status')) {
      return sendJson(200, { data: { status: 'stopped', exitstatus: 'OK' } });
    }
    if (method === 'GET' && p === '/api2/json/nodes/pve1/tasks') {
      return sendJson(200, { data: [{ upid: 'UPID:pve1:00000001:00000001:67000000:vzdump::root@pam:', status: 'OK', type: 'vzdump' }] });
    }
    if (method === 'GET' && p === '/api2/json/nodes/pve1/apt/versions') {
      return sendJson(200, {
        data: [
          { Package: 'pve-manager', Version: '8.3.2' },
          { Package: 'pve-qemu-kvm', Version: '9.0.2-4' },
        ],
      });
    }
    if (method === 'GET' && p === '/api2/json/nodes/pve1/network') {
      return sendJson(200, { data: [{ iface: 'vmbr0', type: 'bridge', active: 1, address: '127.0.0.1' }] });
    }
    if (method === 'GET' && p === '/api2/json/cluster/firewall/options') {
      return sendJson(200, { data: { enable: 1 } });
    }
    if (method === 'GET' && p === '/api2/json/cluster/firewall/rules') {
      return sendJson(200, { data: [] });
    }
    if (method === 'GET' && p === '/api2/json/cluster/tasks') {
      return sendJson(200, { data: [] });
    }
    if (method === 'GET' && p === '/api2/json/cluster/options') {
      return sendJson(200, { data: {} });
    }
    if (method === 'GET' && p === '/api2/json/cluster/config/nodes') {
      return sendJson(200, { data: [{ name: 'pve1', nodeid: 1, quorum_votes: 1 }] });
    }
    if (method === 'GET' && p === '/api2/json/cluster/backup-info/not-backed-up') {
      return sendJson(200, { data: [] });
    }
    if (method === 'GET' && p === '/api2/json/cluster/notifications/targets') {
      return sendJson(200, { data: [{ name: 'default-mail', type: 'sendmail' }] });
    }
    if (method === 'GET' && p === '/api2/json/cluster/ha/status/current') {
      return sendJson(200, { data: [] });
    }
    if (method === 'GET' && p === '/api2/json/access/users') {
      return sendJson(200, { data: [{ userid: 'root@pam', enable: 1 }, { userid: 'mcp-lab@pve', enable: 1 }] });
    }
    if (method === 'GET' && p === '/api2/json/access/tfa') {
      return sendJson(200, { data: [{ userid: 'root@pam', entries: [{ id: 'totp-1', enable: 1 }] }] });
    }
    if (method === 'GET' && p === '/api2/json/access/acl') {
      return sendJson(200, { data: [{ path: '/', ugid: 'mcp-lab@pve', roleid: 'PVEAuditor' }] });
    }
    if (method === 'GET' && p.endsWith('/certificates/info')) {
      return sendJson(200, { data: [{ filename: 'pve-ssl.pem', notafter: Math.floor(Date.now() / 1000) + 90 * 86400 }] });
    }
    if (method === 'GET' && (p.endsWith('/disks/list') || p.endsWith('/disks/zfs') || p.endsWith('/apt/update') || p.endsWith('/snapshot'))) {
      return sendJson(200, { data: [] });
    }
    if (method === 'GET' && p.endsWith('/firewall/options')) {
      return sendJson(200, { data: { enable: 1 } });
    }
    if (method === 'GET' && p.endsWith('/ceph/status')) {
      return sendJson(501, { data: null });
    }
    return sendJson(200, { data: [] });
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;

  const invPath = path.join(tmpBase, 'inventory.yaml');
  const envPath = path.join(tmpBase, 'live.env');
  fs.writeFileSync(
    invPath,
    [
      'targets:',
      '  - id: pve-loopback-01',
      '    name: Loopback PVE Self-Test',
      '    kind: pve',
      `    host: https://127.0.0.1:${port}`,
      `    port: ${port}`,
      `    token_id: ${tokenId}`,
      '    token_secret_env: PVE_LOOPBACK_SECRET',
      `    tls_fingerprint_sha256: ${fpHex}`,
      '    allow_writes: true',
      '    tags:',
      '      - lab',
    ].join('\n') + '\n',
    { mode: 0o600 }
  );
  fs.chmodSync(invPath, 0o600);
  fs.writeFileSync(envPath, `PVE_LOOPBACK_SECRET=${tokenSecret}\n`, { mode: 0o600 });
  fs.chmodSync(envPath, 0o600);

  const baseEnv = {
    ...process.env,
    LAB_UPSTREAM_DIR: UPSTREAM,
    LAB_SANDBOX_DIR: sandboxDir,
  };

  try {
    // Mode 1: Read-Only full sweep (0 mutations on mock server!)
    const roRes = await runNodeScriptAsync(
      VERIFY_LIVE_MJS,
      ['--inventory', invPath, '--env-file', envPath, '--allowed-cidrs', '127.0.0.1/32'],
      baseEnv
    );
    assert.equal(roRes.status, 0, `RO live selftest failed:\nSTDOUT:\n${roRes.stdout}\nSTDERR:\n${roRes.stderr}`);
    assert.match(roRes.stdout, /LAB_SUMMARY: mcp-proxmox-lab live \(ro\) 20\/24 checks passed \(4 skipped\) on target=pve-loopback-01/);
    assert.equal(roRes.stdout.includes(tokenSecret), false, 'RO stdout leaked token secret!');
    assert.equal(roRes.stderr.includes(tokenSecret), false, 'RO stderr leaked token secret!');
    assert.equal(state.mutationsCount, 0, `RO mode MUST execute 0 mutations (executed ${state.mutationsCount})`);
    console.log('PASS live-e2e-selftest:ro-mode (20/24 PASS, 4 SKIP, 0 mutations, 0 leaks)');

    // Mode 2: Protected guest refusal (--allow-writes --test-vmid 101 has prod;critical tags -> fail closed, 0 mutations!)
    const protRes = await runNodeScriptAsync(
      VERIFY_LIVE_MJS,
      [
        '--inventory', invPath,
        '--env-file', envPath,
        '--allowed-cidrs', '127.0.0.1/32',
        '--allow-writes',
        '--test-vmid', '101',
      ],
      baseEnv
    );
    assert.notEqual(protRes.status, 0, 'Protected VMID 101 MUST fail closed in --allow-writes mode');
    assert.match(protRes.stderr, /protected/i);
    assert.equal(state.mutationsCount, 0, 'Protected VMID refusal MUST execute 0 mutations');
    console.log('PASS live-e2e-selftest:protected-guest-refused (0 mutations)');

    // Mode 3: Opt-in reversible writes on existing guest (--allow-writes --test-vmid 901)
    const rwRes = await runNodeScriptAsync(
      VERIFY_LIVE_MJS,
      [
        '--inventory', invPath,
        '--env-file', envPath,
        '--allowed-cidrs', '127.0.0.1/32',
        '--allow-writes',
        '--test-vmid', '901',
        '--test-node', 'pve1',
        '--test-kind', 'qemu',
      ],
      baseEnv
    );
    assert.equal(rwRes.status, 0, `RW live selftest failed:\nSTDOUT:\n${rwRes.stdout}\nSTDERR:\n${rwRes.stderr}`);
    assert.match(rwRes.stdout, /PASS live_22_write_preflight_guest_guard/);
    assert.match(rwRes.stdout, /PASS live_23_write_snapshot_lifecycle/);
    assert.match(rwRes.stdout, /PASS live_24_write_safemode_apply_autorollback/);
    assert.match(rwRes.stdout, /LAB_SUMMARY: mcp-proxmox-lab live \(rw:vmid=901\) 23\/24 checks passed \(1 skipped\) on target=pve-loopback-01/);
    assert.equal(rwRes.stdout.includes(tokenSecret), false, 'RW stdout leaked token secret!');
    assert.equal(rwRes.stderr.includes(tokenSecret), false, 'RW stderr leaked token secret!');
    assert.ok(state.mutationsCount >= 4, `Expected >=4 reversible write+rollback ops, got ${state.mutationsCount}`);
    assert.equal(state.snapshots[901].length, 1, 'Temp snapshot must be completely deleted');
    assert.equal(state.firewallRules[901].length, 1, 'Temp Safe Mode probe firewall rule must be rolled back');
    assert.equal(state.firewallRules[901][0].comment, 'existing-ssh');
    console.log('PASS live-e2e-selftest:reversible-writes (23/24 PASS, 1 SKIP, 0 leftover state, 0 leaks)');

    // Mode 4: Ephemeral clone from template 100 -> free VMID 300 -> snapshot + Safe Mode rollback -> auto-destroy 300
    const ephRes = await runNodeScriptAsync(
      VERIFY_LIVE_MJS,
      [
        '--inventory', invPath,
        '--env-file', envPath,
        '--allowed-cidrs', '127.0.0.1/32',
        '--allow-writes',
        '--test-vmid', '300',
        '--ephemeral-clone-from', '100',
      ],
      baseEnv
    );
    assert.equal(ephRes.status, 0, `Ephemeral clone selftest failed:\nSTDOUT:\n${ephRes.stdout}\nSTDERR:\n${ephRes.stderr}`);
    assert.match(ephRes.stdout, /PASS live_22_write_ephemeral_provision/);
    assert.match(ephRes.stdout, /PASS live_23_write_snapshot_lifecycle/);
    assert.match(ephRes.stdout, /PASS live_24_write_safemode_apply_autorollback/);
    assert.match(ephRes.stdout, /PASS live_25_write_ephemeral_cleanup/);
    assert.match(ephRes.stdout, /LAB_SUMMARY: mcp-proxmox-lab live \(rw:clone=100->300\) 24\/25 checks passed \(1 skipped\) on target=pve-loopback-01/);
    assert.equal(ephRes.stdout.includes(tokenSecret), false, 'Ephemeral stdout leaked token secret!');
    assert.equal(ephRes.stderr.includes(tokenSecret), false, 'Ephemeral stderr leaked token secret!');
    assert.equal(state.ephemeralGuests.has(300), false, 'Ephemeral guest 300 must be completely destroyed in finally');
    console.log('PASS live-e2e-selftest:ephemeral-clone (24/25 PASS, 1 SKIP, 300 destroyed, 0 leaks)');
  } finally {
    await new Promise((r) => {
      server.close(() => r());
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections();
      }
    });
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
