#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Offline behavioral self-test suite for mcp-proxmox-lab harness, path guards, Dual-UX, and chaos-proxy.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startSocketlessChaosProxy } from '../harness/chaos-proxy/server.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const LAB_ROOT = path.resolve(HERE, '..');
const RUN_LAB = path.join(LAB_ROOT, 'harness', 'run-lab.sh');
const SPAWN_SANDBOX = path.join(LAB_ROOT, 'harness', 'spawn-sandbox.sh');
const CLEAN_SANDBOX = path.join(LAB_ROOT, 'harness', 'clean-sandbox.sh');
const GUARD_SH = path.join(LAB_ROOT, 'harness', '_sandbox-path-guard.sh');
const VERIFY_MJS = path.join(LAB_ROOT, 'harness', 'verify-lab.mjs');

const ANSI_RE = /\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-9;?=>]*[ -/]*[@-~]|[@-Z\\-_])/;

function runBash(args, envOverrides = {}) {
  return spawnSync('bash', args, {
    cwd: LAB_ROOT,
    encoding: 'utf8',
    env: { ...process.env, ...envOverrides },
  });
}

function testPathGuards() {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'lab-guard-test-'));
  const fakeUpstream = path.join(tmpBase, 'upstream');
  const symDir = path.join(tmpBase, 'sym-out');
  const realTarget = path.join(tmpBase, 'real-target');
  fs.mkdirSync(fakeUpstream, { recursive: true });
  fs.mkdirSync(realTarget, { recursive: true });
  fs.symlinkSync(realTarget, symDir);

  try {
    // 1. L2-01 regression: top-level nonexistent path whose deepest existing ancestor is '/' MUST preserve leading '/'
    const topRes = runBash([
      '-c',
      `source "${GUARD_SH}" && OUT="" && resolve_and_validate_log_dir "/nonexistent-top-level-logdir" "${LAB_ROOT}" "${fakeUpstream}" OUT "--log-dir" && printf '%s' "$OUT"`,
    ]);
    assert.equal(topRes.status, 0, `Expected RC 0 for top-level absolute path, got stderr: ${topRes.stderr}`);
    assert.equal(topRes.stdout, '/nonexistent-top-level-logdir', 'Must preserve leading slash (never relative!)');

    // 2. Reject relative, traversal, system roots, repo roots, upstream root, and symlinks for --log-dir
    const badLogDirs = [
      '',
      './logs',
      '/tmp',
      '/',
      '/var/tmp',
      '/etc',
      LAB_ROOT,
      path.join(LAB_ROOT, 'sublogs'),
      fakeUpstream,
      path.join(fakeUpstream, 'sublogs'),
      `${tmpBase}/../escape`,
      symDir,
      path.join(symDir, 'nested'),
    ];
    for (const candidate of badLogDirs) {
      const res = runBash([
        '-c',
        `source "${GUARD_SH}" && OUT="" && resolve_and_validate_log_dir "$1" "${LAB_ROOT}" "${fakeUpstream}" OUT "--log-dir"`,
        '--',
        candidate,
      ]);
      assert.notEqual(res.status, 0, `Expected --log-dir guard to reject '${candidate}'`);
    }

    // 3. Sandbox path guard rejects symlinks, /tmp, /, repo root, and accepts /tmp/<subpath>
    for (const badSbx of ['', './sbx', '/tmp', '/', LAB_ROOT, symDir, `${tmpBase}/../sbx`]) {
      const res = runBash([
        '-c',
        `source "${GUARD_SH}" && OUT="" && resolve_and_validate_sandbox_dest "$1" "${LAB_ROOT}" OUT "sandbox"`,
        '--',
        badSbx,
      ]);
      assert.notEqual(res.status, 0, `Expected sandbox guard to reject '${badSbx}'`);
    }
    const okSbx = runBash([
      '-c',
      `source "${GUARD_SH}" && OUT="" && resolve_and_validate_sandbox_dest "${path.join(tmpBase, 'ok-sbx')}" "${LAB_ROOT}" OUT "sandbox" && printf '%s' "$OUT"`,
    ]);
    assert.equal(okSbx.status, 0);
    assert.equal(okSbx.stdout, path.join(tmpBase, 'ok-sbx'));
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
}

function testRunLabCliAndRuleZeroGuards() {
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'lab-cli-test-'));
  const sandboxPath = path.join(tmpBase, 'sandbox');
  const fakeUpstream = path.join(tmpBase, 'fake-upstream');
  fs.mkdirSync(path.join(fakeUpstream, 'dist'), { recursive: true });
  fs.writeFileSync(path.join(fakeUpstream, 'dist', 'index.js'), 'export {};\n');

  try {
    // 1. L2-02: unknown/traversal/oversized CMD MUST exit 2 with valid bounded JSON and ZERO sandbox/log creation
    const evilCmds = ['bogus', 'foo/bar', '../../../../tmp/pwn', 'x'.repeat(5000)];
    for (const cmd of evilCmds) {
      const res = runBash([RUN_LAB, '--json', cmd], { SANDBOX_DIR: sandboxPath });
      assert.equal(res.status, 2, `Expected RC=2 for unknown cmd '${cmd.slice(0, 20)}', got ${res.status}`);
      assert.equal(res.stderr, '', `Expected 0 stray stderr in --json mode for cmd '${cmd.slice(0, 20)}'`);
      assert.equal(ANSI_RE.test(res.stdout), false);
      assert.ok(Buffer.byteLength(res.stdout, 'utf8') <= 2048);
      const parsed = JSON.parse(res.stdout);
      assert.equal(parsed.ok, false);
      assert.equal(parsed.exit_code, 2);
      assert.equal(fs.existsSync(sandboxPath), false, 'Unknown command must not create sandbox/.logs');
    }

    // 2. L2-03: Invalid --tail (including 100KB > 64KB pipe buffer that used to trigger SIGPIPE 141) -> exit 2 + valid JSON
    for (const badTail of ['abc', '0', '-5', 'a'.repeat(100_000)]) {
      const res = runBash([RUN_LAB, '--json', '--tail', badTail, 'all'], { SANDBOX_DIR: sandboxPath });
      assert.equal(res.status, 2, `Expected RC=2 for --tail (len=${badTail.length}), got ${res.status}`);
      assert.equal(ANSI_RE.test(res.stdout), false);
      assert.ok(Buffer.byteLength(res.stdout, 'utf8') <= 2048);
      const parsed = JSON.parse(res.stdout);
      assert.equal(parsed.ok, false);
      assert.equal(parsed.exit_code, 2);
    }

    // 3. L2-04 & L2-12: --log-dir validated in BOTH normal and --json modes, including empty string ""
    for (const badLog of ['', '/tmp', './logs', path.join(LAB_ROOT, 'inside')]) {
      const resJson = runBash([RUN_LAB, '--json', '--log-dir', badLog, 'help'], { SANDBOX_DIR: sandboxPath });
      assert.equal(resJson.status, 2, `Expected RC=2 in --json for --log-dir '${badLog}'`);
      assert.equal(resJson.stderr, '', `Expected 0 stray stderr in --json for --log-dir '${badLog}'`);
      assert.equal(JSON.parse(resJson.stdout).exit_code, 2);

      const resNorm = runBash([RUN_LAB, '--log-dir', badLog, 'help'], { SANDBOX_DIR: sandboxPath });
      assert.equal(resNorm.status, 2, `Expected RC=2 in normal mode for --log-dir '${badLog}'`);
    }

    // 4. Rule Zero gates: UID=0, concurrency != 1, unpinned image -> exit 2
    const uid0 = runBash([RUN_LAB, '--json', 'all'], {
      SANDBOX_DIR: sandboxPath,
      LAB_UPSTREAM_DIR: fakeUpstream,
      LAB_DOCKER_UID: '0',
    });
    assert.equal(uid0.status, 2);
    assert.equal(JSON.parse(uid0.stdout).exit_code, 2);

    const conc2 = runBash([RUN_LAB, '--json', 'all'], {
      SANDBOX_DIR: sandboxPath,
      LAB_UPSTREAM_DIR: fakeUpstream,
      QA_MAX_CONCURRENT_CONTAINERS: '2',
    });
    assert.equal(conc2.status, 2);
    assert.equal(JSON.parse(conc2.stdout).exit_code, 2);

    const unpinned = runBash([RUN_LAB, '--json', 'all'], {
      SANDBOX_DIR: sandboxPath,
      LAB_UPSTREAM_DIR: fakeUpstream,
      QA_NODE_IMAGE: 'sinfallas/base-node-ionic:26',
    });
    assert.equal(unpinned.status, 2);
    assert.equal(JSON.parse(unpinned.stdout).exit_code, 2);

    // 5. SEC-01: Loose 0644 .env and dangling .env symlink MUST fail closed (exit 1)
    const envFile = path.join(fakeUpstream, '.env');
    fs.writeFileSync(envFile, 'FAKE_TEST_ONLY_SECRET=1\n', { mode: 0o644 });
    fs.chmodSync(envFile, 0o644);
    const looseEnv = runBash([RUN_LAB, '--json', 'all'], {
      SANDBOX_DIR: sandboxPath,
      LAB_UPSTREAM_DIR: fakeUpstream,
    });
    assert.equal(looseEnv.status, 1);
    const looseParsed = JSON.parse(looseEnv.stdout);
    assert.match(looseParsed.tail, /SEC-01/);
    assert.equal(fs.statSync(looseParsed.log_path).mode & 0o777, 0o600, 'FAIL log file must be mode 0600');
    fs.rmSync(envFile);

    const symEnv = path.join(fakeUpstream, '.env.local');
    fs.symlinkSync('/nonexistent/target', symEnv);
    const danglingEnv = runBash([RUN_LAB, '--json', 'all'], {
      SANDBOX_DIR: sandboxPath,
      LAB_UPSTREAM_DIR: fakeUpstream,
    });
    assert.equal(danglingEnv.status, 1);
    assert.match(JSON.parse(danglingEnv.stdout).tail, /SEC-01/);
    fs.rmSync(symEnv);

    // 6. Dual-UX <=8KB FAIL JSON budget + 0 ANSI + valid UTF-8 JSON under 200KB noisy ANSI/OSC/UTF-8 payload
    const budgetCheck = runBash([
      '-c',
      `
        set -euo pipefail
        LAB_NAME="mcp-proxmox-lab"
        SECONDS=1
        eval "$(sed -n '/^json_escape()/,/^assert_rule_zero()/{ /^assert_rule_zero()/d; p; }' "${RUN_LAB}")"
        noisy="$(node -e 'process.stdout.write(("\\x1b[?25l\\x1b]0;title\\x07\\x1b[31mFAIL\\x1b[0m áéíóú \\x01\\x02 " + "X".repeat(180) + "\\n").repeat(1000))')"
        cleaned="$(printf '%s' "$noisy" | strip_ansi)"
        emit_fail_json 1 "all" "/tmp/fake.log" "$cleaned"
      `,
    ]);
    assert.equal(budgetCheck.status, 0, `emit_fail_json stress check failed: ${budgetCheck.stderr}`);
    assert.equal(ANSI_RE.test(budgetCheck.stdout), false, 'FAIL JSON must contain 0 ANSI escapes');
    assert.ok(Buffer.byteLength(budgetCheck.stdout, 'utf8') <= 8192, 'FAIL JSON exceeded 8192 byte budget');
    const parsedFail = JSON.parse(budgetCheck.stdout);
    assert.equal(parsedFail.ok, false);
    assert.equal(parsedFail.exit_code, 1);

    // 7. Spawn & clean sandbox + 0700 mode + unknown scenario exit 2
    const spawnOk = runBash([SPAWN_SANDBOX, '--dest', sandboxPath]);
    assert.equal(spawnOk.status, 0, spawnOk.stderr);
    const sbxMode = fs.statSync(sandboxPath).mode & 0o777;
    assert.equal(sbxMode, 0o700, `Expected sandbox mode 0700, got ${sbxMode.toString(8)}`);

    const badScen = runBash([SPAWN_SANDBOX, '--dest', sandboxPath, '--scenario', '99-does-not-exist']);
    assert.equal(badScen.status, 2);

    const cleanOk = runBash([CLEAN_SANDBOX, '--dest', sandboxPath]);
    assert.equal(cleanOk.status, 0, cleanOk.stderr);
    assert.equal(fs.existsSync(sandboxPath), false);

    // 8. verify-lab.mjs strictly rejects invalid CLI args with exit 2
    for (const badArgs of [['--scenario'], ['--unknown'], ['--all', 'extra']]) {
      const vRes = spawnSync(process.execPath, [VERIFY_MJS, ...badArgs], { encoding: 'utf8' });
      assert.equal(vRes.status, 2, `Expected verify-lab.mjs RC=2 for args ${JSON.stringify(badArgs)}`);
    }
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
}

async function testChaosProxyEdgeCases() {
  let dropMidStream = false;
  const upstream = http.createServer((_req, res) => {
    if (dropMidStream) {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.write('partial-chunk');
      setTimeout(() => res.socket?.destroy(), 15);
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const upPort = upstream.address().port;
  const proxy = await startSocketlessChaosProxy('127.0.0.1', upPort, { status: 503, delayMs: 500 });

  try {
    // 1. Aborting a delayed request cancels timer cleanly without throwing or incrementing injectedFaults
    await new Promise((resolve) => {
      const req = http.request({ host: '127.0.0.1', port: proxy.port, path: '/slow', method: 'GET' });
      req.on('error', () => resolve());
      req.end();
      setTimeout(() => req.destroy(), 25);
    });
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(proxy.getStats().injectedFaults, 0);

    // 2. Mid-stream upstream error after headers sent must NOT hang or crash proxy with ERR_HTTP_HEADERS_SENT
    proxy.setRule(null);
    dropMidStream = true;
    await new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (!done) {
          done = true;
          resolve();
        }
      };
      const req = http.request(
        { host: '127.0.0.1', port: proxy.port, path: '/mid', method: 'GET', agent: false },
        (res) => {
          res.on('data', () => undefined);
          res.on('end', finish);
          res.on('close', finish);
          res.on('error', finish);
        }
      );
      req.on('error', finish);
      req.end();
    });

    // 3. Proxy stays healthy after mid-stream error
    dropMidStream = false;
    const ok = await new Promise((resolve, reject) => {
      http
        .get({ host: '127.0.0.1', port: proxy.port, path: '/health', agent: false }, (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
        })
        .on('error', reject);
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.body, '{"ok":true}');
  } finally {
    await proxy.close();
    await new Promise((r) => {
      upstream.close(() => r());
      if (typeof upstream.closeAllConnections === 'function') {
        upstream.closeAllConnections();
      }
    });
  }
}

async function main() {
  testPathGuards();
  console.log('PASS selftest:path-guards');
  testRunLabCliAndRuleZeroGuards();
  console.log('PASS selftest:run-lab-cli-and-rule-zero');
  await testChaosProxyEdgeCases();
  console.log('PASS selftest:chaos-proxy-edge-cases');
  console.log('SELFTEST_SUMMARY: mcp-proxmox-lab 3/3 self-test suites passed');
}

main().catch((err) => {
  console.error(err?.stack || String(err));
  process.exit(1);
});
