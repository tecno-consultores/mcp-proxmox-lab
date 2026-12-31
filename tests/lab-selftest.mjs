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
const VERIFY_LIVE_MJS = path.join(LAB_ROOT, 'harness', 'verify-live.mjs');

const ANSI_RE = /\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-9;?=>]*[ -/]*[@-~]|[@-Z\\-_])/;
const STRICT_UTF8 = new TextDecoder('utf-8', { fatal: true });

function runBash(args, envOverrides = {}) {
  return spawnSync('bash', args, {
    cwd: LAB_ROOT,
    encoding: 'utf8',
    env: { ...process.env, ...envOverrides },
  });
}

function runBashRaw(args, env) {
  return spawnSync('bash', args, {
    cwd: LAB_ROOT,
    env,
  });
}

function decodeStrictUtf8(buf, label) {
  assert.ok(Buffer.isBuffer(buf), `${label}: expected raw Buffer`);
  return STRICT_UTF8.decode(buf);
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

    // 3. Sandbox path guard rejects symlinks, regular files, <file>/sub, /tmp, /, repo root, and accepts /tmp/<subpath>
    const regularFile = path.join(tmpBase, 'plain.txt');
    fs.writeFileSync(regularFile, 'keep-me');
    for (const badSbx of [
      '',
      './sbx',
      '/tmp',
      '/',
      LAB_ROOT,
      symDir,
      `${tmpBase}/../sbx`,
      regularFile,
      `${regularFile}/sub`,
    ]) {
      const res = runBash([
        '-c',
        `source "${GUARD_SH}" && OUT="" && resolve_and_validate_sandbox_dest "$1" "${LAB_ROOT}" OUT "sandbox"`,
        '--',
        badSbx,
      ]);
      assert.notEqual(res.status, 0, `Expected sandbox guard to reject '${badSbx}'`);
    }
    // spawn-sandbox.sh and clean-sandbox.sh exit 2 on invalid --dest and never delete regular files
    assert.equal(runBash([SPAWN_SANDBOX, '--dest', regularFile]).status, 2);
    assert.equal(runBash([CLEAN_SANDBOX, '--dest', regularFile]).status, 2);
    assert.equal(fs.existsSync(regularFile), true, 'clean-sandbox.sh must never delete a regular file');

    const okSbx = runBash([
      '-c',
      `source "${GUARD_SH}" && OUT="" && resolve_and_validate_sandbox_dest "${path.join(tmpBase, 'ok-sbx')}" "${LAB_ROOT}" OUT "sandbox" && printf '%s' "$OUT"`,
    ]);
    assert.equal(okSbx.status, 0);
    assert.equal(okSbx.stdout, path.join(tmpBase, 'ok-sbx'));

    // 4. L5-01: Unsearchable (0000) ancestor directories MUST fail closed without prefix-stripping or raw cd leaks
    const lockedDir = path.join(tmpBase, 'locked-dir');
    fs.mkdirSync(lockedDir, { recursive: true });
    fs.chmodSync(lockedDir, 0o000);
    try {
      const lockedLog = runBash([
        '-c',
        `set -euo pipefail; source "${GUARD_SH}"; OUT=""; if resolve_and_validate_log_dir "${lockedDir}/tmp/pwn" "${LAB_ROOT}" "${fakeUpstream}" OUT "--log-dir"; then echo "LEAK:$OUT"; exit 0; else exit 1; fi`,
      ]);
      assert.equal(lockedLog.status, 1, `Unsearchable ancestor must fail closed, got stdout=${lockedLog.stdout}`);
      assert.equal(lockedLog.stdout.includes('LEAK:'), false);
      assert.equal(lockedLog.stderr.includes('cd:'), false, `Must not leak raw cd error: ${lockedLog.stderr}`);

      const lockedSbx = runBash([
        '-c',
        `set -euo pipefail; source "${GUARD_SH}"; OUT=""; resolve_and_validate_sandbox_dest "${lockedDir}/sbx" "${LAB_ROOT}" OUT "sandbox"`,
      ]);
      assert.notEqual(lockedSbx.status, 0);
      assert.equal(lockedSbx.stderr.includes('cd:'), false, `Must not leak raw cd error: ${lockedSbx.stderr}`);
    } finally {
      fs.chmodSync(lockedDir, 0o700);
    }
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

    // 3b. L3-02, L3-08 & L5-01: Unwritable/unsearchable --log-dir & LAB_UPSTREAM_DIR emit valid JSON + 0 stderr; clean rejects nested --log-dir
    const lockedCliDir = path.join(tmpBase, 'locked-cli-dir');
    const validLogDir = path.join(tmpBase, 'valid-logs');
    fs.mkdirSync(lockedCliDir, { recursive: true });
    fs.chmodSync(lockedCliDir, 0o000);
    try {
      const lockedLogCli = runBash([RUN_LAB, '--json', '--log-dir', `${lockedCliDir}/tmp/pwn`, 'help'], {
        SANDBOX_DIR: sandboxPath,
        LAB_UPSTREAM_DIR: fakeUpstream,
      });
      assert.equal(lockedLogCli.status, 2, `Expected RC=2 on unsearchable --log-dir, got ${lockedLogCli.status}`);
      assert.equal(lockedLogCli.stderr, '', 'Unsearchable --log-dir in --json must emit 0 stray stderr');
      assert.equal(JSON.parse(lockedLogCli.stdout).exit_code, 2);

      const lockedUpCli = runBash([RUN_LAB, '--json', '--log-dir', validLogDir, 'help'], {
        SANDBOX_DIR: sandboxPath,
        LAB_UPSTREAM_DIR: lockedCliDir,
      });
      assert.equal(lockedUpCli.status, 0, `Expected RC=0 on help with unsearchable LAB_UPSTREAM_DIR, got ${lockedUpCli.status}`);
      assert.equal(lockedUpCli.stderr, '');
      assert.equal(JSON.parse(lockedUpCli.stdout).ok, true);
    } finally {
      fs.chmodSync(lockedCliDir, 0o700);
    }

    const unwritable = runBash([RUN_LAB, '--json', '--log-dir', '/nonexistent-top-level-logdir', 'all'], {
      SANDBOX_DIR: sandboxPath,
      LAB_UPSTREAM_DIR: fakeUpstream,
    });
    assert.equal(unwritable.status, 1, `Expected RC=1 on unwritable --log-dir, got ${unwritable.status}`);
    assert.equal(unwritable.stderr, '', 'Unwritable --log-dir in --json mode must emit 0 stray stderr');
    assert.equal(JSON.parse(unwritable.stdout).ok, false);
    assert.equal(JSON.parse(unwritable.stdout).exit_code, 1);

    const cleanNestedLog = runBash([RUN_LAB, '--json', '--log-dir', path.join(sandboxPath, 'nested-logs'), 'clean'], {
      SANDBOX_DIR: sandboxPath,
    });
    assert.equal(cleanNestedLog.status, 2);
    assert.equal(cleanNestedLog.stderr, '');
    assert.equal(JSON.parse(cleanNestedLog.stdout).exit_code, 2);

    // L4-01: clean failure without --log-dir must omit deleted log_path
    const cleanFail = runBash([RUN_LAB, '--json', 'clean', 'extra-arg'], { SANDBOX_DIR: sandboxPath });
    assert.equal(cleanFail.status, 2);
    assert.equal(cleanFail.stderr, '');
    const cleanFailParsed = JSON.parse(cleanFail.stdout);
    assert.equal(cleanFailParsed.ok, false);
    assert.equal(cleanFailParsed.log_path, undefined);

    // 3c. L3-03: Empty --scenario "" and invalid sandbox args fail closed with exit 2
    assert.equal(runBash([SPAWN_SANDBOX, '--dest', sandboxPath, '--scenario', '']).status, 2);
    for (const badSandboxArgs of [
      ['sandbox', '--scenario', ''],
      ['sandbox', '--dest', path.join(tmpBase, 'hijack')],
      ['sandbox', '--help'],
      ['scenario', ''],
    ]) {
      const r = runBash([RUN_LAB, '--json', ...badSandboxArgs], {
        SANDBOX_DIR: sandboxPath,
        LAB_UPSTREAM_DIR: fakeUpstream,
      });
      assert.equal(r.status, 2, `Expected RC=2 for ${JSON.stringify(badSandboxArgs)}, got ${r.status}`);
      assert.equal(r.stderr, '');
      assert.equal(JSON.parse(r.stdout).exit_code, 2);
    }

    // 3d. L3-10: Docker-free end-to-end --json sandbox & clean PASS (<=2048B, 0 ANSI, 0 stderr) + PREFLIGHT fail
    const jsonSandbox = runBash([RUN_LAB, '--json', 'sandbox'], { SANDBOX_DIR: sandboxPath });
    assert.equal(jsonSandbox.status, 0, jsonSandbox.stderr);
    assert.equal(jsonSandbox.stderr, '');
    assert.equal(ANSI_RE.test(jsonSandbox.stdout), false);
    assert.ok(Buffer.byteLength(jsonSandbox.stdout, 'utf8') <= 2048);
    assert.equal(JSON.parse(jsonSandbox.stdout).ok, true);

    const jsonClean = runBash([RUN_LAB, '--json', 'clean'], { SANDBOX_DIR: sandboxPath });
    assert.equal(jsonClean.status, 0, jsonClean.stderr);
    assert.equal(jsonClean.stderr, '');
    assert.equal(ANSI_RE.test(jsonClean.stdout), false);
    assert.ok(Buffer.byteLength(jsonClean.stdout, 'utf8') <= 2048);
    assert.equal(JSON.parse(jsonClean.stdout).ok, true);
    assert.equal(fs.existsSync(sandboxPath), false);

    const emptyUpstream = path.join(tmpBase, 'empty-upstream');
    fs.mkdirSync(emptyUpstream, { recursive: true });
    const preflightFail = runBash([RUN_LAB, '--json', 'all'], {
      SANDBOX_DIR: sandboxPath,
      LAB_UPSTREAM_DIR: emptyUpstream,
    });
    assert.equal(preflightFail.status, 1);
    assert.match(JSON.parse(preflightFail.stdout).tail, /PREFLIGHT/);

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

    // 6. L3-01: Strict RFC 3629 UTF-8 validity & O(1) performance under BOTH POSIX/C and C.UTF-8 locales
    for (const localeEnv of [
      { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: '/tmp', LC_ALL: 'C' },
      { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: '/tmp', LC_ALL: 'C.UTF-8' },
    ]) {
      const t0 = Date.now();
      const utf8Check = runBashRaw(
        [
          '-c',
          `
            set -euo pipefail
            LAB_NAME="mcp-proxmox-lab"
            SECONDS=1
            eval "$(sed -n '/^json_escape()/,/^assert_rule_zero()/{ /^assert_rule_zero()/d; p; }' "${RUN_LAB}")"
            head_cut="$(truncate_head_bytes "áéíóú🚀" 5)"
            test "$head_cut" = "áé"
            test -z "$(truncate_head_bytes "aá€🚀z" 0)"
            test -z "$(truncate_tail_bytes "aá€🚀z" 0)"
            test -z "$(truncate_tail_bytes "aá€🚀z" -5)"
            noisy_mb="$(node -e 'process.stdout.write("\\x1b[?25l\\x1b]0;t\\x07\\x1b[31m" + "á".repeat(2000) + "🚀".repeat(500) + "X")')"
            cleaned="$(printf '%s' "$noisy_mb" | strip_ansi)"
            emit_fail_json 1 "all" "/tmp/fake.log" "$cleaned"
            emit_pass_json "all" "$cleaned" "/tmp/fake.log"
            emit_error_json 2 "cli" "$cleaned"
          `,
        ],
        localeEnv
      );
      const elapsedMs = Date.now() - t0;
      assert.equal(utf8Check.status, 0, `UTF-8 check failed under ${localeEnv.LC_ALL}: ${String(utf8Check.stderr)}`);
      assert.ok(elapsedMs < 1500, `UTF-8 truncation too slow under ${localeEnv.LC_ALL}: ${elapsedMs}ms`);
      const decoded = decodeStrictUtf8(utf8Check.stdout, `utf8Check(${localeEnv.LC_ALL})`);
      assert.equal(ANSI_RE.test(decoded), false, 'Emitted JSON must contain 0 ANSI escapes');
      const lines = decoded.trim().split('\n');
      assert.equal(lines.length, 3);
      assert.ok(Buffer.byteLength(`${lines[0]}\n`, 'utf8') <= 8192, 'FAIL JSON exceeded 8192B');
      assert.ok(Buffer.byteLength(`${lines[1]}\n`, 'utf8') <= 2048, 'PASS JSON exceeded 2048B');
      assert.ok(Buffer.byteLength(`${lines[2]}\n`, 'utf8') <= 2048, 'ERROR JSON exceeded 2048B');
      assert.equal(JSON.parse(lines[0]).exit_code, 1);
      assert.equal(JSON.parse(lines[1]).ok, true);
      assert.equal(JSON.parse(lines[2]).exit_code, 2);
    }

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

    // 9. live command CLI, Rule Zero, and SEC-01 fail-closed guards
    const validInv = path.join(tmpBase, 'live-inv.yaml');
    const looseInv = path.join(tmpBase, 'loose-inv.yaml');
    const symInv = path.join(tmpBase, 'sym-inv.yaml');
    const looseEnvFile = path.join(tmpBase, 'loose-live.env');
    const goodEnvFile = path.join(tmpBase, 'good-live.env');
    const publicCa = path.join(tmpBase, 'ca.pem');
    const worldWriteCa = path.join(tmpBase, 'bad-ca.pem');
    fs.writeFileSync(validInv, 'targets: []\n', { mode: 0o600 });
    fs.chmodSync(validInv, 0o600);
    fs.writeFileSync(looseInv, 'targets: []\n', { mode: 0o644 });
    fs.chmodSync(looseInv, 0o644);
    fs.symlinkSync(validInv, symInv);
    fs.writeFileSync(looseEnvFile, 'FAKE_TEST_ONLY_TOKEN=abc123\n', { mode: 0o644 });
    fs.chmodSync(looseEnvFile, 0o644);
    fs.writeFileSync(goodEnvFile, 'FAKE_TEST_ONLY_TOKEN=abc123\n', { mode: 0o600 });
    fs.chmodSync(goodEnvFile, 0o600);
    fs.writeFileSync(publicCa, '-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n', { mode: 0o644 });
    fs.chmodSync(publicCa, 0o644);
    fs.writeFileSync(worldWriteCa, '-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n', { mode: 0o666 });
    fs.chmodSync(worldWriteCa, 0o666);

    // 9a. Invalid live CLI combinations MUST exit 2 with bounded JSON & 0 stray stderr
    for (const badLiveArgs of [
      ['live'],
      ['live', '--unknown-flag'],
      ['live', '--inventory', ''],
      ['live', '--inventory', validInv, '--allow-writes'],
      ['live', '--inventory', validInv, '--test-vmid', '901'],
      ['live', '--inventory', validInv, '--test-node', 'pve1'],
      ['live', '--inventory', validInv, '--test-kind', 'qemu'],
      ['live', '--inventory', validInv, '--allow-writes', '--test-vmid', '99'],
      ['live', '--inventory', validInv, '--allow-writes', '--test-vmid', 'abc'],
      ['live', '--inventory', validInv, '--allow-writes', '--test-vmid', '901', '--test-kind', 'vm'],
      ['live', '--inventory', validInv, '--ephemeral-clone-from', '100'],
      ['live', '--inventory', validInv, '--allow-writes', '--test-vmid', '300', '--ephemeral-clone-from', '99'],
      ['live', '--inventory', validInv, '--allow-writes', '--test-vmid', '300', '--ephemeral-clone-from', '300'],
      ['live', '--inventory', validInv, '--network-mode', 'invalid'],
      ['live', '--inventory', validInv, '--target', '../escape'],
    ]) {
      const r = runBash([RUN_LAB, '--json', ...badLiveArgs], {
        SANDBOX_DIR: sandboxPath,
        LAB_UPSTREAM_DIR: fakeUpstream,
      });
      assert.equal(r.status, 2, `Expected RC=2 for ${JSON.stringify(badLiveArgs)}, got ${r.status} (${r.stdout})`);
      assert.equal(r.stderr, '', `Expected 0 stray stderr for ${JSON.stringify(badLiveArgs)}`);
      assert.equal(ANSI_RE.test(r.stdout), false);
      assert.equal(JSON.parse(r.stdout).exit_code, 2);
    }

    // 9b. Rule Zero gates also apply to live
    const liveUid0 = runBash([RUN_LAB, '--json', 'live', '--inventory', validInv], {
      SANDBOX_DIR: sandboxPath,
      LAB_UPSTREAM_DIR: fakeUpstream,
      LAB_DOCKER_UID: '0',
    });
    assert.equal(liveUid0.status, 2);
    assert.equal(JSON.parse(liveUid0.stdout).exit_code, 2);

    const liveConc2 = runBash([RUN_LAB, '--json', 'live', '--inventory', validInv], {
      SANDBOX_DIR: sandboxPath,
      LAB_UPSTREAM_DIR: fakeUpstream,
      QA_MAX_CONCURRENT_CONTAINERS: '2',
    });
    assert.equal(liveConc2.status, 2);

    // 9c. SEC-01 guards for --inventory, --env-file, --ca-file (missing, loose perms, symlink, inside LAB_ROOT)
    for (const secFailArgs of [
      ['live', '--inventory', path.join(tmpBase, 'missing.yaml')],
      ['live', '--inventory', looseInv],
      ['live', '--inventory', symInv],
      ['live', '--inventory', path.join(LAB_ROOT, 'README.md')],
      ['live', '--inventory', validInv, '--env-file', looseEnvFile],
      ['live', '--inventory', validInv, '--env-file', symInv],
      ['live', '--inventory', validInv, '--env-file', goodEnvFile, '--ca-file', worldWriteCa],
      ['live', '--inventory', validInv, '--env-file', goodEnvFile, '--ca-file', symInv],
    ]) {
      const r = runBash([RUN_LAB, '--json', ...secFailArgs], {
        SANDBOX_DIR: sandboxPath,
        LAB_UPSTREAM_DIR: fakeUpstream,
      });
      assert.equal(r.status, 1, `Expected SEC-01 RC=1 for ${JSON.stringify(secFailArgs)}, got ${r.status}`);
      assert.equal(r.stderr, '');
      assert.match(JSON.parse(r.stdout).tail, /SEC-01/);
    }

    // 9d. Public CA PEM with 0644 is accepted by resolve_and_validate_live_secret_file(..., 1)
    const okCaRes = runBash([
      '-c',
      `source "${GUARD_SH}" && OUT="" && resolve_and_validate_live_secret_file "$1" "${LAB_ROOT}" OUT "live --ca-file" 1 && printf '%s' "$OUT"`,
      '--',
      publicCa,
    ]);
    assert.equal(okCaRes.status, 0, okCaRes.stderr);
    assert.equal(okCaRes.stdout, fs.realpathSync(publicCa));

    // 9e. verify-live.mjs strictly rejects invalid CLI args with exit 2
    for (const badLiveVerifierArgs of [
      [],
      ['--unknown'],
      ['--inventory', validInv, '--allow-writes'],
      ['--inventory', validInv, '--test-vmid', '901'],
      ['--inventory', validInv, '--allow-writes', '--test-vmid', '50'],
      ['--inventory', validInv, '--allow-writes', '--test-vmid', '901', '--test-kind', 'other'],
      ['--inventory', validInv, '--ephemeral-clone-from', '100'],
      ['--inventory', validInv, '--allow-writes', '--test-vmid', '300', '--ephemeral-clone-from', '300'],
      ['--inventory', validInv, '--allow-writes', '--test-vmid', '300', '--ephemeral-clone-from', 'abc'],
    ]) {
      const vRes = spawnSync(process.execPath, [VERIFY_LIVE_MJS, ...badLiveVerifierArgs], { encoding: 'utf8' });
      assert.equal(vRes.status, 2, `Expected verify-live.mjs RC=2 for ${JSON.stringify(badLiveVerifierArgs)}, got ${vRes.status}`);
    }

    // 9f. help --json advertises 'live' command
    const helpRes = runBash([RUN_LAB, '--json', 'help'], { SANDBOX_DIR: sandboxPath });
    assert.equal(helpRes.status, 0);
    assert.equal(JSON.parse(helpRes.stdout).commands.includes('live'), true);

    // 9g. Default auto-discovery via XDG_CONFIG_HOME/mcp-proxmox-rest/{proxmox.yaml,.env} & PROXMOX_INVENTORY_FILE
    // enforces SEC-01 (exit 1 on loose 0644 default files) and exits 2 when absent
    const xdgDir = path.join(tmpBase, 'xdg-cfg');
    const defaultMcpDir = path.join(xdgDir, 'mcp-proxmox-rest');
    fs.mkdirSync(defaultMcpDir, { recursive: true, mode: 0o700 });
    const defInv = path.join(defaultMcpDir, 'proxmox.yaml');
    const defEnv = path.join(defaultMcpDir, '.env');
    fs.writeFileSync(defInv, 'targets: []\n', { mode: 0o644 });
    fs.chmodSync(defInv, 0o644);
    const looseDefaultInvRes = runBash([RUN_LAB, '--json', 'live'], {
      SANDBOX_DIR: sandboxPath,
      LAB_UPSTREAM_DIR: fakeUpstream,
      XDG_CONFIG_HOME: xdgDir,
      PROXMOX_INVENTORY_FILE: '',
    });
    assert.equal(looseDefaultInvRes.status, 1, `Expected SEC-01 RC=1 on loose default proxmox.yaml, got ${looseDefaultInvRes.status}`);
    assert.match(JSON.parse(looseDefaultInvRes.stdout).tail, /SEC-01/);

    fs.chmodSync(defInv, 0o600);
    fs.writeFileSync(defEnv, 'FAKE_TEST_ONLY_TOKEN=abc123\n', { mode: 0o644 });
    fs.chmodSync(defEnv, 0o644);
    const looseDefaultEnvRes = runBash([RUN_LAB, '--json', 'live'], {
      SANDBOX_DIR: sandboxPath,
      LAB_UPSTREAM_DIR: fakeUpstream,
      XDG_CONFIG_HOME: xdgDir,
      PROXMOX_INVENTORY_FILE: '',
    });
    assert.equal(looseDefaultEnvRes.status, 1, `Expected SEC-01 RC=1 on loose default .env, got ${looseDefaultEnvRes.status}`);
    assert.match(JSON.parse(looseDefaultEnvRes.stdout).tail, /SEC-01/);

    const envVarLooseRes = runBash([RUN_LAB, '--json', 'live'], {
      SANDBOX_DIR: sandboxPath,
      LAB_UPSTREAM_DIR: fakeUpstream,
      XDG_CONFIG_HOME: path.join(tmpBase, 'empty-xdg'),
      PROXMOX_INVENTORY_FILE: looseInv,
    });
    assert.equal(envVarLooseRes.status, 1, `Expected SEC-01 RC=1 on loose PROXMOX_INVENTORY_FILE, got ${envVarLooseRes.status}`);
    assert.match(JSON.parse(envVarLooseRes.stdout).tail, /SEC-01/);
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
}

async function testChaosProxyEdgeCases() {
  let dropMidStream = false;
  let slowMode = false;
  let upstreamAborted = false;
  const upstream = http.createServer((req, res) => {
    if (slowMode) {
      const slowTimer = setTimeout(() => {
        if (!res.destroyed && !res.writableEnded) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end('{"slow":true}');
        }
      }, 2000);
      req.once('close', () => {
        clearTimeout(slowTimer);
        if (!res.writableEnded) {
          upstreamAborted = true;
        }
      });
      return;
    }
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
      const req = http.request({ host: '127.0.0.1', port: proxy.port, path: '/slow', method: 'GET', agent: false });
      req.on('error', () => resolve());
      req.end();
      setTimeout(() => req.destroy(), 25);
    });
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(proxy.getStats().injectedFaults, 0);

    // 1b. L3-06: Client disconnect after req.complete=true aborts in-flight upstream proxyReq promptly
    proxy.setRule(null);
    slowMode = true;
    await new Promise((resolve) => {
      const req = http.request({ host: '127.0.0.1', port: proxy.port, path: '/slow-upstream', method: 'GET', agent: false });
      req.on('error', () => resolve());
      req.end();
      setTimeout(() => {
        req.destroy();
        resolve();
      }, 40);
    });
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(upstreamAborted, true, 'Client disconnect after req.complete must abort upstream proxyReq');
    slowMode = false;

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
