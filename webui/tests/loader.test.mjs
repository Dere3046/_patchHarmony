// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fetchStatus } from '../src/api/bridge.ts';
import { hasKo } from '../src/api/parser.ts';

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'phdroid-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const kmi of ['android12-5.10', 'android15-6.6']) {
    const dir = join(root, 'bin', kmi);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'droid_lkm.ko'), 'pid_backends=both');
  }
  writeFileSync(join(root, 'bin/android15-6.6/droid_lkm_vendor.ko'), '');
  writeFileSync(join(root, 'bin/android15-6.6/droid_lkm_devtmpfs.ko'), '');
  return root;
}

test('loader resolves a payload, not each optional module across unrelated KMIs', (t) => {
  const root = fixture(t);
  const src = readFileSync(new URL('../../module/service.sh', import.meta.url), 'utf8');
  const functions = ['conf_get', 'has_modules', 'find_ko', 'detect_modules'].map((name) =>
    src.match(new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm'))[0]).join('\n');
  function run(cmd, release = '6.6.118-android15-8') {
    return spawnSync('sh', ['-c', `${functions}\nuname() { echo "$REL"; }\n${cmd}`], {
      env: { PATH: '/bin:/usr/bin', MODDIR: root, REL: release }, encoding: 'utf8'
    });
  }
  assert.equal(run('find_ko droid_lkm_vendor android12-5.10').status, 1);
  assert.equal(run('find_ko droid_lkm_vendor', '5.10.1-android12').status, 1);
  assert.equal(run('find_ko droid_lkm_vendor', '5.10.1-perf').status, 1);
  assert.equal(run('find_ko droid_lkm_vendor').stdout.trim(), join(root, 'bin/android15-6.6/droid_lkm_vendor.ko'));
  const names = run('detect_modules').stdout.trim().split(/\s+/);
  assert.deepEqual(names, ['droid_lkm', 'droid_lkm_vendor', 'droid_lkm_devtmpfs']);
  const dupCfg = join(root, 'dup.conf');
  writeFileSync(dupCfg, 'modules=droid_lkm\nmodules=\n');
  assert.equal(run(`has_modules "${dupCfg}"`).status, 1);
  writeFileSync(dupCfg, 'modules=\nmodules=droid_lkm\n');
  assert.equal(run(`has_modules "${dupCfg}"`).status, 0);
});

test('refresh reads a synthetic WebView tree without seeding config or running service', async (t) => {
  const root = fixture(t);
  const data = join(root, 'data');
  const override = 'modules=droid_lkm droid_lkm_vendor\ndroid_lkm_vendor=ghost=0';
  writeFileSync(join(root, 'config.conf'), override);
  writeFileSync(join(root, 'service.sh'), 'exit 99\n');
  t.after(() => { delete globalThis.window; });
  globalThis.window = { ksu: { exec(cmd, _opts, callback) {
    assert.doesNotMatch(cmd, /\b(mkdir|cp|mv|chmod|rm|insmod |mount |unshare )\b|sh "\$MODDIR\/service/);
    const script = cmd.replaceAll('/data/adb/modules/phdroid', root).replaceAll('/data/adb/phdroid', data)
      .replaceAll('/data/adb/', root + '/unused/').replaceAll('/proc/', root + '/proc/').replaceAll('/sys/', root + '/sys/');
    const result = spawnSync('sh', ['-c', 'uname() { echo 6.6.118-android15-8; }\n' + script],
      { env: { PATH: '/bin:/usr/bin' }, encoding: 'utf8' });
    globalThis.window[callback](result.status, result.stdout, result.stderr);
  } } };
  const s = await fetchStatus();
  assert.equal(s.savedConfigText, override);
  assert.equal(s.meta.pidBackends, 'both');
  assert.equal(hasKo(s.kos, 'android12-5.10', 'droid_lkm_vendor'), false);
  assert.equal(hasKo(s.kos, 'android15-6.6', 'droid_lkm_vendor'), true);
  assert.equal(existsSync(data), false);
  mkdirSync(data);
  writeFileSync(join(data, 'config.conf'), 'modules=droid_lkm\n');
  assert.equal((await fetchStatus()).savedConfigText, 'modules=droid_lkm');
  assert.equal(readFileSync(join(data, 'config.conf'), 'utf8'), 'modules=droid_lkm\n');
});

test('service.sh strips CRLF, orders droid_lkm first, and skips absent optional submodules cleanly', (t) => {
  const root = fixture(t);
  const data = join(root, 'data');
  mkdirSync(data, { recursive: true });
  const cfg = join(data, 'config.conf');
  writeFileSync(cfg, 'kmi=android15-6.6\r\nmodules=droid_lkm_devtmpfs droid_lkm_vendor droid_lkm\r\ndroid_lkm_vendor=ghost=1\r\n');

  const src = readFileSync(new URL('../../module/service.sh', import.meta.url), 'utf8');
  const fns = [
    'conf_get', 'has_modules', 'find_ko', 'is_optional_mod', 'is_sub_mod',
    'order_modules', 'install_with_conf'
  ].map((name) =>
    src.match(new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm'))[0]).join('\n');

  const ok = spawnSync('sh', ['-c', `
    MODDIR=${JSON.stringify(root)}
    DATA=${JSON.stringify(data)}
    LOG=${JSON.stringify(join(data, 'phdroid.log'))}
    STATE=${JSON.stringify(join(data, 'loaded'))}
    : > "$STATE"
    log() { :; }
    sanitize_params() { printf '%s\\n' "$2"; }
    is_loaded() { grep -qx "$1" "$STATE"; }
    insmod() { local k=$1; shift; local n=$(basename "$k" .ko); echo "$n" >> "$STATE"; echo "LOAD $n.ko [$*]"; return 0; }
    ${fns}
    install_with_conf ${JSON.stringify(cfg)} manual
  `], { env: { PATH: '/bin:/usr/bin' }, encoding: 'utf8' });
  assert.equal(ok.status, 0, ok.stderr);
  assert.deepEqual(ok.stdout.trim().split('\n'), [
    'LOAD droid_lkm.ko []',
    'LOAD droid_lkm_vendor.ko [ghost=1]',
    'LOAD droid_lkm_devtmpfs.ko []'
  ]);

  const noMainCfg = join(data, 'nomain.conf');
  writeFileSync(noMainCfg, 'kmi=android15-6.6\nmodules=droid_lkm_vendor\n');
  const noMainRun = spawnSync('sh', ['-c', `
    MODDIR=${JSON.stringify(root)}
    DATA=${JSON.stringify(data)}
    LOG=${JSON.stringify(join(data, 'phdroid.log'))}
    log() { :; }
    sanitize_params() { printf '%s\\n' "$2"; }
    is_loaded() { return 1; }
    insmod() { echo "LOAD $(basename "$1")"; return 0; }
    ${fns}
    install_with_conf ${JSON.stringify(noMainCfg)} manual
  `], { env: { PATH: '/bin:/usr/bin' }, encoding: 'utf8' });
  assert.equal(noMainRun.status, 1);
  assert.match(noMainRun.stderr, /droid_lkm_vendor requires droid_lkm loaded first/);

  const oldCfg = join(data, 'old.conf');
  writeFileSync(oldCfg, 'kmi=android12-5.10\nmodules=droid_lkm droid_lkm_vendor droid_lkm_devtmpfs\n');
  const oldRun = spawnSync('sh', ['-c', `
    MODDIR=${JSON.stringify(root)}
    DATA=${JSON.stringify(data)}
    LOG=${JSON.stringify(join(data, 'phdroid.log'))}
    STATE=${JSON.stringify(join(data, 'old_loaded'))}
    : > "$STATE"
    log() { :; }
    sanitize_params() { printf '%s\\n' "$2"; }
    is_loaded() { grep -qx "$1" "$STATE"; }
    insmod() { local n=$(basename "$1" .ko); echo "$n" >> "$STATE"; echo "LOAD $n.ko"; return 0; }
    ${fns}
    install_with_conf ${JSON.stringify(oldCfg)} boot
  `], { env: { PATH: '/bin:/usr/bin' }, encoding: 'utf8' });
  assert.equal(oldRun.status, 0, oldRun.stderr);
  assert.equal(oldRun.stdout.trim(), 'LOAD droid_lkm.ko');
});
