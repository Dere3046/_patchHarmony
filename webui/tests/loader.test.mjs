// SPDX-License-Identifier: GPL-2.0-only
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
    writeFileSync(join(dir, 'droid_lkm_vendor.ko'), '');
  }
  writeFileSync(join(root, 'bin/android15-6.6/droid_lkm_misc.ko'), '');
  return root;
}

test('loader resolves a payload, not each optional module across unrelated KMIs', (t) => {
  const root = fixture(t);
  // Only evaluate the two pure lookup functions, never the service entry point.
  const src = readFileSync(new URL('../../module/service.sh', import.meta.url), 'utf8');
  const functions = ['conf_get', 'has_modules', 'find_ko', 'detect_modules'].map((name) =>
    src.match(new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm'))[0]).join('\n');
  function run(cmd, release = '6.6.118-android15-8') {
    return spawnSync('sh', ['-c', `${functions}\nuname() { echo "$REL"; }\n${cmd}`], {
      env: { PATH: '/bin:/usr/bin', MODDIR: root, REL: release }, encoding: 'utf8'
    });
  }
  assert.equal(run('find_ko droid_lkm_misc android12-5.10').status, 1);
  assert.equal(run('find_ko droid_lkm_misc', '5.10.1-android12').status, 1);
  assert.equal(run('find_ko droid_lkm_misc', '5.10.1-perf').status, 1);
  assert.equal(run('find_ko droid_lkm_misc').stdout.trim(), join(root, 'bin/android15-6.6/droid_lkm_misc.ko'));
  const names = run('detect_modules').stdout.trim().split(/\s+/);
  assert.deepEqual(names, ['droid_lkm', 'droid_lkm_vendor', 'droid_lkm_misc']);
  const dupCfg = join(root, 'dup.conf');
  writeFileSync(dupCfg, 'modules=droid_lkm\nmodules=\n');
  assert.equal(run(`has_modules "${dupCfg}"`).status, 1);
  writeFileSync(dupCfg, 'modules=\nmodules=droid_lkm\n');
  assert.equal(run(`has_modules "${dupCfg}"`).status, 0);
});

test('refresh reads a synthetic WebView tree without seeding config or running service', async (t) => {
  const root = fixture(t);
  const data = join(root, 'data');
  const override = 'modules=droid_lkm droid_lkm_misc\ndroid_lkm_misc=xt=0';
  writeFileSync(join(root, 'config.conf'), override); // intentionally no trailing newline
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
  assert.equal(hasKo(s.kos, 'android12-5.10', 'droid_lkm_misc'), false);
  assert.equal(hasKo(s.kos, 'android15-6.6', 'droid_lkm_misc'), true);
  assert.equal(existsSync(data), false);
  mkdirSync(data);
  writeFileSync(join(data, 'config.conf'), 'modules=droid_lkm\n');
  assert.equal((await fetchStatus()).savedConfigText, 'modules=droid_lkm');
  assert.equal(readFileSync(join(data, 'config.conf'), 'utf8'), 'modules=droid_lkm\n');
});
