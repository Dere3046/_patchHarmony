// SPDX-License-Identifier: GPL-2.0-only
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { gzipSync } from 'node:zlib';
import { fetchStatus } from '../src/api/bridge.ts';
import { miscOrderError, readForm, serializeForm, setModule, unloadedSelectedModules } from '../src/api/config.ts';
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

  const kmi = 'android15-6.6';
  for (const mod of ['droid_lkm_xt', 'ip6table_nat', 'macvlan']) {
    writeFileSync(join(root, 'bin', kmi, mod + '.ko'), '');
  }
  mkdirSync(join(root, 'proc'));
  const procModules = join(root, 'proc/modules');
  writeFileSync(procModules, 'ip6table_nat 123 0 - Live 0\nmacvlan_test 234 0 - Live 0\n');
  const saved = 'kmi=' + kmi + '\nmodules=droid_lkm_misc droid_lkm_xt';
  writeFileSync(join(data, 'config.conf'), saved);
  const net = await fetchStatus();
  const form = readForm(net, 'both');
  assert.equal(serializeForm(net, form, 'both'), saved);
  const enabled = setModule(setModule(form, 'ip6table_nat', true), 'macvlan', true);
  assert.equal(serializeForm(net, enabled, 'both'), saved + ' ip6table_nat macvlan');
  const standalone = setModule(setModule(enabled, 'droid_lkm_xt', false), 'droid_lkm_misc', false);
  assert.deepEqual(standalone.modules, ['ip6table_nat', 'macvlan']);
  assert.equal(miscOrderError(standalone.modules), null);
  assert.deepEqual(unloadedSelectedModules(net, kmi, standalone.modules), ['macvlan']);
  assert.deepEqual(unloadedSelectedModules(net, 'android12-5.10', standalone.modules), []);
  writeFileSync(procModules, 'macvlan 234 - - Live 0\n');
  assert.deepEqual(unloadedSelectedModules(await fetchStatus(), kmi, standalone.modules), ['ip6table_nat']);
  writeFileSync(procModules, '');
  writeFileSync(join(root, 'proc/config.gz'), gzipSync('CONFIG_IP6_NF_NAT=y\nCONFIG_MACVLAN=m\n'));
  assert.deepEqual(unloadedSelectedModules(await fetchStatus(), kmi, standalone.modules), ['macvlan']);
  mkdirSync(join(root, 'sys/module/macvlan'), { recursive: true });
  const native = await fetchStatus();
  assert.deepEqual(unloadedSelectedModules(native, kmi, standalone.modules), []);
  assert.deepEqual(native.refs, {});
});

test('customize.sh migrates legacy config to include droid_lkm_misc once while respecting later opt-out', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'phdroid-cust-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const modpath = join(root, 'mod');
  const data = join(root, 'data');
  mkdirSync(join(modpath, 'bin/android15-6.6'), { recursive: true });
  mkdirSync(data, { recursive: true });
  writeFileSync(join(modpath, 'config.conf'), '');
  for (const ko of ['droid_lkm.ko', 'droid_lkm_misc.ko', 'droid_lkm_vendor.ko']) {
    writeFileSync(join(modpath, 'bin/android15-6.6', ko), '');
  }

  const src = readFileSync(new URL('../../module/customize.sh', import.meta.url), 'utf8');
  const fns = [
    'unpacked_kmis', 'detect_modules', 'conf_get', 'has_modules',
    'append_module_to_conf', 'param_tok_val', 'is_param_disabled',
    'conf_replace_key', 'migrate_standalone_misc_params',
    'seed_optional_modules', 'seed_data'
  ].map((name) => src.match(new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm'))[0]).join('\n');
  const runSeed = () => spawnSync('sh', ['-c',
    `ui_print() { echo "$1"; }\nabort() { echo "$1" >&2; exit 1; }\nseed_variant_fixup() { :; }\n${fns}\nseed_data`
  ], { env: { PATH: '/bin:/usr/bin', MODPATH: modpath, DATA: data }, encoding: 'utf8' });

  // 1. Upgrade from legacy non-misc config with CRLF, comments, duplicate modules=, and custom params
  const legacyCfg = '# keep comment\r\nmodules=old_line\r\nmodules=droid_lkm droid_lkm_vendor\r\ndroid_lkm=gate=1\r\n';
  writeFileSync(join(data, 'config.conf'), legacyCfg);
  let res = runSeed();
  assert.equal(res.status, 0, res.stderr);
  assert.match(res.stdout, /enabled droid_lkm_misc/);
  const migrated = readFileSync(join(data, 'config.conf'), 'utf8');
  assert.match(migrated, /^# keep comment/m);
  assert.match(migrated, /^modules=old_line\r?$/m);
  assert.match(migrated, /^modules=droid_lkm droid_lkm_vendor droid_lkm_misc$/m);
  assert.match(migrated, /^droid_lkm=gate=1/m);
  assert.match(readFileSync(join(data, '.seeded_mods'), 'utf8'), /droid_lkm_misc/);

  // 2. User explicitly opts out of droid_lkm_misc -> subsequent upgrade must NOT re-add it
  writeFileSync(join(data, 'config.conf'), 'modules=droid_lkm droid_lkm_vendor\ndroid_lkm=gate=1\n');
  res = runSeed();
  assert.equal(res.status, 0, res.stderr);
  assert.doesNotMatch(res.stdout, /enabled droid_lkm_misc/);
  assert.equal(readFileSync(join(data, 'config.conf'), 'utf8'), 'modules=droid_lkm droid_lkm_vendor\ndroid_lkm=gate=1\n');

  // 3. Fresh install without DATA/config.conf seeds all unpacked modules including misc
  rmSync(data, { recursive: true, force: true });
  writeFileSync(join(modpath, 'config.conf'), '');
  res = runSeed();
  assert.equal(res.status, 0, res.stderr);
  assert.equal(readFileSync(join(data, 'config.conf'), 'utf8'), 'modules=droid_lkm droid_lkm_vendor droid_lkm_misc\n');
  assert.match(readFileSync(join(data, '.seeded_mods'), 'utf8'), /droid_lkm_misc/);
});

test('customize.sh orders standalone modules safely and migrates monolithic misc config', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'phdroid-cust-sa-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const modpath = join(root, 'mod');
  const data = join(root, 'data');
  mkdirSync(join(modpath, 'bin/android15-6.6'), { recursive: true });
  mkdirSync(data, { recursive: true });
  writeFileSync(join(modpath, 'config.conf'), '');
  for (const ko of [
    'droid_lkm.ko', 'droid_lkm_vendor.ko', 'droid_lkm_misc.ko',
    'droid_lkm_xt.ko', 'droid_lkm_devtmpfs.ko', 'droid_lkm_userns.ko'
  ]) {
    writeFileSync(join(modpath, 'bin/android15-6.6', ko), '');
  }

  const src = readFileSync(new URL('../../module/customize.sh', import.meta.url), 'utf8');
  const fns = [
    'unpacked_kmis', 'detect_modules', 'conf_get', 'has_modules',
    'append_module_to_conf', 'param_tok_val', 'is_param_disabled',
    'conf_replace_key', 'migrate_standalone_misc_params',
    'seed_optional_modules', 'seed_data'
  ].map((name) => src.match(new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm'))[0]).join('\n');
  const runSeed = () => spawnSync('sh', ['-c',
    `ui_print() { echo "$1"; }\nabort() { echo "$1" >&2; exit 1; }\nseed_variant_fixup() { :; }\n${fns}\nseed_data`
  ], { env: { PATH: '/bin:/usr/bin', MODPATH: modpath, DATA: data }, encoding: 'utf8' });

  // 1. Upgrade from monolithic droid_lkm_misc with xt=0 opt-out, captrace=1, and verbose=1
  writeFileSync(join(data, '.seeded_mods'), 'droid_lkm_vendor droid_lkm_misc\n');
  writeFileSync(
    join(data, 'config.conf'),
    '# keep\r\nmodules=droid_lkm droid_lkm_vendor droid_lkm_misc\r\ndroid_lkm_misc=xt=0 devtmpfs=1 userns=Y captrace=1 verbose=1\r\n'
  );
  let res = runSeed();
  assert.equal(res.status, 0, res.stderr);
  const migrated = readFileSync(join(data, 'config.conf'), 'utf8');
  assert.match(migrated, /^# keep/m);
  assert.match(migrated, /^modules=droid_lkm droid_lkm_vendor droid_lkm_misc droid_lkm_devtmpfs droid_lkm_userns$/m);
  assert.match(migrated, /^droid_lkm_misc=verbose=1$/m);
  assert.match(migrated, /^droid_lkm_userns=captrace=1$/m);
  assert.doesNotMatch(migrated, /droid_lkm_xt/);

  // 2. User disables droid_lkm_devtmpfs -> subsequent upgrade must not re-add it
  writeFileSync(join(data, 'config.conf'), 'modules=droid_lkm droid_lkm_vendor droid_lkm_misc droid_lkm_userns\n');
  res = runSeed();
  assert.equal(res.status, 0, res.stderr);
  assert.equal(
    readFileSync(join(data, 'config.conf'), 'utf8'),
    'modules=droid_lkm droid_lkm_vendor droid_lkm_misc droid_lkm_userns\n'
  );

  // 3. Pure-host config (droid_lkm_misc without droid_lkm) only enables xt/devtmpfs, not userns
  rmSync(join(data, '.seeded_mods'), { force: true });
  writeFileSync(join(data, 'config.conf'), 'modules=droid_lkm_misc\n');
  res = runSeed();
  assert.equal(res.status, 0, res.stderr);
  assert.equal(
    readFileSync(join(data, 'config.conf'), 'utf8'),
    'modules=droid_lkm_misc droid_lkm_xt droid_lkm_devtmpfs\n'
  );

  // 4. Fresh install writes dependency-safe canonical order (misc before devtmpfs/xt/userns)
  rmSync(data, { recursive: true, force: true });
  writeFileSync(join(modpath, 'config.conf'), '');
  res = runSeed();
  assert.equal(res.status, 0, res.stderr);
  assert.equal(
    readFileSync(join(data, 'config.conf'), 'utf8'),
    'modules=droid_lkm droid_lkm_vendor droid_lkm_misc droid_lkm_xt droid_lkm_devtmpfs droid_lkm_userns\n'
  );
});

test('service.sh strips CRLF and legacy misc params, and surfaces manual-mode misc insmod failures', (t) => {
  const root = fixture(t);
  const data = join(root, 'data');
  mkdirSync(data, { recursive: true });
  const cfg = join(data, 'config.conf');
  writeFileSync(cfg, 'kmi=android15-6.6\r\nmodules=droid_lkm droid_lkm_misc\r\ndroid_lkm_misc=xt=0 verbose=1\r\n');

  const src = readFileSync(new URL('../../module/service.sh', import.meta.url), 'utf8');
  const fns = [
    'conf_get', 'has_modules', 'find_ko', 'is_optional_mod',
    'sanitize_misc_params', 'install_with_conf'
  ].map((name) =>
    src.match(new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm'))[0]).join('\n');
  const harness = (mode) => spawnSync('sh', ['-c', `
    MODDIR=${JSON.stringify(root)}
    DATA=${JSON.stringify(data)}
    LOG=${JSON.stringify(join(data, 'phdroid.log'))}
    log() { :; }
    sanitize_params() { printf '%s\\n' "$2"; }
    is_loaded() { [ "$1" = "droid_lkm" ]; }
    insmod() { echo "insmod failed: $1 [$2]"; return 1; }
    ${fns}
    install_with_conf ${JSON.stringify(cfg)} ${mode}
  `], { env: { PATH: '/bin:/usr/bin' }, encoding: 'utf8' });

  // Manual incremental load of misc fails -> must return non-zero (not falsely claim "already loaded")
  const manual = harness('manual');
  assert.equal(manual.status, 1);
  assert.doesNotMatch(manual.stdout, /already loaded/);
  assert.match(manual.stdout, /insmod failed: .*droid_lkm_misc\.ko \[verbose=1\]/);

  // Boot mode keeps optional misc failure non-fatal
  const boot = harness('boot');
  assert.equal(boot.status, 0);
});

test('service.sh strips stale built-in params for standalone misc and handles standalone failures/skips', (t) => {
  const root = fixture(t);
  const data = join(root, 'data');
  mkdirSync(data, { recursive: true });
  for (const ko of ['droid_lkm_xt.ko', 'droid_lkm_devtmpfs.ko', 'droid_lkm_userns.ko']) {
    writeFileSync(join(root, 'bin/android15-6.6', ko), '');
  }
  const cfg = join(data, 'config.conf');
  writeFileSync(
    cfg,
    [
      'kmi=android15-6.6',
      'modules=droid_lkm droid_lkm_misc droid_lkm_xt droid_lkm_devtmpfs droid_lkm_userns',
      'droid_lkm_misc=xt=0 devtmpfs=1 userns=1 captrace=1 route=2 verbose=1',
      'droid_lkm_userns=captrace=1'
    ].join('\n') + '\n'
  );

  const src = readFileSync(new URL('../../module/service.sh', import.meta.url), 'utf8');
  const fns = [
    'conf_get', 'has_modules', 'find_ko', 'detect_modules',
    'is_optional_mod', 'sanitize_misc_params', 'install_with_conf'
  ].map((name) =>
    src.match(new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm'))[0]).join('\n');

  // 1. Canonical detect_modules order puts misc before devtmpfs/xt/userns
  const det = spawnSync('sh', ['-c', `MODDIR=${JSON.stringify(root)}\n${fns}\ndetect_modules`],
    { env: { PATH: '/bin:/usr/bin' }, encoding: 'utf8' });
  assert.equal(det.status, 0);
  assert.deepEqual(det.stdout.trim().split(/\s+/), [
    'droid_lkm', 'droid_lkm_vendor', 'droid_lkm_misc', 'droid_lkm_xt', 'droid_lkm_devtmpfs', 'droid_lkm_userns'
  ]);

  // 2. Stale built-in params stripped on standalone misc while route=2 verbose=1 and userns captrace=1 pass through
  const ok = spawnSync('sh', ['-c', `
    MODDIR=${JSON.stringify(root)}
    DATA=${JSON.stringify(data)}
    LOG=${JSON.stringify(join(data, 'phdroid.log'))}
    log() { :; }
    sanitize_params() { printf '%s\\n' "$2"; }
    is_loaded() { [ "$1" = "droid_lkm" ]; }
    insmod() { local k=$1; shift; echo "LOAD $(basename "$k") [$*]"; return 0; }
    ${fns}
    install_with_conf ${JSON.stringify(cfg)} manual
  `], { env: { PATH: '/bin:/usr/bin' }, encoding: 'utf8' });
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /^LOAD droid_lkm_misc\.ko \[route=2 verbose=1\]$/m);
  assert.match(ok.stdout, /^LOAD droid_lkm_xt\.ko \[\]$/m);
  assert.match(ok.stdout, /^LOAD droid_lkm_devtmpfs\.ko \[\]$/m);
  assert.match(ok.stdout, /^LOAD droid_lkm_userns\.ko \[captrace=1\]$/m);

  // 3. Absent standalone optional modules on 5.10 are skipped cleanly
  const oldCfg = join(data, 'old.conf');
  writeFileSync(oldCfg, 'kmi=android12-5.10\nmodules=droid_lkm droid_lkm_misc droid_lkm_xt droid_lkm_devtmpfs droid_lkm_userns\n');
  const oldRun = spawnSync('sh', ['-c', `
    MODDIR=${JSON.stringify(root)}
    DATA=${JSON.stringify(data)}
    LOG=${JSON.stringify(join(data, 'phdroid.log'))}
    log() { :; }
    sanitize_params() { printf '%s\\n' "$2"; }
    is_loaded() { return 1; }
    insmod() { echo "LOAD $(basename "$1")"; return 0; }
    ${fns}
    install_with_conf ${JSON.stringify(oldCfg)} boot
  `], { env: { PATH: '/bin:/usr/bin' }, encoding: 'utf8' });
  assert.equal(oldRun.status, 0, oldRun.stderr);
  assert.equal(oldRun.stdout.trim(), 'LOAD droid_lkm.ko');

  // 4. Incremental manual load failure of standalone consumer returns non-zero; boot stays 0
  const failHarness = (mode) => spawnSync('sh', ['-c', `
    MODDIR=${JSON.stringify(root)}
    DATA=${JSON.stringify(data)}
    LOG=${JSON.stringify(join(data, 'phdroid.log'))}
    log() { :; }
    sanitize_params() { printf '%s\\n' "$2"; }
    is_loaded() { case "$1" in droid_lkm|droid_lkm_misc|droid_lkm_xt|droid_lkm_devtmpfs) return 0;; *) return 1;; esac; }
    insmod() { echo "FAIL $(basename "$1")"; return 1; }
    ${fns}
    install_with_conf ${JSON.stringify(cfg)} ${mode}
  `], { env: { PATH: '/bin:/usr/bin' }, encoding: 'utf8' });
  assert.equal(failHarness('manual').status, 1);
  assert.equal(failHarness('boot').status, 0);
});

test('service.sh loads network modules independently and skips unavailable or native features', (t) => {
  const root = fixture(t);
  for (const name of ['ip6table_nat', 'macvlan']) {
    writeFileSync(join(root, 'bin/android15-6.6', name + '.ko'), '');
  }
  const src = readFileSync(new URL('../../module/service.sh', import.meta.url), 'utf8')
    .replaceAll('/proc/', root + '/proc/').replaceAll('/sys/', root + '/sys/');
  const fns = ['conf_get', 'find_ko', 'is_loaded', 'is_optional_mod', 'install_with_conf']
    .map((name) => src.match(new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm'))[0]).join('\n');
  const run = (kmi, fail = '') => {
    writeFileSync(join(root, 'config.conf'), `kmi=${kmi}\nmodules=ip6table_nat macvlan\n`);
    const res = spawnSync('sh', ['-c', `
      ${fns}
      log() { :; }
      sanitize_params() { :; }
      insmod() { basename "$1"; [ "$(basename "$1")" != "$FAIL" ]; }
      install_with_conf "$MODDIR/config.conf" manual
    `], { env: { PATH: '/bin:/usr/bin', MODDIR: root, FAIL: fail }, encoding: 'utf8' });
    assert.equal(res.status, 0, res.stderr);
    return res.stdout.trim();
  };
  assert.equal(run('android12-5.10'), '');
  assert.equal(run('android15-6.6'), 'ip6table_nat.ko\nmacvlan.ko');
  assert.equal(run('android15-6.6', 'ip6table_nat.ko'), 'ip6table_nat.ko\nmacvlan.ko');
  mkdirSync(join(root, 'proc'));
  writeFileSync(join(root, 'proc/config.gz'), gzipSync('CONFIG_IP6_NF_NAT=y\n'));
  assert.equal(run('android15-6.6'), 'macvlan.ko');
  mkdirSync(join(root, 'sys/module/macvlan'), { recursive: true });
  assert.equal(run('android15-6.6'), 'already loaded');
});
