// SPDX-License-Identifier: GPL-2.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import { hasKo, parseStatusOutput } from '../src/api/parser.ts';
import {
  extraParamError,
  fixMiscOrder,
  miscOrderError,
  readForm,
  resetForm,
  serializeForm,
  setModule,
  unloadedSelectedModules,
  upsertKmiLine
} from '../src/api/config.ts';

const kmi = 'android15-6.6';
const old = 'android12-5.10';
const misc = 'droid_lkm_misc';
const xt = 'droid_lkm_xt';
const devtmpfs = 'droid_lkm_devtmpfs';
const userns = 'droid_lkm_userns';
function snapshot(config, multi = true, mods = []) {
  return parseStatusOutput([
    '###PHDROID:meta###', `kmi=${kmi}`,
    '###PHDROID:kmis###', ...(multi ? [old] : []), kmi,
    '###PHDROID:kos###', ...(multi ? [`${old}/droid_lkm.ko`] : []),
    `${kmi}/droid_lkm.ko`, `${kmi}/droid_lkm_vendor.ko`, `${kmi}/${misc}.ko`,
    `${kmi}/${xt}.ko`, `${kmi}/${devtmpfs}.ko`, `${kmi}/${userns}.ko`,
    ...(mods.length ? ['###PHDROID:modules###', ...mods] : []),
    '###PHDROID:config###', config
  ].join('\n'));
}

for (const backend of ['main', 'native', 'both']) {
  for (const multi of [true, false]) {
    for (const selected of [true, false]) {
      for (const params of [true, false]) {
        test(`round-trip ${backend} multi=${multi} misc=${selected} params=${params}`, () => {
          const input = [
            `kmi=${kmi}`, `modules=droid_lkm droid_lkm_vendor${selected ? ` ${misc} ${userns}` : ''}`,
            ...(params ? [`${misc}=route=2 verbose=1`, `${userns}=captrace=1`] : [])
          ].join('\n');
          const s = snapshot(input, multi);
          const form = readForm(s, backend);
          assert.equal(form.modules.includes(misc), selected);
          assert.equal(form.modules.includes(userns), selected);
          assert.equal(serializeForm(s, form, backend), input);
          form.values.droid_lkm.verbose = '1';
          const text = serializeForm(s, form, backend);
          assert.ok(text.includes(input));
          assert.match(text, /droid_lkm=verbose=1/);
        });
      }
    }
  }
}

test('target KMI inventory, configuration and loaded state are independent', () => {
  const s = snapshot('');
  assert.equal(hasKo(s.kos, old, misc), false);
  assert.equal(hasKo(s.kos, kmi, misc), true);
  assert.equal(hasKo(s.kos, kmi, userns), true);
  assert.equal(s.miscLoaded, false);
  assert.equal(readForm(s, 'main').kmi, kmi);
  assert.ok(readForm(s, 'main').modules.includes(misc));
  assert.ok(readForm(s, 'main').modules.includes(userns));
  assert.equal(hasKo(['droid_lkm_vendor.ko'], kmi, 'droid_lkm_vendor'), true);
});

test('editing one known option keeps opaque tokens, explicit defaults, other modules and ordering', () => {
  const input = [
    '# note', `kmi=${kmi}`, 'modules=droid_lkm addon droid_lkm_misc droid_lkm_userns droid_lkm_vendor',
    'addon=x=1', '', 'other=value', 'droid_lkm_misc=flag future=a=b route=2 verbose=1 empty=',
    'droid_lkm_userns=captrace=1 extra=7',
    'droid_lkm_vendor=ghost=1'
  ].join('\n');
  const s = snapshot(input);
  const form = readForm(s, 'both');
  form.values[misc].route = '1';
  assert.equal(serializeForm(s, form, 'both'), input.replace('route=2', 'route=1'));
  assert.equal(upsertKmiLine(input, old), input.replace(kmi, old));
  const disabled = setModule(form, userns, false);
  assert.equal(serializeForm(s, disabled, 'both'),
    input.replace(' droid_lkm_userns ', ' ').replace('route=2', 'route=1'));
});

test('selecting extensions pulls in required dependencies; extras belong to the selected module', () => {
  const s = snapshot('modules=droid_lkm_vendor');
  const withXt = setModule(readForm(s, 'main'), xt, true);
  assert.deepEqual(withXt.modules, ['droid_lkm_vendor', misc, xt]);
  const withUserns = setModule(readForm(s, 'main'), userns, true);
  withUserns.extras.push({ id: 1, mod: misc, key: 'custom', val: '3' });
  const text = serializeForm(s, withUserns, 'main');
  assert.match(text, /modules=droid_lkm droid_lkm_vendor droid_lkm_misc droid_lkm_userns/);
  assert.match(text, /droid_lkm_misc=custom=3/);
});

test('dormant options survive a switch to a KMI without misc, including a reset there', () => {
  const input = `kmi=${kmi}\nmodules=droid_lkm droid_lkm_misc droid_lkm_userns\ndroid_lkm_misc=route=2 verbose=Y future=7\ndroid_lkm_userns=captrace=Y`;
  const s = snapshot(input);
  const form = readForm(s, 'native');
  assert.deepEqual(form.values[misc], { route: '2', verbose: '1' });
  assert.deepEqual(form.values[userns], { captrace: '1' });
  assert.equal(serializeForm(s, form, 'native'), input);
  form.kmi = old;
  assert.equal(serializeForm(s, resetForm(s, form, 'native'), 'native'), input.replace(kmi, old));
});

test('bare kernel booleans mean true; edit or reset only the recognized option', () => {
  const input = `kmi=${kmi}\nmodules=droid_lkm droid_lkm_vendor ${misc} ${xt} ${devtmpfs} ${userns}\ndroid_lkm=verbose=0 opaque verbose`;
  const s = snapshot(input);
  const form = readForm(s, 'main');
  assert.equal(form.values.droid_lkm.verbose, '1');
  assert.equal(serializeForm(s, form, 'main'), input);
  const cleared = input.replace('verbose=0 opaque verbose', 'opaque');
  assert.equal(serializeForm(s, resetForm(s, form, 'main'), 'main'), cleared);
  form.values.droid_lkm.verbose = '0';
  assert.equal(serializeForm(s, form, 'main'), cleared);
});

test('editing extras preserves other modules and bare flags', () => {
  const input = `kmi=${kmi}\nmodules=droid_lkm addon\ndroid_lkm=verbose=0 flag old=1 x=\naddon=custom=1`;
  const s = snapshot(input);
  const form = readForm(s, 'main');
  form.extras[0].val = '2';
  assert.equal(serializeForm(s, form, 'main'), input.replace('old=1', 'old=2'));
});

test('hand-edited invalid misc dependency is reported, never silently reordered, and fixed explicitly', () => {
  // Pure host or host + xt/devtmpfs without main is valid
  assert.equal(miscOrderError([misc]), null);
  assert.equal(miscOrderError([misc, xt, devtmpfs]), null);

  const missingHost = `kmi=${kmi}\nmodules=addon ${xt}`;
  const s1 = snapshot(missingHost);
  const f1 = readForm(s1, 'main');
  assert.equal(miscOrderError(f1.modules), 'missing-misc');
  assert.equal(serializeForm(s1, f1, 'main'), missingHost);
  const fixed1 = fixMiscOrder(f1);
  assert.equal(miscOrderError(fixed1.modules), null);
  assert.equal(serializeForm(s1, fixed1, 'main'), `kmi=${kmi}\nmodules=addon ${misc} ${xt}`);

  const hostAfterConsumer = `kmi=${kmi}\nmodules=addon ${xt} ${misc}`;
  const s2 = snapshot(hostAfterConsumer);
  const f2 = readForm(s2, 'main');
  assert.equal(miscOrderError(f2.modules), 'misc-after-consumer');
  assert.equal(serializeForm(s2, f2, 'main'), hostAfterConsumer);
  const fixed2 = fixMiscOrder(f2);
  assert.equal(miscOrderError(fixed2.modules), null);
  assert.equal(serializeForm(s2, fixed2, 'main'), `kmi=${kmi}\nmodules=addon ${misc} ${xt}`);

  const usernsNoMain = `kmi=${kmi}\nmodules=addon ${misc} ${userns}`;
  const s3 = snapshot(usernsNoMain);
  const f3 = readForm(s3, 'main');
  assert.equal(miscOrderError(f3.modules), 'userns-missing-main');
  assert.equal(serializeForm(s3, f3, 'main'), usernsNoMain);
  const fixed3 = fixMiscOrder(f3);
  assert.equal(miscOrderError(fixed3.modules), null);
  assert.equal(serializeForm(s3, fixed3, 'main'), `kmi=${kmi}\nmodules=addon droid_lkm ${misc} ${userns}`);

  const mainAfterUserns = `kmi=${kmi}\nmodules=addon ${misc} ${userns} droid_lkm droid_lkm_vendor`;
  const s4 = snapshot(mainAfterUserns);
  const f4 = readForm(s4, 'main');
  assert.equal(miscOrderError(f4.modules), 'main-after-userns');
  assert.equal(serializeForm(s4, f4, 'main'), mainAfterUserns);
  const fixed4 = fixMiscOrder(f4);
  assert.equal(miscOrderError(fixed4.modules), null);
  assert.equal(
    serializeForm(s4, fixed4, 'main'),
    `kmi=${kmi}\nmodules=addon droid_lkm ${misc} ${userns} droid_lkm_vendor`
  );
});

test('duplicate key lines update only the last assignment and dedupe edited duplicate tokens', () => {
  const input = [
    `kmi=${old}`,
    `kmi=${kmi}`,
    'modules=droid_lkm',
    'droid_lkm=verbose=1',
    'droid_lkm=verbose=0 flag verbose=1'
  ].join('\n');
  const s = snapshot(input);
  const form = readForm(s, 'main');
  assert.equal(form.values.droid_lkm.verbose, '1');
  form.values.droid_lkm.verbose = '0';
  assert.equal(
    serializeForm(s, form, 'main'),
    [`kmi=${old}`, `kmi=${kmi}`, 'modules=droid_lkm', 'droid_lkm=verbose=1', 'droid_lkm=flag'].join('\n')
  );
  assert.equal(
    upsertKmiLine(input, old),
    [`kmi=${old}`, `kmi=${old}`, 'modules=droid_lkm', 'droid_lkm=verbose=1', 'droid_lkm=verbose=0 flag verbose=1'].join('\n')
  );
});

test('reset clears incompatible harmonized params while untouched round-trip remains lossless', () => {
  const input = `kmi=${kmi}\nmodules=droid_lkm\ndroid_lkm=pid_impl=native nsproxy=1`;
  const s = snapshot(input);
  const form = readForm(s, 'main');
  assert.equal(serializeForm(s, form, 'main'), input);
  const reset = resetForm(s, form, 'main');
  assert.equal(
    serializeForm(s, reset, 'main'),
    `kmi=${kmi}\nmodules=droid_lkm droid_lkm_vendor ${misc} ${xt} ${devtmpfs} ${userns}\ndroid_lkm=`
  );
});

test('extraParamError flags whitespace, equals in key, and schema duplicates', () => {
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm', key: 'foo', val: 'a b' }]), 'whitespace');
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm', key: 'a=b', val: '1' }]), 'whitespace');
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm', key: 'verbose', val: '1' }]), 'duplicate-known');
  assert.equal(extraParamError([{ id: 1, mod: misc, key: 'route', val: '2' }]), 'duplicate-known');
  assert.equal(extraParamError([{ id: 1, mod: userns, key: 'captrace', val: '1' }]), 'duplicate-known');
  assert.equal(extraParamError([{ id: 1, mod: xt, key: 'verbose', val: '1' }]), null);
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm', key: 'custom', val: '1' }]), null);
});

test('unloadedSelectedModules tracks incremental vendor, misc host and extension loads per KMI', () => {
  const input = [
    `kmi=${kmi}`,
    `modules=droid_lkm droid_lkm_vendor ${misc} ${xt} ${devtmpfs} ${userns}`,
    `${misc}=route=2 verbose=1`,
    `${userns}=captrace=1`
  ].join('\n');
  const s = snapshot(input, true, [
    'droid_lkm 819200 2 - Live 0x0',
    'droid_lkm_misc 512000 1 - Live 0x0',
    'droid_lkm_xt 98304 0 - Live 0x0'
  ]);
  const form = readForm(s, 'main');
  assert.deepEqual(form.values[misc], { route: '2', verbose: '1' });
  assert.deepEqual(form.values[userns], { captrace: '1' });
  form.values[userns].captrace = '0';
  assert.equal(serializeForm(s, form, 'main'), input.replace(`${userns}=captrace=1`, `${userns}=`));
  assert.deepEqual(
    unloadedSelectedModules(s, kmi, form.modules),
    ['droid_lkm_vendor', devtmpfs, userns]
  );
  assert.deepEqual(unloadedSelectedModules(s, old, form.modules), []);
  assert.deepEqual(unloadedSelectedModules(s, kmi, ['droid_lkm', misc, xt]), []);
});

test('network modules can be selected alone and stay scoped to the current KMI', () => {
  const s = parseStatusOutput([
    '###PHDROID:meta###', 'kmi=' + kmi,
    '###PHDROID:kmis###', old, kmi,
    '###PHDROID:kos###', old + '/macvlan.ko', kmi + '/ip6table_nat.ko', kmi + '/macvlan.ko'
  ].join('\n'));
  const form = readForm(s, 'main');
  assert.deepEqual(form.modules, ['ip6table_nat', 'macvlan']);
  const disabled = setModule(form, 'ip6table_nat', false);
  assert.deepEqual(disabled.modules, ['macvlan']);
  const restored = setModule(disabled, 'ip6table_nat', true);
  assert.equal(serializeForm(s, restored, 'main'), 'kmi=' + kmi + '\nmodules=macvlan ip6table_nat');
  assert.deepEqual(unloadedSelectedModules(s, old, restored.modules), ['macvlan']);
});
