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
function snapshot(config, multi = true) {
  return parseStatusOutput([
    '###PHDROID:meta###', `kmi=${kmi}`,
    '###PHDROID:kmis###', ...(multi ? [old] : []), kmi,
    '###PHDROID:kos###', ...(multi ? [`${old}/droid_lkm.ko`] : []),
    `${kmi}/droid_lkm.ko`, `${kmi}/droid_lkm_vendor.ko`, `${kmi}/${misc}.ko`,
    '###PHDROID:config###', config
  ].join('\n'));
}

for (const backend of ['main', 'native', 'both']) {
  for (const multi of [true, false]) {
    for (const selected of [true, false]) {
      for (const params of [true, false]) {
        test(`round-trip ${backend} multi=${multi} misc=${selected} params=${params}`, () => {
          const input = [
            `kmi=${kmi}`, `modules=droid_lkm droid_lkm_vendor${selected ? ' ' + misc : ''}`,
            ...(params ? [`${misc}=userns=1`] : [])
          ].join('\n');
          const s = snapshot(input, multi);
          const form = readForm(s, backend);
          assert.equal(form.modules.includes(misc), selected);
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
  assert.equal(s.miscLoaded, false);
  assert.equal(readForm(s, 'main').kmi, kmi);
  assert.ok(readForm(s, 'main').modules.includes(misc));
  assert.equal(hasKo(['droid_lkm_vendor.ko'], kmi, 'droid_lkm_vendor'), true);
});

test('editing one known option keeps opaque tokens, explicit defaults, other modules and ordering', () => {
  const input = [
    '# note', `kmi=${kmi}`, 'modules=droid_lkm addon droid_lkm_misc droid_lkm_vendor',
    'addon=x=1', '', 'other=value', 'droid_lkm_misc=flag future=a=b userns=1 xt=0 empty=',
    'droid_lkm_vendor=ghost=1'
  ].join('\n');
  const s = snapshot(input);
  const form = readForm(s, 'both');
  form.values[misc].userns = '0';
  assert.equal(serializeForm(s, form, 'both'), input.replace('userns=1', 'userns=0'));
  assert.equal(upsertKmiLine(input, old), input.replace(kmi, old));
  const disabled = setModule(form, misc, false);
  assert.equal(serializeForm(s, disabled, 'both'),
    input.replace(' droid_lkm_misc ', ' ').replace('userns=1', 'userns=0'));
});

test('new misc selection pulls in main first; extras belong to the selected module', () => {
  const s = snapshot('modules=droid_lkm_vendor');
  const form = setModule(readForm(s, 'main'), misc, true);
  form.extras.push({ id: 1, mod: misc, key: 'custom', val: '3' });
  const text = serializeForm(s, form, 'main');
  assert.match(text, /modules=droid_lkm droid_lkm_vendor droid_lkm_misc/);
  assert.match(text, /droid_lkm_misc=custom=3/);
});

test('dormant options survive a switch to a KMI without misc, including a reset there', () => {
  const input = `kmi=${kmi}\nmodules=droid_lkm droid_lkm_misc\ndroid_lkm_misc=xt=n userns=Y devtmpfs=off future=7`;
  const s = snapshot(input);
  const form = readForm(s, 'native');
  assert.deepEqual(form.values[misc], { xt: '0', userns: '1', devtmpfs: '0' });
  assert.equal(serializeForm(s, form, 'native'), input);
  form.kmi = old;
  assert.equal(serializeForm(s, resetForm(s, form, 'native'), 'native'), input.replace(kmi, old));
});

test('bare kernel booleans mean true; edit or reset only the recognized option', () => {
  const input = `kmi=${kmi}\nmodules=droid_lkm droid_lkm_vendor droid_lkm_misc\ndroid_lkm=verbose=0 opaque verbose`;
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
  const onlyMisc = `kmi=${kmi}\nmodules=addon droid_lkm_misc`;
  const s1 = snapshot(onlyMisc);
  const f1 = readForm(s1, 'main');
  assert.equal(miscOrderError(f1.modules), 'missing-main');
  assert.equal(serializeForm(s1, f1, 'main'), onlyMisc);
  const fixed1 = fixMiscOrder(f1);
  assert.equal(miscOrderError(fixed1.modules), null);
  assert.equal(serializeForm(s1, fixed1, 'main'), `kmi=${kmi}\nmodules=addon droid_lkm droid_lkm_misc`);

  const reversed = `kmi=${kmi}\nmodules=addon droid_lkm_misc droid_lkm droid_lkm_vendor`;
  const s2 = snapshot(reversed);
  const f2 = readForm(s2, 'main');
  assert.equal(miscOrderError(f2.modules), 'main-after-misc');
  assert.equal(serializeForm(s2, f2, 'main'), reversed);
  const fixed2 = fixMiscOrder(f2);
  assert.equal(miscOrderError(fixed2.modules), null);
  assert.equal(
    serializeForm(s2, fixed2, 'main'),
    `kmi=${kmi}\nmodules=addon droid_lkm droid_lkm_misc droid_lkm_vendor`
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
  assert.equal(serializeForm(s, reset, 'main'), `kmi=${kmi}\nmodules=droid_lkm droid_lkm_vendor droid_lkm_misc\ndroid_lkm=`);
});

test('extraParamError flags whitespace, equals in key, and schema duplicates', () => {
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm', key: 'foo', val: 'a b' }]), 'whitespace');
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm', key: 'a=b', val: '1' }]), 'whitespace');
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm', key: 'verbose', val: '1' }]), 'duplicate-known');
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm', key: 'custom', val: '1' }]), null);
});

test('unloadedSelectedModules tracks incremental vendor/misc loads per KMI', () => {
  const s = parseStatusOutput([
    '###PHDROID:meta###', `kmi=${kmi}`,
    '###PHDROID:kmis###', old, kmi,
    '###PHDROID:kos###', `${old}/droid_lkm.ko`, `${kmi}/droid_lkm.ko`, `${kmi}/droid_lkm_vendor.ko`, `${kmi}/${misc}.ko`,
    '###PHDROID:modules###', 'droid_lkm 819200 2 - Live 0x0', 'droid_lkm_vendor 552960 0 - Live 0x0',
    '###PHDROID:config###', `kmi=${kmi}\nmodules=droid_lkm droid_lkm_vendor ${misc}`
  ].join('\n'));
  assert.deepEqual(unloadedSelectedModules(s, kmi, ['droid_lkm', 'droid_lkm_vendor', misc]), [misc]);
  assert.deepEqual(unloadedSelectedModules(s, old, ['droid_lkm', 'droid_lkm_vendor', misc]), []);
  assert.deepEqual(unloadedSelectedModules(s, kmi, ['droid_lkm', 'droid_lkm_vendor']), []);
  assert.deepEqual(unloadedSelectedModules({ ...s, miscLoaded: true }, kmi, ['droid_lkm', 'droid_lkm_vendor', misc]), []);
});

test('standalone misc mode round-trips host/userns params, enforces dependency order, and tracks incremental loads', () => {
  const saSnap = (config, mods = []) =>
    parseStatusOutput([
      '###PHDROID:meta###', `kmi=${kmi}`,
      '###PHDROID:kmis###', old, kmi,
      '###PHDROID:kos###', `${old}/droid_lkm.ko`,
      `${kmi}/droid_lkm.ko`, `${kmi}/droid_lkm_vendor.ko`, `${kmi}/${misc}.ko`,
      `${kmi}/droid_lkm_xt.ko`, `${kmi}/droid_lkm_devtmpfs.ko`, `${kmi}/droid_lkm_userns.ko`,
      '###PHDROID:modules###', ...mods,
      '###PHDROID:config###', config
    ].join('\n'));

  const input = [
    `kmi=${kmi}`,
    'modules=droid_lkm droid_lkm_vendor droid_lkm_misc droid_lkm_xt droid_lkm_devtmpfs droid_lkm_userns',
    'droid_lkm_misc=route=2 verbose=1',
    'droid_lkm_userns=captrace=1'
  ].join('\n');
  const s = saSnap(input, [
    'droid_lkm 819200 2 - Live 0x0',
    'droid_lkm_misc 512000 1 - Live 0x0',
    'droid_lkm_xt 98304 0 - Live 0x0'
  ]);
  const form = readForm(s, 'main');
  assert.deepEqual(form.values.droid_lkm_misc, { route: '2', verbose: '1' });
  assert.deepEqual(form.values.droid_lkm_userns, { captrace: '1' });
  assert.equal(serializeForm(s, form, 'main'), input);
  form.values.droid_lkm_userns.captrace = '0';
  assert.equal(serializeForm(s, form, 'main'), input.replace('droid_lkm_userns=captrace=1', 'droid_lkm_userns='));
  assert.deepEqual(
    unloadedSelectedModules(s, kmi, form.modules),
    ['droid_lkm_vendor', 'droid_lkm_devtmpfs', 'droid_lkm_userns']
  );

  // Pure-host misc without main is valid in standalone mode
  assert.equal(miscOrderError(['droid_lkm_misc'], true), null);
  assert.equal(miscOrderError(['droid_lkm_misc', 'droid_lkm_xt'], true), null);

  // Missing host / wrong host order / missing main for userns
  assert.equal(miscOrderError(['addon', 'droid_lkm_xt'], true), 'missing-misc');
  assert.deepEqual(
    fixMiscOrder({ ...form, modules: ['addon', 'droid_lkm_xt'] }, true).modules,
    ['addon', 'droid_lkm_misc', 'droid_lkm_xt']
  );
  assert.equal(miscOrderError(['droid_lkm_xt', 'droid_lkm_misc'], true), 'misc-after-consumer');
  assert.deepEqual(
    fixMiscOrder({ ...form, modules: ['droid_lkm_xt', 'droid_lkm_misc'] }, true).modules,
    ['droid_lkm_misc', 'droid_lkm_xt']
  );
  assert.equal(miscOrderError(['droid_lkm_misc', 'droid_lkm_userns'], true), 'userns-missing-main');
  assert.deepEqual(
    fixMiscOrder({ ...form, modules: ['droid_lkm_misc', 'droid_lkm_userns'] }, true).modules,
    ['droid_lkm', 'droid_lkm_misc', 'droid_lkm_userns']
  );
  assert.equal(miscOrderError(['droid_lkm_misc', 'droid_lkm_userns', 'droid_lkm'], true), 'main-after-userns');
  assert.deepEqual(
    fixMiscOrder({ ...form, modules: ['droid_lkm_misc', 'droid_lkm_userns', 'droid_lkm'] }, true).modules,
    ['droid_lkm', 'droid_lkm_misc', 'droid_lkm_userns']
  );

  // setModule pulls only required dependencies in standalone mode
  const base = { ...form, modules: [] };
  assert.deepEqual(setModule(base, 'droid_lkm_xt', true, true).modules, ['droid_lkm_misc', 'droid_lkm_xt']);
  assert.deepEqual(setModule(base, 'droid_lkm_userns', true, true).modules, ['droid_lkm', 'droid_lkm_misc', 'droid_lkm_userns']);

  // Duplicate known check matches standalone schemas
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm_misc', key: 'route', val: '2' }], true), 'duplicate-known');
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm_userns', key: 'captrace', val: '1' }], true), 'duplicate-known');
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm_xt', key: 'verbose', val: '1' }], true), null);
});
