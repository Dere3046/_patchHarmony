// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import assert from 'node:assert/strict';
import test from 'node:test';
import { hasKo, parseStatusOutput } from '../src/api/parser.ts';
import {
  canonicalizeModules,
  extraParamError,
  readForm,
  resetForm,
  serializeForm,
  setModule,
  unloadedSelectedModules,
  upsertKmiLine
} from '../src/api/config.ts';

const kmi = 'android15-6.6';
const old = 'android12-5.10';
function snapshot(config, multi = true, mods = []) {
  return parseStatusOutput([
    '###PHDROID:meta###', `kmi=${kmi}`,
    '###PHDROID:kmis###', ...(multi ? [old] : []), kmi,
    '###PHDROID:kos###', ...(multi ? [`${old}/droid_lkm.ko`] : []),
    `${kmi}/droid_lkm.ko`, `${kmi}/droid_lkm_vendor.ko`, `${kmi}/droid_lkm_devtmpfs.ko`,
    ...(mods.length ? ['###PHDROID:modules###', ...mods] : []),
    '###PHDROID:config###', config
  ].join('\n'));
}

for (const backend of ['main', 'native', 'both']) {
  for (const multi of [true, false]) {
    for (const vendor of [true, false]) {
      for (const params of [true, false]) {
        test(`round-trip ${backend} multi=${multi} vendor=${vendor} params=${params}`, () => {
          const input = [
            `kmi=${kmi}`, `modules=droid_lkm${vendor ? ' droid_lkm_vendor' : ''}`,
            ...(params ? ['droid_lkm_vendor=ghost=0 ghost_match=vivo_'] : [])
          ].join('\n');
          const s = snapshot(input, multi);
          const form = readForm(s, backend);
          assert.equal(form.modules.includes('droid_lkm_vendor'), vendor);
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
  assert.equal(hasKo(s.kos, old, 'droid_lkm_vendor'), false);
  assert.equal(hasKo(s.kos, kmi, 'droid_lkm_vendor'), true);
  assert.equal(s.vendorLoaded, false);
  assert.equal(readForm(s, 'main').kmi, kmi);
  assert.ok(readForm(s, 'main').modules.includes('droid_lkm_vendor'));
  assert.equal(hasKo(['droid_lkm_vendor.ko'], kmi, 'droid_lkm_vendor'), true);
});

test('editing one known option keeps opaque tokens, explicit defaults, other modules and ordering', () => {
  const input = [
    '# note', `kmi=${kmi}`, 'modules=droid_lkm addon droid_lkm_vendor',
    'addon=x=1', '', 'other=value', 'droid_lkm_vendor=flag future=a=b ghost=0 ghost_match=vivo_ empty='
  ].join('\n');
  const s = snapshot(input);
  const form = readForm(s, 'both');
  form.values.droid_lkm_vendor.ghost = '1';
  assert.equal(serializeForm(s, form, 'both'), input.replace(' ghost=0', ''));
  assert.equal(upsertKmiLine(input, old), input.replace(kmi, old));
  const disabled = setModule(form, 'droid_lkm_vendor', false);
  assert.equal(serializeForm(s, disabled, 'both'),
    input.replace(' droid_lkm_vendor', '').replace(' ghost=0', ''));
});

test('dormant options survive a switch to a KMI without vendor, including a reset there', () => {
  const input = `kmi=${kmi}\nmodules=droid_lkm droid_lkm_vendor\ndroid_lkm_vendor=ghost=N future=7`;
  const s = snapshot(input);
  const form = readForm(s, 'native');
  assert.deepEqual(form.values.droid_lkm_vendor, { ghost: '0', ghost_match: 'oplus_' });
  assert.equal(serializeForm(s, form, 'native'), input);
  form.kmi = old;
  assert.equal(serializeForm(s, resetForm(s, form, 'native'), 'native'), input.replace(kmi, old));
});

test('bare kernel booleans mean true; edit or reset only the recognized option', () => {
  const input = `kmi=${kmi}\nmodules=droid_lkm droid_lkm_vendor droid_lkm_devtmpfs\ndroid_lkm=verbose=0 opaque verbose`;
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
    `kmi=${kmi}\nmodules=droid_lkm droid_lkm_vendor droid_lkm_devtmpfs\ndroid_lkm=`
  );
});

test('setModule cascades main off, auto-enables main, and canonicalizes order', () => {
  assert.deepEqual(
    canonicalizeModules(['addon', 'droid_lkm_devtmpfs', 'droid_lkm_vendor', 'droid_lkm']),
    ['droid_lkm', 'droid_lkm_vendor', 'droid_lkm_devtmpfs', 'addon']
  );

  const s = snapshot(`kmi=${kmi}\nmodules=droid_lkm droid_lkm_vendor droid_lkm_devtmpfs addon`);
  const offMain = setModule(readForm(s, 'main'), 'droid_lkm', false);
  assert.deepEqual(offMain.modules, ['addon']);

  const withDev = setModule(offMain, 'droid_lkm_devtmpfs', true);
  assert.deepEqual(withDev.modules, ['droid_lkm', 'droid_lkm_devtmpfs', 'addon']);

  const withBoth = setModule(withDev, 'droid_lkm_vendor', true);
  assert.deepEqual(withBoth.modules, ['droid_lkm', 'droid_lkm_vendor', 'droid_lkm_devtmpfs', 'addon']);
});

test('extraParamError flags whitespace, equals in key, and schema duplicates', () => {
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm', key: 'foo', val: 'a b' }]), 'whitespace');
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm', key: 'a=b', val: '1' }]), 'whitespace');
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm', key: 'verbose', val: '1' }]), 'duplicate-known');
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm_vendor', key: 'ghost', val: '1' }]), 'duplicate-known');
  assert.equal(extraParamError([{ id: 1, mod: 'droid_lkm', key: 'custom', val: '1' }]), null);
});

test('unloadedSelectedModules tracks incremental vendor and devtmpfs loads per KMI', () => {
  const input = [
    `kmi=${kmi}`,
    'modules=droid_lkm droid_lkm_vendor droid_lkm_devtmpfs',
    'droid_lkm_vendor=ghost=0'
  ].join('\n');
  const s = snapshot(input, true, [
    'droid_lkm 819200 2 - Live 0x0'
  ]);
  const form = readForm(s, 'main');
  assert.deepEqual(form.values.droid_lkm_vendor, { ghost: '0', ghost_match: 'oplus_' });
  form.values.droid_lkm_vendor.ghost = '1';
  assert.equal(serializeForm(s, form, 'main'), input.replace('droid_lkm_vendor=ghost=0', 'droid_lkm_vendor='));
  assert.deepEqual(unloadedSelectedModules(s, kmi, form.modules), ['droid_lkm_vendor', 'droid_lkm_devtmpfs']);
  assert.deepEqual(unloadedSelectedModules(s, old, form.modules), []);
  assert.deepEqual(unloadedSelectedModules(s, kmi, ['droid_lkm']), []);
});
