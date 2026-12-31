// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import assert from 'node:assert/strict';
import test from 'node:test';
import {
  EMBEDDED_MODULE_REGISTRY,
  moduleDisplayLabel,
  parseModuleRegistry,
  resolveVisibleTree
} from '../src/api/registry.ts';
import { resetForm, unloadedSelectedModules } from '../src/api/config.ts';
import { parseStatusOutput } from '../src/api/parser.ts';

function makeSnapshot(overrides = {}) {
  return {
    meta: {
      release: '6.12.0-android16',
      kmi: 'android16-6.12',
      pidBackends: 'main',
      moddir: '/data/adb/modules/phdroid',
      data: '/data/adb/phdroid',
      auto: true,
      blocked: false,
      insmodMark: false
    },
    kmis: ['android16-6.12'],
    kos: [],
    loaded: false,
    vendorLoaded: false,
    devtmpfsLoaded: false,
    savedConfigText: 'modules=droid_lkm droid_lkm_vendor droid_lkm_devtmpfs',
    activeMainParams: {},
    activeVendorParams: {},
    features: null,
    ...overrides
  };
}

test('parseModuleRegistry falls back to embedded registry when empty or invalid', () => {
  for (const input of [undefined, '', '   ', '{bad json', '{}', '{"modules":[]}', '{"modules":[123]}']) {
    const out = parseModuleRegistry(input);
    assert.equal(out.source, 'embedded');
    assert.deepEqual(out.registry, EMBEDDED_MODULE_REGISTRY);
  }
});

test('parseModuleRegistry uses valid external registry and sanitizes entries', () => {
  const raw = JSON.stringify({
    schema: 1,
    modules: [
      { id: 'droid_lkm', label: { zh: '核心', en: 'core' } },
      { id: 'droid_lkm_misc', parent: 'droid_lkm', label: { zh: '扩展', en: 'misc' } },
      { id: 'droid_lkm_misc', parent: 'droid_lkm' },
      { id: 'bad-id!' },
      { id: 'self_loop', parent: 'self_loop' }
    ]
  });
  const out = parseModuleRegistry(raw);
  assert.equal(out.source, 'external');
  assert.deepEqual(out.registry.modules.map((m) => m.id), ['droid_lkm', 'droid_lkm_misc']);
  assert.equal(moduleDisplayLabel(out.registry.modules[1], 'zh'), '扩展');
  assert.equal(moduleDisplayLabel(out.registry.modules[1], 'en'), 'misc');
});

test('resolveVisibleTree excludes third-party and missing modules', () => {
  const present = new Set(['droid_lkm', 'droid_lkm_vendor', 'third_party_mod']);
  const tree = resolveVisibleTree(EMBEDDED_MODULE_REGISTRY, (id) => present.has(id));
  assert.deepEqual(tree.all.map((m) => m.id), ['droid_lkm', 'droid_lkm_vendor']);
  assert.equal(tree.visibleIds.has('third_party_mod'), false);
  assert.equal(tree.visibleIds.has('droid_lkm_devtmpfs'), false);
  assert.deepEqual(tree.childrenOf('droid_lkm').map((m) => m.id), ['droid_lkm_vendor']);
});

test('resolveVisibleTree hides all submodules when parent is missing', () => {
  const present = new Set(['droid_lkm_vendor', 'droid_lkm_devtmpfs']);
  const tree = resolveVisibleTree(EMBEDDED_MODULE_REGISTRY, (id) => present.has(id));
  assert.deepEqual(tree.all, []);
  assert.equal(tree.visibleIds.size, 0);
  assert.deepEqual(tree.roots, []);
});

test('resolveVisibleTree handles multi-level chains and cycles', () => {
  const { registry } = parseModuleRegistry(JSON.stringify({
    schema: 1,
    modules: [
      { id: 'root_mod' },
      { id: 'mid_mod', parent: 'root_mod' },
      { id: 'leaf_mod', parent: 'mid_mod' },
      { id: 'cyc_a', parent: 'cyc_b' },
      { id: 'cyc_b', parent: 'cyc_a' }
    ]
  }));

  const full = resolveVisibleTree(registry, () => true);
  assert.deepEqual(full.all.map((m) => m.id), ['root_mod', 'mid_mod', 'leaf_mod']);
  assert.equal(full.visibleIds.has('cyc_a'), false);
  assert.equal(full.visibleIds.has('cyc_b'), false);

  const noMid = resolveVisibleTree(registry, (id) => id === 'root_mod' || id === 'leaf_mod');
  assert.deepEqual(noMid.all.map((m) => m.id), ['root_mod']);
});

test('parseStatusOutput loads external registry and tracks loaded modules', () => {
  const ext = JSON.stringify({
    schema: 1,
    modules: [
      { id: 'droid_lkm' },
      { id: 'droid_lkm_misc', parent: 'droid_lkm' }
    ]
  });
  const snap = parseStatusOutput([
    '###PHDROID:meta###',
    'kmi=android16-6.12',
    '###PHDROID:kmis###',
    'android16-6.12',
    '###PHDROID:kos###',
    'android16-6.12/droid_lkm.ko',
    'android16-6.12/droid_lkm_misc.ko',
    'android16-6.12/third_party.ko',
    '###PHDROID:modules###',
    'droid_lkm 1024 0',
    'third_party 2048 0',
    '###PHDROID:registry###',
    ext,
    '###PHDROID:config###',
    'modules=droid_lkm droid_lkm_misc third_party'
  ].join('\n'));

  assert.deepEqual(snap.loadedModules, ['droid_lkm', 'third_party']);
  assert.deepEqual(
    unloadedSelectedModules(snap, 'android16-6.12', ['droid_lkm', 'droid_lkm_misc', 'third_party']),
    ['droid_lkm_misc']
  );

  const orphanSnap = makeSnapshot({
    kos: ['android16-6.12/droid_lkm_vendor.ko', 'android16-6.12/third_party.ko']
  });
  assert.deepEqual(
    unloadedSelectedModules(orphanSnap, 'android16-6.12', ['droid_lkm', 'droid_lkm_vendor', 'third_party']),
    []
  );
  const reset = resetForm(
    orphanSnap,
    {
      kmi: 'android16-6.12',
      modules: ['droid_lkm_vendor'],
      values: { droid_lkm: {}, droid_lkm_vendor: {}, droid_lkm_devtmpfs: {} },
      extras: []
    },
    'main'
  );
  assert.deepEqual(reset.modules, ['droid_lkm_vendor']);
  assert.deepEqual(reset.cleared, []);
});
