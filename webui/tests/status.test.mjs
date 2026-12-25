// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import assert from 'node:assert/strict';
import test from 'node:test';
import { parseFeaturesText, parseStatusOutput } from '../src/api/parser.ts';

const pid = 'pidns objects 3 retained of 4096, 184 bytes each, busy=1';
const ipc = 'ipcns objects 1 tracked, 0 pending, 1 peak pending';
const header = 'runtime              state   detail';
for (const eol of ['\n', '\r\n']) {
  for (const rows of [[], [pid], [ipc], [pid, ipc]]) {
    test(`runtime ${JSON.stringify(eol)} + ${rows.map(r => r.split(' ')[0])}`, () => {
      const { runtime: rt } = parseFeaturesText([
        header, 'pidns  ready   impl=main backends=both nsproxy=0',
        'ipcns  ready', ...rows, 'pidns future row', 'ipcns objects malformed'
      ].join(eol));
      assert.equal(rt.pidns, 'ready');
      assert.equal(rt.pidnsBackends, 'both');
      assert.equal(rt.ipcns, 'ready');
      assert.deepEqual(rt.pidObjects, rows.includes(pid)
        ? { retained: 3, limit: 4096, bytes: 184, busy: 1 } : undefined);
      assert.deepEqual(rt.ipcObjects, rows.includes(ipc)
        ? { tracked: 1, pending: 0, peak: 1 } : undefined);
    });
  }
}

test('native and off do not fabricate counters; resource rows are independent', () => {
  const { runtime: rt } = parseFeaturesText([
    header, 'pidns ready impl=native backends=native nsproxy=1', 'ipcns off',
    'resources snapshot proc_pin=1 keepalive=0 unshare_inflight=2 task_ipc_pending=4'
  ].join('\n'));
  assert.equal(rt.pidnsImpl, 'native');
  assert.equal(rt.ipcns, 'off');
  assert.equal(rt.pidObjects, undefined);
  assert.equal(rt.ipcObjects, undefined);
  assert.deepEqual(rt.resources, { proc_pin: 1, keepalive: 0, unshare_inflight: 2, task_ipc_pending: 4 });
  assert.equal(parseFeaturesText([header, 'pidns off', pid].join('\n')).runtime.pidns, 'off');
});

for (const owner of ['absent', 'kernel']) {
  test(`native user_ns=${owner} parses independently of other features`, () => {
    const s = parseStatusOutput([
      '###PHDROID:features###', 'feature              owner   reason',
      'ipc_ns               module  local IPC', `user_ns              ${owner}  probe result`,
      'future_feature       kernel', header, 'ipcns ready'
    ].join('\r\n'));
    assert.deepEqual(s.features.capabilities.user_ns, { owner, reason: 'probe result' });
    assert.equal(s.features.capabilities.future_feature, undefined);
    assert.equal(s.features.capabilities.ipc_ns.owner, 'module');
    assert.equal(s.features.runtime.ipcns, 'ready');
  });
}

test('older features without user_ns do not imply native userns is absent', () => {
  const legacy = parseFeaturesText('feature owner reason\nipc_ns kernel\ncompat32 absent');
  assert.equal(legacy.capabilities.user_ns, undefined);
});

test('vendor stats and public proc/mqueue probes parse accurately', () => {
  const s = parseStatusOutput([
    '###PHDROID:meta###', 'mqueue_fs=1', 'mqueue_mounted=0',
    'proc_pid=1', 'proc_uid_map=0',
    '###PHDROID:modules###', 'droid_lkm 900000 2 - Live 0',
    'droid_lkm_vendor 123 0 - Live 0',
    'droid_lkm_devtmpfs 456 1 - Live 0',
    '###PHDROID:params_droid_lkm_vendor###', 'ghost=Y',
    'ghost_stats=state=active route=slot recovered=3 sentinel=10000000000000001',
    'ddl_stats=state=absent route=none bounds_skips=0'
  ].join('\r\n'));
  assert.equal(s.loaded, true);
  assert.equal(s.vendorLoaded, true);
  assert.equal(s.devtmpfsLoaded, true);
  assert.deepEqual(s.refs, { droid_lkm: 2, droid_lkm_vendor: 0, droid_lkm_devtmpfs: 1 });
  assert.deepEqual(s.meta.procEntries, { pid: true, uid_map: false });
  assert.equal(s.meta.mqueueFs, true);
  assert.equal(s.meta.mqueueMounted, false);
  assert.equal(s.activeVendorParams.ghost, '1');
  assert.equal(s.ghostStats.sentinel, '10000000000000001');
  assert.equal(s.ddlStats.state, 'absent');
});

test('missing evidence stays unknown', () => {
  const s = parseStatusOutput('###PHDROID:meta###\nrelease=6.12.0\n');
  assert.equal(s.meta.mqueueMounted, undefined);
  assert.equal(s.ghostStats, undefined);
  assert.equal(s.ddlStats, undefined);
});
