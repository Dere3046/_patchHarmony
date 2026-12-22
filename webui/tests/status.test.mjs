// SPDX-License-Identifier: GPL-2.0-only
import assert from 'node:assert/strict';
import test from 'node:test';
import { parseFeaturesText, parseStatusOutput } from '../src/api/parser.ts';

// 6.6 OP13 runtime excerpt. The object rows are *not* state transitions.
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

for (const [owner, state] of [['absent', 'ready'], ['kernel', 'unsupported']]) {
  test(`native user_ns=${owner} and misc userns=${state} are separate facts`, () => {
    const s = parseStatusOutput([
      '###PHDROID:features###', 'feature              owner   reason',
      'ipc_ns               module  local IPC', `user_ns              ${owner}  probe result`,
      'future_feature       kernel', header, 'ipcns ready',
      '###PHDROID:misc###', `userns ${state}`
    ].join('\r\n'));
    assert.deepEqual(s.features.capabilities.user_ns, { owner, reason: 'probe result' });
    assert.equal(s.features.capabilities.future_feature, undefined);
    assert.equal(s.features.capabilities.ipc_ns.owner, 'module');
    assert.equal(s.features.runtime.ipcns, 'ready');
    assert.equal(s.misc.userns.state, state);
  });
}

test('older features without user_ns do not imply native userns is absent', () => {
  const legacy = parseFeaturesText('feature owner reason\nipc_ns kernel\ncompat32 absent');
  assert.equal(legacy.capabilities.user_ns, undefined);
});

test('loaded, registered, mounted, skipped and resident are separate facts', () => {
  const s = parseStatusOutput([
    '###PHDROID:meta###', 'mqueue_fs=1', 'mqueue_mounted=0', 'devtmpfs_mounted=1',
    'proc_pid=1', 'proc_uid_map=0',
    '###PHDROID:modules###', 'droid_lkm_misc 123 2 - Live 0',
    '###PHDROID:misc###', 'module                   ready          droid_lkm_misc abi 1',
    'devtmpfs                 ready          654 nodes, fs registered, initial=655',
    'userns                   ready          unshare clone',
    'userns residency         resident       rmmod -EBUSY: ns inodes are not revocable',
    'userns selftest          ready          1 skipped (unshare(CLONE_NEWUSER): no init caps in a kthread)',
    'userns objects           ready          0 live of 1024',
    'userns cleanup           ready          pending=2',
    '###PHDROID:params_droid_lkm_vendor###', 'ghost=Y',
    'ghost_stats=state=active route=slot recovered=3 sentinel=10000000000000001',
    'ddl_stats=state=absent route=none bounds_skips=0'
  ].join('\r\n'));
  assert.equal(s.miscLoaded, true);
  assert.equal(s.refs.droid_lkm_misc, 2);
  assert.deepEqual(s.meta.procEntries, { pid: true, uid_map: false });
  assert.equal(s.meta.mqueueFs, true);
  assert.equal(s.meta.mqueueMounted, false);
  assert.equal(s.meta.devtmpfsMounted, true);
  assert.equal(s.misc.userns.state, 'ready');
  assert.equal(s.misc.residency.state, 'resident');
  assert.equal(s.misc.skipped, 1);
  assert.deepEqual(s.misc.userObjects, { live: 0, limit: 1024 });
  assert.equal(s.misc.pending, 2);
  assert.deepEqual(s.misc.nodes, { current: 654, initial: 655 });
  assert.equal(s.activeVendorParams.ghost, '1');
  assert.equal(s.ghostStats.sentinel, '10000000000000001');
  assert.equal(s.ddlStats.state, 'absent');
});

test('legacy devtmpfs number is only a startup snapshot; missing evidence stays unknown', () => {
  const s = parseStatusOutput('###PHDROID:misc###\ndevtmpfs ready 655 nodes, fs registered');
  assert.deepEqual(s.misc.nodes, { initial: 655 });
  assert.equal(s.misc.pending, undefined);
  assert.equal(s.meta.mqueueMounted, undefined);
  assert.equal(s.ghostStats, undefined);
  assert.equal(s.ddlStats, undefined);
});

test('standalone misc modules populate loaded flags, refs and service status row', () => {
  const s = parseStatusOutput([
    '###PHDROID:modules###',
    'droid_lkm 900000 1 - Live 0x0',
    'droid_lkm_misc 500000 3 - Live 0x0',
    'droid_lkm_xt 98304 0 - Live 0x0',
    'droid_lkm_devtmpfs 131072 1 - Live 0x0',
    'droid_lkm_userns 262144 1 - Live 0x0',
    '###PHDROID:misc###',
    'module                   ready          droid_lkm_misc abi 1',
    'service                  ready          khook + ti host (standalone consumers)',
    'xt                       ready          xt_register_matches available',
    'devtmpfs                 ready          65 nodes, fs registered, initial=65',
    'userns                   ready          unshare clone'
  ].join('\n'));
  assert.equal(s.miscLoaded, true);
  assert.equal(s.xtLoaded, true);
  assert.equal(s.devtmpfsLoaded, true);
  assert.equal(s.usernsLoaded, true);
  assert.deepEqual(s.refs, {
    droid_lkm: 1,
    droid_lkm_misc: 3,
    droid_lkm_xt: 0,
    droid_lkm_devtmpfs: 1,
    droid_lkm_userns: 1
  });
  assert.deepEqual(s.misc.service, {
    state: 'ready',
    detail: 'khook + ti host (standalone consumers)'
  });
});
