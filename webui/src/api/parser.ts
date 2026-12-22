// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import type {
  FeaturesData,
  HookEntry,
  LayoutEntry,
  MiscStatus,
  ModuleName,
  PidBackendMask,
  RuntimeInfo,
  SavedConfigMap,
  StandaloneMiscModuleName,
  StatusSnapshot
} from '../types';

export function parseKeyValues(text: string): Record<string, string> {
  const out: Record<string, string> = Object.create(null);
  String(text || '')
    .split(/\r?\n/)
    .forEach((line) => {
      const idx = line.indexOf('=');
      if (idx > 0) {
        out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
      }
    });
  return out;
}

export function normalizeSysParamValue(val: string): string {
  const v = val.trim();
  if (v === 'Y' || v === 'y') return '1';
  if (v === 'N' || v === 'n') return '0';
  return v;
}

export function parseSysParams(text: string): Record<string, string> {
  const raw = parseKeyValues(text);
  const out: Record<string, string> = {};
  Object.keys(raw).forEach((k) => {
    out[k] = normalizeSysParamValue(raw[k]);
  });
  return out;
}

export function parseSavedConfig(text: string): SavedConfigMap {
  const raw = parseKeyValues(text);
  return {
    kmi: raw.kmi || '',
    modules: (raw.modules || '').split(/\s+/).filter(Boolean),
    droid_lkm: raw.droid_lkm || '',
    droid_lkm_vendor: raw.droid_lkm_vendor || '',
    droid_lkm_misc: raw.droid_lkm_misc || '',
    droid_lkm_xt: raw.droid_lkm_xt || '',
    droid_lkm_devtmpfs: raw.droid_lkm_devtmpfs || '',
    droid_lkm_userns: raw.droid_lkm_userns || '',
    raw
  };
}

export const STANDALONE_MISC_MODULES: StandaloneMiscModuleName[] = [
  'droid_lkm_xt',
  'droid_lkm_devtmpfs',
  'droid_lkm_userns'
];

export const MODULES: ModuleName[] = [
  'droid_lkm',
  'droid_lkm_vendor',
  'droid_lkm_misc',
  ...STANDALONE_MISC_MODULES
];

export function hasKo(kos: string[], kmi: string, mod: ModuleName): boolean {
  // Legacy snapshots only carried basenames. Never union multiple KMI directories.
  return kos.some((path) => path.includes('/'))
    ? kos.includes(`${kmi}/${mod}.ko`)
    : kos.includes(`${mod}.ko`);
}

export function hasStandaloneMisc(kos: string[], kmi: string): boolean {
  return STANDALONE_MISC_MODULES.some((mod) => hasKo(kos, kmi, mod));
}

export function selectKmi(kmis: string[], saved: string, detected: string): string {
  return kmis.includes(saved) ? saved : kmis.includes(detected) ? detected : kmis[0] || '';
}

function emptyRuntime(): RuntimeInfo {
  return {
    moduleReady: 'no',
    criticalHooks: 'degraded',
    degrade: 'no',
    gate: 'global',
    hookRoutePolicy: 'auto',
    pidns: 'unknown',
    pidnsImpl: 'main',
    pidnsBackends: 'main',
    nsproxy: '0',
    ipcns: 'unknown',
    mqueueFs: 'off',
    mqueueShim: 'no',
    procNs: 'off',
    nspidStatus: 'off',
    nspidInsert: 'off',
    syscallSlots: 'off',
    slotsClone: 'no',
    slotsIpc64: '0/0',
    slotsIpc32: '0/0'
  };
}

export function parseFeaturesText(text: string): FeaturesData | null {
  const raw = String(text || '').trim();
  if (!raw) return null;

  const capabilities: FeaturesData['capabilities'] = {
    ipc_ns: { owner: 'absent', reason: '' },
    posix_mqueue: { owner: 'absent', reason: '' },
    sysvipc: { owner: 'absent', reason: '' },
    compat32: { owner: 'absent', reason: '' }
  };
  let layoutTrusted = false;
  const layout: LayoutEntry[] = [];
  const hooks: HookEntry[] = [];
  const runtime = emptyRuntime();

  type Section = 'none' | 'feature' | 'layout' | 'hook' | 'runtime';
  let section: Section = 'none';

  raw.split(/\r?\n/).forEach((line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    if (/^feature\s+owner/i.test(trimmed)) {
      section = 'feature';
      return;
    }
    const ltMatch = trimmed.match(/^layout trusted:\s*(yes|no)$/i);
    if (ltMatch) {
      layoutTrusted = ltMatch[1].toLowerCase() === 'yes';
      section = 'layout';
      return;
    }
    if (/^hook\s+route\s+state/i.test(trimmed)) {
      section = 'hook';
      return;
    }
    if (/^runtime\s+state/i.test(trimmed)) {
      section = 'runtime';
      return;
    }

    if (section === 'feature') {
      const m = trimmed.match(/^(\S+)\s+(\S+)(?:\s+(.*))?$/);
      if (m) {
        const key = m[1] as keyof FeaturesData['capabilities'];
        if (key === 'user_ns' || Object.prototype.hasOwnProperty.call(capabilities, key)) {
          capabilities[key] = { owner: m[2], reason: (m[3] || '').trim() };
        }
      }
      return;
    }

    if (section === 'layout') {
      // Handles both "task_struct.nsproxy ok 1920/1920" and "sizeof(pid_namespace   ) ok 176/176"
      const m = trimmed.match(/^(.+?)\s+(\S+)\s+(\d+)\/(\d+)$/);
      if (m) {
        const cleanField = m[1].replace(/\s+\)$/, ')').trim();
        layout.push({
          field: cleanField,
          state: m[2],
          live: m[3],
          build: m[4]
        });
      }
      return;
    }

    if (section === 'hook') {
      const m = trimmed.match(/^(\S+)\s+(\S+)\s+(\S+)$/);
      if (m) {
        hooks.push({ name: m[1], route: m[2], state: m[3] });
      }
      return;
    }

    if (section === 'runtime') {
      const m = trimmed.match(/^(\S+)\s+(\S+)(?:\s+(.*))?$/);
      if (!m) return;
      const [, key, state, detail = ''] = m;
      switch (key) {
        case 'module_ready':
          runtime.moduleReady = state;
          break;
        case 'critical_hooks':
          runtime.criticalHooks = state;
          break;
        case 'degrade':
          runtime.degrade = state;
          break;
        case 'gate':
          runtime.gate = state;
          break;
        case 'hook_route_policy':
          runtime.hookRoutePolicy = state;
          break;
        case 'pidns': {
          if (state === 'objects') {
            const stats = detail.replace(/\s+/g, ' ').match(/^(\d+) retained of (\d+), (\d+) bytes each, busy=(\d+)$/);
            if (stats) {
              const [, retained, limit, bytes, busy] = stats.map(Number);
              runtime.pidObjects = { retained, limit, bytes, busy };
            }
            break;
          }
          if (state !== 'ready' && state !== 'off') break;
          runtime.pidns = state;
          const implM = detail.match(/impl=(\S+)/);
          const backM = detail.match(/backends=(\S+)/);
          const nspM = detail.match(/nsproxy=(\S+)/);
          if (implM) runtime.pidnsImpl = implM[1];
          if (backM) runtime.pidnsBackends = backM[1];
          if (nspM) runtime.nsproxy = nspM[1];
          break;
        }
        case 'ipcns': {
          if (state === 'ready' || state === 'off') runtime.ipcns = state;
          if (state === 'objects') {
            const stats = detail.replace(/\s+/g, ' ').match(/^(\d+) tracked, (\d+) pending, (\d+) peak pending$/);
            if (stats) {
              const [, tracked, pending, peak] = stats.map(Number);
              runtime.ipcObjects = { tracked, pending, peak };
            }
          }
          break;
        }
        case 'resources': {
          const stats = parseKeyValues(detail.split(/\s+/).join('\n'));
          const { proc_pin, keepalive, unshare_inflight, task_ipc_pending } = stats;
          if (state === 'snapshot' && [proc_pin, keepalive, unshare_inflight, task_ipc_pending]
            .every((v) => /^\d+$/.test(v))) {
            runtime.resources = {
              proc_pin: Number(proc_pin), keepalive: Number(keepalive),
              unshare_inflight: Number(unshare_inflight), task_ipc_pending: Number(task_ipc_pending)
            };
          }
          break;
        }
        case 'mqueue_fs': {
          runtime.mqueueFs = state;
          const shimM = detail.match(/shim=(\S+)/);
          if (shimM) runtime.mqueueShim = shimM[1];
          break;
        }
        case 'proc_ns':
          runtime.procNs = state;
          break;
        case 'nspid_status': {
          runtime.nspidStatus = state;
          const insM = detail.match(/insert=(\S+)/);
          if (insM) runtime.nspidInsert = insM[1];
          break;
        }
        case 'syscall_slots': {
          runtime.syscallSlots = state;
          const clM = detail.match(/clone=(\S+)/);
          const i64M = detail.match(/ipc64=(\S+)/);
          const i32M = detail.match(/ipc32=(\S+)/);
          if (clM) runtime.slotsClone = clM[1];
          if (i64M) runtime.slotsIpc64 = i64M[1];
          if (i32M) runtime.slotsIpc32 = i32M[1];
          break;
        }
      }
    }
  });

  return { capabilities, layoutTrusted, layout, hooks, runtime };
}

export function parseMiscStatus(lines: string[]): MiscStatus {
  const out: MiscStatus = {};
  for (const line of lines) {
    // Names can contain spaces; "userns mount owner" isn't a userns state.
    const match = line.trim().match(
      /^(module|service|xt|devtmpfs|userns(?: objects| cleanup| selftest| residency)?)\s+(ready|off|unsupported|released|resident|releasable|failed|skipped|degraded|pinned)(?:\s+(.*))?$/
    );
    if (!match) continue;
    const [, name, state, detail = ''] = match;
    const row = { state, detail };
    switch (name) {
      case 'devtmpfs': {
        out.devtmpfs = row;
        const nodes = detail.match(/^(\d+) nodes, fs registered(?:, initial=(\d+))?$/);
        if (nodes) out.nodes = nodes[2] === undefined
          ? { initial: Number(nodes[1]) }
          : { current: Number(nodes[1]), initial: Number(nodes[2]) };
        break;
      }
      case 'module':
      case 'service':
      case 'xt':
      case 'userns':
        out[name] = row;
        break;
      case 'userns residency':
        out.residency = row;
        break;
      case 'userns selftest': {
        out.selftest = row;
        const skipped = detail.match(/(\d+) skipped\b/);
        if (skipped) out.skipped = Number(skipped[1]);
        break;
      }
      case 'userns objects': {
        const stats = detail.match(/^(\d+) live of (\d+)$/);
        if (stats) out.userObjects = { live: Number(stats[1]), limit: Number(stats[2]) };
        break;
      }
      case 'userns cleanup': {
        const stats = detail.match(/^pending=(\d+)$/);
        if (stats) out.pending = Number(stats[1]);
        break;
      }
    }
  }
  return out;
}

function optionalFlag(value?: string): boolean | undefined {
  return value === '1' ? true : value === '0' ? false : undefined;
}

function vendorStats(value?: string) {
  if (!value) return;
  // Keep 64-bit counters as decimal strings.
  const stats = parseKeyValues(value.split(/\s+/).join('\n'));
  if (stats.state) return stats;
}

export function parseStatusOutput(rawText: string): StatusSnapshot {
  const sections: Record<string, string[]> = {};
  let current = '';

  String(rawText || '')
    .split(/\r?\n/)
    .forEach((line) => {
      const m = line.match(/^###PHDROID:([^#]+)###$/);
      if (m) {
        current = m[1];
        if (!sections[current]) sections[current] = [];
      } else if (current) {
        sections[current].push(line);
      }
    });

  const metaKv = parseKeyValues((sections.meta || []).join('\n'));
  const kmis = (sections.kmis || []).map((s) => s.trim()).filter(Boolean);
  const kos = (sections.kos || []).map((s) => s.trim()).filter(Boolean);
  const modLines = (sections.modules || []).map((s) => s.trim()).filter(Boolean);
  const refs: Partial<Record<ModuleName, number>> = {};
  for (const line of modLines) {
    const [mod, , count] = line.split(/\s+/);
    if (MODULES.includes(mod as ModuleName) && /^\d+$/.test(count)) refs[mod as ModuleName] = Number(count);
  }
  const procEntries: Record<string, boolean> = {};
  for (const name of ['pid', 'pid_for_children', 'ipc', 'user', 'uid_map', 'gid_map', 'setgroups']) {
    const visible = optionalFlag(metaKv['proc_' + name]);
    if (visible !== undefined) procEntries[name] = visible;
  }
  const loaded = modLines.some((l) => /^droid_lkm\s/.test(l));
  const vendorLoaded = modLines.some((l) => /^droid_lkm_vendor\s/.test(l));
  const miscLoaded = modLines.some((l) => /^droid_lkm_misc\s/.test(l));
  const xtLoaded = modLines.some((l) => /^droid_lkm_xt\s/.test(l));
  const devtmpfsLoaded = modLines.some((l) => /^droid_lkm_devtmpfs\s/.test(l));
  const usernsLoaded = modLines.some((l) => /^droid_lkm_userns\s/.test(l));
  const activeVendorParams = parseSysParams((sections.params_droid_lkm_vendor || []).join('\n'));
  let configText = (sections.config || []).join('\n').replace(/\n$/, '');
  const saved = parseSavedConfig(configText);
  if (!saved.modules.length) {
    const kmi = selectKmi(kmis, saved.kmi, metaKv.kmi);
    const defaults = MODULES.filter((mod) => hasKo(kos, kmi, mod));
    const lines = configText ? configText.split(/\r?\n/) : [];
    let lastIdx = -1;
    for (let i = lines.length - 1; i >= 0; --i) {
      if (lines[i].startsWith('modules=')) {
        lastIdx = i;
        break;
      }
    }
    if (lastIdx >= 0) {
      lines[lastIdx] = `modules=${defaults.join(' ')}`;
      configText = lines.join('\n');
    } else {
      configText = [configText, `modules=${defaults.join(' ')}`].filter(Boolean).join('\n');
    }
  }
  const pidBackends = (['main', 'native', 'both'].includes(metaKv.pid_backends || '')
    ? metaKv.pid_backends
    : 'unknown') as PidBackendMask;

  return {
    meta: {
      release: metaKv.release || '',
      kmi: metaKv.kmi || '',
      pidBackends,
      moddir: metaKv.moddir || '',
      data: metaKv.data || '/data/adb/phdroid',
      auto: metaKv.auto === '1',
      blocked: metaKv.blocked === '1',
      insmodMark: metaKv.insmod_mark === '1',
      mqueueFs: optionalFlag(metaKv.mqueue_fs),
      mqueueMounted: optionalFlag(metaKv.mqueue_mounted),
      devtmpfsFs: optionalFlag(metaKv.devtmpfs_fs),
      devtmpfsMounted: optionalFlag(metaKv.devtmpfs_mounted),
      procEntries
    },
    kmis: kmis.length ? kmis : metaKv.kmi ? [metaKv.kmi] : [],
    kos,
    loaded,
    vendorLoaded,
    miscLoaded,
    xtLoaded,
    devtmpfsLoaded,
    usernsLoaded,
    refs,
    misc: parseMiscStatus(sections.misc || []),
    ghostStats: vendorStats(activeVendorParams.ghost_stats),
    ddlStats: vendorStats(activeVendorParams.ddl_stats),
    savedConfigText: configText,
    activeMainParams: parseSysParams((sections.params_droid_lkm || []).join('\n')),
    activeVendorParams,
    features: parseFeaturesText((sections.features || []).join('\n'))
  };
}
