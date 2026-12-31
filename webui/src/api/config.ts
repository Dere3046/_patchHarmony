// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import { PARAMS_SCHEMA } from '../i18n.ts';
import type { ExtraParam, ModuleName, ParamSpec, PidBackendMask, StatusSnapshot, SubModuleName } from '../types';
import { effectiveMainDefaults, harmonizeMainParams } from '../variants/flavor.ts';
import {
  hasKo,
  MODULES,
  parseSavedConfig,
  selectKmi
} from './parser.ts';
import { parseModuleRegistry, resolveVisibleTree } from './registry.ts';

export interface ConfigForm {
  kmi: string;
  modules: string[];
  values: Record<ModuleName, Record<string, string>>;
  extras: ExtraParam[];
  cleared?: ModuleName[];
}

export const SUB_MODULES: SubModuleName[] = [
  'droid_lkm_vendor',
  'droid_lkm_devtmpfs'
];

export function canonicalizeModules(modules: string[]): string[] {
  const ordered: string[] = [];
  for (const mod of MODULES) {
    if (modules.includes(mod)) ordered.push(mod);
  }
  for (const mod of modules) {
    if (!ordered.includes(mod)) ordered.push(mod);
  }
  return ordered;
}

export function isModuleLoaded(snap: StatusSnapshot, mod: string): boolean {
  if (snap.loadedModules) {
    return snap.loadedModules.includes(mod);
  }
  switch (mod) {
    case 'droid_lkm':
      return snap.loaded;
    case 'droid_lkm_vendor':
      return snap.vendorLoaded;
    case 'droid_lkm_devtmpfs':
      return snap.devtmpfsLoaded;
    default:
      return false;
  }
}

export function unloadedSelectedModules(
  snap: StatusSnapshot,
  kmi: string,
  modules: string[]
): string[] {
  const { registry } = parseModuleRegistry(snap.registryText);
  const tree = resolveVisibleTree(
    registry,
    (id) => hasKo(snap.kos, kmi, id) || isModuleLoaded(snap, id)
  );
  const seen = new Set<string>();
  const pending: string[] = [];
  for (const raw of modules) {
    if (!tree.visibleIds.has(raw)) continue;
    if (seen.has(raw)) continue;
    seen.add(raw);
    if (!hasKo(snap.kos, kmi, raw)) continue;
    if (!isModuleLoaded(snap, raw)) pending.push(raw);
  }
  return pending;
}

const MODULE_SPECS: Record<ModuleName, ParamSpec[]> = {
  droid_lkm: [...PARAMS_SCHEMA.common, ...PARAMS_SCHEMA.diag],
  droid_lkm_vendor: PARAMS_SCHEMA.vendor,
  droid_lkm_devtmpfs: []
};

export function extraParamError(extras: ExtraParam[]): 'whitespace' | 'duplicate-known' | null {
  for (const p of extras) {
    const key = p.key.trim();
    if (!key) continue;
    if (/[\s=]/.test(key) || /\s/.test(p.val.trim())) return 'whitespace';
    if (MODULE_SPECS[p.mod].some((s) => s.key === key)) return 'duplicate-known';
  }
  return null;
}

function paramTokens(mod: ModuleName, text: string) {
  return text.split(/\s+/).filter(Boolean).map((raw) => {
    const eq = raw.indexOf('=');
    const key = eq < 0 ? raw : raw.slice(0, eq);
    const spec = MODULE_SPECS[mod].find((s) => s.key === key);
    // bare bool params mean true other bare flags stay opaque
    const val = eq >= 0 ? raw.slice(eq + 1) : spec?.type === 'bool' ? '1' : undefined;
    return { raw, key, spec, val };
  });
}

function formValue(spec: ParamSpec, value: string) {
  if (spec.type === 'bool') {
    if (/^(y|true|on)$/i.test(value)) return '1';
    if (/^(n|false|off)$/i.test(value)) return '0';
  }
  return value;
}

function defaults(schema: ParamSpec[]) {
  return Object.fromEntries(schema.map((p) => [p.key, p.def]));
}

function defaultValues(backends: PidBackendMask): Record<ModuleName, Record<string, string>> {
  return {
    droid_lkm: effectiveMainDefaults(backends),
    droid_lkm_vendor: defaults(PARAMS_SCHEMA.vendor),
    droid_lkm_devtmpfs: {}
  };
}

export function readForm(snap: StatusSnapshot, backends: PidBackendMask): ConfigForm {
  const saved = parseSavedConfig(snap.savedConfigText);
  const kmi = selectKmi(snap.kmis, saved.kmi, snap.meta.kmi);
  const values = defaultValues(backends);
  const extras: ExtraParam[] = [];
  for (const mod of MODULES) {
    for (const { key, val, spec } of paramTokens(mod, saved[mod])) {
      if (!key || val === undefined) continue;
      if (spec) values[mod][key] = formValue(spec, val);
      else extras.push({ id: extras.length + 1, mod, key, val });
    }
  }
  values.droid_lkm = harmonizeMainParams(values.droid_lkm, backends);
  return { kmi, modules: saved.modules, values, extras };
}

export function setModule(
  form: ConfigForm,
  mod: string,
  on: boolean,
  cascadeOffIds?: string[]
): ConfigForm {
  if (on === form.modules.includes(mod)) return form;
  let modules = form.modules.filter((m) => m !== mod);
  if (mod === 'droid_lkm') {
    if (on) {
      modules.unshift('droid_lkm');
    } else {
      const offSet = new Set<string>([...SUB_MODULES, ...(cascadeOffIds || [])]);
      modules = modules.filter((m) => !offSet.has(m));
    }
  } else if (on) {
    if (!modules.includes('droid_lkm')) modules.unshift('droid_lkm');
    modules.push(mod);
  }
  return { ...form, modules: canonicalizeModules(modules) };
}

export function resetForm(snap: StatusSnapshot, form: ConfigForm, backends: PidBackendMask): ConfigForm {
  const { registry } = parseModuleRegistry(snap.registryText);
  const tree = resolveVisibleTree(registry, (id) => hasKo(snap.kos, form.kmi, id));
  const modules = tree.all.map((entry) => entry.id);
  const knownReset = modules.filter((id): id is ModuleName => MODULES.includes(id as ModuleName));
  const other = form.modules.filter((m) => !modules.includes(m));
  const values = defaultValues(backends);
  for (const mod of MODULES) if (!knownReset.includes(mod)) values[mod] = form.values[mod];
  const extras = form.extras.filter((p) => !knownReset.includes(p.mod));
  return { ...form, modules: [...modules, ...other], values, extras, cleared: knownReset };
}

// service.sh uses the last assignment keep unrelated lines intact
function replaceLine(text: string, key: string, value: string) {
  const lines = text ? text.split(/\r?\n/) : [];
  const prefix = key + '=';
  const replacement = prefix + value;
  for (let i = lines.length - 1; i >= 0; --i) {
    if (lines[i].startsWith(prefix)) {
      lines[i] = replacement;
      return lines.join('\n');
    }
  }
  if (key === 'kmi') lines.unshift(replacement);
  else lines.push(replacement);
  return lines.join('\n');
}

export function upsertKmiLine(text: string, kmi: string) {
  return replaceLine(text, 'kmi', kmi);
}

export function serializeForm(snap: StatusSnapshot, form: ConfigForm, backends: PidBackendMask): string {
  let text = snap.savedConfigText;
  const saved = parseSavedConfig(text);
  const base = readForm(snap, backends);
  const defs = defaultValues(backends);
  if (snap.kmis.length > 1 && form.kmi && saved.kmi !== form.kmi) {
    text = upsertKmiLine(text, form.kmi);
  }
  if (form.modules.join(' ') !== saved.modules.join(' ')) {
    text = replaceLine(text, 'modules', form.modules.join(' '));
  }

  // patch edited tokens only to preserve opaque flags and unknown keys
  for (const mod of MODULES) {
    const values = form.values[mod];
    const tokens = paramTokens(mod, saved[mod]);
    const changed = new Set(
      Object.keys(values).filter((k) => values[k] !== (base.values[mod][k] ?? defs[mod][k]))
    );
    if (form.cleared?.includes(mod)) {
      for (const { key, val, spec } of tokens) {
        if (spec && val !== undefined && formValue(spec, val) !== values[key]) changed.add(key);
      }
    }
    const extras = form.extras.filter((p) => p.mod === mod && p.key.trim());
    const old = base.extras.filter((p) => p.mod === mod);
    const extrasChanged = extras.length !== old.length ||
      extras.some((p, i) => p.key !== old[i].key || p.val !== old[i].val);
    if (!changed.size && !extrasChanged) continue;
    const args: string[] = [];
    const appendValue = (key: string) => {
      if (values[key] !== '' && values[key] !== defs[mod][key]) args.push(`${key}=${values[key]}`);
    };
    const seen = new Set<string>();
    for (const { raw, key, spec, val } of tokens) {
      if (spec && changed.has(key)) {
        if (!seen.has(key)) appendValue(key);
        seen.add(key);
      } else if (!extrasChanged || spec || !key || val === undefined) {
        args.push(raw);
      }
    }
    for (const key of changed) if (!seen.has(key)) appendValue(key);
    if (extrasChanged) {
      for (const p of extras) {
        const key = p.key.replace(/[\s=]+/g, '');
        const val = p.val.trim().replace(/\s+/g, '');
        if (key && !MODULE_SPECS[mod].some((s) => s.key === key)) args.push(`${key}=${val}`);
      }
    }
    text = replaceLine(text, mod, args.join(' '));
  }
  return text;
}
