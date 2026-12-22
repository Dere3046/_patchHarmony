// SPDX-License-Identifier: GPL-2.0-only
import { PARAMS_SCHEMA } from '../i18n.ts';
import type { ExtraParam, ModuleName, ParamSpec, PidBackendMask, StatusSnapshot } from '../types';
import { effectiveMainDefaults, harmonizeMainParams } from '../variants/flavor.ts';
import {
  hasKo,
  hasStandaloneMisc,
  MODULES,
  parseSavedConfig,
  selectKmi,
  STANDALONE_MISC_MODULES
} from './parser.ts';

export interface ConfigForm {
  kmi: string;
  modules: string[];
  values: Record<ModuleName, Record<string, string>>;
  extras: ExtraParam[];
  cleared?: ModuleName[];
}

export type MiscOrderIssue =
  | 'missing-main'
  | 'main-after-misc'
  | 'missing-misc'
  | 'misc-after-consumer'
  | 'userns-missing-main'
  | 'main-after-userns'
  | null;

function firstConsumerIdx(modules: string[]): number {
  let min = -1;
  for (const mod of STANDALONE_MISC_MODULES) {
    const idx = modules.indexOf(mod);
    if (idx >= 0 && (min < 0 || idx < min)) min = idx;
  }
  return min;
}

export function miscOrderError(modules: string[], standalone = false): MiscOrderIssue {
  const mainIdx = modules.indexOf('droid_lkm');
  const miscIdx = modules.indexOf('droid_lkm_misc');
  const consumerIdx = firstConsumerIdx(modules);
  const usernsIdx = modules.indexOf('droid_lkm_userns');

  if (!standalone && miscIdx >= 0) {
    if (mainIdx < 0) return 'missing-main';
    if (mainIdx > miscIdx) return 'main-after-misc';
  }
  if (consumerIdx >= 0) {
    if (miscIdx < 0) return 'missing-misc';
    if (miscIdx > consumerIdx) return 'misc-after-consumer';
  }
  if (usernsIdx >= 0) {
    if (mainIdx < 0) return 'userns-missing-main';
    if (mainIdx > usernsIdx) return 'main-after-userns';
  }
  return null;
}

export function isModuleLoaded(snap: StatusSnapshot, mod: ModuleName): boolean {
  switch (mod) {
    case 'droid_lkm':
      return snap.loaded;
    case 'droid_lkm_vendor':
      return snap.vendorLoaded;
    case 'droid_lkm_misc':
      return snap.miscLoaded;
    case 'droid_lkm_xt':
      return snap.xtLoaded;
    case 'droid_lkm_devtmpfs':
      return snap.devtmpfsLoaded;
    case 'droid_lkm_userns':
      return snap.usernsLoaded;
  }
}

export function unloadedSelectedModules(
  snap: StatusSnapshot,
  kmi: string,
  modules: string[]
): ModuleName[] {
  const seen = new Set<ModuleName>();
  const pending: ModuleName[] = [];
  for (const raw of modules) {
    if (!MODULES.includes(raw as ModuleName)) continue;
    const mod = raw as ModuleName;
    if (seen.has(mod)) continue;
    seen.add(mod);
    if (!hasKo(snap.kos, kmi, mod)) continue;
    if (!isModuleLoaded(snap, mod)) pending.push(mod);
  }
  return pending;
}

export function fixMiscOrder(form: ConfigForm, standalone = false): ConfigForm {
  const issue = miscOrderError(form.modules, standalone);
  if (!issue) return form;
  let modules = [...form.modules];

  const cIdx = firstConsumerIdx(modules);
  if (cIdx >= 0) {
    const miscIdx = modules.indexOf('droid_lkm_misc');
    if (miscIdx < 0 || miscIdx > cIdx) {
      modules = modules.filter((m) => m !== 'droid_lkm_misc');
      const target = firstConsumerIdx(modules);
      modules.splice(target, 0, 'droid_lkm_misc');
    }
  }

  const miscIdx = modules.indexOf('droid_lkm_misc');
  const usernsIdx = modules.indexOf('droid_lkm_userns');
  let needMainBefore = -1;
  if (!standalone && miscIdx >= 0) needMainBefore = miscIdx;
  if (usernsIdx >= 0) {
    const anchor = miscIdx >= 0 && miscIdx < usernsIdx ? miscIdx : usernsIdx;
    needMainBefore = needMainBefore < 0 ? anchor : Math.min(needMainBefore, anchor);
  }
  if (needMainBefore >= 0) {
    const mainIdx = modules.indexOf('droid_lkm');
    if (mainIdx < 0 || mainIdx > needMainBefore) {
      modules = modules.filter((m) => m !== 'droid_lkm');
      const mIdx = modules.indexOf('droid_lkm_misc');
      const uIdx = modules.indexOf('droid_lkm_userns');
      let target = !standalone && mIdx >= 0 ? mIdx : uIdx;
      if (uIdx >= 0 && mIdx >= 0 && mIdx < uIdx) target = Math.min(target, mIdx);
      modules.splice(target, 0, 'droid_lkm');
    }
  }

  return { ...form, modules };
}

function specsFor(standalone: boolean): Record<ModuleName, ParamSpec[]> {
  return {
    droid_lkm: [...PARAMS_SCHEMA.common, ...PARAMS_SCHEMA.diag],
    droid_lkm_vendor: PARAMS_SCHEMA.vendor,
    droid_lkm_misc: standalone ? PARAMS_SCHEMA.miscHost : PARAMS_SCHEMA.misc,
    droid_lkm_xt: [],
    droid_lkm_devtmpfs: [],
    droid_lkm_userns: PARAMS_SCHEMA.userns
  };
}

export function extraParamError(
  extras: ExtraParam[],
  standalone = false
): 'whitespace' | 'duplicate-known' | null {
  const specs = specsFor(standalone);
  for (const p of extras) {
    const key = p.key.trim();
    if (!key) continue;
    if (/[\s=]/.test(key) || /\s/.test(p.val.trim())) return 'whitespace';
    if (specs[p.mod].some((s) => s.key === key)) return 'duplicate-known';
  }
  return null;
}

function paramTokens(specs: Record<ModuleName, ParamSpec[]>, mod: ModuleName, text: string) {
  return text.split(/\s+/).filter(Boolean).map((raw) => {
    const eq = raw.indexOf('=');
    const key = eq < 0 ? raw : raw.slice(0, eq);
    const spec = specs[mod].find((s) => s.key === key);
    // The kernel treats bare bool parameters as true. Other bare flags stay opaque.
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

function defaultValues(backends: PidBackendMask, standalone: boolean): Record<ModuleName, Record<string, string>> {
  return {
    droid_lkm: effectiveMainDefaults(backends),
    droid_lkm_vendor: defaults(PARAMS_SCHEMA.vendor),
    droid_lkm_misc: defaults(standalone ? PARAMS_SCHEMA.miscHost : PARAMS_SCHEMA.misc),
    droid_lkm_xt: {},
    droid_lkm_devtmpfs: {},
    droid_lkm_userns: defaults(PARAMS_SCHEMA.userns)
  };
}

export function readForm(snap: StatusSnapshot, backends: PidBackendMask): ConfigForm {
  const saved = parseSavedConfig(snap.savedConfigText);
  const kmi = selectKmi(snap.kmis, saved.kmi, snap.meta.kmi);
  const standalone = hasStandaloneMisc(snap.kos, kmi);
  const specs = specsFor(standalone);
  const values = defaultValues(backends, standalone);
  const extras: ExtraParam[] = [];
  for (const mod of MODULES) {
    for (const { key, val, spec } of paramTokens(specs, mod, saved[mod])) {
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
  mod: ModuleName,
  on: boolean,
  standalone = false
): ConfigForm {
  if (on === form.modules.includes(mod)) return form;
  const modules = form.modules.filter((m) => m !== mod);
  if (on) {
    if (mod === 'droid_lkm') {
      modules.unshift(mod);
    } else if (mod === 'droid_lkm_misc') {
      if (!standalone && !modules.includes('droid_lkm')) modules.unshift('droid_lkm');
      modules.push(mod);
    } else if (mod === 'droid_lkm_xt' || mod === 'droid_lkm_devtmpfs') {
      if (!modules.includes('droid_lkm_misc')) modules.push('droid_lkm_misc');
      modules.push(mod);
    } else if (mod === 'droid_lkm_userns') {
      if (!modules.includes('droid_lkm')) modules.unshift('droid_lkm');
      if (!modules.includes('droid_lkm_misc')) modules.push('droid_lkm_misc');
      modules.push(mod);
    } else {
      modules.push(mod);
    }
  }
  return { ...form, modules };
}

export function resetForm(snap: StatusSnapshot, form: ConfigForm, backends: PidBackendMask): ConfigForm {
  const standalone = hasStandaloneMisc(snap.kos, form.kmi);
  const modules = MODULES.filter((mod) => hasKo(snap.kos, form.kmi, mod));
  const other = form.modules.filter((m) => !modules.some((mod) => mod === m));
  const values = defaultValues(backends, standalone);
  for (const mod of MODULES) if (!modules.includes(mod)) values[mod] = form.values[mod];
  const extras = form.extras.filter((p) => !modules.includes(p.mod));
  return { ...form, modules: [...modules, ...other], values, extras, cleared: modules };
}

// service.sh reads the last assignment. Keep unrelated lines (including comments)
// and inactive module parameters intact, including when only confirming the KMI.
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
  const standalone = hasStandaloneMisc(snap.kos, form.kmi);
  const specs = specsFor(standalone);
  const defs = defaultValues(backends, standalone);
  if (snap.kmis.length > 1 && form.kmi && saved.kmi !== form.kmi) {
    text = upsertKmiLine(text, form.kmi);
  }
  if (form.modules.join(' ') !== saved.modules.join(' ')) {
    text = replaceLine(text, 'modules', form.modules.join(' '));
  }

  // Patch only edited tokens. A schema-based rewrite would lose explicit
  // defaults, bare flags, future keys and even whole third-party modules.
  for (const mod of MODULES) {
    const values = form.values[mod];
    const tokens = paramTokens(specs, mod, saved[mod]);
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
        if (key && !specs[mod].some((s) => s.key === key)) args.push(`${key}=${val}`);
      }
    }
    text = replaceLine(text, mod, args.join(' '));
  }
  return text;
}
