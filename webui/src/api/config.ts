// SPDX-License-Identifier: GPL-2.0-only
import { PARAMS_SCHEMA } from '../i18n.ts';
import type { ExtraParam, ModuleName, ParamSpec, PidBackendMask, StatusSnapshot } from '../types';
import { effectiveMainDefaults, harmonizeMainParams } from '../variants/flavor.ts';
import { hasKo, MODULES, parseSavedConfig, selectKmi } from './parser.ts';

export interface ConfigForm {
  kmi: string;
  modules: string[];
  values: Record<ModuleName, Record<string, string>>;
  extras: ExtraParam[];
  cleared?: ModuleName[];
}

export type MiscOrderIssue = 'missing-main' | 'main-after-misc' | null;

export function miscOrderError(modules: string[]): MiscOrderIssue {
  const miscIdx = modules.indexOf('droid_lkm_misc');
  if (miscIdx < 0) return null;
  const mainIdx = modules.indexOf('droid_lkm');
  if (mainIdx < 0) return 'missing-main';
  return mainIdx > miscIdx ? 'main-after-misc' : null;
}

export function isModuleLoaded(snap: StatusSnapshot, mod: ModuleName): boolean {
  if (mod === 'droid_lkm') return snap.loaded;
  if (mod === 'droid_lkm_vendor') return snap.vendorLoaded;
  return snap.miscLoaded;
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

export function fixMiscOrder(form: ConfigForm): ConfigForm {
  const issue = miscOrderError(form.modules);
  if (!issue) return form;
  const withoutMain = form.modules.filter((m) => m !== 'droid_lkm');
  const miscIdx = withoutMain.indexOf('droid_lkm_misc');
  const modules = [...withoutMain.slice(0, miscIdx), 'droid_lkm', ...withoutMain.slice(miscIdx)];
  return { ...form, modules };
}

export function extraParamError(extras: ExtraParam[]): 'whitespace' | 'duplicate-known' | null {
  for (const p of extras) {
    const key = p.key.trim();
    if (!key) continue;
    if (/[\s=]/.test(key) || /\s/.test(p.val.trim())) return 'whitespace';
    if (specs[p.mod].some((s) => s.key === key)) return 'duplicate-known';
  }
  return null;
}

const specs: Record<ModuleName, ParamSpec[]> = {
  droid_lkm: [...PARAMS_SCHEMA.common, ...PARAMS_SCHEMA.diag],
  droid_lkm_vendor: PARAMS_SCHEMA.vendor,
  droid_lkm_misc: PARAMS_SCHEMA.misc
};

function paramTokens(mod: ModuleName, text: string) {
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

function defaultValues(backends: PidBackendMask) {
  return {
    droid_lkm: effectiveMainDefaults(backends),
    droid_lkm_vendor: defaults(PARAMS_SCHEMA.vendor),
    droid_lkm_misc: defaults(PARAMS_SCHEMA.misc)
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

export function setModule(form: ConfigForm, mod: ModuleName, on: boolean): ConfigForm {
  if (on === form.modules.includes(mod)) return form;
  const modules = form.modules.filter((m) => m !== mod);
  if (on) {
    if (mod === 'droid_lkm') modules.unshift(mod);
    else modules.push(mod);
    if (mod === 'droid_lkm_misc' && !modules.includes('droid_lkm')) modules.unshift('droid_lkm');
  }
  return { ...form, modules };
}

export function resetForm(snap: StatusSnapshot, form: ConfigForm, backends: PidBackendMask): ConfigForm {
  const modules = MODULES.filter((mod) => hasKo(snap.kos, form.kmi, mod));
  const other = form.modules.filter((m) => !modules.some((mod) => mod === m));
  const values = defaultValues(backends);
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
  const defs = defaultValues(backends);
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
    const tokens = paramTokens(mod, saved[mod]);
    const changed = new Set(Object.keys(values).filter((k) => values[k] !== base.values[mod][k]));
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
