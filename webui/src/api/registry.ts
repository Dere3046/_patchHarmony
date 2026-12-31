// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import type { Lang } from '../types';

export interface ModuleRegistryEntry {
  id: string;
  parent?: string;
  label?: Record<Lang, string>;
}

export interface ModuleRegistry {
  schema: number;
  modules: ModuleRegistryEntry[];
}

export interface ResolvedModuleTree {
  roots: ModuleRegistryEntry[];
  all: ModuleRegistryEntry[];
  visibleIds: Set<string>;
  byId: Map<string, ModuleRegistryEntry>;
  childrenOf: (parentId: string) => ModuleRegistryEntry[];
}

const VALID_MOD_ID = /^[a-zA-Z0-9_]+$/;

export const EMBEDDED_MODULE_REGISTRY: ModuleRegistry = {
  schema: 1,
  modules: [
    {
      id: 'droid_lkm',
      label: { zh: '主模块', en: 'droid_lkm' }
    },
    {
      id: 'droid_lkm_vendor',
      parent: 'droid_lkm',
      label: { zh: '厂商兼容', en: 'droid_lkm_vendor' }
    },
    {
      id: 'droid_lkm_devtmpfs',
      parent: 'droid_lkm',
      label: { zh: 'devtmpfs', en: 'droid_lkm_devtmpfs' }
    }
  ]
};

const EMBEDDED_LABELS = new Map<string, Record<Lang, string>>(
  EMBEDDED_MODULE_REGISTRY.modules
    .filter((entry): entry is ModuleRegistryEntry & { label: Record<Lang, string> } => Boolean(entry.label))
    .map((entry) => [entry.id, entry.label])
);

function parseLabel(raw: unknown, id: string): Record<Lang, string> {
  if (raw && typeof raw === 'object') {
    const obj = raw as { zh?: unknown; en?: unknown };
    const zh = typeof obj.zh === 'string' && obj.zh.trim() ? obj.zh.trim() : '';
    const en = typeof obj.en === 'string' && obj.en.trim() ? obj.en.trim() : '';
    if (zh || en) {
      return { zh: zh || en, en: en || zh };
    }
  }
  return EMBEDDED_LABELS.get(id) || { zh: id, en: id };
}

export function parseModuleRegistry(rawText?: string): {
  registry: ModuleRegistry;
  source: 'external' | 'embedded';
} {
  const text = String(rawText || '').trim();
  if (!text) {
    return { registry: EMBEDDED_MODULE_REGISTRY, source: 'embedded' };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { registry: EMBEDDED_MODULE_REGISTRY, source: 'embedded' };
  }

  if (!parsed || typeof parsed !== 'object') {
    return { registry: EMBEDDED_MODULE_REGISTRY, source: 'embedded' };
  }

  const obj = parsed as { schema?: unknown; modules?: unknown };
  if (!Array.isArray(obj.modules) || obj.modules.length === 0) {
    return { registry: EMBEDDED_MODULE_REGISTRY, source: 'embedded' };
  }

  const seen = new Set<string>();
  const modules: ModuleRegistryEntry[] = [];
  for (const item of obj.modules) {
    if (!item || typeof item !== 'object') continue;
    const rawEntry = item as { id?: unknown; parent?: unknown; label?: unknown };
    if (typeof rawEntry.id !== 'string') continue;
    const id = rawEntry.id.trim();
    if (!id || !VALID_MOD_ID.test(id) || seen.has(id)) continue;

    let parent: string | undefined;
    if (typeof rawEntry.parent === 'string' && rawEntry.parent.trim()) {
      const candidate = rawEntry.parent.trim();
      if (!VALID_MOD_ID.test(candidate) || candidate === id) continue;
      parent = candidate;
    }

    seen.add(id);
    modules.push({
      id,
      parent,
      label: parseLabel(rawEntry.label, id)
    });
  }

  if (!modules.length) {
    return { registry: EMBEDDED_MODULE_REGISTRY, source: 'embedded' };
  }

  const schema = typeof obj.schema === 'number' && Number.isFinite(obj.schema) ? obj.schema : 1;
  return {
    registry: { schema, modules },
    source: 'external'
  };
}

export function resolveVisibleTree(
  registry: ModuleRegistry,
  isPresent: (id: string) => boolean
): ResolvedModuleTree {
  const byId = new Map<string, ModuleRegistryEntry>();
  for (const entry of registry.modules) {
    if (!byId.has(entry.id)) {
      byId.set(entry.id, entry);
    }
  }

  const memo = new Map<string, boolean>();
  const isVisible = (id: string, visiting: Set<string>): boolean => {
    const cached = memo.get(id);
    if (cached !== undefined) return cached;
    if (visiting.has(id)) return false;

    const entry = byId.get(id);
    if (!entry || !isPresent(id)) {
      memo.set(id, false);
      return false;
    }

    if (entry.parent) {
      visiting.add(id);
      const parentOk = isVisible(entry.parent, visiting);
      visiting.delete(id);
      memo.set(id, parentOk);
      return parentOk;
    }

    memo.set(id, true);
    return true;
  };

  const all: ModuleRegistryEntry[] = [];
  const roots: ModuleRegistryEntry[] = [];
  const visibleIds = new Set<string>();
  const childMap = new Map<string, ModuleRegistryEntry[]>();

  for (const entry of registry.modules) {
    if (!isVisible(entry.id, new Set<string>())) continue;
    all.push(entry);
    visibleIds.add(entry.id);
    if (!entry.parent) {
      roots.push(entry);
    } else {
      const list = childMap.get(entry.parent) || [];
      list.push(entry);
      childMap.set(entry.parent, list);
    }
  }

  return {
    roots,
    all,
    visibleIds,
    byId,
    childrenOf: (parentId: string) => childMap.get(parentId) || []
  };
}

export function moduleDisplayLabel(entry: ModuleRegistryEntry, lang: Lang): string {
  return entry.label?.[lang] || entry.id;
}
