// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import { useState } from 'react';
import {
  extraParamError,
  isModuleLoaded,
  setModule,
  type ConfigForm
} from '../api/config';
import { hasKo } from '../api/parser';
import { moduleDisplayLabel, parseModuleRegistry, resolveVisibleTree } from '../api/registry';
import { getLangStrings, PARAMS_SCHEMA, SUBMODULE_SPECS } from '../i18n';
import type { Lang, ModuleName, ParamSpec, PidBackendMask, StatusSnapshot } from '../types';
import { ChevronIcon, CloseIcon } from './Icons';
import { KmiSelect } from './KmiSelect';
import { MduiSwitch } from './MduiControls';
import { SegmentedControl } from './SegmentedControl';

interface ParamsPageProps {
  lang: Lang;
  snapshot: StatusSnapshot;
  busy: boolean;
  form: ConfigForm;
  onChange: (next: ConfigForm) => void;
  activeBackends: PidBackendMask;
  effectiveMainDefs: Record<string, string>;
  previewText: string;
  unsaved: boolean;
  pendingLoadMods: string[];
  onResetDefaults: () => void;
  onInstallOnce: () => void;
  onSaveConfig: () => void;
}

export function ParamsPage({
  lang,
  snapshot,
  busy,
  form,
  onChange,
  activeBackends,
  effectiveMainDefs,
  previewText,
  unsaved,
  pendingLoadMods,
  onResetDefaults,
  onInstallOnce,
  onSaveConfig
}: ParamsPageProps) {
  const dict = getLangStrings(lang);
  const zh = lang === 'zh';
  const [treeOpen, setTreeOpen] = useState(false);
  const { kmi: selectedKmi, modules, extras: extraParams, values } = form;
  const formMain = values.droid_lkm;
  const available = (mod: string) => hasKo(snapshot.kos, selectedKmi, mod);
  const { registry } = parseModuleRegistry(snapshot.registryText);
  const visibleTree = resolveVisibleTree(
    registry,
    (id) => available(id) || isModuleLoaded(snapshot, id)
  );
  const hasMain = visibleTree.visibleIds.has('droid_lkm');
  const mainEntry = visibleTree.byId.get('droid_lkm');
  const mainLabel = mainEntry ? moduleDisplayLabel(mainEntry, lang) : dict.mainModLabel;
  const visibleSubs = hasMain ? visibleTree.childrenOf('droid_lkm') : [];
  const visibleSubIds = visibleSubs.map((sub) => sub.id);
  const extraRoots = visibleTree.roots.filter((r) => r.id !== 'droid_lkm');
  const availCount = visibleTree.all.filter((entry) => available(entry.id)).length;
  const availText = zh ? `${availCount} 可用` : `${availCount} available`;
  const selectedSubCount = visibleSubs.filter((sub) => modules.includes(sub.id)).length;
  const multiKmi = snapshot.kmis.length > 1;
  const hasSelection = visibleTree.all.some((entry) => available(entry.id) && modules.includes(entry.id));
  const loadedBadge = (loaded: boolean) =>
    loaded && <span className="chip chip-info">{dict.badges.loaded}</span>;
  const extraIssue = extraParamError(extraParams);
  const canSubmit = hasSelection && !extraIssue;
  const onSelectKmi = (kmi: string) => onChange({ ...form, kmi });
  const changeParam = (mod: ModuleName) => (key: string, val: string) => {
    const next = { ...values[mod], [key]: val };
    if (mod === 'droid_lkm' && key === 'pid_impl' && val !== 'native') next.nsproxy = '0';
    onChange({ ...form, values: { ...values, [mod]: next } });
  };
  const onAddExtra = () => {
    const id = Math.min(0, ...extraParams.map((p) => p.id)) - 1;
    onChange({ ...form, extras: [...extraParams, { id, mod: 'droid_lkm', key: '', val: '' }] });
  };
  const onRemoveExtra = (id: number) =>
    onChange({ ...form, extras: extraParams.filter((p) => p.id !== id) });
  const onUpdateExtra = (id: number, field: 'mod' | 'key' | 'val', value: string) =>
    onChange({ ...form, extras: extraParams.map((p) => (p.id === id ? { ...p, [field]: value } : p)) });

  const isOptionDisabled = (item: ParamSpec, optVal: string) => {
    if (item.key !== 'pid_impl') return false;
    if (activeBackends === 'main' && optVal === 'native') return true;
    if (activeBackends === 'native' && optVal === 'main') return true;
    return false;
  };

  const isParamDisabled = (item: ParamSpec) => {
    if (item.key === 'nsproxy') {
      return activeBackends === 'main' || formMain.pid_impl !== 'native';
    }
    return false;
  };

  const paramDesc = (item: ParamSpec) => {
    if (item.key === 'pid_impl' && activeBackends === 'main') {
      return zh ? '仅含 main 后端' : 'main backend only';
    }
    if (item.key === 'pid_impl' && activeBackends === 'native') {
      return zh ? '仅含 native 后端' : 'native backend only';
    }
    if (item.key === 'nsproxy' && activeBackends === 'main') {
      return zh ? '无 native 后端' : 'No native backend';
    }
    if (item.key === 'nsproxy' && formMain.pid_impl !== 'native') {
      return zh ? '需启用 native 后端' : 'Requires native backend';
    }
    return item.desc[lang];
  };

  const renderGroup = (
    list: ParamSpec[],
    store: Record<string, string>,
    defaults: Record<string, string>,
    update: (k: string, v: string) => void
  ) =>
    list.map((item) => {
      const defVal = defaults[item.key] ?? item.def;
      const val = store[item.key] ?? defVal;
      const isGreen = item.type === 'bool' ? val === '1' : val !== defVal;
      const disabled = isParamDisabled(item);

      return (
        <div className="row" key={item.key}>
          <div className="row-info">
            <div className="row-label">
              <span>{item.label[lang]}</span>
              <span className={`chip ${isGreen ? 'chip-ok' : 'chip-muted'}`}>
                {`${dict.currentValPrefix}${val}`}
              </span>
            </div>
            <div className="row-desc">{paramDesc(item)}</div>
          </div>

          {item.type === 'bool' && (
            <MduiSwitch
              checked={val === '1'}
              disabled={disabled}
              onChange={(checked) => update(item.key, checked ? '1' : '0')}
            />
          )}

          {item.type === 'enum' && item.opts && (
            <SegmentedControl
              ariaLabel={item.label[lang]}
              value={val}
              options={item.opts[lang].map(([optVal, optLabel]) => ({
                value: optVal,
                label: optLabel,
                disabled: isOptionDisabled(item, optVal)
              }))}
              onChange={(next) => update(item.key, next)}
            />
          )}

          {(item.type === 'str' || item.type === 'num') && (
            <input
              type="text"
              className={`text-input ${item.type === 'num' ? 'num' : ''}`}
              value={val}
              onChange={(e) => update(item.key, e.target.value)}
            />
          )}
        </div>
      );
    });

  return (
    <>
      <div className="card">
        <div className="card-title">
          <span>{dict.payloadTitle}</span>
          <span className="chip chip-muted">{availText}</span>
        </div>
        {multiKmi && (
          <div className="row" style={{ flexWrap: 'wrap', gap: '10px' }}>
            <div className="row-info">
              <div className="row-label">
                <span>{dict.kmiSelectLabel}</span>
                {selectedKmi && <span className="chip chip-ok">{selectedKmi}</span>}
              </div>
              <div className="row-desc">{dict.kmiSelectDesc}</div>
            </div>
            <KmiSelect options={snapshot.kmis} value={selectedKmi} onChange={onSelectKmi} disabled={busy} />
          </div>
        )}
        {hasMain ? (
          <>
            <div className="mod-root-card">
              <div className="mod-root-row">
                <div className="mod-root-left">
                  {visibleSubs.length > 0 && (
                    <button
                      type="button"
                      className="tree-toggle-btn"
                      aria-expanded={treeOpen}
                      aria-label={treeOpen ? dict.collapseTree : dict.expandTree}
                      onClick={() => setTreeOpen((v) => !v)}
                    >
                      <span className={`tree-chev ${treeOpen ? '' : 'collapsed'}`}>
                        <ChevronIcon size={18} />
                      </span>
                    </button>
                  )}
                  <div className="row-info">
                    <div className="row-label">
                      <span>{mainLabel}</span>
                      {mainLabel !== 'droid_lkm' && (
                        <span className="metric-k" style={{ fontSize: '12px', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}>
                          droid_lkm
                        </span>
                      )}
                      {activeBackends === 'native' && <span className="chip chip-ok">native</span>}
                      {activeBackends === 'both' && <span className="chip chip-info">main&amp;native</span>}
                      {!treeOpen && visibleSubs.length > 0 && (
                        <span className="chip chip-muted">{`${selectedSubCount}/${visibleSubs.length}`}</span>
                      )}
                    </div>
                  </div>
                </div>
                <div className="mod-item-actions">
                  {loadedBadge(snapshot.loaded)}
                  <MduiSwitch
                    checked={modules.includes('droid_lkm')}
                    disabled={busy || !available('droid_lkm')}
                    onChange={(on) => onChange(setModule(form, 'droid_lkm', on, visibleSubIds))}
                  />
                </div>
              </div>
            </div>
            {visibleSubs.length > 0 && (
              <div className={`mod-tree-collapse ${treeOpen ? 'open' : ''}`} aria-hidden={!treeOpen}>
                <div className="mod-tree-collapse-inner">
                  <div className="mod-tree-children">
                    {visibleSubs.map((sub) => {
                      const subLabel = moduleDisplayLabel(sub, lang);
                      const avail = available(sub.id) && available('droid_lkm');
                      return (
                        <div className="mod-tree-item" key={sub.id}>
                          <div className="row-info">
                            <div className="row-label">
                              <span>{subLabel}</span>
                              {subLabel !== sub.id && (
                                <span className="metric-k" style={{ fontSize: '12px', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}>
                                  {sub.id}
                                </span>
                              )}
                            </div>
                          </div>
                          <div className="mod-item-actions">
                            {loadedBadge(isModuleLoaded(snapshot, sub.id))}
                            <MduiSwitch
                              checked={modules.includes(sub.id)}
                              disabled={busy || !avail}
                              onChange={(on) => onChange(setModule(form, sub.id, on))}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            )}
          </>
        ) : extraRoots.length === 0 ? (
          <div className="row-desc">{dict.missingKo}</div>
        ) : null}
        {extraRoots.map((root) => {
          const rootLabel = moduleDisplayLabel(root, lang);
          const rootKids = visibleTree.childrenOf(root.id);
          return (
            <div key={root.id} style={{ marginTop: hasMain ? '10px' : '0' }}>
              <div className="mod-root-card">
                <div className="mod-root-row">
                  <div className="mod-root-left">
                    <div className="row-info">
                      <div className="row-label">
                        <span>{rootLabel}</span>
                        {rootLabel !== root.id && (
                          <span className="metric-k" style={{ fontSize: '12px', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}>
                            {root.id}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                  <div className="mod-item-actions">
                    {loadedBadge(isModuleLoaded(snapshot, root.id))}
                    <MduiSwitch
                      checked={modules.includes(root.id)}
                      disabled={busy || !available(root.id)}
                      onChange={(on) => onChange(setModule(form, root.id, on))}
                    />
                  </div>
                </div>
              </div>
              {rootKids.length > 0 && (
                <div className="mod-tree-children" style={{ marginTop: '6px' }}>
                  {rootKids.map((child) => {
                    const childLabel = moduleDisplayLabel(child, lang);
                    const avail = available(child.id) && available(root.id);
                    return (
                      <div className="mod-tree-item" key={child.id}>
                        <div className="row-info">
                          <div className="row-label">
                            <span>{childLabel}</span>
                            {childLabel !== child.id && (
                              <span className="metric-k" style={{ fontSize: '12px', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}>
                                {child.id}
                              </span>
                            )}
                          </div>
                        </div>
                        <div className="mod-item-actions">
                          {loadedBadge(isModuleLoaded(snapshot, child.id))}
                          <MduiSwitch
                            checked={modules.includes(child.id)}
                            disabled={busy || !avail}
                            onChange={(on) => onChange(setModule(form, child.id, on))}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
        <div className="row-desc" style={{ marginTop: '10px' }}>
          {dict.subCascadeHint}
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <span>{dict.commonParamsTitle}</span>
        </div>
        {renderGroup(PARAMS_SCHEMA.common, formMain, effectiveMainDefs, changeParam('droid_lkm'))}
      </div>

      {SUBMODULE_SPECS.filter((sub) => sub.params.length > 0 && visibleTree.visibleIds.has(sub.id) && available(sub.id) && modules.includes(sub.id)).map((sub) => (
        <div className="card" key={sub.id}>
          <div className="card-title">
            <span>{sub.label[lang]}</span>
            <span className="metric-k" style={{ fontSize: '12px', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}>
              {sub.id}
            </span>
          </div>
          {renderGroup(sub.params, values[sub.id], {}, changeParam(sub.id))}
        </div>
      ))}

      <details className="fold">
        <summary>
          <span>{dict.diagParamsTitle}</span>
          <span className="chip chip-warn">{dict.advancedTag}</span>
        </summary>
        <div className="fold-body">
          {renderGroup(PARAMS_SCHEMA.diag, formMain, effectiveMainDefs, changeParam('droid_lkm'))}
        </div>
      </details>

      <div className="card">
        <div className="card-title">
          <span>{dict.previewTitle}</span>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            {unsaved && <span className="chip chip-warn">{dict.unsavedTag}</span>}
            <mdui-button variant="tonal" onClick={onAddExtra}>
              {dict.addExtraBtn}
            </mdui-button>
          </div>
        </div>

        {extraParams.length > 0 && (
          <div className="extra-list">
            {extraParams.map((item) => (
              <div className="extra-row" key={item.id}>
                <select
                  className="select-pill"
                  value={item.mod}
                  onChange={(e) => onUpdateExtra(item.id, 'mod', e.target.value)}
                >
                  {Array.from(
                    new Set([...visibleTree.all.map((entry) => entry.id), item.mod])
                  ).map((mod) => (
                    <option key={mod} disabled={!available(mod)} value={mod}>{mod}</option>
                  ))}
                </select>
                <input
                  type="text"
                  className="text-input"
                  value={item.key}
                  placeholder={dict.extraKeyPh}
                  onChange={(e) => onUpdateExtra(item.id, 'key', e.target.value)}
                />
                <input
                  type="text"
                  className="text-input"
                  value={item.val}
                  placeholder={dict.extraValPh}
                  onChange={(e) => onUpdateExtra(item.id, 'val', e.target.value)}
                />
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="remove"
                  onClick={() => onRemoveExtra(item.id)}
                >
                  <CloseIcon size={16} />
                </button>
              </div>
            ))}
          </div>
        )}

        <div className="preview-box">{previewText}</div>
        {!hasSelection && <div className="row-desc">{dict.emptyMods}</div>}
        {extraIssue && (
          <div className="row-desc">
            {extraIssue === 'whitespace' ? dict.extraBadChars : dict.extraDupKey}
          </div>
        )}

        <div className="action-bar">
          <mdui-button variant="outlined" disabled={busy} onClick={onResetDefaults}>
            {dict.resetBtn}
          </mdui-button>
          <mdui-button
            variant="tonal"
            disabled={!canSubmit || pendingLoadMods.length === 0 || snapshot.meta.blocked || busy}
            onClick={onInstallOnce}
          >
            {dict.runTempBtn}
          </mdui-button>
          <mdui-button variant="filled" disabled={!canSubmit || busy} onClick={onSaveConfig}>
            {dict.saveBtn}
          </mdui-button>
        </div>
      </div>
    </>
  );
}
