// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import {
  extraParamError,
  fixMiscOrder,
  isModuleLoaded,
  miscOrderError,
  setModule,
  type ConfigForm,
  type MiscOrderIssue
} from '../api/config';
import { hasKo, hasStandaloneMisc, MODULES, STANDALONE_MISC_MODULES } from '../api/parser';
import { getLangStrings, PARAMS_SCHEMA } from '../i18n';
import type { Lang, ModuleName, ParamSpec, PidBackendMask, StatusSnapshot } from '../types';
import { CloseIcon } from './Icons';
import { KmiSelect } from './KmiSelect';
import { MduiSegmentedGroup, MduiSwitch } from './MduiControls';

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
  const { kmi: selectedKmi, modules, extras: extraParams, values } = form;
  const formMain = values.droid_lkm;
  const available = (mod: ModuleName) => hasKo(snapshot.kos, selectedKmi, mod);
  const standaloneMisc = hasStandaloneMisc(snapshot.kos, selectedKmi);
  const availCount = MODULES.filter(available).length;
  const availText = zh ? `${availCount} 个可用模块` : `${availCount} available`;
  const multiKmi = snapshot.kmis.length > 1;
  const hasSelection = MODULES.some((mod) => available(mod) && modules.includes(mod));
  const loadedBadge = (loaded: boolean) =>
    loaded && <span className="chip chip-info">{dict.badges.loaded}</span>;
  const orderIssue = miscOrderError(modules, standaloneMisc);
  const extraIssue = extraParamError(extraParams, standaloneMisc);
  const mainPinned = (standaloneMisc
    ? modules.includes('droid_lkm_userns')
    : modules.includes('droid_lkm_misc')) && !orderIssue;
  const miscPinned = standaloneMisc && STANDALONE_MISC_MODULES.some((m) => modules.includes(m)) && !orderIssue;
  const canSubmit = hasSelection && !orderIssue && !extraIssue;
  const orderIssueText = (issue: Exclude<MiscOrderIssue, null>) => {
    switch (issue) {
      case 'missing-main':
        return dict.miscNeedsMain;
      case 'main-after-misc':
        return dict.miscOrderWrong;
      case 'missing-misc':
        return dict.consumerNeedsMisc;
      case 'misc-after-consumer':
        return dict.consumerOrderWrong;
      case 'userns-missing-main':
        return dict.usernsNeedsMain;
      case 'main-after-userns':
        return dict.usernsOrderWrong;
    }
  };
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
      return zh ? '当前模块仅编入默认后端' : 'Only main backend built';
    }
    if (item.key === 'pid_impl' && activeBackends === 'native') {
      return zh ? '当前模块仅编入原生后端 已禁用非原生模式' : 'Only native backend built main disabled';
    }
    if (item.key === 'nsproxy' && activeBackends === 'main') {
      return zh ? '未编入原生后端 不可用' : 'Unavailable without native backend';
    }
    if (item.key === 'nsproxy' && formMain.pid_impl !== 'native') {
      return zh ? '需先将 PID 后端切为原生' : 'Requires native PID backend';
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
            <MduiSegmentedGroup value={val} onChange={(next) => update(item.key, next)}>
              {item.opts[lang].map(([optVal, optLabel]) => (
                <mdui-segmented-button
                  key={optVal}
                  value={optVal}
                  disabled={isOptionDisabled(item, optVal)}
                >
                  {optLabel}
                </mdui-segmented-button>
              ))}
            </MduiSegmentedGroup>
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
        <div className="row">
          <div className="row-info">
            <div className="row-label">
              <span>{dict.mainModLabel}</span>
              {loadedBadge(snapshot.loaded)}
              {activeBackends === 'native' && <span className="chip chip-ok">native</span>}
              {activeBackends === 'both' && <span className="chip chip-info">main&amp;native</span>}
            </div>
            <div className="row-desc">{dict.mainModDesc}</div>
          </div>
          <MduiSwitch
            checked={modules.includes('droid_lkm')}
            disabled={busy || !available('droid_lkm') || mainPinned}
            onChange={(on) => onChange(setModule(form, 'droid_lkm', on, standaloneMisc))}
          />
        </div>
        {(['droid_lkm_vendor', 'droid_lkm_misc'] as const).map((mod) => {
          const misc = mod === 'droid_lkm_misc';
          return (
            <div className="row" key={mod}>
              <div className="row-info">
                <div className="row-label">
                  {misc ? (standaloneMisc ? dict.miscHostLabel : dict.miscModLabel) : dict.vendorModLabel}
                  {loadedBadge(misc ? snapshot.miscLoaded : snapshot.vendorLoaded)}
                </div>
                <div className="row-desc">
                  {!available(mod)
                    ? dict.missingKo
                    : misc
                      ? standaloneMisc
                        ? dict.miscHostDesc
                        : dict.miscModDesc
                      : dict.vendorModDesc}
                </div>
              </div>
              <MduiSwitch
                checked={modules.includes(mod)}
                disabled={
                  busy ||
                  !available(mod) ||
                  (misc && !standaloneMisc && !available('droid_lkm')) ||
                  (misc && miscPinned)
                }
                onChange={(on) => onChange(setModule(form, mod, on, standaloneMisc))}
              />
            </div>
          );
        })}
        {standaloneMisc &&
          STANDALONE_MISC_MODULES.map((mod) => {
            const label =
              mod === 'droid_lkm_xt'
                ? dict.xtModLabel
                : mod === 'droid_lkm_devtmpfs'
                  ? dict.devtmpfsModLabel
                  : dict.usernsModLabel;
            const desc =
              mod === 'droid_lkm_xt'
                ? dict.xtModDesc
                : mod === 'droid_lkm_devtmpfs'
                  ? dict.devtmpfsModDesc
                  : dict.usernsModDesc;
            const depsAvailable =
              available('droid_lkm_misc') && (mod !== 'droid_lkm_userns' || available('droid_lkm'));
            return (
              <div className="row" key={mod}>
                <div className="row-info">
                  <div className="row-label">
                    {label}
                    {loadedBadge(isModuleLoaded(snapshot, mod))}
                  </div>
                  <div className="row-desc">{!available(mod) ? dict.missingKo : desc}</div>
                </div>
                <MduiSwitch
                  checked={modules.includes(mod)}
                  disabled={busy || !available(mod) || !depsAvailable}
                  onChange={(on) => onChange(setModule(form, mod, on, standaloneMisc))}
                />
              </div>
            );
          })}
      </div>

      <div className="card">
        <div className="card-title">
          <span>{dict.commonParamsTitle}</span>
        </div>
        {renderGroup(PARAMS_SCHEMA.common, formMain, effectiveMainDefs, changeParam('droid_lkm'))}
      </div>

      {available('droid_lkm_vendor') && (
        <div className="card">
          <div className="card-title">
            <span>{dict.vendorParamsTitle}</span>
          </div>
          {renderGroup(PARAMS_SCHEMA.vendor, values.droid_lkm_vendor, {}, changeParam('droid_lkm_vendor'))}
        </div>
      )}

      {available('droid_lkm_misc') && (
        <div className="card">
          <div className="card-title">
            <span>{standaloneMisc ? dict.miscHostParamsTitle : dict.miscParamsTitle}</span>
          </div>
          {renderGroup(
            standaloneMisc ? PARAMS_SCHEMA.miscHost : PARAMS_SCHEMA.misc,
            values.droid_lkm_misc,
            {},
            changeParam('droid_lkm_misc')
          )}
        </div>
      )}

      {standaloneMisc && available('droid_lkm_userns') && (
        <div className="card">
          <div className="card-title">
            <span>{dict.usernsParamsTitle}</span>
          </div>
          {renderGroup(PARAMS_SCHEMA.userns, values.droid_lkm_userns, {}, changeParam('droid_lkm_userns'))}
        </div>
      )}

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
                  {MODULES.filter((mod) => available(mod) || mod === item.mod).map((mod) => (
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
        {orderIssue && (
          <div className="row" style={{ flexWrap: 'wrap', gap: '8px' }}>
            <div className="row-info">
              <div className="row-desc">{orderIssueText(orderIssue)}</div>
            </div>
            <mdui-button
              variant="tonal"
              disabled={busy}
              onClick={() => onChange(fixMiscOrder(form, standaloneMisc))}
            >
              {dict.fixOrderBtn}
            </mdui-button>
          </div>
        )}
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
