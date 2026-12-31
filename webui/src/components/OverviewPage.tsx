// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import { useState } from 'react';
import { isModuleLoaded } from '../api/config';
import { hasKo, parseSavedConfig, selectKmi } from '../api/parser';
import { moduleDisplayLabel, parseModuleRegistry, resolveVisibleTree } from '../api/registry';
import { getLangStrings } from '../i18n';
import type { Lang, StatusSnapshot } from '../types';
import { HoldButton } from './HoldButton';
import { ChevronIcon } from './Icons';
import { KmiSelect } from './KmiSelect';
import { MduiSwitch } from './MduiControls';
import { SpringCard } from './SpringCard';

interface OverviewPageProps {
  lang: Lang;
  snapshot: StatusSnapshot;
  busy: boolean;
  installPulse: number;
  selectedKmi: string;
  savedKmi: string;
  kmiConfirmed: boolean;
  pendingLoadMods: string[];
  onSelectKmi: (kmi: string) => void;
  onConfirmKmi: (kmi: string) => void;
  onToggleAuto: (enable: boolean) => void;
  onUnblock: () => void;
  onInstallNow: () => void;
  onShortTapInstall: () => void;
  onGoInternals: () => void;
}

export function OverviewPage({
  lang,
  snapshot,
  busy,
  installPulse,
  selectedKmi,
  savedKmi,
  kmiConfirmed,
  pendingLoadMods,
  onSelectKmi,
  onConfirmKmi,
  onToggleAuto,
  onUnblock,
  onInstallNow,
  onShortTapInstall,
  onGoInternals
}: OverviewPageProps) {
  const dict = getLangStrings(lang);
  const [treeOpen, setTreeOpen] = useState(false);
  const f = snapshot.features;

  let heroCls = 'tonal';
  let heroKey: keyof typeof dict.hero = 'full';
  if (snapshot.meta.blocked) {
    heroCls = 'hero-err';
    heroKey = 'blocked';
  } else if (!snapshot.loaded) {
    heroCls = 'tonal';
    heroKey = 'unloaded';
  } else if (!f) {
    heroCls = 'hero-warn';
    heroKey = 'noRuntime';
  } else if (!f.layoutTrusted) {
    heroCls = 'hero-warn';
    heroKey = 'untrusted';
  } else if (f.runtime.criticalHooks !== 'ok' || f.runtime.moduleReady !== 'yes') {
    heroCls = 'hero-warn';
    heroKey = 'degraded';
  } else {
    heroCls = 'hero-ok';
    heroKey = 'full';
  }

  const parsedSaved = parseSavedConfig(snapshot.savedConfigText);
  const activeKmi = selectKmi(snapshot.kmis, parsedSaved.kmi, snapshot.meta.kmi);
  const { registry } = parseModuleRegistry(snapshot.registryText);
  const visibleTree = resolveVisibleTree(
    registry,
    (id) => hasKo(snapshot.kos, activeKmi, id) || isModuleLoaded(snapshot, id)
  );
  const anyModLoaded = visibleTree.all.some((entry) => isModuleLoaded(snapshot, entry.id));

  const rtBack = f?.runtime.pidnsBackends || snapshot.meta.pidBackends;
  const rtDetail =
    rtBack === 'native'
      ? 'native'
      : rtBack === 'both'
        ? `both/${f?.runtime.pidnsImpl || 'main'}`
        : undefined;
  const hasMain = visibleTree.visibleIds.has('droid_lkm');
  const mainEntry = visibleTree.byId.get('droid_lkm');
  const mainLabel = mainEntry ? moduleDisplayLabel(mainEntry, lang) : dict.mainModLabel;
  const visibleSubs = hasMain ? visibleTree.childrenOf('droid_lkm') : [];
  const extraRoots = visibleTree.roots.filter((r) => r.id !== 'droid_lkm');
  const loadedSubCount = visibleSubs.filter((sub) => isModuleLoaded(snapshot, sub.id)).length;

  return (
    <>
      {snapshot.meta.blocked && (
        <div className="card hero-err">
          <div className="banner-blocked">
            <div>
              <strong>{dict.blockedTitle}</strong>
              <div className="row-desc" style={{ color: 'inherit', opacity: 0.9 }}>
                {dict.blockedDesc}
              </div>
            </div>
            <mdui-button variant="filled" disabled={busy} onClick={onUnblock}>
              {dict.unblockBtn}
            </mdui-button>
          </div>
        </div>
      )}

      <SpringCard className={`card ${heroCls}`} pulseKey={installPulse}>
        <span className="hero-badge">
          {heroKey === 'full' && (
            <svg
              key={installPulse}
              className={`hero-check ${installPulse > 0 ? 'animate' : ''}`}
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.8"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M5 13l4 4L19 7" />
            </svg>
          )}
          <span>{dict.hero[heroKey][0]}</span>
        </span>
        <h2 className="hero-title">{dict.hero[heroKey][1]}</h2>
      </SpringCard>

      <div className="card">
        <div className="card-title">
          <span>{dict.controlTitle}</span>
          <span className="chip chip-muted">{snapshot.meta.data || '/data/adb/phdroid'}</span>
        </div>

        {snapshot.kmis.length > 1 && !snapshot.loaded && (
          <div className="row" style={{ flexWrap: 'wrap', gap: '10px' }}>
            <div className="row-info">
              <div className="row-label">
                <span>{dict.kmiConfirmTitle}</span>
                <span className={`chip ${kmiConfirmed ? 'chip-ok' : 'chip-warn'}`}>
                  {kmiConfirmed ? `${dict.kmiConfirmedTag}: ${savedKmi}` : dict.kmiPendingTag}
                </span>
              </div>
              <div className="row-desc">{`${dict.kmiConfirmDesc} (${snapshot.meta.release})`}</div>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
              <KmiSelect options={snapshot.kmis} value={selectedKmi} onChange={onSelectKmi} disabled={busy} />
              <mdui-button
                variant={kmiConfirmed ? 'tonal' : 'filled'}
                disabled={busy || !selectedKmi || kmiConfirmed}
                onClick={() => onConfirmKmi(selectedKmi)}
              >
                {savedKmi && snapshot.kmis.includes(savedKmi)
                  ? dict.kmiUpdateBtn
                  : dict.kmiConfirmBtn}
              </mdui-button>
            </div>
          </div>
        )}

        <div className="row">
          <div className="row-info">
            <div className="row-label">{dict.autoLabel}</div>
            <div className="row-desc">
              {snapshot.meta.blocked
                ? dict.autoDescBlocked
                : !kmiConfirmed
                  ? dict.autoDescNeedKmi
                  : dict.autoDescNormal}
            </div>
          </div>
          <MduiSwitch
            checked={snapshot.meta.auto}
            disabled={busy || (!kmiConfirmed && !snapshot.meta.auto)}
            onChange={onToggleAuto}
          />
        </div>

        <div className="row">
          <div className="row-info">
            <div className="row-label">{dict.manualLabel}</div>
            <div className="row-desc">
              {snapshot.meta.blocked
                ? dict.manualDescBlocked
                : !kmiConfirmed
                  ? dict.manualDescNeedKmi
                  : snapshot.loaded && pendingLoadMods.length > 0
                    ? `${dict.manualDescPending}${pendingLoadMods.join(' ')}`
                    : snapshot.loaded
                      ? dict.manualDescLoaded
                      : dict.manualDescUnloaded}
            </div>
          </div>
          <HoldButton
            label={dict.installNow}
            holdingLabel={dict.holdingInstall}
            busyLabel={dict.installingNow}
            doneLabel={dict.installedDone}
            disabled={
              snapshot.meta.blocked ||
              !kmiConfirmed ||
              pendingLoadMods.length === 0
            }
            busy={busy}
            done={anyModLoaded && pendingLoadMods.length === 0}
            pulseKey={installPulse}
            onConfirm={onInstallNow}
            onShortTap={onShortTapInstall}
          />
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <span>{dict.modulesStatusTitle}</span>
          <button type="button" className="link-btn" onClick={onGoInternals}>
            {`${dict.viewDetailsBtn} →`}
          </button>
        </div>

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
                      <span className={`status-dot ${snapshot.loaded ? 'ok' : ''}`} />
                      <span>{mainLabel}</span>
                      {mainLabel !== 'droid_lkm' && (
                        <span className="metric-k" style={{ fontSize: '12px', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}>
                          droid_lkm
                        </span>
                      )}
                      {rtDetail && <span className="chip chip-info">{rtDetail}</span>}
                      {!treeOpen && visibleSubs.length > 0 && (
                        <span className="chip chip-muted">{`${loadedSubCount}/${visibleSubs.length}`}</span>
                      )}
                    </div>
                  </div>
                </div>
                <span className={`chip ${snapshot.loaded ? 'chip-ok' : 'chip-muted'}`}>
                  {snapshot.loaded ? dict.badges.running : dict.badges.unloaded}
                </span>
              </div>
            </div>

            {visibleSubs.length ? (
              <div className={`mod-tree-collapse ${treeOpen ? 'open' : ''}`} aria-hidden={!treeOpen}>
                <div className="mod-tree-collapse-inner">
                  <div className="mod-tree-children">
                    {visibleSubs.map((sub) => {
                      const subLabel = moduleDisplayLabel(sub, lang);
                      const loaded = isModuleLoaded(snapshot, sub.id);
                      const selected = parsedSaved.modules.includes(sub.id);
                      const pending = !loaded && selected && snapshot.loaded;
                      const chipCls = loaded ? 'chip-ok' : pending ? 'chip-warn' : 'chip-muted';
                      const chipText = loaded
                        ? dict.badges.running
                        : pending
                          ? dict.badges.pending
                          : dict.badges.unloaded;
                      return (
                        <div className="mod-tree-item" key={sub.id}>
                          <div className="row-info">
                            <div className="row-label">
                              <span className={`status-dot ${loaded ? 'ok' : pending ? 'warn' : ''}`} />
                              <span>{subLabel}</span>
                              {subLabel !== sub.id && (
                                <span className="metric-k" style={{ fontSize: '12px', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}>
                                  {sub.id}
                                </span>
                              )}
                            </div>
                          </div>
                          <span className={`chip ${chipCls}`}>{chipText}</span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            ) : (
              <div className="row-desc" style={{ marginTop: '10px' }}>{dict.noSubForKmi}</div>
            )}
          </>
        ) : extraRoots.length === 0 ? (
          <div className="row-desc">{dict.missingKo}</div>
        ) : null}

        {extraRoots.map((root) => {
          const rootLabel = moduleDisplayLabel(root, lang);
          const rootLoaded = isModuleLoaded(snapshot, root.id);
          const rootKids = visibleTree.childrenOf(root.id);
          return (
            <div key={root.id} style={{ marginTop: hasMain ? '10px' : '0' }}>
              <div className="mod-root-card">
                <div className="mod-root-row">
                  <div className="mod-root-left">
                    <div className="row-info">
                      <div className="row-label">
                        <span className={`status-dot ${rootLoaded ? 'ok' : ''}`} />
                        <span>{rootLabel}</span>
                        {rootLabel !== root.id && (
                          <span className="metric-k" style={{ fontSize: '12px', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}>
                            {root.id}
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                  <span className={`chip ${rootLoaded ? 'chip-ok' : 'chip-muted'}`}>
                    {rootLoaded ? dict.badges.running : dict.badges.unloaded}
                  </span>
                </div>
              </div>
              {rootKids.length > 0 && (
                <div className="mod-tree-children" style={{ marginTop: '6px' }}>
                  {rootKids.map((child) => {
                    const childLabel = moduleDisplayLabel(child, lang);
                    const loaded = isModuleLoaded(snapshot, child.id);
                    return (
                      <div className="mod-tree-item" key={child.id}>
                        <div className="row-info">
                          <div className="row-label">
                            <span className={`status-dot ${loaded ? 'ok' : ''}`} />
                            <span>{childLabel}</span>
                            {childLabel !== child.id && (
                              <span className="metric-k" style={{ fontSize: '12px', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}>
                                {child.id}
                              </span>
                            )}
                          </div>
                        </div>
                        <span className={`chip ${loaded ? 'chip-ok' : 'chip-muted'}`}>
                          {loaded ? dict.badges.running : dict.badges.unloaded}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </>
  );
}
