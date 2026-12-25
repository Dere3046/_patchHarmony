// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import { isModuleLoaded } from '../api/config';
import { hasKo, parseSavedConfig, selectKmi } from '../api/parser';
import { getLangStrings, isLayoutOkState, SUBMODULE_SPECS } from '../i18n';
import type { Lang, StatusSnapshot } from '../types';

interface ModuleInternalsProps {
  lang: Lang;
  snapshot: StatusSnapshot;
}

function ownerBadge(owner: string, lang: Lang): { text: string; cls: string } {
  const b = getLangStrings(lang).badges;
  if (owner === 'module') return { text: b.module, cls: 'chip-ok' };
  if (owner === 'kernel') return { text: b.kernel, cls: 'chip-info' };
  return { text: b.absent, cls: 'chip-muted' };
}

function stateBadgeClass(kind: string): string {
  if (kind === 'installed' || isLayoutOkState(kind)) return 'chip-ok';
  if (kind === 'refused' || kind === 'unverified') return 'chip-err';
  return 'chip-muted';
}

export function ModuleInternals({ lang, snapshot }: ModuleInternalsProps) {
  const dict = getLangStrings(lang);
  const zh = lang === 'zh';
  const f = snapshot.features;
  const unknown = zh ? '未上报' : 'Unknown';
  const noRuntime = snapshot.loaded ? unknown : dict.notLoaded;

  const parsedSaved = parseSavedConfig(snapshot.savedConfigText);
  const activeKmi = selectKmi(snapshot.kmis, parsedSaved.kmi, snapshot.meta.kmi);
  const displayKmi = snapshot.meta.kmi || parsedSaved.kmi || snapshot.kmis[0] || 'unknown';

  const loadedMods: { mod: string; detail?: string }[] = [];
  if (snapshot.loaded) {
    const rtBack = f?.runtime.pidnsBackends || snapshot.meta.pidBackends;
    const rtDetail =
      rtBack === 'native'
        ? 'native'
        : rtBack === 'both'
          ? `both/${f?.runtime.pidnsImpl || 'main'}`
          : undefined;
    loadedMods.push({ mod: 'droid_lkm', detail: rtDetail });
  }
  for (const sub of SUBMODULE_SPECS) {
    if (isModuleLoaded(snapshot, sub.id)) {
      loadedMods.push({ mod: sub.id });
    }
  }

  const idleStageVals = [
    dict.stageVals.wait,
    dict.stageVals.unprobed,
    dict.stageVals.uninstalled,
    dict.stageVals.nsOff,
    dict.stageVals.slotOff
  ];

  const nsUnknown = f?.runtime.pidns === 'unknown' || f?.runtime.ipcns === 'unknown';
  const stages = f
    ? [
        {
          name: dict.stages[0],
          val: f.runtime.moduleReady === 'yes' ? dict.stageVals.ready : dict.stageVals.bad,
          cls: f.runtime.moduleReady === 'yes' ? 'done' : 'fail'
        },
        {
          name: dict.stages[1],
          val: f.layoutTrusted ? dict.stageVals.trusted : dict.stageVals.untrusted,
          cls: f.layoutTrusted ? 'done' : 'fail'
        },
        {
          name: dict.stages[2],
          val: f.runtime.criticalHooks === 'ok' ? dict.stageVals.ok : dict.stageVals.degraded,
          cls: f.runtime.criticalHooks === 'ok' ? 'done' : 'warn'
        },
        {
          name: dict.stages[3],
          val: nsUnknown ? unknown :
            f.runtime.pidns === 'ready' && f.runtime.ipcns === 'ready'
              ? dict.stageVals.nsAll
              : f.runtime.pidns === 'ready' || f.runtime.ipcns === 'ready'
                ? dict.stageVals.nsPartial
                : dict.stageVals.nsOff,
          cls: f.runtime.pidns === 'ready' && f.runtime.ipcns === 'ready' ? 'done' : 'warn'
        },
        {
          name: dict.stages[4],
          val: f.runtime.syscallSlots === 'ready' ? dict.stageVals.slotOk : dict.stageVals.slotOff,
          cls: f.runtime.syscallSlots === 'ready' ? 'done' : 'fail'
        }
      ]
    : dict.stages.map((name, i) => ({ name, val: idleStageVals[i], cls: '' }));

  const doneCount = stages.filter((st) => st.cls === 'done').length;
  const summaryText =
    !snapshot.loaded || !f
      ? noRuntime
      : zh
        ? `${doneCount}/5 就绪`
        : `${doneCount}/5 ready`;
  const summaryCls =
    !snapshot.loaded || !f
      ? 'chip-muted'
      : doneCount === 5
        ? 'chip-ok'
        : doneCount >= 3
          ? 'chip-warn'
          : 'chip-err';

  const inactiveNs = (state: string) => ({
    text: state === 'unknown' ? unknown : dict.badges.off,
    cls: 'chip-muted'
  });

  const coreRows = f
    ? [
        {
          title: dict.subsystems.pidns,
          sub:
            f.runtime.pidns === 'ready'
              ? f.runtime.pidnsImpl
              : f.runtime.pidns === 'unknown'
                ? unknown
                : dict.badges.off,
          badge:
            f.runtime.pidns === 'ready'
              ? { text: dict.badges.active, cls: 'chip-ok' }
              : inactiveNs(f.runtime.pidns)
        },
        {
          title: dict.subsystems.ipcns,
          sub:
            f.runtime.ipcns === 'ready'
              ? f.capabilities.ipc_ns.owner === 'kernel'
                ? zh
                  ? '内核原生'
                  : 'kernel'
                : zh
                  ? '模块接管'
                  : 'module'
              : f.runtime.ipcns === 'unknown'
                ? unknown
                : dict.badges.off,
          badge:
            f.runtime.ipcns === 'ready'
              ? ownerBadge(f.capabilities.ipc_ns.owner, lang)
              : inactiveNs(f.runtime.ipcns)
        },
        {
          title: dict.subsystems.sysvipc,
          sub:
            f.capabilities.sysvipc.owner === 'module'
              ? zh
                ? '模块接管'
                : 'module'
              : f.capabilities.sysvipc.owner === 'kernel'
                ? zh
                  ? '内核原生'
                  : 'kernel'
                : zh
                  ? '未校验'
                  : 'unverified',
          badge: ownerBadge(f.capabilities.sysvipc.owner, lang)
        },
        {
          title: dict.subsystems.mqueue,
          sub:
            f.runtime.mqueueFs === 'up'
              ? zh
                ? 'mqueuefs 就绪'
                : 'mqueuefs ready'
              : f.capabilities.posix_mqueue.owner === 'kernel'
                ? zh
                  ? '内核原生'
                  : 'kernel'
                : dict.badges.off,
          badge:
            f.runtime.mqueueFs === 'up'
              ? { text: dict.badges.module, cls: 'chip-ok' }
              : ownerBadge(f.capabilities.posix_mqueue.owner, lang)
        },
        {
          title: dict.subsystems.procNspid,
          sub: `${
            f.runtime.procNs === 'ready' ? 'ns ok' : 'ns off'
          } · ${
            f.runtime.nspidStatus === 'ready' ? f.runtime.nspidInsert : 'status off'
          }`,
          badge:
            f.runtime.procNs === 'ready' && f.runtime.nspidStatus === 'ready'
              ? { text: dict.badges.active, cls: 'chip-ok' }
              : { text: dict.badges.partial, cls: 'chip-muted' }
        }
      ]
    : [];

  const vendor = snapshot.activeVendorParams;
  const visibleSubs = SUBMODULE_SPECS.filter(
    (sub) => hasKo(snapshot.kos, activeKmi, sub.id) || isModuleLoaded(snapshot, sub.id)
  );
  const okHooksCount = f ? f.hooks.filter((h) => h.state === 'installed').length : 0;

  return (
    <>
      <div className="card">
        <div className="card-title">
          <span>{dict.readinessTitle}</span>
          <span className={`chip ${summaryCls}`}>{summaryText}</span>
        </div>

        <div className="runtime-meta-strip">
          <div className="metric-pill">
            <span className="metric-k">KMI</span>
            <span className="metric-v">{displayKmi}</span>
          </div>
          {loadedMods.length ? (
            loadedMods.map((item) => (
              <div className="metric-pill" key={item.mod}>
                <span className="status-dot ok" />
                <span className="metric-v">{item.mod}</span>
                {item.detail && <span className="metric-k">{item.detail}</span>}
              </div>
            ))
          ) : (
            <div className="metric-pill">
              <span className="status-dot" />
              <span className="metric-k">{dict.notLoaded}</span>
            </div>
          )}
        </div>

        <div className="stage-track">
          {stages.map((st) => (
            <div className={`stage-step ${st.cls}`} key={st.name}>
              <div className="stage-bar" />
              <div className="stage-name">{st.name}</div>
              <div className="stage-val">{st.val}</div>
            </div>
          ))}
        </div>

        {!snapshot.loaded || !f ? (
          <div className="row-desc">{snapshot.loaded ? dict.hero.noRuntime[1] : dict.unloadedHint}</div>
        ) : (
          <>
            <div className="section-kicker first">
              <span>{dict.coreGroupTitle}</span>
              <span className="metric-k">droid_lkm</span>
            </div>
            <div className="subsys-list">
              {coreRows.map((row) => (
                <div className="subsys-row" key={row.title}>
                  <div className="subsys-left">
                    <div className="subsys-title">{row.title}</div>
                    <div className="subsys-sub" title={row.sub}>
                      {row.sub}
                    </div>
                  </div>
                  <span className={`chip ${row.badge.cls}`}>{row.badge.text}</span>
                </div>
              ))}
            </div>
            <div className="metric-strip">
              <div className="metric-pill">
                <span className="metric-k">{dict.metrics.route}</span>
                <span className="metric-v">{f.runtime.hookRoutePolicy}</span>
              </div>
              <div className="metric-pill">
                <span className="metric-k">{dict.metrics.gate}</span>
                <span className="metric-v">
                  {f.runtime.gate === 'global' ? dict.metrics.global : dict.metrics.gated}
                </span>
              </div>
              <div className="metric-pill">
                <span className="metric-k">{dict.metrics.degrade}</span>
                <span className="metric-v">
                  {f.runtime.degrade === 'yes' ? dict.metrics.yes : dict.metrics.no}
                </span>
              </div>
              <div className="metric-pill">
                <span className="metric-k">{dict.metrics.compat32}</span>
                <span className="metric-v">{f.capabilities.compat32.owner}</span>
              </div>
              <div className="metric-pill">
                <span className="metric-k">{dict.metrics.slots}</span>
                <span className="metric-v">
                  {`clone=${f.runtime.slotsClone} 64=${f.runtime.slotsIpc64} 32=${f.runtime.slotsIpc32}`}
                </span>
              </div>
            </div>

            <div className="section-kicker">
              <span>{dict.subGroupTitle}</span>
              <span className="metric-k">{dict.subGroupHint}</span>
            </div>
            {visibleSubs.length ? (
              <div className="subsys-list">
                {visibleSubs.map((sub) => {
                  const loaded = isModuleLoaded(snapshot, sub.id);
                  const detail =
                    sub.id === 'droid_lkm_vendor'
                      ? loaded
                        ? `ghost=${vendor.ghost ?? '?'} · ${vendor.ghost_match ?? '?'}`
                        : dict.notLoaded
                      : loaded
                        ? zh
                          ? '已注册'
                          : 'registered'
                        : dict.notLoaded;
                  return (
                    <div className="subsys-row" key={sub.id}>
                      <div className="subsys-left">
                        <div className="subsys-title">{sub.label[lang]}</div>
                        <div className="subsys-sub" title={detail}>
                          {detail}
                        </div>
                      </div>
                      <span className={`chip ${loaded ? 'chip-ok' : 'chip-muted'}`}>
                        {loaded ? dict.badges.loaded : dict.badges.unloaded}
                      </span>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="row-desc">{dict.noSubForKmi}</div>
            )}
          </>
        )}
      </div>

      <details className="fold">
        <summary>
          <span>{dict.hooksTitle}</span>
          <span className="chip chip-muted">
            {f ? `${okHooksCount}/${f.hooks.length}` : '0/0'}
          </span>
        </summary>
        <div className="fold-body">
          <table className="data-table">
            <thead>
              <tr>
                <th>{dict.thTarget}</th>
                <th>{dict.thRoute}</th>
                <th>{dict.thState}</th>
              </tr>
            </thead>
            <tbody>
              {!snapshot.loaded || !f || !f.hooks.length ? (
                <tr>
                  <td colSpan={3}>{dict.notLoaded}</td>
                </tr>
              ) : (
                f.hooks.map((h) => (
                  <tr key={h.name}>
                    <td>{h.name}</td>
                    <td>{h.route}</td>
                    <td>
                      <span className={`chip ${stateBadgeClass(h.state)}`}>
                        {dict.badges[h.state] || h.state}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </details>

      <details className="fold">
        <summary>
          <span>{dict.layoutTitle}</span>
          <span
            className={`chip ${
              !snapshot.loaded || !f
                ? 'chip-muted'
                : f.layoutTrusted
                  ? 'chip-ok'
                  : 'chip-err'
            }`}
          >
            {!snapshot.loaded || !f
              ? dict.notLoaded
              : f.layoutTrusted
                ? dict.badges.trustedYes
                : dict.badges.trustedNo}
          </span>
        </summary>
        <div className="fold-body">
          <table className="data-table">
            <thead>
              <tr>
                <th>{dict.thField}</th>
                <th>{dict.thState}</th>
                <th>{dict.thLive}</th>
              </tr>
            </thead>
            <tbody>
              {!snapshot.loaded || !f || !f.layout.length ? (
                <tr>
                  <td colSpan={3}>{dict.notLoaded}</td>
                </tr>
              ) : (
                f.layout.map((item) => (
                  <tr key={item.field}>
                    <td>{item.field}</td>
                    <td>
                      <span className={`chip ${stateBadgeClass(item.state)}`}>
                        {isLayoutOkState(item.state) ? dict.badges.verified : dict.badges.unverified}
                      </span>
                    </td>
                    <td>{item.live}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </details>
    </>
  );
}
