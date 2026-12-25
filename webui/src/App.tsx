// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import { setColorScheme, setTheme, snackbar } from 'mdui';
import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent, type ReactNode } from 'react';
import {
  clearBootBlock,
  clearModuleLogs,
  fetchLogs,
  fetchStatus,
  getMockFlavor,
  getMockScenario,
  installModules,
  isNativeHost,
  saveConfigText,
  setAutoBoot,
  setMockFlavor,
  setMockScenario
} from './api/bridge';
import {
  readForm,
  resetForm,
  serializeForm,
  unloadedSelectedModules,
  upsertKmiLine,
  type ConfigForm
} from './api/config';
import { parseSavedConfig, selectKmi } from './api/parser';
import { LogsIcon, OverviewIcon, PaletteIcon, ParamsIcon, RefreshIcon, ThemeIcon } from './components/Icons';
import { LogsPage } from './components/LogsPage';
import { OverviewPage } from './components/OverviewPage';
import { PaletteDialog } from './components/PaletteDialog';
import { ParamsPage } from './components/ParamsPage';
import { DEFAULT_SEED_COLOR, getLangStrings, majorMinor } from './i18n';
import type {
  Lang,
  LogTabKey,
  NavDockStyle,
  ResolvedFlavor,
  ScenarioKey,
  StatusSnapshot,
  TabKey,
  ThemeMode
} from './types';
import {
  effectiveMainDefaults,
  getFlavorCapabilities,
  isBuildLockedFlavor,
  resolveEffectiveFlavor
} from './variants/flavor';

function readStored(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStored(key: string, val: string) {
  try {
    window.localStorage.setItem(key, val);
  } catch {
  }
}

const TABS: readonly TabKey[] = ['overview', 'config', 'logs'];
const NAV_LABEL_GAP = 7;

function clampRubber(p: number, max: number): number {
  if (p < 0) return (p * 0.14) / (0.14 + Math.abs(p));
  if (p > max) {
    const d = p - max;
    return max + (d * 0.14) / (0.14 + d);
  }
  return p;
}

function easeWeight(raw: number): number {
  const t = Math.max(0, Math.min(1, raw));
  return t * t * (3 - 2 * t);
}

function showToast(message: string) {
  snackbar({ message, placement: 'bottom' });
}

export function App() {
  const native = isNativeHost();
  const [lang, setLang] = useState<Lang>(() => (readStored('phdroid_lang') === 'zh' ? 'zh' : 'en'));
  const [theme, setThemeState] = useState<ThemeMode>(() => {
    const stored = readStored('phdroid_theme');
    return stored === 'dark' || stored === 'light' ? stored : 'auto';
  });
  const [seedColor, setSeedColor] = useState<string>(
    () => readStored('phdroid_seed_color') || DEFAULT_SEED_COLOR
  );
  const [navDock, setNavDock] = useState<NavDockStyle>(() =>
    readStored('phdroid_nav_dock') === 'docked' ? 'docked' : 'floating'
  );
  const [paletteOpen, setPaletteOpen] = useState(false);

  const [tab, setTab] = useState<TabKey>('overview');
  const [dragTabIndex, setDragTabIndex] = useState<number | null>(null);
  const [logTab, setLogTab] = useState<LogTabKey>('internals');

  const tabIndex = TABS.indexOf(tab);
  const activeNavIndex = dragTabIndex ?? tabIndex;

  const pagerTrackRef = useRef<HTMLDivElement>(null);
  const navBarRef = useRef<HTMLElement>(null);
  const navPillBgRef = useRef<HTMLDivElement>(null);
  const navItemRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const navClipRefs = useRef<(HTMLSpanElement | null)[]>([]);
  const navLabelRefs = useRef<(HTMLSpanElement | null)[]>([]);
  const navRailIndicatorRef = useRef<HTMLDivElement>(null);
  const labelWidthsRef = useRef<number[]>([0, 0, 0]);
  const suppressNavClickRef = useRef(false);

  const springRef = useRef({
    progress: 0,
    velocity: 0,
    target: 0,
    rafId: null as number | null,
    lastTime: 0
  });

  const navGestureRef = useRef<{
    id: number;
    startX: number;
    lastX: number;
    lastT: number;
    vx: number;
    dragging: boolean;
    startProgress: number;
    activeIdx: number;
  } | null>(null);

  const measureNavLabels = useCallback(() => {
    const next = [0, 0, 0];
    for (let i = 0; i < TABS.length; i++) {
      const el = navLabelRefs.current[i];
      if (!el) continue;
      const w = el.getBoundingClientRect().width;
      if (w > 0) {
        next[i] = Math.ceil(w) + 2;
      }
    }
    if (next.some((w) => w > 0)) {
      labelWidthsRef.current = next;
    }
  }, []);

  const renderNavAt = useCallback((p: number) => {
    const clamped = Math.max(0, Math.min(TABS.length - 1, p));
    const track = pagerTrackRef.current;
    if (track) {
      track.style.transform = `translate3d(${(-p * 100).toFixed(3)}%, 0, 0)`;
    }
    const railInd = navRailIndicatorRef.current;
    if (railInd) {
      railInd.style.transform = `translate3d(0, ${(clamped * 100).toFixed(3)}%, 0)`;
    }

    const bar = navBarRef.current;
    const pillBg = navPillBgRef.current;
    if (!bar || !pillBg) return;
    const barRect = bar.getBoundingClientRect();
    if (barRect.width <= 0) return;

    if (labelWidthsRef.current.some((w) => w <= 0)) {
      measureNavLabels();
    }

    for (let i = 0; i < TABS.length; i++) {
      const w = easeWeight(1 - Math.abs(clamped - i));
      const clip = navClipRefs.current[i];
      const lbl = navLabelRefs.current[i];
      const item = navItemRefs.current[i];
      if (clip) {
        clip.style.width = `${(labelWidthsRef.current[i] * w).toFixed(2)}px`;
        clip.style.marginLeft = `${(NAV_LABEL_GAP * w).toFixed(2)}px`;
        clip.style.opacity = w.toFixed(3);
      }
      if (lbl) {
        lbl.style.transform = `translateX(${((1 - w) * -6).toFixed(2)}px)`;
      }
      if (item) {
        item.style.color =
          w > 0.5
            ? 'rgb(var(--mdui-color-on-secondary-container))'
            : 'rgb(var(--mdui-color-on-surface-variant))';
        item.setAttribute('aria-current', i === Math.round(clamped) ? 'page' : 'false');
      }
    }

    const rects = TABS.map((_, i) => navItemRefs.current[i]?.getBoundingClientRect());
    const low = Math.floor(clamped);
    const high = Math.min(TABS.length - 1, low + 1);
    const frac = clamped - low;
    const rLow = rects[low];
    const rHigh = rects[high];
    if (rLow && rHigh) {
      const lowLeft = rLow.left - barRect.left;
      const highLeft = rHigh.left - barRect.left;
      const left = lowLeft + (highLeft - lowLeft) * frac;
      const width = rLow.width + (rHigh.width - rLow.width) * frac;
      const top = rLow.top - barRect.top;
      pillBg.style.width = `${width.toFixed(2)}px`;
      pillBg.style.height = `${rLow.height.toFixed(2)}px`;
      pillBg.style.transform = `translate3d(${left.toFixed(2)}px, ${top.toFixed(2)}px, 0)`;
    }
  }, [measureNavLabels]);

  const startNavSpring = useCallback((targetIdx: number) => {
    const s = springRef.current;
    s.target = Math.max(0, Math.min(TABS.length - 1, targetIdx));
    const reduced = Boolean(window.matchMedia?.('(prefers-reduced-motion: reduce)').matches);
    if (reduced) {
      if (s.rafId !== null) {
        cancelAnimationFrame(s.rafId);
        s.rafId = null;
      }
      s.progress = s.target;
      s.velocity = 0;
      renderNavAt(s.progress);
      return;
    }
    if (s.rafId !== null) return;
    s.lastTime = performance.now();

    const tick = (now: number) => {
      const dt = Math.min(0.032, Math.max(0.001, (now - s.lastTime) / 1000));
      s.lastTime = now;
      const force = -310 * (s.progress - s.target) - 23 * s.velocity;
      s.velocity += force * dt;
      s.progress += s.velocity * dt;
      if (Math.abs(s.progress - s.target) < 0.0015 && Math.abs(s.velocity) < 0.002) {
        s.progress = s.target;
        s.velocity = 0;
        renderNavAt(s.progress);
        s.rafId = null;
        return;
      }
      renderNavAt(s.progress);
      s.rafId = requestAnimationFrame(tick);
    };

    s.rafId = requestAnimationFrame(tick);
  }, [renderNavAt]);

  useEffect(() => {
    startNavSpring(tabIndex);
  }, [tabIndex, startNavSpring]);

  useEffect(() => {
    const syncLayout = () => {
      measureNavLabels();
      renderNavAt(springRef.current.progress);
    };
    syncLayout();
    const raf = requestAnimationFrame(syncLayout);
    window.addEventListener('resize', syncLayout);
    void document.fonts?.ready.then(syncLayout);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('resize', syncLayout);
    };
  }, [lang, navDock, measureNavLabels, renderNavAt]);

  useEffect(() => {
    writeStored('phdroid_nav_dock', navDock);
  }, [navDock]);

  useEffect(() => {
    const s = springRef.current;
    return () => {
      if (s.rafId !== null) {
        cancelAnimationFrame(s.rafId);
        s.rafId = null;
      }
    };
  }, []);

  const handleNavPointerDown = (e: ReactPointerEvent<HTMLElement>) => {
    if (e.button !== 0 && e.pointerType === 'mouse') return;
    suppressNavClickRef.current = false;
    navGestureRef.current = {
      id: e.pointerId,
      startX: e.clientX,
      lastX: e.clientX,
      lastT: performance.now(),
      vx: 0,
      dragging: false,
      startProgress: springRef.current.progress,
      activeIdx: Math.round(springRef.current.progress)
    };
  };

  const handleNavPointerMove = (e: ReactPointerEvent<HTMLElement>) => {
    const g = navGestureRef.current;
    if (!g || g.id !== e.pointerId) return;
    const dx = e.clientX - g.startX;
    const s = springRef.current;
    if (!g.dragging) {
      if (Math.abs(dx) < 6) return;
      g.dragging = true;
      if (s.rafId !== null) {
        cancelAnimationFrame(s.rafId);
        s.rafId = null;
      }
      navBarRef.current?.classList.add('dragging');
      pagerTrackRef.current?.classList.add('dragging');
      try {
        e.currentTarget.setPointerCapture(e.pointerId);
      } catch {
      }
    }
    const bar = navBarRef.current;
    if (!bar) return;
    const rect = bar.getBoundingClientRect();
    if (!rect.width) return;

    const span = Math.max(80, rect.width - 72);
    const now = performance.now();
    const dt = (now - g.lastT) / 1000;
    const nextP = clampRubber(g.startProgress + (dx / span) * (TABS.length - 1), TABS.length - 1);
    if (dt > 0.004) {
      g.vx = (nextP - s.progress) / dt;
    }
    s.progress = nextP;
    g.lastX = e.clientX;
    g.lastT = now;
    renderNavAt(s.progress);

    const rounded = Math.max(0, Math.min(TABS.length - 1, Math.round(nextP)));
    if (rounded !== g.activeIdx) {
      g.activeIdx = rounded;
      setDragTabIndex(rounded);
    }
  };

  const handleNavPointerUp = (e: ReactPointerEvent<HTMLElement>) => {
    const g = navGestureRef.current;
    if (!g || g.id !== e.pointerId) return;
    navGestureRef.current = null;
    if (!g.dragging) return;
    navBarRef.current?.classList.remove('dragging');
    pagerTrackRef.current?.classList.remove('dragging');
    suppressNavClickRef.current = true;
    const s = springRef.current;
    const projected = s.progress + g.vx * 0.09;
    const target = Math.max(0, Math.min(TABS.length - 1, Math.round(projected)));
    s.velocity = g.vx * 0.45;
    setDragTabIndex(null);
    setTab(TABS[target]);
    startNavSpring(target);
  };

  const handleNavClickCapture = (e: React.MouseEvent<HTMLElement>) => {
    if (suppressNavClickRef.current) {
      suppressNavClickRef.current = false;
      e.preventDefault();
      e.stopPropagation();
    }
  };
  const [scenario, setScenario] = useState<ScenarioKey>(() => getMockScenario());
  const [previewFlavor, setPreviewFlavor] = useState<ResolvedFlavor>(() => getMockFlavor());
  const flavorLocked = isBuildLockedFlavor();

  const [snapshot, setSnapshot] = useState<StatusSnapshot | null>(null);
  const [busy, setBusy] = useState(false);
  const [installPulse, setInstallPulse] = useState(0);

  const [form, setForm] = useState<ConfigForm | null>(null);
  const selectedKmi = form?.kmi || '';
  const setSelectedKmi = (kmi: string) => setForm((prev) => prev && { ...prev, kmi });

  const [moduleLogs, setModuleLogs] = useState<string[]>([]);
  const [dmesgLogs, setDmesgLogs] = useState<string[]>([]);
  const [logSearch, setLogSearch] = useState('');
  const [onlyPhdroid, setOnlyPhdroid] = useState(true);
  const [onlyWarnErr, setOnlyWarnErr] = useState(false);

  const dict = getLangStrings(lang);

  useEffect(() => {
    setTheme(theme);
    writeStored('phdroid_theme', theme);
  }, [theme]);

  useEffect(() => {
    setColorScheme(seedColor);
    writeStored('phdroid_seed_color', seedColor);
  }, [seedColor]);

  useEffect(() => {
    writeStored('phdroid_lang', lang);
  }, [lang]);

  const effectiveFlavor = useMemo(
    () => resolveEffectiveFlavor(previewFlavor, native, snapshot),
    [previewFlavor, native, snapshot]
  );
  const flavorCaps = useMemo(
    () => getFlavorCapabilities(effectiveFlavor, snapshot),
    [effectiveFlavor, snapshot]
  );
  const activeBackends = flavorCaps.backends;
  const effectiveMainDefs = useMemo(
    () => effectiveMainDefaults(activeBackends),
    [activeBackends]
  );

  const applyConfigToForm = useCallback(
    (snap: StatusSnapshot, flavorOverride?: ResolvedFlavor) => {
      const resolvedFl =
        flavorOverride ?? resolveEffectiveFlavor(previewFlavor, native, snap);
      const backends = getFlavorCapabilities(resolvedFl, snap).backends;
      setForm(readForm(snap, backends));
    },
    [native, previewFlavor]
  );

  const loadAll = useCallback(
    async (syncForm: boolean, toast?: string, flavorOverride?: ResolvedFlavor) => {
      setBusy(true);
      try {
        const [snap, modLogs, kLogs] = await Promise.all([
          fetchStatus(),
          fetchLogs('module'),
          fetchLogs('dmesg')
        ]);
        setSnapshot(snap);
        setModuleLogs(modLogs);
        setDmesgLogs(kLogs);
        if (syncForm) {
          applyConfigToForm(snap, flavorOverride);
        }
        if (toast) showToast(toast);
      } catch (err) {
        showToast(err instanceof Error ? err.message : String(err));
      } finally {
        setBusy(false);
      }
    },
    [applyConfigToForm]
  );

  useEffect(() => {
    void loadAll(true);
  }, [loadAll]);

  const previewText = useMemo(
    () => snapshot && form ? serializeForm(snapshot, form, activeBackends) : '',
    [snapshot, form, activeBackends]
  );

  const basePreview = useMemo(
    () => snapshot ? serializeForm(snapshot, readForm(snapshot, activeBackends), activeBackends) : '',
    [snapshot, activeBackends]
  );
  const unsaved = snapshot ? previewText !== basePreview : false;
  const parsedSaved = useMemo(
    () => (snapshot ? parseSavedConfig(snapshot.savedConfigText) : null),
    [snapshot]
  );
  const savedKmi = parsedSaved?.kmi || '';
  const effectiveSavedKmi = useMemo(
    () => (snapshot ? selectKmi(snapshot.kmis, savedKmi, snapshot.meta.kmi) : ''),
    [snapshot, savedKmi]
  );
  const savedPendingMods = useMemo(
    () => (snapshot && parsedSaved ? unloadedSelectedModules(snapshot, effectiveSavedKmi, parsedSaved.modules) : []),
    [snapshot, parsedSaved, effectiveSavedKmi]
  );
  const formPendingMods = useMemo(
    () => (snapshot && form ? unloadedSelectedModules(snapshot, form.kmi, form.modules) : []),
    [snapshot, form]
  );
  const kmiConfirmed = useMemo(() => {
    if (!snapshot || snapshot.kmis.length <= 1) return true;
    if (snapshot.loaded) return true;
    return snapshot.kmis.includes(savedKmi) && selectedKmi === savedKmi;
  }, [snapshot, savedKmi, selectedKmi]);

  const handleToggleTheme = () => {
    const sysDark = Boolean(window.matchMedia?.('(prefers-color-scheme: dark)').matches);
    const currentlyDark = theme === 'dark' || (theme === 'auto' && sysDark);
    const next: ThemeMode = currentlyDark ? 'light' : 'dark';
    setThemeState(next);
    showToast(next === 'dark' ? dict.toasts.themeDark : dict.toasts.themeLight);
  };

  const handleScenarioChange = (next: ScenarioKey) => {
    setMockScenario(next);
    setScenario(next);
    setInstallPulse(0);
    void loadAll(true);
  };

  const handleFlavorChange = (next: ResolvedFlavor) => {
    setMockFlavor(next);
    setPreviewFlavor(next);
    setInstallPulse(0);
    void loadAll(true, undefined, next);
  };

  const handleToggleAuto = async (enable: boolean) => {
    if (enable && !kmiConfirmed) {
      showToast(dict.toasts.kmiNeedConfirm);
      return;
    }
    setBusy(true);
    try {
      await setAutoBoot(enable);
      await loadAll(false, enable ? dict.toasts.autoOn : dict.toasts.autoOff);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };

  const handleUnblock = async () => {
    setBusy(true);
    try {
      await clearBootBlock();
      await loadAll(false, dict.toasts.unblocked);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };

  const handleInstall = async (useForm: boolean) => {
    if (snapshot?.meta.blocked) {
      showToast(dict.toasts.blockedGuard);
      return;
    }
    if (!kmiConfirmed && !useForm) {
      showToast(dict.toasts.kmiNeedConfirm);
      return;
    }
    const pending = useForm ? formPendingMods : savedPendingMods;
    if (pending.length === 0) {
      showToast(dict.toasts.alreadyLoaded);
      return;
    }
    setBusy(true);
    try {
      await installModules(useForm ? previewText : undefined);
      setTab('overview');
      await loadAll(false, dict.toasts.installed);
      setInstallPulse((n) => n + 1);
    } catch (err) {
      showToast(`${dict.toasts.installFail}: ${err instanceof Error ? err.message : String(err)}`);
      setBusy(false);
    }
  };

  const handleConfirmKmi = async (kmiToSave: string) => {
    if (!snapshot || !kmiToSave) return;
    setSelectedKmi(kmiToSave);
    setBusy(true);
    try {
      const nextText = upsertKmiLine(snapshot.savedConfigText, kmiToSave);
      await saveConfigText(nextText);
      await loadAll(false, `${dict.toasts.kmiConfirmed}: ${kmiToSave}`);
    } catch (err) {
      showToast(`${dict.toasts.saveFail}: ${err instanceof Error ? err.message : String(err)}`);
      setBusy(false);
    }
  };

  const handleSaveConfig = async () => {
    setBusy(true);
    try {
      await saveConfigText(previewText);
      await loadAll(true, dict.toasts.saved);
    } catch (err) {
      showToast(`${dict.toasts.saveFail}: ${err instanceof Error ? err.message : String(err)}`);
      setBusy(false);
    }
  };

  const handleResetDefaults = () => {
    if (snapshot && form) setForm(resetForm(snapshot, form, activeBackends));
    showToast(dict.toasts.reset);
  };

  const handleClearModuleLogs = async () => {
    setBusy(true);
    try {
      await clearModuleLogs();
      setModuleLogs([]);
      showToast(dict.toasts.cleared);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopyLogs = async (text: string) => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      }
      showToast(dict.toasts.copied);
    } catch {
      showToast(dict.toasts.copied);
    }
  };

  const navItems: { key: TabKey; label: string; icon: ReactNode }[] = [
    { key: 'overview', label: dict.navOverview, icon: <OverviewIcon /> },
    { key: 'config', label: dict.navConfig, icon: <ParamsIcon /> },
    { key: 'logs', label: dict.navLogs, icon: <LogsIcon /> }
  ];

  return (
    <div className="app-shell">
      <aside className="nav-rail">
        <div className="nav-rail-inner">
          <div ref={navRailIndicatorRef} className="nav-rail-indicator-slot" aria-hidden="true">
            <div className="nav-rail-indicator" />
          </div>
          {navItems.map((item, idx) => (
            <button
              type="button"
              key={item.key}
              className={`nav-item ${activeNavIndex === idx ? 'active' : ''}`}
              onClick={() => setTab(item.key)}
            >
              <span className="nav-pill">{item.icon}</span>
              <span>{item.label}</span>
            </button>
          ))}
        </div>
      </aside>

      <div className="main-wrap">
        <header className="top-bar">
          <div className="top-bar-title">
            <h1>phDroid</h1>
            <span className="top-bar-sub">
              {snapshot ? majorMinor(snapshot.meta.release) : '...'}
            </span>
          </div>
          <div className="top-actions">
            {!native && !flavorLocked && (
              <select
                className="select-pill"
                value={previewFlavor}
                onChange={(e) => handleFlavorChange(e.target.value as ResolvedFlavor)}
              >
                {(['standard', 'native', 'main-native'] as ResolvedFlavor[]).map((fl) => (
                  <option key={fl} value={fl}>
                    {dict.flavorNames[fl]}
                  </option>
                ))}
              </select>
            )}
            {!native && (
              <select
                className="select-pill"
                value={scenario}
                onChange={(e) => handleScenarioChange(e.target.value as ScenarioKey)}
              >
                {(Object.keys(dict.scenarios) as ScenarioKey[]).map((key) => (
                  <option key={key} value={key}>
                    {dict.scenarios[key]}
                  </option>
                ))}
              </select>
            )}
            <button
              type="button"
              className="lang-btn"
              onClick={() => setLang((prev) => (prev === 'zh' ? 'en' : 'zh'))}
            >
              {lang === 'zh' ? 'EN' : '中'}
            </button>
            <button
              type="button"
              className="icon-btn primary"
              title={dict.paletteTitle}
              aria-label={dict.paletteTitle}
              onClick={() => setPaletteOpen(true)}
            >
              <PaletteIcon />
            </button>
            <button
              type="button"
              className="icon-btn"
              aria-label="theme"
              onClick={handleToggleTheme}
            >
              <ThemeIcon />
            </button>
            <button
              type="button"
              className="icon-btn"
              aria-label="refresh"
              disabled={busy}
              onClick={() => void loadAll(!unsaved, dict.toasts.refreshed)}
            >
              <RefreshIcon />
            </button>
          </div>
        </header>

        <div className="pager-viewport">
          <div ref={pagerTrackRef} className="pager-track">
            <section className="pager-slide" aria-hidden={tab !== 'overview'}>
              <div className="content">
                {snapshot && (
                  <OverviewPage
                    lang={lang}
                    snapshot={snapshot}
                    busy={busy}
                    installPulse={installPulse}
                    selectedKmi={selectedKmi}
                    savedKmi={savedKmi}
                    kmiConfirmed={kmiConfirmed}
                    pendingLoadMods={savedPendingMods}
                    onSelectKmi={setSelectedKmi}
                    onConfirmKmi={(k) => void handleConfirmKmi(k)}
                    onToggleAuto={(v) => void handleToggleAuto(v)}
                    onUnblock={() => void handleUnblock()}
                    onInstallNow={() => void handleInstall(false)}
                    onShortTapInstall={() => showToast(dict.holdToConfirmHint)}
                    onGoInternals={() => { setTab('logs'); setLogTab('internals'); }}
                  />
                )}
              </div>
            </section>

            <section className="pager-slide" aria-hidden={tab !== 'config'}>
              <div className="content">
                {snapshot && form && (
                  <ParamsPage
                    lang={lang}
                    snapshot={snapshot}
                    busy={busy}
                    form={form}
                    onChange={setForm}
                    activeBackends={activeBackends}
                    effectiveMainDefs={effectiveMainDefs}
                    previewText={previewText}
                    unsaved={unsaved}
                    pendingLoadMods={formPendingMods}
                    onResetDefaults={handleResetDefaults}
                    onInstallOnce={() => void handleInstall(true)}
                    onSaveConfig={() => void handleSaveConfig()}
                  />
                )}
              </div>
            </section>

            <section className="pager-slide" aria-hidden={tab !== 'logs'}>
              <div className="content">
                {snapshot && (
                  <LogsPage
                    lang={lang}
                    snapshot={snapshot}
                    logTab={logTab}
                    moduleLogs={moduleLogs}
                    dmesgLogs={dmesgLogs}
                    searchQuery={logSearch}
                    onlyPhdroid={onlyPhdroid}
                    onlyWarnErr={onlyWarnErr}
                    busy={busy}
                    onSwitchLogTab={setLogTab}
                    onSearchChange={setLogSearch}
                    onToggleOnlyPhdroid={setOnlyPhdroid}
                    onToggleOnlyWarnErr={setOnlyWarnErr}
                    onCopyLogs={(txt) => void handleCopyLogs(txt)}
                    onClearModuleLogs={() => void handleClearModuleLogs()}
                  />
                )}
              </div>
            </section>
          </div>
        </div>
      </div>

      <div className={`nav-shell ${navDock}`}>
        <nav
          ref={navBarRef}
          className="nav-bar"
          aria-label="Bottom Navigation"
          onPointerDown={handleNavPointerDown}
          onPointerMove={handleNavPointerMove}
          onPointerUp={handleNavPointerUp}
          onPointerCancel={handleNavPointerUp}
          onClickCapture={handleNavClickCapture}
        >
          <div ref={navPillBgRef} className="nav-pill-bg" aria-hidden="true" />
          {navItems.map((item, idx) => (
            <button
              type="button"
              key={item.key}
              ref={(el) => { navItemRefs.current[idx] = el; }}
              className={`nav-item ${activeNavIndex === idx ? 'active' : ''}`}
              aria-label={item.label}
              onClick={() => setTab(item.key)}
            >
              <span className="nav-icon">{item.icon}</span>
              <span
                className="nav-label-clip"
                ref={(el) => { navClipRefs.current[idx] = el; }}
              >
                <span
                  className="nav-label"
                  ref={(el) => { navLabelRefs.current[idx] = el; }}
                >
                  {item.label}
                </span>
              </span>
            </button>
          ))}
        </nav>
      </div>

      <PaletteDialog
        open={paletteOpen}
        lang={lang}
        seedColor={seedColor}
        navDock={navDock}
        onSelectColor={setSeedColor}
        onSelectNavDock={setNavDock}
        onClose={() => setPaletteOpen(false)}
      />
    </div>
  );
}
