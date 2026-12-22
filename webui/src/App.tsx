// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import { setColorScheme, setTheme, snackbar } from 'mdui';
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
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
  LogKind,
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
    // ignore storage failures in restricted webviews
  }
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
  const [paletteOpen, setPaletteOpen] = useState(false);

  const [tab, setTab] = useState<TabKey>('overview');
  const [logTab, setLogTab] = useState<LogKind>('module');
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
        {navItems.map((item) => (
          <button
            type="button"
            key={item.key}
            className={`nav-item ${tab === item.key ? 'active' : ''}`}
            onClick={() => setTab(item.key)}
          >
            <span className="nav-pill">{item.icon}</span>
            <span>{item.label}</span>
          </button>
        ))}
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

        <main className="content">
          {snapshot && tab === 'overview' && (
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
              onGoConfig={() => setTab('config')}
            />
          )}

          {snapshot && form && tab === 'config' && (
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

          {snapshot && tab === 'logs' && (
            <LogsPage
              lang={lang}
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
        </main>
      </div>

      <nav className="nav-bar">
        {navItems.map((item) => (
          <button
            type="button"
            key={item.key}
            className={`nav-item ${tab === item.key ? 'active' : ''}`}
            onClick={() => setTab(item.key)}
          >
            <span className="nav-pill">{item.icon}</span>
            <span>{item.label}</span>
          </button>
        ))}
      </nav>

      <PaletteDialog
        open={paletteOpen}
        lang={lang}
        seedColor={seedColor}
        onSelectColor={setSeedColor}
        onClose={() => setPaletteOpen(false)}
      />
    </div>
  );
}
