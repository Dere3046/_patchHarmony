// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

import type { Lang, ParamSpec, ScenarioKey, SubModuleSpec } from './types';

export const DEFAULT_SEED_COLOR = '#3b6939';

export const PALETTE_PRESETS = [
  { id: 'green', hex: '#3b6939' },
  { id: 'violet', hex: '#6750a4' },
  { id: 'blue', hex: '#1b6ef3' },
  { id: 'teal', hex: '#006a6a' },
  { id: 'amber', hex: '#a04100' },
  { id: 'rose', hex: '#9b4057' },
  { id: 'indigo', hex: '#3f5aa9' },
  { id: 'slate', hex: '#4c616b' }
] as const;

export const PARAMS_SCHEMA: {
  common: ParamSpec[];
  vendor: ParamSpec[];
  diag: ParamSpec[];
} = {
  common: [
    {
      key: 'route',
      type: 'enum',
      def: '0',
      opts: {
        zh: [['0', '自动'], ['1', 'inline'], ['2', 'kprobe']],
        en: [['0', 'auto'], ['1', 'inline'], ['2', 'kprobe']]
      },
      label: { zh: 'Hook 方式', en: 'route' },
      desc: { zh: 'Hook 注入方式', en: 'Hook mode' }
    },
    {
      key: 'gate',
      type: 'bool',
      def: '0',
      label: { zh: '容器门控', en: 'gate' },
      desc: { zh: '仅对容器生效', en: 'Containers only' }
    },
    {
      key: 'mqueue',
      type: 'bool',
      def: '1',
      label: { zh: '消息队列', en: 'mqueue' },
      desc: { zh: 'POSIX mqueue', en: 'POSIX mqueue' }
    },
    {
      key: 'nspid',
      type: 'bool',
      def: '1',
      label: { zh: 'NSpid 状态', en: 'nspid' },
      desc: { zh: '输出 proc status 进程号', en: 'Emit NSpid in status' }
    },
    {
      key: 'nspid_append',
      type: 'bool',
      def: '0',
      label: { zh: '末尾追加', en: 'nspid_append' },
      desc: { zh: '追加到 status 末尾', en: 'Append to status' }
    },
    {
      key: 'pid_impl',
      type: 'enum',
      def: 'main',
      opts: {
        zh: [['main', 'main'], ['native', 'native']],
        en: [['main', 'main'], ['native', 'native']]
      },
      label: { zh: 'PID 后端', en: 'pid_impl' },
      desc: { zh: 'PID 命名空间后端', en: 'PID backend' }
    },
    {
      key: 'nsproxy',
      type: 'bool',
      def: '0',
      label: { zh: 'nsproxy 接管', en: 'nsproxy' },
      desc: { zh: '仅 native 后端生效', en: 'Native backend only' }
    },
    {
      key: 'degrade',
      type: 'bool',
      def: '0',
      label: { zh: '降级容错', en: 'degrade' },
      desc: { zh: 'Hook 失败时继续', en: 'Continue on hook fail' }
    },
    {
      key: 'verbose',
      type: 'bool',
      def: '0',
      label: { zh: '详细日志', en: 'verbose' },
      desc: { zh: '输出 Hook 与符号日志', en: 'Hook & symbol logs' }
    }
  ],
  vendor: [
    {
      key: 'ghost',
      type: 'bool',
      def: '1',
      label: { zh: 'ghost 回退', en: 'ghost' },
      desc: { zh: '未命中返回占位任务', en: 'Sentinel task on miss' }
    },
    {
      key: 'ghost_match',
      type: 'str',
      def: 'oplus_',
      label: { zh: '模块前缀', en: 'ghost_match' },
      desc: { zh: '调用方模块名前缀', en: 'Caller module prefix' }
    }
  ],
  diag: [
    {
      key: 'skip_sysvipc',
      type: 'bool',
      def: '0',
      label: { zh: '跳过 SysV IPC', en: 'skip_sysvipc' },
      desc: { zh: '不接管 IPC 槽位', en: 'Skip IPC slots' }
    },
    {
      key: 'no_fake_ns',
      type: 'bool',
      def: '0',
      label: { zh: '空附着测试', en: 'no_fake_ns' },
      desc: { zh: '不实际附着命名空间', en: 'Skip ns attach' }
    },
    {
      key: 'force_ipc_owner',
      type: 'bool',
      def: '0',
      label: { zh: '强制接管 IPC', en: 'force_ipc_owner' },
      desc: { zh: '强制使用模块分支', en: 'Force module IPC' }
    },
    {
      key: 'layout_fault',
      type: 'num',
      def: '0',
      label: { zh: '布局故障', en: 'layout_fault' },
      desc: { zh: '锚点拒绝测试', en: 'Anchor fault test' }
    },
    {
      key: 'layout_shift',
      type: 'num',
      def: '0',
      label: { zh: '布局偏移', en: 'layout_shift' },
      desc: { zh: '偏移校验测试', en: 'Offset check test' }
    }
  ]
};

export const SUBMODULE_SPECS: SubModuleSpec[] = [
  {
    id: 'droid_lkm_vendor',
    label: { zh: '厂商兼容', en: 'droid_lkm_vendor' },
    params: PARAMS_SCHEMA.vendor
  },
  {
    id: 'droid_lkm_devtmpfs',
    label: { zh: 'devtmpfs', en: 'droid_lkm_devtmpfs' },
    params: []
  }
];

export const I18N = {
  zh: {
    navOverview: '概览',
    navConfig: '参数',
    navLogs: '日志',
    blockedTitle: '开机熔断',
    blockedDesc: '上次加载异常 已暂停自启',
    unblockBtn: '解除',
    controlTitle: '控制',
    autoLabel: '开机自启',
    autoDescNormal: '按配置开机加载',
    autoDescBlocked: '熔断暂停中',
    autoDescNeedKmi: '请先确认 KMI',
    manualLabel: '手动加载',
    manualDescLoaded: '已加载 新配置下次生效',
    manualDescPending: '待补加载 ',
    manualDescUnloaded: '按已保存配置加载',
    manualDescBlocked: '需先解除熔断',
    manualDescNeedKmi: '请先确认 KMI',
    kmiConfirmTitle: '目标 KMI',
    kmiConfirmDesc: '选择匹配的 Android KMI',
    kmiPendingTag: '待确认',
    kmiConfirmedTag: '已确认',
    kmiConfirmBtn: '确认',
    kmiUpdateBtn: '切换',
    installNow: '长按加载',
    holdingInstall: '继续按住',
    installingNow: '加载中',
    installedDone: '已加载',
    holdToConfirmHint: '长按确认加载',
    readinessTitle: '状态',
    hooksTitle: 'Hook',
    layoutTitle: '布局校验',
    thTarget: '目标',
    thRoute: '方式',
    thState: '状态',
    thField: '字段',
    thLive: 'live',
    payloadTitle: '模块',
    mainModLabel: '主模块',
    kmiSelectLabel: '目标 KMI',
    kmiSelectDesc: '选择加载的 Android KMI',
    flavorNames: {
      standard: '标准版',
      native: 'native',
      'main-native': 'main & native'
    },
    modulesStatusTitle: '模块',
    viewDetailsBtn: '详情',
    expandTree: '展开子模块',
    collapseTree: '收起子模块',
    coreGroupTitle: '核心',
    subGroupTitle: '子模块',
    subGroupHint: '依赖主模块',
    subCascadeHint: '子模块随主模块联动',
    noSubForKmi: '当前 KMI 无子模块',
    missingKo: '当前 KMI 不可用',
    emptyMods: '请至少选择一个模块',
    extraBadChars: '参数名不能含空格或 =',
    extraDupKey: '与上方参数重复',
    commonParamsTitle: '常用参数',
    diagParamsTitle: '诊断参数',
    advancedTag: '高级',
    previewTitle: '配置预览',
    addExtraBtn: '+ 添加',
    extraKeyPh: '参数名',
    extraValPh: '参数值',
    resetBtn: '重置',
    runTempBtn: '临时加载',
    saveBtn: '保存',
    unsavedTag: '未保存',
    tabModuleInternals: '模块内容',
    tabModuleLog: '模块日志',
    tabKernelLog: '内核日志',
    copyBtn: '复制',
    clearBtn: '清空',
    logSearchPlaceholder: '搜索',
    onlyModuleFilter: '仅模块',
    onlyWarnErrFilter: '仅警告/错误',
    emptyLog: '无日志',
    notLoaded: '未加载',
    unloadedHint: '未加载',
    currentValPrefix: '值:',
    scenarios: {
      full: '就绪',
      degraded: '降级',
      untrusted: '布局异常',
      multiKmi: '多 KMI',
      unloaded: '未加载',
      blocked: '熔断'
    } as Record<ScenarioKey, string>,
    hero: {
      blocked: ['熔断', '已触发防砖保护'],
      unloaded: ['未加载', '模块未加载'],
      noRuntime: ['已加载', '运行状态不可用'],
      untrusted: ['布局异常', '核心功能未启用'],
      degraded: ['降级', '部分 Hook 未就绪'],
      full: ['就绪', '主模块已就绪']
    },
    stages: ['初始化', '布局', 'Hook', '命名空间', '系统调用'],
    stageVals: {
      ready: '就绪',
      bad: '异常',
      wait: '等待',
      trusted: '正常',
      untrusted: '异常',
      unprobed: '未测',
      ok: '就绪',
      degraded: '降级',
      uninstalled: '未安装',
      nsAll: '就绪',
      nsPartial: '部分',
      nsOff: '关闭',
      slotOk: '已接管',
      slotOff: '未接管'
    },
    subsystems: {
      pidns: 'PID',
      ipcns: 'IPC',
      sysvipc: 'SysV IPC',
      mqueue: 'POSIX mqueue',
      procNspid: 'Proc NSpid',
      vendor: '厂商兼容',
      devtmpfs: 'devtmpfs'
    },
    badges: {
      module: '模块',
      kernel: '内核',
      absent: '关闭',
      active: '运行',
      off: '关闭',
      partial: '部分',
      loaded: '已加载',
      unloaded: '未加载',
      running: '运行中',
      pending: '待加载',
      installed: '已安装',
      refused: '拒绝',
      verified: '通过',
      unverified: '失败',
      trustedYes: '正常',
      trustedNo: '异常'
    } as Record<string, string>,
    metrics: {
      route: 'Hook',
      gate: '门控',
      degrade: '容错',
      compat32: '32 位',
      slots: '槽位',
      global: '全局',
      gated: '容器',
      yes: '开',
      no: '关'
    },
    paletteTitle: '配色',
    paletteDesc: '选择主题主色',
    paletteCustom: '自定义',
    navDockLabel: '底部导航',
    navDockFloating: '胶囊',
    navDockDocked: '贴底',
    doneBtn: '完成',
    paletteNames: {
      green: '森林绿',
      violet: '丁香紫',
      blue: '晴空蓝',
      teal: '青碧',
      amber: '琥珀橘',
      rose: '绯红',
      indigo: '靛青',
      slate: '墨灰'
    } as Record<string, string>,
    toasts: {
      refreshed: '已刷新',
      autoOn: '已开启自启',
      autoOff: '已关闭自启',
      unblocked: '已解除熔断',
      blockedGuard: '请先解除熔断',
      alreadyLoaded: '已加载',
      installed: '加载成功',
      installFail: '加载失败',
      reset: '已重置',
      saved: '已保存',
      saveFail: '保存失败',
      copied: '已复制',
      cleared: '已清空',
      kmiConfirmed: '已确认 KMI',
      kmiNeedConfirm: '请先确认 KMI',
      themeDark: '深色',
      themeLight: '浅色',
      themeAuto: '跟随系统'
    }
  },
  en: {
    navOverview: 'Overview',
    navConfig: 'Parameters',
    navLogs: 'Logs',
    blockedTitle: 'Boot guard',
    blockedDesc: 'Last boot failed auto load paused',
    unblockBtn: 'Clear',
    controlTitle: 'Control',
    autoLabel: 'Auto load',
    autoDescNormal: 'Load config on boot',
    autoDescBlocked: 'Paused by boot guard',
    autoDescNeedKmi: 'Confirm KMI first',
    manualLabel: 'Manual load',
    manualDescLoaded: 'Loaded changes apply next load',
    manualDescPending: 'Pending ',
    manualDescUnloaded: 'Load saved config',
    manualDescBlocked: 'Clear boot guard first',
    manualDescNeedKmi: 'Confirm KMI first',
    kmiConfirmTitle: 'Target KMI',
    kmiConfirmDesc: 'Pick matching Android KMI',
    kmiPendingTag: 'Unconfirmed',
    kmiConfirmedTag: 'Confirmed',
    kmiConfirmBtn: 'Confirm',
    kmiUpdateBtn: 'Apply',
    installNow: 'Hold to load',
    holdingInstall: 'Keep holding',
    installingNow: 'Loading',
    installedDone: 'Loaded',
    holdToConfirmHint: 'Hold to confirm',
    readinessTitle: 'Status',
    hooksTitle: 'Hooks',
    layoutTitle: 'Layout',
    thTarget: 'Target',
    thRoute: 'Route',
    thState: 'State',
    thField: 'Field',
    thLive: 'live',
    payloadTitle: 'Modules',
    mainModLabel: 'droid_lkm',
    kmiSelectLabel: 'Target KMI',
    kmiSelectDesc: 'Select Android KMI',
    flavorNames: {
      standard: 'standard',
      native: 'native',
      'main-native': 'main & native'
    },
    modulesStatusTitle: 'Modules',
    viewDetailsBtn: 'Details',
    expandTree: 'Expand submodules',
    collapseTree: 'Collapse submodules',
    coreGroupTitle: 'Core',
    subGroupTitle: 'Submodules',
    subGroupHint: 'Depends on main',
    subCascadeHint: 'Submodules follow main',
    noSubForKmi: 'No submodules for KMI',
    missingKo: 'Unavailable for KMI',
    emptyMods: 'Select at least one module',
    extraBadChars: 'No spaces or = in key',
    extraDupKey: 'Duplicate of option above',
    commonParamsTitle: 'Common',
    diagParamsTitle: 'Diagnostics',
    advancedTag: 'Advanced',
    previewTitle: 'Preview',
    addExtraBtn: '+ Add',
    extraKeyPh: 'key',
    extraValPh: 'value',
    resetBtn: 'Reset',
    runTempBtn: 'Load once',
    saveBtn: 'Save',
    unsavedTag: 'Unsaved',
    tabModuleInternals: 'Details',
    tabModuleLog: 'Module log',
    tabKernelLog: 'Kernel log',
    copyBtn: 'Copy',
    clearBtn: 'Clear',
    logSearchPlaceholder: 'Search',
    onlyModuleFilter: 'Module only',
    onlyWarnErrFilter: 'Warn & error',
    emptyLog: 'No logs',
    notLoaded: 'Unloaded',
    unloadedHint: 'Not loaded',
    currentValPrefix: 'val:',
    scenarios: {
      full: 'Ready',
      degraded: 'Degraded',
      untrusted: 'Untrusted',
      multiKmi: 'Multi-KMI',
      unloaded: 'Unloaded',
      blocked: 'Blocked'
    } as Record<ScenarioKey, string>,
    hero: {
      blocked: ['Blocked', 'Boot guard active'],
      unloaded: ['Unloaded', 'Modules not loaded'],
      noRuntime: ['Loaded', 'Runtime status unavailable'],
      untrusted: ['Untrusted', 'Core features disabled'],
      degraded: ['Degraded', 'Some hooks not ready'],
      full: ['Ready', 'Main module ready']
    },
    stages: ['Init', 'Layout', 'Hooks', 'Namespaces', 'Syscalls'],
    stageVals: {
      ready: 'Ready',
      bad: 'Error',
      wait: 'Idle',
      trusted: 'OK',
      untrusted: 'Fail',
      unprobed: 'Idle',
      ok: 'OK',
      degraded: 'Degraded',
      uninstalled: 'Idle',
      nsAll: 'OK',
      nsPartial: 'Partial',
      nsOff: 'Off',
      slotOk: 'OK',
      slotOff: 'Off'
    },
    subsystems: {
      pidns: 'PID',
      ipcns: 'IPC',
      sysvipc: 'SysV IPC',
      mqueue: 'POSIX mqueue',
      procNspid: 'Proc NSpid',
      vendor: 'Vendor',
      devtmpfs: 'devtmpfs'
    },
    badges: {
      module: 'module',
      kernel: 'kernel',
      absent: 'off',
      active: 'active',
      off: 'off',
      partial: 'partial',
      loaded: 'loaded',
      unloaded: 'off',
      running: 'running',
      pending: 'pending',
      installed: 'installed',
      refused: 'refused',
      verified: 'ok',
      unverified: 'fail',
      trustedYes: 'trusted',
      trustedNo: 'untrusted'
    } as Record<string, string>,
    metrics: {
      route: 'Hook',
      gate: 'Gate',
      degrade: 'Degrade',
      compat32: '32-bit',
      slots: 'Slots',
      global: 'global',
      gated: 'gated',
      yes: 'on',
      no: 'off'
    },
    paletteTitle: 'Theme',
    paletteDesc: 'Pick a primary color',
    paletteCustom: 'Custom',
    navDockLabel: 'Bottom bar',
    navDockFloating: 'Pill',
    navDockDocked: 'Docked',
    doneBtn: 'Done',
    paletteNames: {
      green: 'Forest',
      violet: 'Violet',
      blue: 'Ocean',
      teal: 'Teal',
      amber: 'Amber',
      rose: 'Rose',
      indigo: 'Indigo',
      slate: 'Slate'
    } as Record<string, string>,
    toasts: {
      refreshed: 'Refreshed',
      autoOn: 'Auto load enabled',
      autoOff: 'Auto load disabled',
      unblocked: 'Boot guard cleared',
      blockedGuard: 'Clear boot guard first',
      alreadyLoaded: 'Already loaded',
      installed: 'Modules loaded',
      installFail: 'Install failed',
      reset: 'Defaults restored',
      saved: 'Config saved',
      saveFail: 'Save failed',
      copied: 'Logs copied',
      cleared: 'Module log cleared',
      kmiConfirmed: 'KMI confirmed',
      kmiNeedConfirm: 'Confirm KMI first',
      themeDark: 'Dark',
      themeLight: 'Light',
      themeAuto: 'System'
    }
  }
} as const;

export function getLangStrings(lang: Lang) {
  return I18N[lang];
}

export function majorMinor(release: string): string {
  const m = String(release || '').match(/^(\d+\.\d+)/);
  return m ? m[1] : release;
}

export function isLayoutOkState(state: string): boolean {
  return state === 'ok' || state === 'verified' || state === 'anchored' || state === 'manual' || state === 'build';
}
