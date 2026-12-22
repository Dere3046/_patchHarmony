// SPDX-License-Identifier: GPL-2.0-only
import type { Lang, StatusSnapshot } from '../types';

export function RuntimeDiagnostics({ lang, snapshot }: { lang: Lang; snapshot: StatusSnapshot }) {
  const zh = lang === 'zh';
  const { meta, misc, ghostStats: ghost, ddlStats: ddl } = snapshot;
  const rt = snapshot.features?.runtime;
  const pid = rt?.pidObjects;
  const ipc = rt?.ipcObjects;
  const refs = rt?.resources;
  const nativeUserns = snapshot.features?.capabilities.user_ns;
  const user = misc.userObjects;
  const proc = Object.entries(meta.procEntries ?? {});
  const counts = Object.entries(snapshot.refs ?? {});
  const unknown = zh ? '未测' : 'Unknown';
  const yesNo = (v?: boolean) => v === undefined ? unknown : v ? (zh ? '是' : 'yes') : (zh ? '否' : 'no');
  const fs = (registered?: boolean, mounted?: boolean) => zh
    ? `已注册：${yesNo(registered)} · 本视图已挂载：${yesNo(mounted)}`
    : `Registered: ${yesNo(registered)} · Mounted here: ${yesNo(mounted)}`;
  const row = (title: string, detail: string, warn = false) => (
    <div className="row">
      <div className="row-info">
        <div className="row-label">
          {title}
          {warn && <span className="chip chip-warn">{zh ? '未完整通过' : 'Incomplete'}</span>}
        </div>
        <div className="row-desc">{detail}</div>
      </div>
    </div>
  );

  return (
    <div className="card diagnostics">
      <div className="card-title">
        <span>{zh ? '资源与兼容性' : 'Resources & compatibility'}</span>
        <span className="chip chip-muted">{zh ? '只读快照' : 'Read only'}</span>
      </div>
      {!!counts.length && row(zh ? '模块引用数' : 'Module references',
        counts.map(([mod, count]) => `${mod === 'droid_lkm' ? 'main' : mod.replace('droid_lkm_', '')} ${count}`).join(' · '))}
      {pid && row('PID', zh
        ? `保留 ${pid.retained}/${pid.limit} · 每个 ${pid.bytes} B · busy=${pid.busy}`
        : `Retained ${pid.retained}/${pid.limit} · ${pid.bytes} B each · busy=${pid.busy}`)}
      {ipc && row('IPC', zh
        ? `跟踪 ${ipc.tracked} · 待回收 ${ipc.pending} · 待回收峰值 ${ipc.peak}`
        : `Tracked ${ipc.tracked} · Pending ${ipc.pending} · Peak pending ${ipc.peak}`)}
      {refs && row(zh ? '主模块引用与回收' : 'Main module references', zh
        ? `proc 固定引用 ${refs.proc_pin} · 保活 ${refs.keepalive} · unshare 槽在途 ${refs.unshare_inflight} · 任务 IPC 待清理 ${refs.task_ipc_pending}`
        : `proc pin ${refs.proc_pin} · Keepalive ${refs.keepalive} · In-flight unshare slots ${refs.unshare_inflight} · Task IPC pending ${refs.task_ipc_pending}`)}
      {nativeUserns && row(zh ? '内核原生 userns' : 'Native kernel userns',
        nativeUserns.owner === 'kernel' ? (zh ? '已检测到' : 'Detected')
          : nativeUserns.owner === 'absent' ? (zh ? '未检测到' : 'Not detected') : nativeUserns.owner)}
      {snapshot.miscLoaded && row('droid_lkm_misc',
        `module: ${misc.module?.state ?? unknown}${misc.service ? ` · service: ${misc.service.state}` : ''} · xt: ${misc.xt?.state ?? (misc.service ? (snapshot.xtLoaded ? 'loaded' : 'off') : unknown)} · devtmpfs: ${misc.devtmpfs?.state ?? (misc.service ? (snapshot.devtmpfsLoaded ? 'loaded' : 'off') : unknown)} · userns: ${misc.userns?.state ?? (misc.service ? (snapshot.usernsLoaded ? 'loaded' : 'off') : unknown)}`)}
      {user && row('userns', zh
        ? `存活 ${user.live}/${user.limit} · 待回收 ${misc.pending ?? unknown}`
        : `Live ${user.live}/${user.limit} · Pending ${misc.pending ?? unknown}`)}
      {misc.residency && row(zh ? 'userns 常驻状态' : 'userns residency',
        `${misc.residency.state} · ${misc.residency.detail}`)}
      {misc.selftest && row(zh ? 'userns 自检' : 'userns self-test',
        misc.skipped ? (zh ? misc.selftest.detail.replace(/(\d+) skipped/, '跳过 $1 项') : misc.selftest.detail)
          : `${misc.selftest.state} · ${misc.selftest.detail}`,
        !!misc.skipped || misc.selftest.state !== 'ready')}
      {row('mqueue', fs(meta.mqueueFs, meta.mqueueMounted))}
      {row('devtmpfs', fs(meta.devtmpfsFs, meta.devtmpfsMounted))}
      {!!proc.length && row(zh ? '按名检查 /proc/self' : '/proc/self lookup by name',
        proc.map(([name, visible]) => `${name}: ${yesNo(visible)}`).join(' · '))}
      {misc.nodes && row(zh ? '设备节点' : 'Device nodes', zh
        ? `初始 ${misc.nodes.initial} · 当前 ${misc.nodes.current ?? unknown}`
        : `Initial ${misc.nodes.initial} · Current ${misc.nodes.current ?? unknown}`)}
      {snapshot.vendorLoaded && row('ghost', ghost
        ? `${ghost.state} / ${ghost.route ?? unknown} · ${zh ? '找回' : 'Recovered'} ${ghost.recovered ?? unknown} · ${zh ? '占位' : 'Sentinel'} ${ghost.sentinel ?? unknown}`
        : unknown)}
      {snapshot.vendorLoaded && row('DDL', ddl
        ? `${ddl.state} / ${ddl.route ?? unknown} · ${zh ? '越界跳过' : 'Bounds skips'} ${ddl.bounds_skips ?? unknown}`
        : unknown)}
      <div className="row-desc">
        {zh ? '挂载只反映 WebUI 命令所在的命名空间。计数归零不代表可以卸载。'
          : 'Mounts reflect the WebUI shell namespace only. Zero counts do not imply safe unload.'}
      </div>
    </div>
  );
}
