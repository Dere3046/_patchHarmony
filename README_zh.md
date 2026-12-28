# droid_lkm

[English](README.md) | 中文

面向原生 GKI 内核的树外内核模块，用于补全缺失的命名空间与 IPC 特性
（`CONFIG_SYSVIPC`、`CONFIG_POSIX_MQUEUE`、`CONFIG_PID_NS`、`CONFIG_IPC_NS`）。
无需重新编译内核或修改结构体布局，即可支持 Droidspaces 等容器运行时，同时保持与厂商模块的兼容性。

## 支持矩阵

| 内核版本 | Android 版本 | 目标 |
| :--- | :--- | :--- |
| **5.10** | Android 12 | `android12-5.10` |
| **5.10** | Android 13 | `android13-5.10` |
| **5.15** | Android 13 | `android13-5.15` |
| **5.15** | Android 14 | `android14-5.15` |
| **6.1** | Android 14 | `android14-6.1` |
| **6.6** | Android 15 | `android15-6.6` |
| **6.12** | Android 16 | `android16-6.12` |
| **6.18** | Android 17 | `android17-6.18` |

5.15 至 6.12 额外构建可选扩展模块组：由 `droid_lkm_misc.ko` 作为共享宿主提供
`khook`、`ti` 与状态面服务，按需加载独立的 `droid_lkm_xt.ko`（`xt_addrtype`）、
`droid_lkm_devtmpfs.ko`（`devtmpfs`）和 `droid_lkm_userns.ko`（面向部分沙盒场景的
模拟用户命名空间，**不支持 Rootless 容器**）。

在 `CONFIG_PID_NS=n` 的内核上，内核仍可能持有未计数的引用，因此 `main` 后端将已发布的
PID 命名空间保留到重启。每次启动全局累计上限为 4096 个，达到上限后新建返回 `ENOSPC`。
长期运行时可查看 `/proc/droid_lkm/features` 中的 `pidns objects`。

## 可选网络模块

上表 8 个目标均可独立构建以下模块，无需加载 `droid_lkm_misc` 或 `droid_lkm_xt`。
构建时使用对应 DDK 的内核驱动源码。若内核已提供该驱动（`y` 或 `m`）或缺少依赖，
构建会跳过该模块。

- `ip6table_nat.ko` 为传统 ip6tables 提供 IPv6 `nat` 表，依赖传统 IPv6 表和 `NF_NAT`。
  `MASQUERADE` 等目标还需内核单独支持。可用 `ip6tables-legacy -t nat -S` 检查表。
- `macvlan.ko` 支持在同一父接口上创建具有独立 MAC 地址的虚拟接口。
  可用 `ip -d link show type macvlan` 查看已创建的接口。

升级时保留原有模块选择。若之前使用内含 NAT 的 `droid_lkm_xt`，请在 WebUI 中单独开启
`ip6table_nat`，或将其加入 `modules=` 列表。加载器会跳过检测到的内建或已加载驱动。

如需在已准备好的 Android 18 7.3 内核树上单独构建网络模块，可执行
`make VER=android18-7.3 KDIR=/path/to/kernel/build DROID_LKM_NET_ONLY=1`。
CI 仅打包上表 8 个目标。真机兼容性取决于内核符号、模块版本和签名策略。

## 配置与只读诊断

WebUI 按所选 KMI 展示可用模块。开关控制下次加载，已加载标记和功能状态来自运行中的内核。
`droid_lkm_misc` 作为宿主支撑 `droid_lkm_xt`、`droid_lkm_devtmpfs` 与
`droid_lkm_userns`（仅 `droid_lkm_userns` 额外依赖主模块）。当前 KMI 缺少可选模块时
跳过加载，保留配置。刷新状态不会初始化或覆盖配置文件。

- `/proc/droid_lkm/features`：PID 保留量、IPC 跟踪量和待回收量与就绪状态分开显示。
  `resources` 中的 `proc_pin` 和 `keepalive` 是两种不同的引用；`unshare_inflight`
  只覆盖受计数的 unshare 槽路径，`task_ipc_pending` 包括正在清理的任务 IPC。
- `features` 的 `user_ns` 只报告**内核原生支持**。`absent` 与 misc 的 `userns ready`
  可以同时出现；检测到原生支持时，misc 不接管。旧模块没有这一行时，探测结果未知。
- `/proc/droid_lkm_misc/status`：`userns objects`、`userns cleanup`（RCU 和后续工作）
  和常驻原因分别报告。自检出现 `skipped` 表示未完整验证。devtmpfs 节点数区分当前值和初始值。
- `/sys/module/droid_lkm_vendor/parameters/{ghost_stats,ddl_stats}`：只读状态、实际路由
  与慢分支累计次数（找回、占位、越界跳过）。DDL 缺少厂商符号时为 `absent`。

这些值是独立快照，**归零不代表可以卸载**。挂载状态只反映 WebUI 命令所在的命名空间，
按名检查只验证 proc 条目可见性。旧模块未提供的指标不会推断为零。

打包主机需安装 `readelf`。每个变体的 `bin/<KMI>/manifest.json` 记录包内实际模块的
SHA-256、GNU Build ID（缺失时为 `null`）和 vermagic。可用 Node.js 22.6+ 运行
`npm --prefix webui test` 做离线回归。

## 贡献者

见 [CONTRIBUTORS.md](CONTRIBUTORS.md)。

## 致谢

见 [CREDITS.md](CREDITS.md)。

## 许可证

[GPL-2.0](LICENSE)
