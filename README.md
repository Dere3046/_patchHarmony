# droid_lkm

English | [中文](README_zh.md)

Out-of-tree kernel modules that provide missing namespace and IPC features
(`CONFIG_SYSVIPC`, `CONFIG_POSIX_MQUEUE`, `CONFIG_PID_NS`, `CONFIG_IPC_NS`)
for stock GKI kernels. It enables container runtimes like Droidspaces without
kernel recompilation or struct layout modifications, preserving vendor module
compatibility.

## Support Matrix

| Kernel Version | Android Version | Target |
| :--- | :--- | :--- |
| **5.10** | Android 12 | `android12-5.10` |
| **5.10** | Android 13 | `android13-5.10` |
| **5.15** | Android 13 | `android13-5.15` |
| **5.15** | Android 14 | `android14-5.15` |
| **6.1** | Android 14 | `android14-6.1` |
| **6.6** | Android 15 | `android15-6.6` |
| **6.12** | Android 16 | `android16-6.12` |
| **6.18** | Android 17 | `android17-6.18` |

The optional `droid_lkm_misc.ko` is built for 5.15 through 6.12 (`devtmpfs`,
`xt_addrtype`, and fake user namespaces for selected sandbox workloads;
rootless containers are unsupported). Building with `DROID_LKM_MISC_STANDALONE=1`
(default in module zip packaging) splits these features into standalone
`droid_lkm_xt.ko`, `droid_lkm_devtmpfs.ko`, and `droid_lkm_userns.ko` modules
backed by `droid_lkm_misc.ko` as the service host.

With `CONFIG_PID_NS=n`, the `main` backend retains published PID namespaces
until reboot because the kernel can still hold uncounted references. The
system-wide limit is 4096 per boot; further creation fails with `ENOSPC`.
Check `pidns objects` in `/proc/droid_lkm/features` before long runs.

## Configuration and read-only diagnostics

WebUI lists payloads for the selected KMI. Switches apply to the next load;
loaded badges and feature states describe the running kernel. In built-in mode
`droid_lkm_misc` requires the main module and exposes `devtmpfs`, `xt` and
`userns` switches; in standalone mode `droid_lkm_misc` acts as the host for
`droid_lkm_xt`, `droid_lkm_devtmpfs`, and `droid_lkm_userns` (with only
`droid_lkm_userns` requiring the main module). Missing optional modules are
skipped without discarding their configuration. Refresh never seeds or
overwrites the configuration.

- `/proc/droid_lkm/features` separates PID retention and IPC retirement from
  readiness. In `resources`, `proc_pin` and `keepalive` are separate references.
  `unshare_inflight` covers only counted unshare slot paths; `task_ipc_pending`
  includes task IPC cleanup in progress.
- `user_ns` in `features` reports **native** support only. `absent` can coexist
  with `userns ready` in misc. If native support is detected, misc leaves it
  to the kernel. Older modules without this row provide no detection result.
- `/proc/droid_lkm_misc/status` reports live user namespaces, pending cleanup
  (RCU through work completion), residency and self-test skips separately.
  The devtmpfs row distinguishes current nodes from the initial count.
- `/sys/module/droid_lkm_vendor/parameters/{ghost_stats,ddl_stats}` reports
  actual state, route and slow-path counts (recovered tasks, sentinel returns,
  bounds skips). DDL reports `absent` when the vendor symbols are unavailable.

These are independent snapshots. **Zero counts do not imply safe unload.**
Mount visibility is local to the WebUI shell namespace; named proc lookups
only test visibility. Missing metrics on older modules are not treated as zero.

Packaging requires `readelf`. Each flavor includes `bin/<KMI>/manifest.json`
with SHA-256, GNU Build ID (`null` if absent) and vermagic for the actual staged
modules. Run offline tests with `npm --prefix webui test` on Node.js 22.6+.

## Contributors

See [CONTRIBUTORS.md](CONTRIBUTORS.md).

## Credits

See [CREDITS.md](CREDITS.md).

## License

[GPL-2.0](LICENSE)
