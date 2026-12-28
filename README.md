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

For 5.15 through 6.12, optional container extensions are built as standalone
modules (`droid_lkm_xt.ko` for `xt_addrtype`, `droid_lkm_devtmpfs.ko` for
`devtmpfs`, and `droid_lkm_userns.ko` for fake user namespaces for selected
sandbox workloads; rootless containers are unsupported) backed by
`droid_lkm_misc.ko` as the shared service host (`khook` + `ti` + status plane).

With `CONFIG_PID_NS=n`, the `main` backend retains published PID namespaces
until reboot because the kernel can still hold uncounted references. The
system-wide limit is 4096 per boot; further creation fails with `ENOSPC`.
Check `pidns objects` in `/proc/droid_lkm/features` before long runs.

## Optional network modules

All eight targets above can build two modules independently of `droid_lkm_misc`
and `droid_lkm_xt`. Each uses the matching kernel source in the DDK. The build
skips a driver if the kernel already supplies it (`y` or `m`) or lacks its
prerequisites.

- `ip6table_nat.ko` provides the IPv6 `nat` table for legacy ip6tables. It
  requires legacy IPv6 tables and `NF_NAT`. Targets such as `MASQUERADE` need
  separate kernel support. Check the table with `ip6tables-legacy -t nat -S`.
- `macvlan.ko` lets you create virtual interfaces with distinct MAC addresses
  on one parent interface. Inspect them with `ip -d link show type macvlan`.

Existing configurations keep their selections. If upgrading from a build
with NAT in `droid_lkm_xt`, enable `ip6table_nat` separately in WebUI or add
it to the `modules=` line. The loader skips detected built-in or loaded drivers.

For a manual network-only build on a prepared Android 18 7.3 tree, run
`make VER=android18-7.3 KDIR=/path/to/kernel/build DROID_LKM_NET_ONLY=1`.
The CI packages cover the eight targets above. Device compatibility depends
on the kernel's symbols, module versions and signing policy.

## Configuration and read-only diagnostics

WebUI lists payloads for the selected KMI. Switches apply to the next load;
loaded badges and feature states describe the running kernel. `droid_lkm_misc`
acts as the service host for `droid_lkm_xt`, `droid_lkm_devtmpfs`, and
`droid_lkm_userns`, with only `droid_lkm_userns` additionally requiring the
main module. Missing optional modules are skipped without discarding their
configuration. Refresh never seeds or overwrites the configuration.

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
