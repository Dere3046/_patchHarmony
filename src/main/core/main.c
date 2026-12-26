// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/printk.h>

#include "core.h"
#include "hk.h"
#include "hk_patch.h"
#include "ds.h"
#include "ds_caps.h"
#include "ds_features.h"
#include "ds_host.h"
#include "ds_ti.h"
#include "ds_ipcns.h"
#include "ds_ipc_compat.h"
#include "ds_ksym.h"
#include "ds_pidns.h"
#include "ds_proc.h"
#include "ds_slot.h"
#include "ds_status.h"
#include "ipc_mqueue_compat.h"

bool droid_lkm_verbose;

module_param_named(verbose, droid_lkm_verbose, bool, 0444);
MODULE_PARM_DESC(verbose, "log every hook entry (on-device crash bisect)");

static bool droid_lkm_mqueue_fs_up;
static bool droid_lkm_ready;

bool droid_lkm_is_ready(void)
{
	return droid_lkm_ready;
}

bool droid_lkm_mqueue_fs_is_up(void)
{
	return droid_lkm_mqueue_fs_up;
}

static const char *const droid_lkm_probe_syms[] = {
	"do_exit",
	"kernel_clone",
	"task_active_pid_ns",
	"find_ge_pid",
	"pid_task",
	"proc_alloc_inum",
	"proc_free_inum",
	"disable_pid_allocation",
	"group_send_sig_info",
	"kernel_wait4",
	"proc_ns_dir_inode_operations",
	"proc_pid_make_inode",
	"pid_dentry_operations",
	"do_mmap",
	"shmem_file_setup",
	"__arm64_sys_unshare",
	"__arm64_sys_setns",
	"__arm64_sys_reboot",
	"sys_call_table",
	"create_new_namespaces",
	"copy_process",
	"unshare_nsproxy_namespaces",
	"check_unshare_flags",
	"switch_task_namespaces",
};

static void droid_lkm_probe_symbols(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(droid_lkm_probe_syms); i++)
		droid_lkm_dbg("sym %-30s = 0x%lx\n", droid_lkm_probe_syms[i],
			droid_lkm_ksym_lookup(droid_lkm_probe_syms[i]));
}

static void droid_lkm_mqueue_fs_teardown(void)
{
	if (droid_lkm_mqueue_fs_up) {
		droid_lkm_mqueue_fs_exit();
		droid_lkm_mqueue_fs_up = false;
	}
}

static unsigned long __nocfi droid_lkm_hk_resolve(const char *name)
{
	return droid_lkm_ksym_lookup(name);
}

/*
 * the write path is chosen once, here. the slot path stores through an alias this
 * module maps itself, and MediaTek kernel protection trips on that store on this
 * device, which is what took it down, so the kernel's own primitive is the path
 * every write takes. the slot_on parameter brings the slot path back for a
 * kernel that allows it
 */
static struct hk_env droid_lkm_hk_env = {
	.size = sizeof(droid_lkm_hk_env),
	.flags = HK_ENV_F_LM_DIRECT,
	.resolve = droid_lkm_hk_resolve,
	.write = hk_write_kernel,
};

static int __init droid_lkm_init(void)
{
	bool trusted;
	int ret;

	ret = ds_compat_init("droid_lkm", "droid_lkm");
	if (ret)
		return ret;

	droid_lkm_info("params: verbose=%d skip_sysvipc=%d no_fake_ns=%d\n",
		droid_lkm_verbose, droid_lkm_slot_skip_sysvipc(),
		droid_lkm_slot_no_fake_ns());
	droid_lkm_probe_symbols();

	ret = droid_lkm_ksym_init();
	if (ret)
		return ret;

	droid_lkm_layout_init();
	trusted = droid_lkm_layout_trusted();

	ret = droid_lkm_caps_init();
	if (ret)
		goto err_layout;
	droid_lkm_caps_report();

	ret = droid_lkm_munmap_init();
	if (ret)
		goto err_layout;

	ret = hk_env_init(&droid_lkm_hk_env);
	if (ret) {
		droid_lkm_err("hk_env_init failed: %d\n", ret);
		goto err_layout;
	}
	/*
	 * the policy has to reach the engine before the first hook: the route and
	 * the write path are read once, and an install that runs first would decide
	 * on its own
	 */
	ds_hook_policy_apply();

	if (trusted) {
		ret = droid_lkm_pidns_init();
		if (ret)
			goto err_hk;
	} else {
		droid_lkm_warn("pidns stays off: kernel layout not verified\n");
	}

	if (trusted) {
		ret = droid_lkm_ipcns_init();
		if (ret)
			goto err_pidns;
	} else {
		droid_lkm_warn("ipcns stays off: kernel layout not verified\n");
	}

	if (!trusted) {
		droid_lkm_info("POSIX mqueue stays off: kernel layout not verified\n");
	} else if (droid_lkm_mqueue_fs_init()) {
		droid_lkm_info("POSIX mqueue stays off: %s\n",
			       droid_lkm_caps.posix_mqueue.reason);
	} else {
		droid_lkm_mqueue_fs_up = true;
	}
	/* the mqueue owner is settled above, the rest were settled at caps_init */
	droid_lkm_caps_report_features();

	if (trusted) {
		ret = droid_lkm_slot_init();
		if (ret)
			goto err_ipcns;
	} else {
		droid_lkm_warn("syscall slots stay off: kernel layout not verified\n");
	}

	if (trusted) {
		ret = droid_lkm_proc_init();
		if (ret)
			goto err_slot;
	} else {
		droid_lkm_warn("proc ns view stays off: kernel layout not verified\n");
	}

	if (trusted) {
		ret = droid_lkm_status_init();
		if (ret)
			droid_lkm_warn("NSpid emulation disabled: %d\n", ret);
	} else {
		droid_lkm_info("NSpid emulation stays off: kernel layout not verified\n");
	}

	/* every install site has run by now, so this is the load's hook verdict */
	ds_hook_report();
	droid_lkm_layout_report();
	if (droid_lkm_features_init())
		droid_lkm_warn("features proc file unavailable\n");

	// the legacy container path is the state the device crashed in
	if (!ds_hook_critical_ok() && !ds_hook_degrade_enabled()) {
		droid_lkm_err("a container critical hook did not install, refusing to load: pass degrade=1 to run without it\n");
		ret = -EOPNOTSUPP;
		droid_lkm_status_exit();
		goto err_slot;
	}

	ds_host_init();
	droid_lkm_ready = true;
	droid_lkm_info("ready\n");
	return 0;

err_slot:
	droid_lkm_ready = false;
	droid_lkm_features_exit();
	droid_lkm_proc_exit();
	droid_lkm_slot_exit();
err_ipcns:
	droid_lkm_pidns_stop_reaper();
	droid_lkm_task_ipc_deferred_run();
	droid_lkm_ipcns_exit();

	droid_lkm_mqueue_fs_teardown();
err_pidns:
	droid_lkm_pidns_exit();
err_hk:
	ds_hook_exit();
	hk_env_exit();
err_layout:
	droid_lkm_layout_exit();
	return ret;
}

static void __exit droid_lkm_exit(void)
{
	ds_host_shutdown();
	droid_lkm_ready = false;

	if (droid_lkm_pidns_busy() || droid_lkm_ipcns_busy())
		droid_lkm_warn("live container state at unload; those objects will be leaked\n");

	droid_lkm_status_exit();
	droid_lkm_features_exit();
	droid_lkm_proc_exit();
	droid_lkm_slot_exit();

	droid_lkm_pidns_stop_reaper();
	droid_lkm_task_ipc_deferred_run();
	droid_lkm_ipcns_exit();

	droid_lkm_mqueue_fs_teardown();
	droid_lkm_pidns_exit();
	droid_lkm_keepalive_release();
	ds_hook_exit();
	hk_env_exit();
	droid_lkm_layout_exit();
	droid_lkm_info("unloaded\n");
}

module_init(droid_lkm_init);
module_exit(droid_lkm_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Droidspaces kernel feature shim for stock GKI");
MODULE_AUTHOR("dere3046");
MODULE_VERSION("2.0.5");
