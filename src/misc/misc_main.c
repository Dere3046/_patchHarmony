// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/init.h>

#include "core.h"
#include "ds_hook.h"
#include "hk_api.h"
#include "misc.h"
#include "misc_api.h"
#include "misc_proc.h"
#ifdef DROID_LKM_MISC_HAS_XT
#include "xt_reg.h"
#endif
#ifdef DROID_LKM_MISC_HAS_DEVTMPFS
#include "devtmpfs/devtmpfs.h"
#endif
#ifdef DROID_LKM_MISC_HAS_USERNS
#include "misc_ksym.h"
#include "misc_layout.h"
#include "userns/userns.h"
#endif

bool droid_lkm_misc_verbose;
const char *droid_lkm_misc_log_tag = "droid_lkm_misc";

static unsigned long __nocfi droid_lkm_misc_hk_resolve(const char *name)
{
	return droid_lkm_misc_sym(name);
}

static const struct hk_env droid_lkm_misc_hk_env = {
	.size = sizeof(droid_lkm_misc_hk_env),
	.flags = HK_ENV_F_LM_DIRECT,
	.resolve = droid_lkm_misc_hk_resolve,
	.write = hk_write_kernel,
};

module_param_named(verbose, droid_lkm_misc_verbose, bool, 0444);
MODULE_PARM_DESC(verbose, "log symbol probes and every registered item");

#ifdef DROID_LKM_MISC_HAS_XT
static bool droid_lkm_misc_xt_enable = true;
module_param_named(xt, droid_lkm_misc_xt_enable, bool, 0444);
MODULE_PARM_DESC(xt, "register the ported xt matches and targets");
#endif

#ifdef DROID_LKM_MISC_HAS_DEVTMPFS
static bool droid_lkm_misc_devtmpfs_enable = true;
module_param_named(devtmpfs, droid_lkm_misc_devtmpfs_enable, bool, 0444);
MODULE_PARM_DESC(devtmpfs, "offer the devtmpfs filesystem the kernel was built without");

/*
 * write 1 to drop devtmpfs' internal mount, which is what keeps a module reference alive
 * and rmmod refused
 */
static int droid_lkm_misc_release_set(const char *val, const struct kernel_param *kp)
{
	bool on;

	if (kstrtobool(val, &on) || !on)
		return -EINVAL;

	return droid_lkm_misc_devtmpfs_release();
}

static const struct kernel_param_ops droid_lkm_misc_release_ops = {
	.set	= droid_lkm_misc_release_set,
};

module_param_cb(release, &droid_lkm_misc_release_ops, NULL, 0200);
MODULE_PARM_DESC(release, "write 1 to drop the devtmpfs internal mount before unloading");
#endif

#ifdef DROID_LKM_MISC_HAS_USERNS
static bool droid_lkm_misc_userns_enable = true;
module_param_named(userns, droid_lkm_misc_userns_enable, bool, 0444);
MODULE_PARM_DESC(userns, "offer the /proc/<pid>/ns/user entry and the fake user namespace");

module_param_named(captrace, droid_lkm_userns_captrace_on, bool, 0444);
MODULE_PARM_DESC(captrace, "log every capability decision refused for a container task");

static bool droid_lkm_misc_userns_up;
#endif

static bool droid_lkm_misc_hk_up;

static int __init droid_lkm_misc_init(void)
{
	u32 builtin_mask = 0;
	int ret;

	/* the shared prefix check is what keeps a shim from resolving to itself */
	ret = ds_compat_init("droid_lkm_misc", "droid_lkm_");
	if (ret) {
		droid_lkm_misc_err("kallsyms recovery failed: %d\n", ret);
		return ret;
	}

	droid_lkm_misc_info("loaded\n");

	ret = hk_env_init(&droid_lkm_misc_hk_env);
	if (ret) {
		droid_lkm_misc_err("hk_env_init failed: %d\n", ret);
		return ret;
	}
	droid_lkm_misc_hk_up = true;
	ds_hook_policy_apply();

	ret = droid_lkm_misc_proc_init();
	if (ret)
		droid_lkm_misc_warn("control plane unavailable: %d\n", ret);

#ifdef DROID_LKM_MISC_HAS_XT
	builtin_mask |= DLM_FEAT_XT;
#endif
#ifdef DROID_LKM_MISC_HAS_DEVTMPFS
	builtin_mask |= DLM_FEAT_DEVTMPFS;
#endif
#ifdef DROID_LKM_MISC_HAS_USERNS
	builtin_mask |= DLM_FEAT_USERNS;
#endif

#ifdef DROID_LKM_MISC_HAS_XT
	if (droid_lkm_misc_xt_enable) {
		ret = droid_lkm_misc_xt_init();
		if (ret)
			goto err_proc;
	} else {
		droid_lkm_misc_report("xt", "off", "xt=0");
	}
#endif

#ifdef DROID_LKM_MISC_HAS_DEVTMPFS
	if (droid_lkm_misc_devtmpfs_enable) {
		ret = droid_lkm_misc_devtmpfs_init();
		if (ret)
			droid_lkm_misc_warn("devtmpfs unavailable: %d\n", ret);
	} else {
		droid_lkm_misc_report("devtmpfs", "off", "devtmpfs=0");
	}
#endif

#ifdef DROID_LKM_MISC_HAS_USERNS
	if (droid_lkm_misc_userns_enable) {
		if (droid_lkm_userns_init())
			droid_lkm_misc_warn("userns unavailable\n");
		else
			droid_lkm_misc_userns_up = true;
	} else {
		droid_lkm_misc_report("userns", "off", "userns=0");
	}
#endif

	ds_hook_report();

	if (!builtin_mask)
		droid_lkm_misc_report("service", "ready",
				      "khook + ti host (standalone consumers)");
	/*
	 * Publish the service API only after all fallible init steps and
	 * ds_hook_report() have completed so no consumer can attach to a
	 * partially initialized or failing module.
	 */
	dlm_api_init(builtin_mask);
	return 0;

#ifdef DROID_LKM_MISC_HAS_XT
err_proc:
	droid_lkm_misc_proc_exit();
	if (droid_lkm_misc_hk_up) {
		ds_hook_exit();
		hk_env_exit();
		droid_lkm_misc_hk_up = false;
	}
	ds_compat_layout_exit();
	return ret;
#endif
}

static void __exit droid_lkm_misc_exit(void)
{
#ifdef DROID_LKM_MISC_HAS_USERNS
	if (droid_lkm_misc_userns_up) {
		droid_lkm_userns_exit();
		droid_lkm_misc_userns_up = false;
	}
#endif
#ifdef DROID_LKM_MISC_HAS_DEVTMPFS
	droid_lkm_misc_devtmpfs_exit();
#endif
#ifdef DROID_LKM_MISC_HAS_XT
	droid_lkm_misc_xt_exit();
#endif
	dlm_api_shutdown();
	droid_lkm_misc_proc_exit();
	if (droid_lkm_misc_hk_up) {
		ds_hook_exit();
		hk_env_exit();
		droid_lkm_misc_hk_up = false;
	}
	ds_compat_layout_exit();
	droid_lkm_misc_info("unloaded\n");
}

module_init(droid_lkm_misc_init);
module_exit(droid_lkm_misc_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("container scoped kernel features missing on the stock GKI build");
