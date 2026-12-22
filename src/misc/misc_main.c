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

static bool droid_lkm_misc_hk_up;

static int __init droid_lkm_misc_init(void)
{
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

	ds_hook_report();
	droid_lkm_misc_report("service", "ready",
			      "khook + ti host (standalone consumers)");
	/*
	 * Publish the service API only after all fallible init steps and
	 * ds_hook_report() have completed so no consumer can attach to a
	 * partially initialized or failing module.
	 */
	dlm_api_init();
	return 0;
}

static void __exit droid_lkm_misc_exit(void)
{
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
MODULE_DESCRIPTION("shared khook/ti service host for optional container feature modules");
