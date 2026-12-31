// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Dere3046
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>

#include "core.h"
#include "ds_compat.h"
#include "ds_kmi_guard.h"
#include "ds_hook.h"
#include "hk.h"
#include "hk_patch.h"
#include "ghost.h"
#include "ddl_hit.h"
#include "vendor_syms.h"

/* 0444 covers sysfs. The module loader can still call .set on an argument. */
static DROID_LKM_ENTRY int dlc_stats_readonly(const char *val, const struct kernel_param *kp)
{
	return -EPERM;
}

static const struct kernel_param_ops dlc_ghost_stats_ops = {
	.set = dlc_stats_readonly,
	.get = dlc_ghost_stats_get,
};
module_param_cb(ghost_stats, &dlc_ghost_stats_ops, NULL, 0444);
MODULE_PARM_DESC(ghost_stats, "read-only ghost state, route and fallback counts");

static const struct kernel_param_ops dlc_ddl_stats_ops = {
	.set = dlc_stats_readonly,
	.get = dlc_ddl_stats_get,
};
module_param_cb(ddl_stats, &dlc_ddl_stats_ops, NULL, 0444);
MODULE_PARM_DESC(ddl_stats, "read-only DDL state, route and bounds skips");

static unsigned long __nocfi dlc_hk_resolve(const char *name)
{
	return ds_compat_sym(name);
}

static const struct hk_env dlc_hk_env = {
	.size = sizeof(dlc_hk_env),
	.flags = HK_ENV_F_LM_DIRECT,
	.resolve = dlc_hk_resolve,
	.write = hk_write_kernel,
};

static noinline int __init droid_lkm_vendor_init(void)
{
	int ret;

	ret = ds_compat_init("droid_lkm_vendor", "dlc_");
	if (ret)
		return ret;
	dlc_vendor_syms_init();

	ret = hk_env_init(&dlc_hk_env);
	if (ret) {
		pr_err("[E] [droid_lkm_vendor] hk_env_init failed: %d\n", ret);
		return ret;
	}

	ds_hook_policy_apply();

	// the fixup is why this module exists
	// a silent miss leaves vendor callers with NULL
	ret = dlc_ghost_init();
	if (ret) {
		pr_err("[E] [droid_lkm_vendor] ghost: refusing to load, hook not installed (%d); ghost=0 turns the fixup off\n",
		       ret);
		ds_hook_exit();
		hk_env_exit();
		ds_compat_layout_exit();
		return ret;
	}

	/* vendor ddl history bounds */
	(void)dlc_ddl_hit_init();
	pr_info("[I] [droid_lkm_vendor] ready\n");
	return 0;
}

static void __exit droid_lkm_vendor_exit(void)
{
	dlc_ddl_hit_exit();
	dlc_ghost_exit();
	ds_hook_exit();
	hk_env_exit();
	ds_compat_layout_exit();
}

static DS_NO_STACK_PROTECTOR int __init droid_lkm_vendor_entry(void)
{
	if (!ds_kmi_current_ok("droid_lkm_vendor")) {
		return -ENOEXEC;
	}
	return droid_lkm_vendor_init();
}

module_init(droid_lkm_vendor_entry);
module_exit(droid_lkm_vendor_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("dere3046");
MODULE_DESCRIPTION("vendor compatibility fixups");
