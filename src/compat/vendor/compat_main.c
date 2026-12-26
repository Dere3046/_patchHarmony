// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>

#include "ds_client.h"
#include "ghost.h"
#include "ddl_hit.h"
#include "vendor_syms.h"

/* 0444 covers sysfs module loader can still call .set on argument */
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

static int __init droid_lkm_vendor_init(void)
{
	int ret;

	ret = ds_client_init("droid_lkm_vendor");
	if (ret)
		return ret;
	dlc_vendor_syms_init();

	ret = dlc_ghost_init();
	if (ret) {
		pr_err("[E] [droid_lkm_vendor] ghost: refusing to load, hook not installed (%d); ghost=0 turns the fixup off\n",
		       ret);
		ds_client_exit();
		return ret;
	}

	(void)dlc_ddl_hit_init();
	pr_info("[I] [droid_lkm_vendor] ready\n");
	return 0;
}

static void __exit droid_lkm_vendor_exit(void)
{
	dlc_ddl_hit_exit();
	dlc_ghost_exit();
	ds_client_exit();
}

module_init(droid_lkm_vendor_init);
module_exit(droid_lkm_vendor_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("dere3046");
MODULE_DESCRIPTION("vendor compatibility fixups");
