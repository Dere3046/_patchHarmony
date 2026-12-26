// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/init.h>

#include "ds_client.h"
#include "misc.h"
#include "misc_api.h"
#include "misc_proc.h"

bool droid_lkm_misc_verbose;
const char *droid_lkm_misc_log_tag = "droid_lkm_misc";

module_param_named(verbose, droid_lkm_misc_verbose, bool, 0444);
MODULE_PARM_DESC(verbose, "log symbol probes and every registered item");

static int __init droid_lkm_misc_init(void)
{
	int ret;

	ret = ds_client_init("droid_lkm_misc");
	if (ret)
		return ret;

	droid_lkm_misc_info("loaded\n");

	ret = droid_lkm_misc_proc_init();
	if (ret)
		droid_lkm_misc_warn("control plane unavailable: %d\n", ret);

	droid_lkm_misc_report("service", "ready", "relay host backed by droid_lkm");
	dlm_api_init();
	return 0;
}

static void __exit droid_lkm_misc_exit(void)
{
	dlm_api_shutdown();
	droid_lkm_misc_proc_exit();
	ds_client_exit();
	droid_lkm_misc_info("unloaded\n");
}

module_init(droid_lkm_misc_init);
module_exit(droid_lkm_misc_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("dere3046");
MODULE_DESCRIPTION("relay host and control plane for droid_lkm misc submodules");
