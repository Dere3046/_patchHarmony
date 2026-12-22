// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 *
 * Standalone xt consumer module backed by droid_lkm_misc's service API.
 */

#include <linux/init.h>
#include <linux/module.h>

#include "misc.h"
#include "misc_api.h"
#include "xt_reg.h"

static int __init droid_lkm_xt_mod_init(void)
{
	int ret;

	ret = dlm_client_init("droid_lkm_xt", DLM_FEAT_XT);
	if (ret)
		return ret;

	ret = droid_lkm_misc_xt_init();
	if (ret) {
		dlm_client_exit();
		return ret;
	}

	droid_lkm_misc_info("loaded\n");
	return 0;
}

static void __exit droid_lkm_xt_mod_exit(void)
{
	droid_lkm_misc_xt_exit();
	dlm_client_exit();
	droid_lkm_misc_info("unloaded\n");
}

module_init(droid_lkm_xt_mod_init);
module_exit(droid_lkm_xt_mod_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("standalone ported xt matches backed by droid_lkm_misc");
