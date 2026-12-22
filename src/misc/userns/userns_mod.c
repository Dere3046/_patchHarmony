// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 *
 * Standalone fake userns consumer module backed by droid_lkm_misc's service API.
 */

#include <linux/init.h>
#include <linux/module.h>
#include <linux/moduleparam.h>

#include "misc.h"
#include "misc_api.h"
#include "userns.h"

module_param_named(captrace, droid_lkm_userns_captrace_on, bool, 0444);
MODULE_PARM_DESC(captrace, "log every capability decision refused for a container task");

static int __init droid_lkm_userns_mod_init(void)
{
	int ret;

	ret = dlm_client_init("droid_lkm_userns", DLM_FEAT_USERNS);
	if (ret)
		return ret;

	ret = droid_lkm_userns_init();
	if (ret) {
		if (droid_lkm_userns_is_resident()) {
			/*
			 * Irreversible callbacks (e.g. LSM splice) remain live:
			 * returning < 0 would let do_init_module() unmap our
			 * text, so stay loaded and keep droid_lkm_misc pinned.
			 */
			droid_lkm_misc_err("userns init failed (%d) while resident; staying loaded to prevent UAF\n",
					   ret);
			return 0;
		}
		dlm_client_exit();
		return ret;
	}

	droid_lkm_misc_info("loaded\n");
	return 0;
}

static void __exit droid_lkm_userns_mod_exit(void)
{
	droid_lkm_userns_exit();
	dlm_client_exit();
	droid_lkm_misc_info("unloaded\n");
}

module_init(droid_lkm_userns_mod_init);
module_exit(droid_lkm_userns_mod_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("standalone fake user namespace backed by droid_lkm_misc");
