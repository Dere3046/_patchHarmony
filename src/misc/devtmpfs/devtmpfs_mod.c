// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 *
 * Standalone devtmpfs consumer module backed by droid_lkm_misc's service API.
 */

#include <linux/init.h>
#include <linux/module.h>
#include <linux/moduleparam.h>

#include "misc.h"
#include "misc_api.h"
#include "devtmpfs.h"

/*
 * write 1 to drop devtmpfs' internal mount, which is what keeps a module reference alive
 * and rmmod refused
 */
static int droid_lkm_devtmpfs_release_set(const char *val,
					  const struct kernel_param *kp)
{
	bool on;

	if (kstrtobool(val, &on) || !on)
		return -EINVAL;

	return droid_lkm_misc_devtmpfs_release();
}

static const struct kernel_param_ops droid_lkm_devtmpfs_release_ops = {
	.set	= droid_lkm_devtmpfs_release_set,
};

module_param_cb(release, &droid_lkm_devtmpfs_release_ops, NULL, 0200);
MODULE_PARM_DESC(release, "write 1 to drop the devtmpfs internal mount before unloading");

static int __init droid_lkm_devtmpfs_mod_init(void)
{
	int ret;

	ret = dlm_client_init("droid_lkm_devtmpfs", DLM_FEAT_DEVTMPFS);
	if (ret)
		return ret;

	ret = droid_lkm_misc_devtmpfs_init();
	if (ret) {
		dlm_client_exit();
		return ret;
	}

	droid_lkm_misc_info("loaded\n");
	return 0;
}

static void __exit droid_lkm_devtmpfs_mod_exit(void)
{
	droid_lkm_misc_devtmpfs_exit();
	dlm_client_exit();
	droid_lkm_misc_info("unloaded\n");
}

module_init(droid_lkm_devtmpfs_mod_init);
module_exit(droid_lkm_devtmpfs_mod_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("standalone devtmpfs filesystem backed by droid_lkm_misc");
