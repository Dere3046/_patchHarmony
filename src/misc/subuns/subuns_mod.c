// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/init.h>
#include <linux/module.h>

#include "misc.h"
#include "misc_api.h"
#include "misc_svc.h"
#include "subuns_abi.h"
#include "subuns_compat.h"
#include "subuns_guest_blob.h"
#include "subuns_hook.h"
#include "subuns_layout.h"
#include "subuns_mem.h"
#include "subuns_proc.h"
#include "subuns_status.h"
#include "subuns_syms.h"

static bool g_status_ready;

static void subuns_live_report_cb(char *buf, size_t size)
{
	struct subuns_mem_stats ms;
	struct su_ctl_req req;
	u64 uns = 0;
	u64 tasks = 0;

	if (!buf || size == 0) {
		return;
	}
	subuns_mem_get_stats(&ms);
	if (ms.state != SUBUNS_MEM_ACTIVE) {
		scnprintf(buf, size, "el1-subuns cold mem=0KB uns=0 tasks=0");
		return;
	}
	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_STATS;
	if (subuns_ctl_call(&req) == 0) {
		tasks = req.stats[0];
		uns = req.stats[1];
	}
	scnprintf(buf, size,
		  "el1-subuns active mem=%uKB uns=%llu tasks=%llu",
		  ms.mem_pages * 4U,
		  (unsigned long long)uns,
		  (unsigned long long)tasks);
}

static int __init droid_lkm_userns_mod_init(void)
{
	int ret;

	ret = dlm_client_init("droid_lkm_userns", DLM_FEAT_USERNS);
	if (ret) {
		return ret;
	}

	ret = subuns_syms_init();
	if (ret) {
		goto err_client;
	}

	ret = subuns_layout_init();
	if (ret) {
		goto err_client;
	}

	ret = subuns_compat_init();
	if (ret) {
		goto err_client;
	}

	ret = subuns_mem_init(subuns_guest_bin, subuns_guest_bin_len);
	if (ret) {
		goto err_compat;
	}

	ret = subuns_proc_init();
	if (ret) {
		goto err_mem;
	}

	ret = subuns_hook_init();
	if (ret) {
		goto err_proc;
	}

	ret = subuns_status_init();
	if (ret) {
		if (ret == -ENOENT || ret == -ENODEV || ret == -ENOSYS) {
			droid_lkm_misc_warn("status cb unavailable: %d\n", ret);
		} else {
			goto err_hook;
		}
	} else {
		g_status_ready = true;
	}

	dlm_report_live("userns", "ready", subuns_live_report_cb);
	droid_lkm_misc_info("loaded\n");
	return 0;

err_hook:
	subuns_hook_exit();
err_proc:
	subuns_proc_exit();
err_mem:
	subuns_mem_exit();
err_compat:
	subuns_compat_exit();
err_client:
	dlm_client_exit();
	return ret;
}

static void __exit droid_lkm_userns_mod_exit(void)
{
	dlm_report("userns", "unloading", "el1-subuns");
	if (g_status_ready) {
		subuns_status_exit();
		g_status_ready = false;
	}
	subuns_hook_exit();
	subuns_hook_log_stats();
	subuns_proc_exit();
	subuns_mem_exit();
	subuns_compat_exit();
	dlm_client_exit();
	droid_lkm_misc_info("unloaded\n");
}

module_init(droid_lkm_userns_mod_init);
module_exit(droid_lkm_userns_mod_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("EL1 subkernel user namespace backed by droid_lkm_misc");
