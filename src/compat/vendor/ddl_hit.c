// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Dere3046
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/threads.h>
#include <linux/types.h>

#include "core.h"
#include "ddl_hit.h"
#include "vendor_syms.h"
#include "hk_api.h"

struct dlc_ddl_entry {
	char comm[TASK_COMM_LEN];
	u64 hit;
};

static struct hk_hook dlc_ddl_hook;

static void __nocfi noinline dlc_ddl_update_wrap(struct task_struct *p)
{
	struct dlc_ddl_entry *entry;
	void *base = dlc_vendor_syms.ddl_sdata;

	hk_hook_leave(&dlc_ddl_hook);

	if (!p || !base || p->pid <= 0 || p->pid >= PID_MAX_DEFAULT)
		return;

	entry = (struct dlc_ddl_entry *)base + p->pid;
	if (!entry->comm[0] ||
	    strncmp(p->comm, entry->comm, strlen(p->comm))) {
		memset(entry, 0, sizeof(*entry));
		strscpy(entry->comm, p->comm, TASK_COMM_LEN);
	}
	entry->hit++;
}

int dlc_ddl_hit_init(void)
{
	struct hk_inspect_info info = HK_INSPECT_INIT;
	struct hk_hook_cfg cfg = HK_HOOK_CFG_INIT;
	int ret;

	if (!dlc_vendor_syms.ddl_sdata || !dlc_vendor_syms.ddl_update)
		return 0;

	if (!hk_inspect("update_ddl_hit_history", 0, HK_INSPECT_F_INLINE,
			&info) &&
	    info.addr && info.inline_state != HK_INLINE_PLAIN)
		pr_warn("[W] [droid_lkm_vendor] ddl: entry state %d (%s), text route skipped\n",
			info.inline_state,
			info.inline_reason ? info.inline_reason : "?");
	else {
		memset(&dlc_ddl_hook, 0, sizeof(dlc_ddl_hook));
		cfg.mode = HK_HOOK_INLINE;
		cfg.name = "update_ddl_hit_history";
		cfg.repl_name = "dlc_ddl_update_wrap";
		cfg.ret_mode = HK_INLINE_RET_X17;
		ret = hk_hook_install(&dlc_ddl_hook, &cfg);
		if (!ret) {
			pr_info("[I] [droid_lkm_vendor] ddl: update_ddl_hit_history on the text route\n");
			return 0;
		}
		pr_warn("[W] [droid_lkm_vendor] ddl: text route refused %d, trying kprobe\n",
			ret);
	}

	memset(&dlc_ddl_hook, 0, sizeof(dlc_ddl_hook));
	cfg = (struct hk_hook_cfg)HK_HOOK_CFG_INIT;
	cfg.mode = HK_HOOK_KPROBE;
	cfg.flags = HK_HOOK_F_TASK_GUARD;
	cfg.addr = (unsigned long)dlc_vendor_syms.ddl_update;
	cfg.repl = dlc_ddl_update_wrap;
	cfg.adjust = hk_kprobe_adjust_pad;
	ret = hk_hook_install(&dlc_ddl_hook, &cfg);
	if (ret) {
		pr_warn("[W] [droid_lkm_vendor] ddl: no route took update_ddl_hit_history (%d)\n",
			ret);
		return 0;
	}
	pr_info("[I] [droid_lkm_vendor] ddl: update_ddl_hit_history on the kprobe route\n");
	return 0;
}

void dlc_ddl_hit_exit(void)
{
	if (dlc_ddl_hook.state == HK_HOOK_IDLE)
		return;

	hk_hook_remove(&dlc_ddl_hook);
}
