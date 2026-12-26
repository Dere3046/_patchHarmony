// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/threads.h>
#include <linux/types.h>

#include "ddl_hit.h"
#include "ds_client.h"
#include "vendor_syms.h"

DROID_LKM_ENTRY __nocfi noinline void dlc_ddl_update_wrap(struct task_struct *p);

struct dlc_ddl_entry {
	char comm[TASK_COMM_LEN];
	u64 hit;
};

enum {
	DLC_DDL_F_PID,
	DLC_DDL_F_COMM,
	DLC_DDL_F_COUNT
};

static struct ds_compat_field dlc_ddl_fields[DLC_DDL_F_COUNT] = {
	[DLC_DDL_F_PID] = {
		.type = "task_struct",
		.member = "pid",
		.build = offsetof(struct task_struct, pid),
		.build_size = sizeof(pid_t),
	},
	[DLC_DDL_F_COMM] = {
		.type = "task_struct",
		.member = "comm",
		.build = offsetof(struct task_struct, comm),
		.build_size = TASK_COMM_LEN,
	},
};

static struct ds_compat_type dlc_ddl_types[] = {
	{ .name = "task_struct", .build = sizeof(struct task_struct) },
};

static struct ds_compat_layout dlc_ddl_layout_table = {
	.module = "droid_lkm_vendor",
	.fields = dlc_ddl_fields,
	.nfields = ARRAY_SIZE(dlc_ddl_fields),
	.types = dlc_ddl_types,
	.ntypes = ARRAY_SIZE(dlc_ddl_types),
};

static struct ds_host_hook dlc_ddl_hook;
static u32 dlc_ddl_pid_off;
static u32 dlc_ddl_comm_off;
static atomic64_t dlc_ddl_bounds_skips = ATOMIC64_INIT(0);
static const char *dlc_ddl_state = "init";

DROID_LKM_ENTRY int dlc_ddl_stats_get(char *buf, const struct kernel_param *kp)
{
	const char *state = smp_load_acquire(&dlc_ddl_state);
	const char *route = (!strcmp(state, "active") && READ_ONCE(dlc_ddl_hook.live)) ?
		ds_client_hook_route_name(READ_ONCE(dlc_ddl_hook.route)) : "none";

	return scnprintf(buf, PAGE_SIZE, "state=%s route=%s bounds_skips=%lld\n",
			 state, route, (long long)atomic64_read(&dlc_ddl_bounds_skips));
}

DROID_LKM_ENTRY __nocfi noinline void dlc_ddl_update_wrap(struct task_struct *p)
{
	struct dlc_ddl_entry *entry;
	void *base = dlc_vendor_syms.ddl_sdata;
	char comm[TASK_COMM_LEN];
	pid_t pid;

	if (!p || !base)
		return;

	pid = *(const pid_t *)((const char *)p + dlc_ddl_pid_off);
	if (pid <= 0 || pid >= PID_MAX_DEFAULT) {
		atomic64_inc(&dlc_ddl_bounds_skips);
		return;
	}

	memcpy(comm, (const char *)p + dlc_ddl_comm_off, TASK_COMM_LEN - 1);
	comm[TASK_COMM_LEN - 1] = '\0';
	entry = (struct dlc_ddl_entry *)base + pid;
	if (!entry->comm[0] || strncmp(comm, entry->comm, TASK_COMM_LEN)) {
		memset(entry, 0, sizeof(*entry));
		strscpy(entry->comm, comm, TASK_COMM_LEN);
	}
	entry->hit++;
}

int dlc_ddl_hit_init(void)
{
	unsigned int i;
	int ret;

	if (!dlc_vendor_syms.ddl_sdata || !dlc_vendor_syms.ddl_update) {
		smp_store_release(&dlc_ddl_state, "absent");
		return 0;
	}

	(void)ds_client_layout_init(&dlc_ddl_layout_table);
	for (i = 0; i < ARRAY_SIZE(dlc_ddl_fields); i++) {
		const struct ds_compat_field *f = &dlc_ddl_fields[i];

		if ((f->state == DS_COMPAT_OK ||
		     f->state == DS_COMPAT_VERIFIED ||
		     f->state == DS_COMPAT_ANCHORED) &&
		    (f->state != DS_COMPAT_OK || f->live_size == f->build_size))
			continue;
		pr_warn("[W] [droid_lkm_vendor] ddl: task_struct.%s layout %s (size %u, expected %u), hook skipped\n",
			f->member, ds_client_state_name(f->state),
			f->live_size, f->build_size);
		smp_store_release(&dlc_ddl_state, "layout_mismatch");
		return 0;
	}
	dlc_ddl_pid_off = dlc_ddl_fields[DLC_DDL_F_PID].live;
	dlc_ddl_comm_off = dlc_ddl_fields[DLC_DDL_F_COMM].live;

	ret = ds_client_hook_install_guard(&dlc_ddl_hook, "update_ddl_hit_history",
					   "dlc_ddl_update_wrap", DS_HOOK_GUARD_CALLER,
					   NULL);
	if (ret)
		pr_warn("[W] [droid_lkm_vendor] ddl: no route took update_ddl_hit_history (%d)\n",
			ret);
	smp_store_release(&dlc_ddl_state, ret ? "install_failed" : "active");
	return 0;
}

void dlc_ddl_hit_exit(void)
{
	if (dlc_ddl_hook.live)
		ds_client_hook_remove(&dlc_ddl_hook);
	smp_store_release(&dlc_ddl_state, "inactive");
}
