// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>

#include "ds_client.h"
#include "vendor_syms.h"

struct dlc_vendor_syms dlc_vendor_syms;

/* vendor module kernel symbol table resolved once at load */
static struct ds_compat_sym dlc_vendor_table[] = {
	{ "init_task", (void **)&dlc_vendor_syms.init_task },
	{ "__module_address", (void **)&dlc_vendor_syms.module_address },
	{ "find_task_by_vpid", (void **)&dlc_vendor_syms.find_task_by_vpid },
	{ "find_task_by_vpid.cfi_jt", (void **)&dlc_vendor_syms.find_task_by_vpid_cfi_jt },
	{ "update_or_create_entry_locked", (void **)&dlc_vendor_syms.update_or_create_entry_locked },
	{ "update_entry_locked", (void **)&dlc_vendor_syms.update_entry_locked },
	{ "midas_record_task_times", (void **)&dlc_vendor_syms.midas_record_task_times },
	{ "ddl_sdata", (void **)&dlc_vendor_syms.ddl_sdata },
	{ "update_ddl_hit_history", (void **)&dlc_vendor_syms.ddl_update },
	{ "find_task_by_pid_ns", (void **)&dlc_vendor_syms.find_task_by_pid_ns },
	{ "init_pid_ns", (void **)&dlc_vendor_syms.init_pid_ns },
	{ "task_active_pid_ns", (void **)&dlc_vendor_syms.task_active_pid_ns },
};

void dlc_vendor_syms_init(void)
{
	ds_client_bind_syms(dlc_vendor_table, ARRAY_SIZE(dlc_vendor_table));
}
