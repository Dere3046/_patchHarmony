// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DLC_VENDOR_SYMS_H
#define DLC_VENDOR_SYMS_H

#include <linux/types.h>

struct pid_namespace;
struct task_struct;

struct dlc_vendor_syms {
	unsigned long init_task;
	unsigned long module_address;
	unsigned long find_task_by_vpid;
	unsigned long find_task_by_vpid_cfi_jt;
	unsigned long update_or_create_entry_locked;
	unsigned long update_entry_locked;
	unsigned long midas_record_task_times;
	void *ddl_sdata;
	void *ddl_update;
	struct task_struct *(*find_task_by_pid_ns)(pid_t nr, struct pid_namespace *ns);
	struct pid_namespace *init_pid_ns;
	struct pid_namespace *(*task_active_pid_ns)(struct task_struct *tsk);
};

extern struct dlc_vendor_syms dlc_vendor_syms;

void dlc_vendor_syms_init(void);

#endif
