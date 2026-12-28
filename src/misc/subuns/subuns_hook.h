// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SUBUNS_HOOK_H
#define SUBUNS_HOOK_H

#include <linux/types.h>

struct pt_regs;
struct subuns_window;
struct task_struct;

extern void *subuns_orig_invoke_fn;

void subuns_invoke_syscall_c(struct pt_regs *regs, unsigned int scno,
			     u64 sc_nr, const void *syscall_table);
void subuns_wake_up_new_task_wrap(struct task_struct *p);
void subuns_release_task_wrap(struct task_struct *p);

int subuns_hook_init(void);
void subuns_hook_exit(void);
void subuns_hook_log_stats(void);
bool subuns_is_guest_task(struct task_struct *task);
int subuns_hook_guest_count(void);

#endif
