// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DROID_LKM_MISC_PROC_H
#define DROID_LKM_MISC_PROC_H

#include <linux/types.h>
#include <linux/fs.h>

#define DROID_LKM_MISC_ABI 1

void droid_lkm_misc_report(const char *name, const char *state, const char *detail);

void droid_lkm_misc_report_live(const char *name, const char *state,
				void (*live)(char *buf, size_t size));

unsigned int droid_lkm_misc_report_count(const char *state);

int droid_lkm_misc_proc_init(void);
void droid_lkm_misc_proc_exit(void);

ssize_t droid_lkm_misc_proc_read_text(char __user *ubuf, size_t count,
				      loff_t *ppos, const char *text, int len);
loff_t droid_lkm_misc_proc_llseek(struct file *file, loff_t offset, int whence);

#endif
