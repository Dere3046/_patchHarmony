// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DROID_LKM_MISC_PROC_H
#define DROID_LKM_MISC_PROC_H

#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#include "misc_svc.h"

struct module;

/*
 * the interface version Droidspaces probes for, bump when a file under
 * /proc/droid_lkm_misc changes meaning
 */
#define DROID_LKM_MISC_ABI 1

/* Provider-side owner-aware status table operations (misc_proc.c). */
void droid_lkm_misc_report_owned(struct module *owner, const char *name,
				 const char *state, const char *detail);
void droid_lkm_misc_report_live_owned(struct module *owner, const char *name,
				      const char *state,
				      void (*live)(char *buf, size_t size));
void droid_lkm_misc_report_clear_owner(struct module *owner);
unsigned int droid_lkm_misc_report_count_raw(const char *state);

int droid_lkm_misc_proc_init(void);
void droid_lkm_misc_proc_exit(void);

/* Status helpers routed through misc_svc (host-local or consumer indirect). */
static inline void droid_lkm_misc_report(const char *name, const char *state,
					 const char *detail)
{
	dlm_report(name, state, detail);
}

static inline void droid_lkm_misc_report_live(const char *name,
					      const char *state,
					      void (*live)(char *buf, size_t size))
{
	dlm_report_live(name, state, live);
}

static inline unsigned int droid_lkm_misc_report_count(const char *state)
{
	return dlm_report_count(state);
}

static inline void droid_lkm_misc_report_counted(const char *name,
						 const char *what,
						 unsigned int count)
{
	char detail[72];

	scnprintf(detail, sizeof(detail), "%u %s", count, what);
	droid_lkm_misc_report(name, "ready", detail);
}

/* Header-only procfs text read & seek helpers shared without linking misc_proc.o. */
static inline ssize_t droid_lkm_misc_proc_read_text(char __user *ubuf,
						    size_t count, loff_t *ppos,
						    const char *text, int len)
{
	if (*ppos < 0)
		return -EINVAL;

	if (*ppos >= len)
		return 0;

	if (count > len - *ppos)
		count = len - *ppos;

	if (copy_to_user(ubuf, text + *ppos, count))
		return -EFAULT;

	*ppos += count;

	return count;
}

static inline loff_t droid_lkm_misc_proc_llseek_impl(struct file *file,
						     loff_t offset, int whence)
{
	loff_t pos;

	switch (whence) {
	case SEEK_SET:
		pos = offset;
		break;
	case SEEK_CUR:
		pos = file->f_pos + offset;
		break;
	/* these files carry no size, so SEEK_END is the start plus offset */
	case SEEK_END:
		pos = offset;
		break;
	default:
		return -EINVAL;
	}

	if (pos < 0)
		return -EINVAL;

	file->f_pos = pos;

	return pos;
}

#endif
