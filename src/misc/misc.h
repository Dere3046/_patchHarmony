// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DROID_LKM_MISC_H
#define DROID_LKM_MISC_H

#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/printk.h>

#include "core.h"
#include "ds_compat.h"
#include "misc_svc.h"

extern const char *droid_lkm_misc_log_tag;

#define droid_lkm_misc_info(fmt, ...) pr_info("[%s] " fmt, droid_lkm_misc_log_tag, ##__VA_ARGS__)
#define droid_lkm_misc_warn(fmt, ...) pr_warn("[%s] " fmt, droid_lkm_misc_log_tag, ##__VA_ARGS__)
#define droid_lkm_misc_err(fmt, ...) pr_err("[%s] " fmt, droid_lkm_misc_log_tag, ##__VA_ARGS__)

extern bool droid_lkm_misc_verbose;
#define droid_lkm_misc_dbg(fmt, ...)                                                 \
	do {                                                                         \
		if (droid_lkm_misc_verbose)                                          \
			pr_info("[%s/dbg] " fmt, droid_lkm_misc_log_tag, ##__VA_ARGS__); \
	} while (0)

/* the GKI gate rejects part of the export list, so unexported and risky symbols are resolved by name */
static inline unsigned long __nocfi droid_lkm_misc_sym(const char *name)
{
	return dlm_sym(name);
}

#endif
