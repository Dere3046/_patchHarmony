// SPDX-License-Identifier: GPL-2.0-only
#ifndef DS_USERNS_H
#define DS_USERNS_H

#include <linux/kernel.h>
#include "ds_compat.h"

/*
 * Main and misc must agree before either publishes namespace operations.
 * These names belong to kernel/user_namespace.c. Prefer address-taken text
 * callbacks: LTO may inline helpers and kallsyms may omit data symbols.
 * Do not use create_user_ns: !CONFIG_USER_NS also defines an inline stub.
 * Return the first piece of evidence for diagnostics, not a callable address.
 */
static inline const char *ds_compat_userns_source(void)
{
	static const char *const names[] = {
		"proc_uid_map_write", "proc_gid_map_write", "proc_setgroups_write",
		"free_user_ns", "__put_user_ns", "userns_operations",
	};
	unsigned int i;

	if (IS_ENABLED(CONFIG_USER_NS))
		return "CONFIG_USER_NS";
	for (i = 0; i < ARRAY_SIZE(names); i++) {
		if (ds_compat_sym(names[i]))
			return names[i];
	}
	return NULL;
}

#endif
