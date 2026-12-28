/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef DS_NET_SYMBOLS_H
#define DS_NET_SYMBOLS_H

#include <linux/module.h>
#include "core.h"

/* Some GKI builds trim these exports. Keep the DDK prototypes and KCFI checks. */
#define DS_DECLARE(name) static typeof(&name) ds_##name __ro_after_init;
DS_NET_SYMBOLS(DS_DECLARE)
#undef DS_DECLARE

/* Resolve the entire set, including teardown, before registering anything. */
static int __init ds_net_bind(void)
{
	find_kallsyms_base();
#define DS_BIND(name) do {                                              \
	ds_##name = (typeof(&name))kallsyms_name_to_addr(#name);        \
	if (!ds_##name) {                                               \
		pr_err(KBUILD_MODNAME ": missing " #name "\n");          \
		return -ENOENT;                                         \
	}                                                               \
} while (0);
	DS_NET_SYMBOLS(DS_BIND)
#undef DS_BIND
	return 0;
}

/* Wrap only the included driver's init. Its module_exit stays unchanged. */
static int __init ds_net_init(void);
module_init(ds_net_init);
#undef module_init
#define module_init(driver_init)                                        \
	static int __init ds_net_init(void)                             \
	{                                                               \
		return ds_net_bind() ?: driver_init();                  \
	}

#endif
