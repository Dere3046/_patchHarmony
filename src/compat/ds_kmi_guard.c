// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>
#include <asm/current.h>

#include "ds_kmi_guard.h"

/*
 * verify arm64 current sysreg ABI before any stack protector prologue runs
 * kg6 sets sp_el0 to overflow_stack so test bit 55 on tpidrro_el0 directly
 */
DS_NO_STACK_PROTECTOR noinline bool ds_kmi_current_ok(const char *mod)
{
#ifdef __aarch64__
	unsigned long sp_el0;
	unsigned long tpidrro;
	unsigned long cur;
	bool live_tpidrro;
	bool built_tpidrro;

	asm volatile("mrs %0, sp_el0" : "=r"(sp_el0));
	asm volatile("mrs %0, tpidrro_el0" : "=r"(tpidrro));
	cur = (unsigned long)get_current();

	live_tpidrro = (tpidrro & BIT_ULL(55)) != 0;
	built_tpidrro = (cur == tpidrro && cur != sp_el0);

	if (!(cur & BIT_ULL(55)) || live_tpidrro != built_tpidrro) {
		pr_err("[E] [%s] kmi current reg mismatch built=%s live=%s sp_el0=0x%lx tpidrro=0x%lx refusing load\n",
		       mod ? mod : "lkm",
		       built_tpidrro ? "tpidrro_el0" : "sp_el0",
		       live_tpidrro ? "tpidrro_el0" : "sp_el0",
		       sp_el0, tpidrro);
		return false;
	}
#endif
	return true;
}
