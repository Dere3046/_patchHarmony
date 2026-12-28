// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SUBUNS_COMPAT_H
#define SUBUNS_COMPAT_H

#include <linux/types.h>

#include "misc_api.h"
#include "subuns_abi.h"

struct subuns_pac_keys {
	u64 ia[2];
	u64 ib[2];
	u64 da[2];
	u64 db[2];
	u64 ga[2];
	u64 sctlr_en;
};

struct subuns_world {
	u64 host_regs[12];
	u64 host_sp;
	u64 host_x18;
	u64 guest_regs[12];
	u64 guest_sp;
	u64 host_tpidr_el0;
	u64 host_tpidrro_el0;
	u64 guest_tpidrro_el0;
	u64 enter_cookie;
	u64 guest_stack_top;
	struct subuns_pac_keys saved_pac;
	struct subuns_pac_keys guest_pac;
};

int subuns_compat_init(void);
void subuns_compat_exit(void);

unsigned long subuns_enter(const struct subuns_pac_keys *foreign,
			   struct subuns_pac_keys *saved);
void subuns_leave(unsigned long cookie, const struct subuns_pac_keys *saved);
su_s64 subuns_world_call(struct subuns_world *w, unsigned long entry_va,
			 unsigned long arg);

int subuns_hook_install(struct dlm_hook *h, const char *sym, const char *wrap,
			void **orig);
int subuns_hook_remove(struct dlm_hook *h);

#endif
