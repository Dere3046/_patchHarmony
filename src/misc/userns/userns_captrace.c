// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/atomic.h>
#include <linux/limits.h>

#include "misc.h"
#include "misc_ksym.h"
#include "userns.h"
#include "ds_hook.h"

bool droid_lkm_userns_captrace_on;

static struct ds_hook droid_lkm_userns_cap_hook;
static int (*droid_lkm_userns_cap_orig)(const struct cred *cred,
					struct user_namespace *targ_ns,
					int cap, unsigned int opts);
static atomic_t droid_lkm_userns_cap_busy = ATOMIC_INIT(0);

DROID_LKM_ENTRY __nocfi noinline int droid_lkm_userns_cap_wrap(const struct cred *cred,
					       struct user_namespace *targ_ns,
					       int cap, unsigned int opts)
{
	unsigned long caller = (unsigned long)__builtin_return_address(0);
	int (*orig)(const struct cred *, struct user_namespace *, int,
		    unsigned int);
	int ret;

	orig = ds_hook_call_orig(&droid_lkm_userns_cap_hook,
				 droid_lkm_userns_cap_orig);
	if (!orig) {
		ds_hook_leave(&droid_lkm_userns_cap_hook);
		return -EPERM;
	}

	ret = orig(cred, targ_ns, cap, opts);
	ds_hook_leave(&droid_lkm_userns_cap_hook);

	if (ret && cred && cred->user_ns != droid_lkm_userns_init_uns &&
	    !atomic_xchg(&droid_lkm_userns_cap_busy, 1)) {
		char name[128] = "<unknown>";

		sym_name_at(caller, name, sizeof(name));
		droid_lkm_misc_info("cap denied: cap=%d targ=%s caller=%s @0x%lx\n",
			cap,
			targ_ns == droid_lkm_userns_init_uns ? "init" : "other",
			name, caller);
		atomic_set(&droid_lkm_userns_cap_busy, 0);
	}

	return ret;
}

int droid_lkm_userns_captrace_init(void)
{
	int ret;

	if (!droid_lkm_userns_captrace_on)
		return 0;

	if (!droid_lkm_misc_ks.cap_capable) {
		droid_lkm_misc_warn("cap trace: cap_capable not found\n");
		return -ENOENT;
	}

	if (!droid_lkm_userns_init_uns)
		return -ENOENT;

	ret = ds_hook_install_guard(&droid_lkm_userns_cap_hook, "cap_capable",
				    "droid_lkm_userns_cap_wrap",
				    DS_HOOK_GUARD_CALLER,
				    (void **)&droid_lkm_userns_cap_orig);
	if (ret) {
		droid_lkm_misc_warn("cap trace: hook failed: %d\n", ret);
		return ret;
	}

	droid_lkm_misc_info("cap trace on (%s)\n",
			    ds_hook_route_name(droid_lkm_userns_cap_hook.route));
	return 0;
}

void droid_lkm_userns_captrace_exit(void)
{
	if (!droid_lkm_userns_cap_hook.live)
		return;

	if (!ds_hook_remove(&droid_lkm_userns_cap_hook))
		WRITE_ONCE(droid_lkm_userns_cap_orig, NULL);
}
