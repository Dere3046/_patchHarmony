// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/ptrace.h>
#include <linux/user_namespace.h>
#include <linux/uaccess.h>
#include <uapi/asm-generic/stat.h>
#include <uapi/linux/stat.h>

#include "misc.h"
#include "misc_layout.h"
#include "misc_proc.h"
#include "userns.h"

#define DROID_LKM_IDS_OVERFLOW	65534
#define DROID_LKM_IDS_LOW(id)	((u16)((id) & 0xffff))

typedef asmlinkage long (*droid_lkm_ids_fn_t)(const struct pt_regs *regs);

struct droid_lkm_ids_hook {
	const char *symbol;
	const char *wrapper;
	droid_lkm_ids_fn_t *orig;
};

static droid_lkm_ids_fn_t droid_lkm_ids_getuid_orig;
static droid_lkm_ids_fn_t droid_lkm_ids_geteuid_orig;
static droid_lkm_ids_fn_t droid_lkm_ids_getgid_orig;
static droid_lkm_ids_fn_t droid_lkm_ids_getegid_orig;
static droid_lkm_ids_fn_t droid_lkm_ids_getresuid_orig;
static droid_lkm_ids_fn_t droid_lkm_ids_getresgid_orig;
static droid_lkm_ids_fn_t droid_lkm_ids_newfstatat_orig;
static droid_lkm_ids_fn_t droid_lkm_ids_statx_orig;

static droid_lkm_ids_fn_t droid_lkm_ids_getuid16_orig;
static droid_lkm_ids_fn_t droid_lkm_ids_geteuid16_orig;
static droid_lkm_ids_fn_t droid_lkm_ids_getgid16_orig;
static droid_lkm_ids_fn_t droid_lkm_ids_getegid16_orig;
static droid_lkm_ids_fn_t droid_lkm_ids_getresuid16_orig;
static droid_lkm_ids_fn_t droid_lkm_ids_getresgid16_orig;

static const struct droid_lkm_ids_hook droid_lkm_ids_table[] = {
	{ "__arm64_sys_getuid",		"droid_lkm_ids_getuid",
	  &droid_lkm_ids_getuid_orig },
	{ "__arm64_sys_geteuid",	"droid_lkm_ids_geteuid",
	  &droid_lkm_ids_geteuid_orig },
	{ "__arm64_sys_getgid",		"droid_lkm_ids_getgid",
	  &droid_lkm_ids_getgid_orig },
	{ "__arm64_sys_getegid",	"droid_lkm_ids_getegid",
	  &droid_lkm_ids_getegid_orig },
	{ "__arm64_sys_getresuid",	"droid_lkm_ids_getresuid",
	  &droid_lkm_ids_getresuid_orig },
	{ "__arm64_sys_getresgid",	"droid_lkm_ids_getresgid",
	  &droid_lkm_ids_getresgid_orig },
	{ "__arm64_sys_newfstatat",	"droid_lkm_ids_newfstatat",
	  &droid_lkm_ids_newfstatat_orig },
	{ "__arm64_sys_statx",		"droid_lkm_ids_statx",
	  &droid_lkm_ids_statx_orig },
};

static const struct droid_lkm_ids_hook droid_lkm_ids_compat_table[] = {
	{ "__arm64_sys_getuid16",	"droid_lkm_ids_getuid16",
	  &droid_lkm_ids_getuid16_orig },
	{ "__arm64_sys_geteuid16",	"droid_lkm_ids_geteuid16",
	  &droid_lkm_ids_geteuid16_orig },
	{ "__arm64_sys_getgid16",	"droid_lkm_ids_getgid16",
	  &droid_lkm_ids_getgid16_orig },
	{ "__arm64_sys_getegid16",	"droid_lkm_ids_getegid16",
	  &droid_lkm_ids_getegid16_orig },
	{ "__arm64_sys_getresuid16",	"droid_lkm_ids_getresuid16",
	  &droid_lkm_ids_getresuid16_orig },
	{ "__arm64_sys_getresgid16",	"droid_lkm_ids_getresgid16",
	  &droid_lkm_ids_getresgid16_orig },
};

static struct dlm_hook droid_lkm_ids_hooks[ARRAY_SIZE(droid_lkm_ids_table)];
static struct dlm_hook droid_lkm_ids_compat_hooks[ARRAY_SIZE(droid_lkm_ids_compat_table)];

static u32 droid_lkm_ids_up(const struct droid_lkm_userns *u, u32 id, bool is_uid)
{
	u32 out = droid_lkm_userns_map_up(u, id, is_uid);

	return out == DROID_LKM_USERNS_ID_UNMAPPED ? DROID_LKM_IDS_OVERFLOW : out;
}

static __nocfi noinline long droid_lkm_ids_call_orig(struct dlm_hook *h,
						     droid_lkm_ids_fn_t *orig,
						     const struct pt_regs *regs)
{
	long ret = dlm_hook_call_orig(h, *orig)(regs);

	dlm_hook_leave(h);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_getuid(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	const struct cred *cred;
	long ret;

	if (!u) {
		return droid_lkm_ids_call_orig(&droid_lkm_ids_hooks[0],
					       &droid_lkm_ids_getuid_orig, regs);
	}
	cred = droid_lkm_misc_task_cred(current);
	if (!cred) {
		droid_lkm_userns_put(u);
		return droid_lkm_ids_call_orig(&droid_lkm_ids_hooks[0],
					       &droid_lkm_ids_getuid_orig, regs);
	}
	ret = droid_lkm_ids_up(u, __kuid_val(cred->uid), true);
	droid_lkm_userns_put(u);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_geteuid(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	const struct cred *cred;
	long ret;

	if (!u) {
		return droid_lkm_ids_call_orig(&droid_lkm_ids_hooks[1],
					       &droid_lkm_ids_geteuid_orig, regs);
	}
	cred = droid_lkm_misc_task_cred(current);
	if (!cred) {
		droid_lkm_userns_put(u);
		return droid_lkm_ids_call_orig(&droid_lkm_ids_hooks[1],
					       &droid_lkm_ids_geteuid_orig, regs);
	}
	ret = droid_lkm_ids_up(u, __kuid_val(cred->euid), true);
	droid_lkm_userns_put(u);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_getgid(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	const struct cred *cred;
	long ret;

	if (!u) {
		return droid_lkm_ids_call_orig(&droid_lkm_ids_hooks[2],
					       &droid_lkm_ids_getgid_orig, regs);
	}
	cred = droid_lkm_misc_task_cred(current);
	if (!cred) {
		droid_lkm_userns_put(u);
		return droid_lkm_ids_call_orig(&droid_lkm_ids_hooks[2],
					       &droid_lkm_ids_getgid_orig, regs);
	}
	ret = droid_lkm_ids_up(u, __kgid_val(cred->gid), false);
	droid_lkm_userns_put(u);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_getegid(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	const struct cred *cred;
	long ret;

	if (!u) {
		return droid_lkm_ids_call_orig(&droid_lkm_ids_hooks[3],
					       &droid_lkm_ids_getegid_orig, regs);
	}
	cred = droid_lkm_misc_task_cred(current);
	if (!cred) {
		droid_lkm_userns_put(u);
		return droid_lkm_ids_call_orig(&droid_lkm_ids_hooks[3],
					       &droid_lkm_ids_getegid_orig, regs);
	}
	ret = droid_lkm_ids_up(u, __kgid_val(cred->egid), false);
	droid_lkm_userns_put(u);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_getresuid(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	unsigned int i;
	long ret;

	ret = droid_lkm_ids_call_orig(&droid_lkm_ids_hooks[4],
				      &droid_lkm_ids_getresuid_orig, regs);
	if (ret || !u) {
		droid_lkm_userns_put(u);
		return ret;
	}

	for (i = 0; i < 3; i++) {
		u32 __user *ptr = (u32 __user *)regs->regs[i];
		u32 id;

		if (!ptr || get_user(id, ptr)) {
			continue;
		}
		put_user(droid_lkm_ids_up(u, id, true), ptr);
	}

	droid_lkm_userns_put(u);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_getresgid(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	unsigned int i;
	long ret;

	ret = droid_lkm_ids_call_orig(&droid_lkm_ids_hooks[5],
				      &droid_lkm_ids_getresgid_orig, regs);
	if (ret || !u) {
		droid_lkm_userns_put(u);
		return ret;
	}

	for (i = 0; i < 3; i++) {
		u32 __user *ptr = (u32 __user *)regs->regs[i];
		u32 id;

		if (!ptr || get_user(id, ptr)) {
			continue;
		}
		put_user(droid_lkm_ids_up(u, id, false), ptr);
	}

	droid_lkm_userns_put(u);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_newfstatat(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	struct stat __user *st = (struct stat __user *)regs->regs[2];
	long ret;
	u32 id;

	ret = droid_lkm_ids_call_orig(&droid_lkm_ids_hooks[6],
				      &droid_lkm_ids_newfstatat_orig, regs);
	if (ret || !u || !st) {
		droid_lkm_userns_put(u);
		return ret;
	}

	if (!get_user(id, &st->st_uid)) {
		put_user(droid_lkm_ids_up(u, id, true), &st->st_uid);
	}
	if (!get_user(id, &st->st_gid)) {
		put_user(droid_lkm_ids_up(u, id, false), &st->st_gid);
	}

	droid_lkm_userns_put(u);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_statx(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	struct statx __user *st = (struct statx __user *)regs->regs[4];
	long ret;
	u32 id;

	ret = droid_lkm_ids_call_orig(&droid_lkm_ids_hooks[7],
				      &droid_lkm_ids_statx_orig, regs);
	if (ret || !u || !st) {
		droid_lkm_userns_put(u);
		return ret;
	}

	if (!get_user(id, &st->stx_uid)) {
		put_user(droid_lkm_ids_up(u, id, true), &st->stx_uid);
	}
	if (!get_user(id, &st->stx_gid)) {
		put_user(droid_lkm_ids_up(u, id, false), &st->stx_gid);
	}

	droid_lkm_userns_put(u);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_getuid16(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	const struct cred *cred;
	long ret;

	if (!u) {
		return droid_lkm_ids_call_orig(&droid_lkm_ids_compat_hooks[0],
					       &droid_lkm_ids_getuid16_orig, regs);
	}
	cred = droid_lkm_misc_task_cred(current);
	if (!cred) {
		droid_lkm_userns_put(u);
		return droid_lkm_ids_call_orig(&droid_lkm_ids_compat_hooks[0],
					       &droid_lkm_ids_getuid16_orig, regs);
	}
	ret = DROID_LKM_IDS_LOW(droid_lkm_ids_up(u, __kuid_val(cred->uid), true));
	droid_lkm_userns_put(u);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_geteuid16(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	const struct cred *cred;
	long ret;

	if (!u) {
		return droid_lkm_ids_call_orig(&droid_lkm_ids_compat_hooks[1],
					       &droid_lkm_ids_geteuid16_orig, regs);
	}
	cred = droid_lkm_misc_task_cred(current);
	if (!cred) {
		droid_lkm_userns_put(u);
		return droid_lkm_ids_call_orig(&droid_lkm_ids_compat_hooks[1],
					       &droid_lkm_ids_geteuid16_orig, regs);
	}
	ret = DROID_LKM_IDS_LOW(droid_lkm_ids_up(u, __kuid_val(cred->euid), true));
	droid_lkm_userns_put(u);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_getgid16(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	const struct cred *cred;
	long ret;

	if (!u) {
		return droid_lkm_ids_call_orig(&droid_lkm_ids_compat_hooks[2],
					       &droid_lkm_ids_getgid16_orig, regs);
	}
	cred = droid_lkm_misc_task_cred(current);
	if (!cred) {
		droid_lkm_userns_put(u);
		return droid_lkm_ids_call_orig(&droid_lkm_ids_compat_hooks[2],
					       &droid_lkm_ids_getgid16_orig, regs);
	}
	ret = DROID_LKM_IDS_LOW(droid_lkm_ids_up(u, __kgid_val(cred->gid), false));
	droid_lkm_userns_put(u);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_getegid16(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	const struct cred *cred;
	long ret;

	if (!u) {
		return droid_lkm_ids_call_orig(&droid_lkm_ids_compat_hooks[3],
					       &droid_lkm_ids_getegid16_orig, regs);
	}
	cred = droid_lkm_misc_task_cred(current);
	if (!cred) {
		droid_lkm_userns_put(u);
		return droid_lkm_ids_call_orig(&droid_lkm_ids_compat_hooks[3],
					       &droid_lkm_ids_getegid16_orig, regs);
	}
	ret = DROID_LKM_IDS_LOW(droid_lkm_ids_up(u, __kgid_val(cred->egid), false));
	droid_lkm_userns_put(u);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_getresuid16(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	unsigned int i;
	long ret;

	ret = droid_lkm_ids_call_orig(&droid_lkm_ids_compat_hooks[4],
				      &droid_lkm_ids_getresuid16_orig, regs);
	if (ret || !u) {
		droid_lkm_userns_put(u);
		return ret;
	}

	for (i = 0; i < 3; i++) {
		u16 __user *ptr = (u16 __user *)regs->regs[i];
		u16 id;

		if (!ptr || get_user(id, ptr)) {
			continue;
		}
		put_user(DROID_LKM_IDS_LOW(droid_lkm_ids_up(u, id, true)), ptr);
	}

	droid_lkm_userns_put(u);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long droid_lkm_ids_getresgid16(const struct pt_regs *regs)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(current);
	unsigned int i;
	long ret;

	ret = droid_lkm_ids_call_orig(&droid_lkm_ids_compat_hooks[5],
				      &droid_lkm_ids_getresgid16_orig, regs);
	if (ret || !u) {
		droid_lkm_userns_put(u);
		return ret;
	}

	for (i = 0; i < 3; i++) {
		u16 __user *ptr = (u16 __user *)regs->regs[i];
		u16 id;

		if (!ptr || get_user(id, ptr)) {
			continue;
		}
		put_user(DROID_LKM_IDS_LOW(droid_lkm_ids_up(u, id, false)), ptr);
	}

	droid_lkm_userns_put(u);
	return ret;
}

static void droid_lkm_userns_ids_compat_init(void)
{
	unsigned int hooked = 0;
	char detail[48];
	unsigned int i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(droid_lkm_ids_compat_table); i++) {
		ret = dlm_hook_install_guard(&droid_lkm_ids_compat_hooks[i],
					     droid_lkm_ids_compat_table[i].symbol,
					     droid_lkm_ids_compat_table[i].wrapper,
					     DLM_HOOK_GUARD_CALLER,
					     (void **)droid_lkm_ids_compat_table[i].orig);
		if (ret) {
			droid_lkm_misc_warn("userns ids: %s not hooked: %d\n",
					    droid_lkm_ids_compat_table[i].symbol,
					    ret);
			continue;
		}
		hooked++;
	}

	scnprintf(detail, sizeof(detail), "%u of %u syscalls",
		  hooked, (unsigned int)ARRAY_SIZE(droid_lkm_ids_compat_table));
	droid_lkm_misc_report("userns ids compat",
			      hooked ? "ready" : "unsupported", detail);
}

static void droid_lkm_userns_ids_compat_exit(void)
{
	unsigned int i;

	for (i = ARRAY_SIZE(droid_lkm_ids_compat_table); i-- > 0; ) {
		if (!READ_ONCE(droid_lkm_ids_compat_hooks[i].live)) {
			continue;
		}
		dlm_hook_remove(&droid_lkm_ids_compat_hooks[i]);
		WRITE_ONCE(*droid_lkm_ids_compat_table[i].orig, NULL);
	}
}

void droid_lkm_userns_ids_exit(void)
{
	unsigned int i;

	droid_lkm_userns_ids_compat_exit();

	for (i = ARRAY_SIZE(droid_lkm_ids_table); i-- > 0; ) {
		if (!READ_ONCE(droid_lkm_ids_hooks[i].live)) {
			continue;
		}
		dlm_hook_remove(&droid_lkm_ids_hooks[i]);
		WRITE_ONCE(*droid_lkm_ids_table[i].orig, NULL);
	}
}

int droid_lkm_userns_ids_init(void)
{
	unsigned int hooked = 0;
	char detail[48];
	unsigned int i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(droid_lkm_ids_table); i++) {
		ret = dlm_hook_install_guard(&droid_lkm_ids_hooks[i],
					     droid_lkm_ids_table[i].symbol,
					     droid_lkm_ids_table[i].wrapper,
					     DLM_HOOK_GUARD_CALLER,
					     (void **)droid_lkm_ids_table[i].orig);
		if (ret) {
			droid_lkm_misc_warn("userns ids: %s not hooked: %d\n",
					    droid_lkm_ids_table[i].symbol, ret);
			droid_lkm_userns_ids_exit();
			droid_lkm_misc_report("userns ids", "unsupported",
					      droid_lkm_ids_table[i].symbol);
			return ret;
		}
		hooked++;
	}

	scnprintf(detail, sizeof(detail), "%u syscalls", hooked);
	droid_lkm_misc_report("userns ids", "ready", detail);

	droid_lkm_userns_ids_compat_init();
	return 0;
}
