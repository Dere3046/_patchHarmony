// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DROID_LKM_MISC_LAYOUT_H
#define DROID_LKM_MISC_LAYOUT_H

#include <linux/types.h>
#include <linux/bitops.h>
#include <linux/sched.h>
#include <linux/nsproxy.h>
#include <linux/fs_struct.h>
#include <linux/cred.h>

extern u32 droid_lkm_misc_task_cred_off;
extern u32 droid_lkm_misc_task_real_cred_off;
extern u32 droid_lkm_misc_task_fs_off;
extern u32 droid_lkm_misc_task_nsproxy_off;
extern u32 droid_lkm_misc_task_atomic_flags_off;
extern u32 droid_lkm_misc_fs_users_off;
extern u32 droid_lkm_misc_mntns_ns_off;
extern u32 droid_lkm_misc_mntns_user_ns_off;
extern u32 droid_lkm_misc_utsns_ns_off;
extern u32 droid_lkm_misc_utsns_user_ns_off;
extern u32 droid_lkm_misc_netns_user_ns_off;
extern u32 droid_lkm_misc_cgroupns_ns_off;
extern u32 droid_lkm_misc_cgroupns_user_ns_off;
extern u32 droid_lkm_misc_timens_ns_off;
extern u32 droid_lkm_misc_timens_user_ns_off;

extern bool droid_lkm_misc_task_atomic_flags_ok;
extern bool droid_lkm_misc_fs_users_ok;
extern bool droid_lkm_misc_mntns_ns_ok;
extern bool droid_lkm_misc_mntns_user_ns_ok;
extern bool droid_lkm_misc_utsns_user_ns_ok;
extern bool droid_lkm_misc_netns_user_ns_ok;
extern bool droid_lkm_misc_cgroupns_user_ns_ok;
extern bool droid_lkm_misc_timens_user_ns_ok;

static inline const struct cred *droid_lkm_misc_task_cred(const struct task_struct *task)
{
	if (!task)
		return NULL;
	return READ_ONCE(*(const struct cred **)((char *)task + droid_lkm_misc_task_cred_off));
}

static inline const struct cred *droid_lkm_misc_task_real_cred(const struct task_struct *task)
{
	if (!task)
		return NULL;
	return *(const struct cred **)((char *)task + droid_lkm_misc_task_real_cred_off);
}

static inline struct fs_struct *droid_lkm_misc_task_fs(const struct task_struct *task)
{
	if (!task)
		return NULL;
	return *(struct fs_struct **)((char *)task + droid_lkm_misc_task_fs_off);
}

static inline struct nsproxy *droid_lkm_misc_task_nsproxy(const struct task_struct *task)
{
	if (!task)
		return NULL;
	return *(struct nsproxy **)((char *)task + droid_lkm_misc_task_nsproxy_off);
}

static inline unsigned long *droid_lkm_misc_task_atomic_flags(struct task_struct *task)
{
	if (!task || !droid_lkm_misc_task_atomic_flags_ok)
		return NULL;
	return (unsigned long *)((char *)task + droid_lkm_misc_task_atomic_flags_off);
}

static inline bool droid_lkm_misc_task_set_nnp(struct task_struct *task)
{
	unsigned long *flags = droid_lkm_misc_task_atomic_flags(task);

	if (!flags)
		return false;
	set_bit(PFA_NO_NEW_PRIVS, flags);
	return true;
}

static inline bool droid_lkm_misc_task_has_nnp(const struct task_struct *task)
{
	const unsigned long *flags =
		droid_lkm_misc_task_atomic_flags((struct task_struct *)task);

	if (!flags)
		return false;
	return test_bit(PFA_NO_NEW_PRIVS, flags);
}

static inline int droid_lkm_misc_fs_users(const struct fs_struct *fs)
{
	if (!fs || !droid_lkm_misc_fs_users_ok)
		return -1;
	return READ_ONCE(*(const int *)((const char *)fs + droid_lkm_misc_fs_users_off));
}

void droid_lkm_misc_layout_init(void);
void droid_lkm_misc_layout_exit(void);
void droid_lkm_misc_layout_report(void);

/* false until the engine vouches for every offset this module dereferences */
bool droid_lkm_misc_layout_trusted(void);

#endif /* DROID_LKM_MISC_LAYOUT_H */
