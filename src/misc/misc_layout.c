// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>
#include <linux/stddef.h>
#include <linux/sched.h>
#include <linux/nsproxy.h>
#include <linux/fs_struct.h>
#include <linux/cred.h>

#include "misc.h"
#include "misc_layout.h"

/*
 * the same table shape the other two modules hand to the same engine. an offset here
 * is dereferenced, not compared, so one the engine cannot vouch for switches its
 * feature off instead of falling back to what this build happened to see
 *
 * mnt_namespace.user_ns is the one field the anchor does not derive
 */
enum {
	DROID_LKM_MISC_F_TASK_CRED,
	DROID_LKM_MISC_F_TASK_REAL_CRED,
	DROID_LKM_MISC_F_TASK_FS,
	DROID_LKM_MISC_F_TASK_NSPROXY,
	DROID_LKM_MISC_F_TASK_ATOMIC_FLAGS,
	DROID_LKM_MISC_F_FS_USERS,
	DROID_LKM_MISC_F_MNTNS_NS,
	DROID_LKM_MISC_F_MNTNS_USER_NS,
	DROID_LKM_MISC_F_UTSNS_NS,
	DROID_LKM_MISC_F_UTSNS_USER_NS,
	DROID_LKM_MISC_F_NETNS_USER_NS,
	DROID_LKM_MISC_F_CGROUPNS_NS,
	DROID_LKM_MISC_F_CGROUPNS_USER_NS,
	DROID_LKM_MISC_F_TIMENS_NS,
	DROID_LKM_MISC_F_TIMENS_USER_NS,
	DROID_LKM_MISC_F_COUNT
};

static struct ds_compat_field droid_lkm_misc_fields[DROID_LKM_MISC_F_COUNT] = {
	[DROID_LKM_MISC_F_TASK_CRED] = {
		.type = "task_struct", .member = "cred",
		.build = offsetof(struct task_struct, cred),
	},
	[DROID_LKM_MISC_F_TASK_REAL_CRED] = {
		.type = "task_struct", .member = "real_cred",
		.build = offsetof(struct task_struct, real_cred),
	},
	[DROID_LKM_MISC_F_TASK_FS] = {
		.type = "task_struct", .member = "fs",
		.build = offsetof(struct task_struct, fs),
	},
	[DROID_LKM_MISC_F_TASK_NSPROXY] = {
		.type = "task_struct", .member = "nsproxy",
		.build = offsetof(struct task_struct, nsproxy),
	},
	[DROID_LKM_MISC_F_TASK_ATOMIC_FLAGS] = {
		.type = "task_struct", .member = "atomic_flags",
		.build = offsetof(struct task_struct, atomic_flags),
		.build_size = sizeof(unsigned long),
	},
	[DROID_LKM_MISC_F_FS_USERS] = {
		.type = "fs_struct", .member = "users",
		.build = offsetof(struct fs_struct, users),
		.build_size = sizeof(int),
	},
	[DROID_LKM_MISC_F_MNTNS_NS] = {
		.type = "mnt_namespace", .member = "ns",
	},
	[DROID_LKM_MISC_F_MNTNS_USER_NS] = {
		.type = "mnt_namespace", .member = "user_ns",
	},
	[DROID_LKM_MISC_F_UTSNS_NS] = {
		.type = "uts_namespace", .member = "ns",
	},
	[DROID_LKM_MISC_F_UTSNS_USER_NS] = {
		.type = "uts_namespace", .member = "user_ns",
	},
	[DROID_LKM_MISC_F_NETNS_USER_NS] = {
		.type = "net", .member = "user_ns",
	},
	[DROID_LKM_MISC_F_CGROUPNS_NS] = {
		.type = "cgroup_namespace", .member = "ns",
	},
	[DROID_LKM_MISC_F_CGROUPNS_USER_NS] = {
		.type = "cgroup_namespace", .member = "user_ns",
	},
	[DROID_LKM_MISC_F_TIMENS_NS] = {
		.type = "time_namespace", .member = "ns",
	},
	[DROID_LKM_MISC_F_TIMENS_USER_NS] = {
		.type = "time_namespace", .member = "user_ns",
	},
};

enum {
	DROID_LKM_MISC_T_TASK_STRUCT,
	DROID_LKM_MISC_T_FS_STRUCT,
	DROID_LKM_MISC_T_COUNT
};

static struct ds_compat_type droid_lkm_misc_types[DROID_LKM_MISC_T_COUNT] = {
	[DROID_LKM_MISC_T_TASK_STRUCT] = {
		.name = "task_struct", .build = sizeof(struct task_struct),
	},
	[DROID_LKM_MISC_T_FS_STRUCT] = {
		.name = "fs_struct", .build = sizeof(struct fs_struct),
	},
};

static struct ds_compat_layout droid_lkm_misc_layout = {
	.module = "droid_lkm_misc",
	.fields = droid_lkm_misc_fields,
	.nfields = ARRAY_SIZE(droid_lkm_misc_fields),
	.types = droid_lkm_misc_types,
	.ntypes = ARRAY_SIZE(droid_lkm_misc_types),
};

/* 0 until the engine vouches for it; *_ok distinguishes valid offset 0 */
u32 droid_lkm_misc_task_cred_off;
u32 droid_lkm_misc_task_real_cred_off;
u32 droid_lkm_misc_task_fs_off;
u32 droid_lkm_misc_task_nsproxy_off;
u32 droid_lkm_misc_task_atomic_flags_off;
u32 droid_lkm_misc_fs_users_off;
u32 droid_lkm_misc_mntns_ns_off;
u32 droid_lkm_misc_mntns_user_ns_off;
u32 droid_lkm_misc_utsns_ns_off;
u32 droid_lkm_misc_utsns_user_ns_off;
u32 droid_lkm_misc_netns_user_ns_off;
u32 droid_lkm_misc_cgroupns_ns_off;
u32 droid_lkm_misc_cgroupns_user_ns_off;
u32 droid_lkm_misc_timens_ns_off;
u32 droid_lkm_misc_timens_user_ns_off;

bool droid_lkm_misc_task_atomic_flags_ok;
bool droid_lkm_misc_fs_users_ok;
bool droid_lkm_misc_mntns_ns_ok;
bool droid_lkm_misc_mntns_user_ns_ok;
bool droid_lkm_misc_utsns_user_ns_ok;
bool droid_lkm_misc_netns_user_ns_ok;
bool droid_lkm_misc_cgroupns_user_ns_ok;
bool droid_lkm_misc_timens_user_ns_ok;

static bool droid_lkm_misc_layout_trusted_flag;

bool droid_lkm_misc_layout_trusted(void)
{
	return droid_lkm_misc_layout_trusted_flag;
}

/* the fields this module dereferences itself; user_ns has its own check in the owner work */
static const unsigned int droid_lkm_misc_required[] = {
	DROID_LKM_MISC_F_TASK_CRED,
	DROID_LKM_MISC_F_TASK_REAL_CRED,
	DROID_LKM_MISC_F_TASK_FS,
	DROID_LKM_MISC_F_TASK_NSPROXY,
};

void droid_lkm_misc_layout_init(void)
{
	unsigned int i;

	droid_lkm_misc_layout_trusted_flag = false;
	ds_compat_layout_init(&droid_lkm_misc_layout);

	droid_lkm_misc_task_cred_off =
		droid_lkm_misc_fields[DROID_LKM_MISC_F_TASK_CRED].live;
	droid_lkm_misc_task_real_cred_off =
		droid_lkm_misc_fields[DROID_LKM_MISC_F_TASK_REAL_CRED].live;
	droid_lkm_misc_task_fs_off =
		droid_lkm_misc_fields[DROID_LKM_MISC_F_TASK_FS].live;
	droid_lkm_misc_task_nsproxy_off =
		droid_lkm_misc_fields[DROID_LKM_MISC_F_TASK_NSPROXY].live;

	{
		const struct ds_compat_field *af =
			&droid_lkm_misc_fields[DROID_LKM_MISC_F_TASK_ATOMIC_FLAGS];
		const struct ds_compat_type *ts =
			&droid_lkm_misc_types[DROID_LKM_MISC_T_TASK_STRUCT];

		droid_lkm_misc_task_atomic_flags_ok =
			af->state == DS_COMPAT_OK &&
			af->live_size == sizeof(unsigned long) &&
			(af->live % __alignof__(unsigned long)) == 0 &&
			ts->state == DS_COMPAT_OK &&
			af->live + sizeof(unsigned long) <= ts->live;
		droid_lkm_misc_task_atomic_flags_off =
			droid_lkm_misc_task_atomic_flags_ok ? af->live : 0;
	}

	{
		const struct ds_compat_field *fu =
			&droid_lkm_misc_fields[DROID_LKM_MISC_F_FS_USERS];
		const struct ds_compat_type *fs =
			&droid_lkm_misc_types[DROID_LKM_MISC_T_FS_STRUCT];

		droid_lkm_misc_fs_users_ok =
			fu->state == DS_COMPAT_OK &&
			fu->live_size == sizeof(int) &&
			(fu->live % __alignof__(int)) == 0 &&
			fs->state == DS_COMPAT_OK &&
			fu->live + sizeof(int) <= fs->live;
		droid_lkm_misc_fs_users_off =
			droid_lkm_misc_fs_users_ok ? fu->live : 0;
	}

	droid_lkm_misc_mntns_ns_ok = ds_compat_layout_verified(
		droid_lkm_misc_fields[DROID_LKM_MISC_F_MNTNS_NS].state);
	droid_lkm_misc_mntns_ns_off = droid_lkm_misc_mntns_ns_ok ?
		droid_lkm_misc_fields[DROID_LKM_MISC_F_MNTNS_NS].live : 0;

	droid_lkm_misc_mntns_user_ns_ok = ds_compat_layout_verified(
		droid_lkm_misc_fields[DROID_LKM_MISC_F_MNTNS_USER_NS].state);
	droid_lkm_misc_mntns_user_ns_off = droid_lkm_misc_mntns_user_ns_ok ?
		droid_lkm_misc_fields[DROID_LKM_MISC_F_MNTNS_USER_NS].live : 0;

	droid_lkm_misc_utsns_user_ns_ok =
		ds_compat_layout_verified(droid_lkm_misc_fields[DROID_LKM_MISC_F_UTSNS_NS].state) &&
		ds_compat_layout_verified(droid_lkm_misc_fields[DROID_LKM_MISC_F_UTSNS_USER_NS].state);
	droid_lkm_misc_utsns_ns_off = droid_lkm_misc_utsns_user_ns_ok ?
		droid_lkm_misc_fields[DROID_LKM_MISC_F_UTSNS_NS].live : 0;
	droid_lkm_misc_utsns_user_ns_off = droid_lkm_misc_utsns_user_ns_ok ?
		droid_lkm_misc_fields[DROID_LKM_MISC_F_UTSNS_USER_NS].live : 0;

	droid_lkm_misc_netns_user_ns_ok = ds_compat_layout_verified(
		droid_lkm_misc_fields[DROID_LKM_MISC_F_NETNS_USER_NS].state);
	droid_lkm_misc_netns_user_ns_off = droid_lkm_misc_netns_user_ns_ok ?
		droid_lkm_misc_fields[DROID_LKM_MISC_F_NETNS_USER_NS].live : 0;

	droid_lkm_misc_cgroupns_user_ns_ok =
		ds_compat_layout_verified(droid_lkm_misc_fields[DROID_LKM_MISC_F_CGROUPNS_NS].state) &&
		ds_compat_layout_verified(droid_lkm_misc_fields[DROID_LKM_MISC_F_CGROUPNS_USER_NS].state);
	droid_lkm_misc_cgroupns_ns_off = droid_lkm_misc_cgroupns_user_ns_ok ?
		droid_lkm_misc_fields[DROID_LKM_MISC_F_CGROUPNS_NS].live : 0;
	droid_lkm_misc_cgroupns_user_ns_off = droid_lkm_misc_cgroupns_user_ns_ok ?
		droid_lkm_misc_fields[DROID_LKM_MISC_F_CGROUPNS_USER_NS].live : 0;

	droid_lkm_misc_timens_user_ns_ok =
		ds_compat_layout_verified(droid_lkm_misc_fields[DROID_LKM_MISC_F_TIMENS_NS].state) &&
		ds_compat_layout_verified(droid_lkm_misc_fields[DROID_LKM_MISC_F_TIMENS_USER_NS].state);
	droid_lkm_misc_timens_ns_off = droid_lkm_misc_timens_user_ns_ok ?
		droid_lkm_misc_fields[DROID_LKM_MISC_F_TIMENS_NS].live : 0;
	droid_lkm_misc_timens_user_ns_off = droid_lkm_misc_timens_user_ns_ok ?
		droid_lkm_misc_fields[DROID_LKM_MISC_F_TIMENS_USER_NS].live : 0;

	for (i = 0; i < ARRAY_SIZE(droid_lkm_misc_required); i++) {
		if (!ds_compat_layout_verified(
			    droid_lkm_misc_fields[droid_lkm_misc_required[i]].state)) {
			droid_lkm_misc_warn("layout: %s.%s is not verified, namespace features stay off\n",
					    droid_lkm_misc_fields[droid_lkm_misc_required[i]].type,
					    droid_lkm_misc_fields[droid_lkm_misc_required[i]].member);
			return;
		}
	}

	droid_lkm_misc_layout_trusted_flag = true;
}

void droid_lkm_misc_layout_exit(void)
{
	ds_compat_layout_exit();
}

void droid_lkm_misc_layout_report(void)
{
	ds_compat_layout_report(&droid_lkm_misc_layout);
}
