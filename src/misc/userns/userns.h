// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DROID_LKM_MISC_USERNS_H
#define DROID_LKM_MISC_USERNS_H

#include <linux/types.h>
#include <linux/list.h>
#include <linux/uidgid.h>
#include <linux/ns_common.h>
#include <linux/user_namespace.h>
#include <linux/proc_ns.h>
#include <linux/refcount.h>
#include <linux/version.h>

#include <linux/workqueue.h>

struct task_struct;
struct cred;
struct mnt_namespace;

static inline refcount_t *droid_lkm_userns_ns_ref(struct ns_common *ns)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	return &ns->__ns_ref;
#else
	return &ns->count;
#endif
}

struct user_namespace *droid_lkm_userns_mntns_owner(struct mnt_namespace *mnt_ns);

struct droid_lkm_userns {
	struct user_namespace uns;
	struct list_head link;
	refcount_t count;
	struct rcu_head rcu;
	struct work_struct work;
	unsigned int level;

	bool privileged;

	bool uid_written;
	bool gid_written;
};

int droid_lkm_userns_init(void);
void droid_lkm_userns_exit(void);

int droid_lkm_userns_hooks_init(void);
void droid_lkm_userns_hooks_exit(void);

int droid_lkm_userns_lsm_init(void);
bool droid_lkm_userns_lsm_active(void);

extern bool droid_lkm_userns_has_cred_security;

extern bool droid_lkm_userns_ready;

int droid_lkm_userns_capable(const struct cred *cred,
			     struct user_namespace *ns,
			     int cap, unsigned int opts);

extern struct user_namespace *droid_lkm_userns_init_uns;

int droid_lkm_userns_owner_init(void);
void droid_lkm_userns_owner_exit(void);

extern bool droid_lkm_userns_captrace_on;
int droid_lkm_userns_captrace_init(void);
void droid_lkm_userns_captrace_exit(void);

int droid_lkm_userns_proc_init(void);
void droid_lkm_userns_proc_exit(void);

void droid_lkm_userns_selftest_run(void);

struct droid_lkm_userns *droid_lkm_userns_create(struct droid_lkm_userns *parent);
void droid_lkm_userns_destroy(struct droid_lkm_userns *u);
struct droid_lkm_userns *droid_lkm_userns_get(struct droid_lkm_userns *u);
void droid_lkm_userns_put(struct droid_lkm_userns *u);

struct droid_lkm_userns *droid_lkm_userns_of(struct task_struct *task);

struct droid_lkm_userns *droid_lkm_userns_get_of(struct task_struct *task);

struct droid_lkm_userns *droid_lkm_userns_from_ns(struct user_namespace *uns);
unsigned int droid_lkm_userns_live(void);
bool droid_lkm_userns_is_ours(const struct user_namespace *uns);

int droid_lkm_userns_install_current(struct droid_lkm_userns *u);
int droid_lkm_userns_install_cred(struct cred *new, struct droid_lkm_userns *u);
void droid_lkm_userns_cred_fail_closed(struct cred *new);

const struct proc_ns_operations *droid_lkm_userns_ops(void);
DROID_LKM_ENTRY const struct proc_ns_operations *
droid_lkm_userns_ops_for(struct task_struct *task);
int droid_lkm_userns_nsops_init(void);
void droid_lkm_userns_nsops_exit(void);

void droid_lkm_userns_stay_resident(const char *why);
void droid_lkm_userns_release_resident(void);
bool droid_lkm_userns_is_resident(void);

#define DROID_LKM_USERNS_ID_UNMAPPED ((u32)-1)

u32 droid_lkm_userns_map_down(const struct droid_lkm_userns *u, u32 id, bool is_uid);
u32 droid_lkm_userns_map_up(const struct droid_lkm_userns *u, u32 id, bool is_uid);
u32 droid_lkm_userns_map_parent_down(const struct droid_lkm_userns *u, u32 id,
				     u32 count, bool is_uid);
bool droid_lkm_userns_map_ok(const struct droid_lkm_userns *u, u32 id, bool is_uid);
bool droid_lkm_userns_has_mapping(const struct droid_lkm_userns *u, u32 id,
				  bool is_uid);
void droid_lkm_userns_map_identity(struct droid_lkm_userns *u);
bool droid_lkm_userns_map_confine(struct droid_lkm_userns *u);
void droid_lkm_userns_map_selftest(void);

#endif
