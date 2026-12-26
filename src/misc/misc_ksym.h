// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DROID_LKM_MISC_KSYM_H
#define DROID_LKM_MISC_KSYM_H

#include <linux/types.h>
#include <linux/module.h>
#include <linux/cred.h>
#include <linux/fs_struct.h>
#include <linux/key.h>
#include <linux/proc_ns.h>
#include <linux/nsproxy.h>
#include <linux/mutex.h>
#include <linux/syscalls.h>
#include <net/net_namespace.h>

struct cred;
struct dentry;
struct dentry_operations;
struct fs_struct;
struct ida;
struct inode;
struct inode_operations;
struct key;
struct mnt_idmap;
struct nsproxy;
struct pid_namespace;
struct qstr;
struct super_block;
struct task_struct;
struct user_namespace;

/*
 * CONFIG_TRIM_UNUSED_KSYMS and the vendor abi_symbollist mean an exported symbol is not
 * necessarily in the ksymtab. everything is resolved by name, a missing thunk disables the
 * feature that needs it and never becomes an unresolved import.
 *
 * a thunk's type is the kernel's own, taken with typeof(&symbol): clang's cfi hashes the
 * whole function type at an indirect call, so a prototype written out here is a fatal cfi
 * failure the moment it drifts by one qualifier, and only the ones this build has no
 * declaration for are written out
 */
struct droid_lkm_misc_ksym {
	/* fake namespaces */
	typeof(&proc_alloc_inum)		proc_alloc_inum;
	typeof(&proc_free_inum)			proc_free_inum;
	typeof(&prepare_creds)			prepare_creds;
	typeof(&commit_creds)			commit_creds;
	typeof(&key_put)			key_put;
	typeof(&current_chrooted)		current_chrooted;
	typeof(&register_pernet_subsys)		register_pernet_subsys;
	typeof(&unregister_pernet_subsys)	unregister_pernet_subsys;
	typeof(&mutex_lock_killable)		mutex_lock_killable;

	/* the single capability decision function, resolved for the trace only */
	int (*cap_capable)(const struct cred *cred, struct user_namespace *targ_ns,
			   int cap, unsigned int opts);
	int (*security_capable)(const struct cred *cred, struct user_namespace *ns,
				int cap, unsigned int opts);

	/* address of the kernel's "no idmap" sentinel, compared by pointer */
	const struct mnt_idmap *nop_mnt_idmap;

	/* namespace construction, called with the container's own user namespace */
	typeof(&unshare_nsproxy_namespaces) unshare_nsproxy_namespaces;
	typeof(&switch_task_namespaces) switch_task_namespaces;
	typeof(&free_nsproxy) free_nsproxy;
	typeof(&copy_fs_struct) copy_fs_struct;
	typeof(&free_fs_struct) free_fs_struct;
	typeof(&set_fs_root) set_fs_root;
	typeof(&set_fs_pwd) set_fs_pwd;

	/* the initial task, read for the initial mount namespace pointer */
	struct task_struct *init_task;

	/* userns optional hook presence and kernel tables */
	unsigned long alloc_ucounts;
	unsigned long set_cred_ucounts;
	unsigned long chown_common;
	unsigned long sys_fchown;
	unsigned long sys_fchownat;
	unsigned long sys_chroot;
	unsigned long security_cred_free;
	unsigned long security_transfer_creds;
	unsigned long security_hook_heads;
	unsigned long mntns_operations;
	unsigned long kernel_text;
	struct user_namespace *init_user_ns;
	struct ida *proc_inum_ida;

	/* userns proc id map helpers and tables */
	struct inode *(*proc_pid_make_inode)(struct super_block *sb,
					     struct task_struct *task,
					     umode_t mode);
	void (*pid_update_inode)(struct task_struct *task, struct inode *inode);
	unsigned int (*name_to_int)(const struct qstr *name);
	struct task_struct *(*find_task_by_pid_ns)(pid_t nr,
						   struct pid_namespace *ns);
	struct dentry *(*d_splice_alias)(struct inode *inode,
					 struct dentry *dentry);
	void (*d_set_d_op)(struct dentry *dentry,
			   const struct dentry_operations *op);
	const struct dentry_operations *pid_dentry_operations;
	struct inode_operations *proc_tgid_base_inode_operations;
	struct inode_operations *proc_tid_base_inode_operations;

	/* userns selftest helper */
	typeof(&ksys_unshare) ksys_unshare;
};

extern struct droid_lkm_misc_ksym droid_lkm_misc_ks;

int droid_lkm_misc_mutex_lock_killable(struct mutex *lock);
int droid_lkm_misc_ksym_init(void);
void droid_lkm_misc_ksym_probe(void);

#endif
