// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SUBUNS_LAYOUT_H
#define SUBUNS_LAYOUT_H

#include <linux/types.h>
#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/ns_common.h>
#include <linux/nsproxy.h>
#include <linux/sched.h>
#include <linux/version.h>
#include <uapi/linux/magic.h>

#include "subuns_abi.h"

#ifndef NSFS_MAGIC
#define NSFS_MAGIC 0x6e736673
#endif
#ifndef CLONE_NEWNS
#define CLONE_NEWNS 0x00020000
#endif
#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif
#ifndef CLONE_NEWUTS
#define CLONE_NEWUTS 0x04000000
#endif
#ifndef CLONE_NEWIPC
#define CLONE_NEWIPC 0x08000000
#endif
#ifndef CLONE_NEWPID
#define CLONE_NEWPID 0x20000000
#endif
#ifndef CLONE_NEWNET
#define CLONE_NEWNET 0x40000000
#endif

struct subuns_layout {
	u32 task_cred_off;
	u32 task_real_cred_off;
	u32 task_nsproxy_off;
	u32 task_atomic_flags_off;
	u32 task_fs_off;
	u32 fs_users_off;
	u32 vfsmount_flags_off;
	u32 nsproxy_mnt_off;
	u32 nsproxy_uts_off;
	u32 nsproxy_ipc_off;
	u32 nsproxy_net_off;
	u32 nsproxy_cgroup_off;
	u32 nsproxy_pid_off;
	u32 ns_common_ops_off;
	u32 ns_common_type_off;
	u32 proc_ns_ops_type_off;
	u32 mnt_ns_ns_off;
	u32 net_ns_off;
	u32 uts_ns_ns_off;
	u32 ipc_ns_ns_off;
	u32 cgroup_ns_ns_off;
	u32 pid_ns_ns_off;
	u32 cred_cap_eff_off;
	u32 cred_cap_prm_off;
	u32 cred_cap_inh_off;
	u32 cred_fsuid_off;
	u32 cred_fsgid_off;
	u32 socket_file_off;
	u32 socket_sk_off;
	u32 sock_common_net_off;
	bool task_cred_ok;
	bool task_real_cred_ok;
	bool task_nsproxy_ok;
	bool task_atomic_flags_ok;
	bool task_fs_ok;
	bool fs_users_ok;
	bool vfsmount_flags_ok;
	bool nsproxy_mnt_ok;
	bool nsproxy_uts_ok;
	bool nsproxy_ipc_ok;
	bool nsproxy_net_ok;
	bool nsproxy_cgroup_ok;
	bool nsproxy_pid_ok;
	bool ns_common_ops_ok;
	bool ns_common_type_ok;
	bool proc_ns_ops_type_ok;
	bool mnt_ns_ns_ok;
	bool net_ns_ok;
	bool uts_ns_ns_ok;
	bool ipc_ns_ns_ok;
	bool cgroup_ns_ns_ok;
	bool pid_ns_ns_ok;
	bool cred_caps_ok;
	bool cred_fsids_ok;
	bool sock_net_ok;
};

extern struct subuns_layout subuns_lo;

int subuns_layout_init(void);

static inline struct nsproxy *subuns_task_nsproxy(const struct task_struct *t)
{
	if (!t || !subuns_lo.task_nsproxy_ok) {
		return NULL;
	}
	return READ_ONCE(*(struct nsproxy *const *)((const char *)t +
						    subuns_lo.task_nsproxy_off));
}

static inline void *subuns_ns_ptr(const struct nsproxy *ns, bool ok, u32 off)
{
	if (!ns || !ok) {
		return NULL;
	}
	return READ_ONCE(*(void *const *)((const char *)ns + off));
}

static inline void *subuns_nsproxy_mnt(const struct nsproxy *ns)
{
	return subuns_ns_ptr(ns, subuns_lo.nsproxy_mnt_ok,
			     subuns_lo.nsproxy_mnt_off);
}

static inline void *subuns_nsproxy_net(const struct nsproxy *ns)
{
	return subuns_ns_ptr(ns, subuns_lo.nsproxy_net_ok,
			     subuns_lo.nsproxy_net_off);
}

static inline void *subuns_nsproxy_uts(const struct nsproxy *ns)
{
	return subuns_ns_ptr(ns, subuns_lo.nsproxy_uts_ok,
			     subuns_lo.nsproxy_uts_off);
}

static inline void *subuns_nsproxy_ipc(const struct nsproxy *ns)
{
	return subuns_ns_ptr(ns, subuns_lo.nsproxy_ipc_ok,
			     subuns_lo.nsproxy_ipc_off);
}

static inline void *subuns_nsproxy_cgroup(const struct nsproxy *ns)
{
	return subuns_ns_ptr(ns, subuns_lo.nsproxy_cgroup_ok,
			     subuns_lo.nsproxy_cgroup_off);
}

static inline void *subuns_nsproxy_pid(const struct nsproxy *ns)
{
	return subuns_ns_ptr(ns, subuns_lo.nsproxy_pid_ok,
			     subuns_lo.nsproxy_pid_off);
}

static inline bool subuns_task_fs_single(const struct task_struct *t)
{
	const void *fs;

	if (!t || !subuns_lo.task_fs_ok || !subuns_lo.fs_users_ok) {
		return true;
	}
	fs = READ_ONCE(*(const void *const *)((const char *)t +
					      subuns_lo.task_fs_off));
	if (!fs) {
		return true;
	}
	return READ_ONCE(*(const int *)((const char *)fs +
					subuns_lo.fs_users_off)) == 1;
}

static inline int subuns_vfsmount_flags(const struct vfsmount *mnt)
{
	if (!mnt) {
		return 0;
	}
	if (subuns_lo.vfsmount_flags_ok) {
		return READ_ONCE(*(const int *)((const char *)mnt +
						subuns_lo.vfsmount_flags_off));
	}
	return READ_ONCE(mnt->mnt_flags);
}

static inline bool subuns_nsfs_file_info(const struct file *f,
					 u64 *ns_ptr_out, u32 *kind_out)
{
	const void *nsc;
	const void *ops;
	int type;
	u32 kind = 0;
	u32 ns_off = 0;
	bool ns_ok = false;

	if (!f || !f->f_inode || !f->f_inode->i_sb ||
	    f->f_inode->i_sb->s_magic != NSFS_MAGIC) {
		return false;
	}
	nsc = f->f_inode->i_private;
	if (!nsc) {
		return false;
	}
	if (subuns_lo.ns_common_type_ok) {
		type = (int)READ_ONCE(*(const u32 *)((const char *)nsc +
						     subuns_lo.ns_common_type_off));
	} else {
		if (!subuns_lo.ns_common_ops_ok ||
		    !subuns_lo.proc_ns_ops_type_ok) {
			return false;
		}
		ops = READ_ONCE(*(const void *const *)((const char *)nsc +
						       subuns_lo.ns_common_ops_off));
		if (!ops) {
			return false;
		}
		type = READ_ONCE(*(const int *)((const char *)ops +
						subuns_lo.proc_ns_ops_type_off));
	}
	switch (type) {
	case CLONE_NEWNS:
		kind = SU_NS_MNT;
		ns_off = subuns_lo.mnt_ns_ns_off;
		ns_ok = subuns_lo.mnt_ns_ns_ok;
		break;
	case CLONE_NEWNET:
		kind = SU_NS_NET;
		ns_off = subuns_lo.net_ns_off;
		ns_ok = subuns_lo.net_ns_ok;
		break;
	case CLONE_NEWUTS:
		kind = SU_NS_UTS;
		ns_off = subuns_lo.uts_ns_ns_off;
		ns_ok = subuns_lo.uts_ns_ns_ok;
		break;
	case CLONE_NEWIPC:
		kind = SU_NS_IPC;
		ns_off = subuns_lo.ipc_ns_ns_off;
		ns_ok = subuns_lo.ipc_ns_ns_ok;
		break;
	case CLONE_NEWPID:
		kind = SU_NS_PID;
		ns_off = subuns_lo.pid_ns_ns_off;
		ns_ok = subuns_lo.pid_ns_ns_ok;
		break;
	case CLONE_NEWCGROUP:
		kind = SU_NS_CGROUP;
		ns_off = subuns_lo.cgroup_ns_ns_off;
		ns_ok = subuns_lo.cgroup_ns_ns_ok;
		break;
	default:
		return false;
	}
	if (!ns_ok || (unsigned long)nsc <= ns_off) {
		return false;
	}
	if (ns_ptr_out) {
		*ns_ptr_out = (u64)((unsigned long)nsc - ns_off);
	}
	if (kind_out) {
		*kind_out = kind;
	}
	return true;
}

static inline bool subuns_task_has_nnp(const struct task_struct *t)
{
	const unsigned long *flags;

	if (!t || !subuns_lo.task_atomic_flags_ok) {
		return false;
	}
	flags = (const unsigned long *)((const char *)t +
					subuns_lo.task_atomic_flags_off);
	return test_bit(PFA_NO_NEW_PRIVS, flags);
}

static inline void subuns_cred_ref_inc(struct cred *c)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0)
	atomic_long_inc(&c->usage);
#else
	atomic_inc(&c->usage);
#endif
}

static inline bool subuns_cred_ref_dec_and_test(struct cred *c)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0)
	return atomic_long_dec_and_test(&c->usage);
#else
	return atomic_dec_and_test(&c->usage);
#endif
}

static inline bool subuns_cred_has_cap(const struct cred *c, u32 cap)
{
	u64 eff;

	if (!c || !subuns_lo.cred_caps_ok || cap >= 64U) {
		return false;
	}
	eff = READ_ONCE(*(const u64 *)((const char *)c +
				       subuns_lo.cred_cap_eff_off));
	return (eff & BIT_ULL(cap)) != 0;
}

static inline void subuns_cred_set_fsids(struct cred *c, u32 fsuid, u32 fsgid)
{
	kuid_t *fu;
	kgid_t *fg;

	if (!c || !subuns_lo.cred_fsids_ok) {
		return;
	}
	fu = (kuid_t *)((char *)c + subuns_lo.cred_fsuid_off);
	fg = (kgid_t *)((char *)c + subuns_lo.cred_fsgid_off);
	*fu = make_kuid(&init_user_ns, fsuid);
	*fg = make_kgid(&init_user_ns, fsgid);
}

static inline void subuns_cred_add_caps(struct cred *c, u64 mask)
{
	u64 *eff;
	u64 *prm;

	if (!c || !subuns_lo.cred_caps_ok) {
		return;
	}
	eff = (u64 *)((char *)c + subuns_lo.cred_cap_eff_off);
	prm = (u64 *)((char *)c + subuns_lo.cred_cap_prm_off);
	*eff |= mask;
	*prm |= mask;
}

static inline void *subuns_socket_net(const void *sock, const struct file *f)
{
	struct file *sfile;
	const void *sk;

	if (!sock || !f || !subuns_lo.sock_net_ok) {
		return NULL;
	}
	sfile = READ_ONCE(*(struct file *const *)((const char *)sock +
						  subuns_lo.socket_file_off));
	if (sfile != f) {
		return NULL;
	}
	sk = READ_ONCE(*(void *const *)((const char *)sock +
					subuns_lo.socket_sk_off));
	if (!sk) {
		return NULL;
	}
	return READ_ONCE(*(void *const *)((const char *)sk +
					  subuns_lo.sock_common_net_off));
}

#endif
