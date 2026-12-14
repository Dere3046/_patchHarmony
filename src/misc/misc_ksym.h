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
#include <linux/rwsem.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv6.h>
#include <net/net_namespace.h>
#include <net/route.h>
#include <net/ipv6.h>

struct net;
struct net_device;
struct dst_entry;
struct flowi;
struct in6_addr;
struct cred;
struct key;
struct mnt_idmap;
struct user_namespace;
struct nsproxy;
struct fs_struct;
struct task_struct;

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
	/* xt */
	typeof(&xt_register_matches)	xt_register_matches;
	typeof(&xt_unregister_matches)	xt_unregister_matches;
	typeof(&inet_dev_addr_type)	inet_dev_addr_type;
	typeof(&ipv6_chk_addr)		ipv6_chk_addr;
	typeof(&__ipv6_addr_type)	__ipv6_addr_type;
	typeof(&__nf_ip6_route)		__nf_ip6_route;

	/* fake namespaces */
	typeof(&proc_alloc_inum)		proc_alloc_inum;
	typeof(&proc_free_inum)			proc_free_inum;
	typeof(&prepare_creds)			prepare_creds;
	typeof(&commit_creds)			commit_creds;
	typeof(&key_put)			key_put;
	typeof(&current_chrooted)		current_chrooted;
	typeof(&register_pernet_subsys)		register_pernet_subsys;
	typeof(&unregister_pernet_subsys)	unregister_pernet_subsys;
	typeof(&down_write_killable)	down_write_killable;
	typeof(&mutex_lock_killable)	mutex_lock_killable;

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
};

extern struct droid_lkm_misc_ksym droid_lkm_misc_ks;

int droid_lkm_misc_down_write_killable(struct rw_semaphore *sem);
int droid_lkm_misc_mutex_lock_killable(struct mutex *lock);
int droid_lkm_misc_ksym_init(void);
void droid_lkm_misc_ksym_probe(void);

#endif
