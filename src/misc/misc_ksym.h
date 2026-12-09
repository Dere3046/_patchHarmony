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

struct droid_lkm_misc_ksym {

	typeof(&xt_register_matches)	xt_register_matches;
	typeof(&xt_unregister_matches)	xt_unregister_matches;
	typeof(&inet_dev_addr_type)	inet_dev_addr_type;
	typeof(&ipv6_chk_addr)		ipv6_chk_addr;
	typeof(&__ipv6_addr_type)	__ipv6_addr_type;
	typeof(&__nf_ip6_route)		__nf_ip6_route;

	typeof(&proc_alloc_inum)		proc_alloc_inum;
	typeof(&proc_free_inum)			proc_free_inum;
	typeof(&prepare_creds)			prepare_creds;
	typeof(&commit_creds)			commit_creds;
	typeof(&key_put)			key_put;
	typeof(&current_chrooted)		current_chrooted;
	typeof(&register_pernet_subsys)		register_pernet_subsys;
	typeof(&unregister_pernet_subsys)	unregister_pernet_subsys;

	int (*cap_capable)(const struct cred *cred, struct user_namespace *targ_ns,
			   int cap, unsigned int opts);
	int (*security_capable)(const struct cred *cred, struct user_namespace *ns,
				int cap, unsigned int opts);

	const struct mnt_idmap *nop_mnt_idmap;

	struct nsproxy *(*create_new_namespaces)(unsigned long flags,
						 struct task_struct *tsk,
						 struct user_namespace *user_ns,
						 struct fs_struct *new_fs);

	struct task_struct *init_task;
};

extern struct droid_lkm_misc_ksym droid_lkm_misc_ks;

static inline int droid_lkm_misc_ipv6_addr_type(const struct in6_addr *addr)
{
	return droid_lkm_misc_ks.__ipv6_addr_type(addr) & 0xffff;
}

int droid_lkm_misc_ksym_init(void);
void droid_lkm_misc_ksym_probe(void);

#endif
