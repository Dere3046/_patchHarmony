// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ported from net/netfilter/xt_CT.c (android16-6.12).
 *
 * Copyright (c) 2010 Patrick McHardy <kaber@trash.net>
 */

/*
 * the ddk builds with CONFIG_NETFILTER_XTABLES_COMPAT and the device kernel without it,
 * the compat fields would move family to an offset the kernel does not read
 */
#undef CONFIG_NETFILTER_XTABLES_COMPAT

#include <linux/module.h>
#include <linux/gfp.h>
#include <linux/skbuff.h>
#include <linux/version.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <linux/netfilter_ipv6/ip6_tables.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_CT.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_l4proto.h>
#include <net/netfilter/nf_conntrack_helper.h>
#include <net/netfilter/nf_conntrack_ecache.h>
#include <net/netfilter/nf_conntrack_timeout.h>
#include <net/netfilter/nf_conntrack_zones.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
struct droid_lkm_misc_xt_CT_ksym {
	int (*nf_ct_netns_get)(struct net *net, u8 nfproto);
	void (*nf_ct_netns_put)(struct net *net, u8 nfproto);
	struct nf_conn *(*nf_ct_tmpl_alloc)(struct net *net,
					    const struct nf_conntrack_zone *zone,
					    gfp_t flags);
	void (*nf_ct_tmpl_free)(struct nf_conn *tmpl);
	struct nf_conn_help *(*nf_ct_helper_ext_add)(struct nf_conn *ct, gfp_t gfp);
	struct nf_conntrack_helper *(*nf_conntrack_helper_try_module_get)(const char *name,
									  u16 l3num,
									  u8 protonum);
	void (*nf_conntrack_helper_put)(struct nf_conntrack_helper *helper);
	bool (*nf_ct_ecache_ext_add)(struct nf_conn *ct, u16 ctmask, u16 expmask,
				     gfp_t gfp);
	void (*nf_ct_destroy)(struct nf_conntrack *nfct);
};

static struct droid_lkm_misc_xt_CT_ksym droid_lkm_misc_xt_CT_ks;

#define nf_ct_netns_get(...)		droid_lkm_misc_xt_CT_ks.nf_ct_netns_get(__VA_ARGS__)
#define nf_ct_netns_put(...)		droid_lkm_misc_xt_CT_ks.nf_ct_netns_put(__VA_ARGS__)
#define nf_ct_tmpl_alloc(...)		droid_lkm_misc_xt_CT_ks.nf_ct_tmpl_alloc(__VA_ARGS__)
#define nf_ct_tmpl_free(...)		droid_lkm_misc_xt_CT_ks.nf_ct_tmpl_free(__VA_ARGS__)
#define nf_ct_helper_ext_add(...)	droid_lkm_misc_xt_CT_ks.nf_ct_helper_ext_add(__VA_ARGS__)
#define nf_conntrack_helper_try_module_get(...)					\
	droid_lkm_misc_xt_CT_ks.nf_conntrack_helper_try_module_get(__VA_ARGS__)
#define nf_conntrack_helper_put(...)	droid_lkm_misc_xt_CT_ks.nf_conntrack_helper_put(__VA_ARGS__)
#define nf_ct_ecache_ext_add(...)	droid_lkm_misc_xt_CT_ks.nf_ct_ecache_ext_add(__VA_ARGS__)

/* nf_ct_put is an inline over nf_ct_destroy, which would become an import */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
#define nf_ct_put(_ct)	do {							\
		if ((_ct) && refcount_dec_and_test(&(_ct)->ct_general.use))	\
			droid_lkm_misc_xt_CT_ks.nf_ct_destroy(&(_ct)->ct_general); \
	} while (0)
#else
#define nf_ct_put(_ct)	do {							\
		if ((_ct) && atomic_dec_and_test(&(_ct)->ct_general.use))	\
			droid_lkm_misc_xt_CT_ks.nf_ct_destroy(&(_ct)->ct_general); \
	} while (0)
#endif

static int droid_lkm_misc_xt_CT_resolve(void)
{
	const struct {
		const char *name;
		void **slot;
		void *val;
	} syms[] = {
		{ "nf_ct_netns_get", (void **)&droid_lkm_misc_xt_CT_ks.nf_ct_netns_get, droid_lkm_xt_ks.nf_ct_netns_get },
		{ "nf_ct_netns_put", (void **)&droid_lkm_misc_xt_CT_ks.nf_ct_netns_put, droid_lkm_xt_ks.nf_ct_netns_put },
		{ "nf_ct_tmpl_alloc", (void **)&droid_lkm_misc_xt_CT_ks.nf_ct_tmpl_alloc, droid_lkm_xt_ks.nf_ct_tmpl_alloc },
		{ "nf_ct_tmpl_free", (void **)&droid_lkm_misc_xt_CT_ks.nf_ct_tmpl_free, droid_lkm_xt_ks.nf_ct_tmpl_free },
		{ "nf_ct_helper_ext_add",
		  (void **)&droid_lkm_misc_xt_CT_ks.nf_ct_helper_ext_add, droid_lkm_xt_ks.nf_ct_helper_ext_add },
		{ "nf_conntrack_helper_try_module_get",
		  (void **)&droid_lkm_misc_xt_CT_ks.nf_conntrack_helper_try_module_get, droid_lkm_xt_ks.nf_conntrack_helper_try_module_get },
		{ "nf_conntrack_helper_put",
		  (void **)&droid_lkm_misc_xt_CT_ks.nf_conntrack_helper_put, droid_lkm_xt_ks.nf_conntrack_helper_put },
		{ "nf_ct_ecache_ext_add",
		  (void **)&droid_lkm_misc_xt_CT_ks.nf_ct_ecache_ext_add, droid_lkm_xt_ks.nf_ct_ecache_ext_add },
		{ "nf_ct_destroy", (void **)&droid_lkm_misc_xt_CT_ks.nf_ct_destroy, droid_lkm_xt_ks.nf_ct_destroy },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = syms[i].val;
		if (!*syms[i].slot) {
			droid_lkm_misc_warn("xt_CT: %s not found\n", syms[i].name);
			droid_lkm_misc_report("xt/CT", "unsupported", syms[i].name);
			return -ENOENT;
		}
	}

	return 0;
}

static inline int xt_ct_target(struct sk_buff *skb, struct nf_conn *ct)
{
	/* Previously seen (loopback)? Ignore. */
	if (skb->_nfct != 0)
		return XT_CONTINUE;

	if (ct) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
		refcount_inc(&ct->ct_general.use);
#else
		atomic_inc(&ct->ct_general.use);
#endif
		nf_ct_set(skb, ct, IP_CT_NEW);
	} else {
		nf_ct_set(skb, ct, IP_CT_UNTRACKED);
	}

	return XT_CONTINUE;
}

static unsigned int xt_ct_target_v0(struct sk_buff *skb,
				    const struct xt_action_param *par)
{
	const struct xt_ct_target_info *info = par->targinfo;
	struct nf_conn *ct = info->ct;

	return xt_ct_target(skb, ct);
}

static unsigned int xt_ct_target_v1(struct sk_buff *skb,
				    const struct xt_action_param *par)
{
	const struct xt_ct_target_info_v1 *info = par->targinfo;
	struct nf_conn *ct = info->ct;

	return xt_ct_target(skb, ct);
}

static u8 xt_ct_find_proto(const struct xt_tgchk_param *par)
{
	if (par->family == NFPROTO_IPV4) {
		const struct ipt_entry *e = par->entryinfo;

		if (e->ip.invflags & IPT_INV_PROTO)
			return 0;
		return e->ip.proto;
	} else if (par->family == NFPROTO_IPV6) {
		const struct ip6t_entry *e = par->entryinfo;

		if (e->ipv6.invflags & IP6T_INV_PROTO)
			return 0;
		return e->ipv6.proto;
	} else
		return 0;
}

static int
xt_ct_set_helper(struct nf_conn *ct, const char *helper_name,
		 const struct xt_tgchk_param *par)
{
	struct nf_conntrack_helper *helper;
	struct nf_conn_help *help;
	u8 proto;

	proto = xt_ct_find_proto(par);
	if (!proto) {
		pr_info_ratelimited("You must specify a L4 protocol and not use inversions on it\n");
		return -ENOENT;
	}

	helper = nf_conntrack_helper_try_module_get(helper_name, par->family,
						    proto);
	if (helper == NULL) {
		pr_info_ratelimited("No such helper \"%s\"\n", helper_name);
		return -ENOENT;
	}

	help = nf_ct_helper_ext_add(ct, GFP_KERNEL);
	if (help == NULL) {
		nf_conntrack_helper_put(helper);
		return -ENOMEM;
	}

	rcu_assign_pointer(help->helper, helper);
	return 0;
}

static int
xt_ct_set_timeout(struct nf_conn *ct, const struct xt_tgchk_param *par,
		  const char *timeout_name)
{
#ifdef CONFIG_NF_CONNTRACK_TIMEOUT
	const struct nf_conntrack_l4proto *l4proto;
	u8 proto;

	proto = xt_ct_find_proto(par);
	if (!proto) {
		pr_info_ratelimited("You must specify a L4 protocol and not "
				    "use inversions on it");
		return -EINVAL;
	}
	l4proto = nf_ct_l4proto_find(proto);
	return nf_ct_set_timeout(par->net, ct, par->family, l4proto->l4proto,
				 timeout_name);

#else
	return -EOPNOTSUPP;
#endif
}

static u16 xt_ct_flags_to_dir(const struct xt_ct_target_info_v1 *info)
{
	switch (info->flags & (XT_CT_ZONE_DIR_ORIG |
			       XT_CT_ZONE_DIR_REPL)) {
	case XT_CT_ZONE_DIR_ORIG:
		return NF_CT_ZONE_DIR_ORIG;
	case XT_CT_ZONE_DIR_REPL:
		return NF_CT_ZONE_DIR_REPL;
	default:
		return NF_CT_DEFAULT_ZONE_DIR;
	}
}

static void xt_ct_put_helper(struct nf_conn_help *help)
{
	struct nf_conntrack_helper *helper;

	if (!help)
		return;

	/* not yet exposed to other cpus, or ruleset
	 * already detached (post-replacement).
	 */
	helper = rcu_dereference_raw(help->helper);
	if (helper)
		nf_conntrack_helper_put(helper);
}

static int xt_ct_tg_check(const struct xt_tgchk_param *par,
			  struct xt_ct_target_info_v1 *info)
{
	struct nf_conntrack_zone zone;
	struct nf_conn_help *help;
	struct nf_conn *ct;
	int ret = -EOPNOTSUPP;

	if (info->flags & XT_CT_NOTRACK) {
		ct = NULL;
		goto out;
	}

#ifndef CONFIG_NF_CONNTRACK_ZONES
	if (info->zone || info->flags & (XT_CT_ZONE_DIR_ORIG |
					 XT_CT_ZONE_DIR_REPL |
					 XT_CT_ZONE_MARK))
		goto err1;
#endif

	ret = nf_ct_netns_get(par->net, par->family);
	if (ret < 0)
		goto err1;

	memset(&zone, 0, sizeof(zone));
	zone.id = info->zone;
	zone.dir = xt_ct_flags_to_dir(info);
	if (info->flags & XT_CT_ZONE_MARK)
		zone.flags |= NF_CT_FLAG_MARK;

	ct = nf_ct_tmpl_alloc(par->net, &zone, GFP_KERNEL);
	if (!ct) {
		ret = -ENOMEM;
		goto err2;
	}

	if ((info->ct_events || info->exp_events) &&
	    !nf_ct_ecache_ext_add(ct, info->ct_events, info->exp_events,
				  GFP_KERNEL)) {
		ret = -EINVAL;
		goto err3;
	}

	if (info->helper[0]) {
		if (strnlen(info->helper, sizeof(info->helper)) == sizeof(info->helper)) {
			ret = -ENAMETOOLONG;
			goto err3;
		}

		ret = xt_ct_set_helper(ct, info->helper, par);
		if (ret < 0)
			goto err3;
	}

	if (info->timeout[0]) {
		if (strnlen(info->timeout, sizeof(info->timeout)) == sizeof(info->timeout)) {
			ret = -ENAMETOOLONG;
			goto err4;
		}

		ret = xt_ct_set_timeout(ct, par, info->timeout);
		if (ret < 0)
			goto err4;
	}
	__set_bit(IPS_CONFIRMED_BIT, &ct->status);
out:
	info->ct = ct;
	return 0;

err4:
	help = nfct_help(ct);
	xt_ct_put_helper(help);
err3:
	nf_ct_tmpl_free(ct);
err2:
	nf_ct_netns_put(par->net, par->family);
err1:
	return ret;
}

static int xt_ct_tg_check_v0(const struct xt_tgchk_param *par)
{
	struct xt_ct_target_info *info = par->targinfo;
	struct xt_ct_target_info_v1 info_v1 = {
		.flags 		= info->flags,
		.zone		= info->zone,
		.ct_events	= info->ct_events,
		.exp_events	= info->exp_events,
	};
	int ret;

	if (info->flags & ~XT_CT_NOTRACK)
		return -EINVAL;

	memcpy(info_v1.helper, info->helper, sizeof(info->helper));

	ret = xt_ct_tg_check(par, &info_v1);
	if (ret < 0)
		return ret;

	info->ct = info_v1.ct;

	return ret;
}

static int xt_ct_tg_check_v1(const struct xt_tgchk_param *par)
{
	struct xt_ct_target_info_v1 *info = par->targinfo;

	if (info->flags & ~XT_CT_NOTRACK)
		return -EINVAL;

	return xt_ct_tg_check(par, par->targinfo);
}

static int xt_ct_tg_check_v2(const struct xt_tgchk_param *par)
{
	struct xt_ct_target_info_v1 *info = par->targinfo;

	if (info->flags & ~XT_CT_MASK)
		return -EINVAL;

	return xt_ct_tg_check(par, par->targinfo);
}

static void xt_ct_tg_destroy(const struct xt_tgdtor_param *par,
			     struct xt_ct_target_info_v1 *info)
{
	struct nf_conn *ct = info->ct;
	struct nf_conn_help *help;

	if (ct) {
		help = nfct_help(ct);
		xt_ct_put_helper(help);

		nf_ct_netns_put(par->net, par->family);

		nf_ct_destroy_timeout(ct);
		nf_ct_put(info->ct);
	}
}

static void xt_ct_tg_destroy_v0(const struct xt_tgdtor_param *par)
{
	struct xt_ct_target_info *info = par->targinfo;
	struct xt_ct_target_info_v1 info_v1 = {
		.flags 		= info->flags,
		.zone		= info->zone,
		.ct_events	= info->ct_events,
		.exp_events	= info->exp_events,
		.ct		= info->ct,
	};
	memcpy(info_v1.helper, info->helper, sizeof(info->helper));

	xt_ct_tg_destroy(par, &info_v1);
}

static void xt_ct_tg_destroy_v1(const struct xt_tgdtor_param *par)
{
	xt_ct_tg_destroy(par, par->targinfo);
}

static struct xt_target xt_ct_tg_reg[] __read_mostly = {
	{
		.name		= "CT",
		.family		= NFPROTO_UNSPEC,
		.targetsize	= sizeof(struct xt_ct_target_info),
		.usersize	= offsetof(struct xt_ct_target_info, ct),
		.checkentry	= xt_ct_tg_check_v0,
		.destroy	= xt_ct_tg_destroy_v0,
		.target		= xt_ct_target_v0,
		.table		= "raw",
		.me		= THIS_MODULE,
	},
	{
		.name		= "CT",
		.family		= NFPROTO_UNSPEC,
		.revision	= 1,
		.targetsize	= sizeof(struct xt_ct_target_info_v1),
		.usersize	= offsetof(struct xt_ct_target_info, ct),
		.checkentry	= xt_ct_tg_check_v1,
		.destroy	= xt_ct_tg_destroy_v1,
		.target		= xt_ct_target_v1,
		.table		= "raw",
		.me		= THIS_MODULE,
	},
	{
		.name		= "CT",
		.family		= NFPROTO_UNSPEC,
		.revision	= 2,
		.targetsize	= sizeof(struct xt_ct_target_info_v1),
		.usersize	= offsetof(struct xt_ct_target_info, ct),
		.checkentry	= xt_ct_tg_check_v2,
		.destroy	= xt_ct_tg_destroy_v1,
		.target		= xt_ct_target_v1,
		.table		= "raw",
		.me		= THIS_MODULE,
	},
};

static unsigned int
notrack_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	/* Previously seen (loopback)? Ignore. */
	if (skb->_nfct != 0)
		return XT_CONTINUE;

	nf_ct_set(skb, NULL, IP_CT_UNTRACKED);

	return XT_CONTINUE;
}

static struct xt_target notrack_tg_reg __read_mostly = {
	.name		= "NOTRACK",
	.revision	= 0,
	.family		= NFPROTO_UNSPEC,
	.target		= notrack_tg,
	.table		= "raw",
	.me		= THIS_MODULE,
};

static bool droid_lkm_misc_xt_CT_up;

int droid_lkm_misc_xt_CT_init(void)
{
	int ret;

	/* a missing symbol is reported here, 1 tells the manifest to skip the file */
	if (droid_lkm_misc_xt_CT_resolve())
		return 1;

	ret = droid_lkm_xt_register_targets(&notrack_tg_reg, 1);
	if (ret)
		return ret;

	ret = droid_lkm_xt_register_targets(xt_ct_tg_reg, ARRAY_SIZE(xt_ct_tg_reg));
	if (ret) {
		droid_lkm_xt_unregister_targets(&notrack_tg_reg, 1);
		return ret;
	}

	droid_lkm_misc_xt_CT_up = true;
	droid_lkm_misc_report_counted("xt/CT", "targets", ARRAY_SIZE(xt_ct_tg_reg));

	return 0;
}

void droid_lkm_misc_xt_CT_exit(void)
{
	if (!droid_lkm_misc_xt_CT_up)
		return;

	droid_lkm_xt_unregister_targets(xt_ct_tg_reg, ARRAY_SIZE(xt_ct_tg_reg));
	droid_lkm_xt_unregister_targets(&notrack_tg_reg, 1);
	droid_lkm_misc_xt_CT_up = false;
}
