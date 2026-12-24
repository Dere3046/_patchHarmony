// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/netfilter/x_tables.h>
#include <net/netfilter/nf_nat.h>
#include <net/netfilter/nf_nat_masquerade.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* the target registration entry points have no thunk in the shared table */
__maybe_unused static int (*xt_register_targets_fn)(struct xt_target *target, unsigned int n);
__maybe_unused static void (*xt_unregister_targets_fn)(struct xt_target *target, unsigned int n);

/* the device trims its ksymtab, so every kernel symbol is resolved by name */
static int (*nf_ct_netns_get_fn)(struct net *net, u8 nfproto);
static void (*nf_ct_netns_put_fn)(struct net *net, u8 nfproto);
static unsigned int (*nf_nat_masquerade_ipv4_fn)(struct sk_buff *skb, unsigned int hooknum, const struct nf_nat_range2 *range, const struct net_device *out);
static unsigned int (*nf_nat_masquerade_ipv6_fn)(struct sk_buff *skb, const struct nf_nat_range2 *range, const struct net_device *out);


/* FIXME: Multiple targets. --RR */
static __nocfi noinline int masquerade_tg_check(const struct xt_tgchk_param *par)
{
	const struct nf_nat_ipv4_multi_range_compat *mr = par->targinfo;

	if (mr->range[0].flags & NF_NAT_RANGE_MAP_IPS) {
		pr_debug("bad MAP_IPS.\n");
		return -EINVAL;
	}
	if (mr->rangesize != 1) {
		pr_debug("bad rangesize %u\n", mr->rangesize);
		return -EINVAL;
	}
	return nf_ct_netns_get_fn(par->net, par->family);
}

static __nocfi noinline unsigned int
masquerade_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	struct nf_nat_range2 range;
	const struct nf_nat_ipv4_multi_range_compat *mr;

	mr = par->targinfo;
	range.flags = mr->range[0].flags;
	range.min_proto = mr->range[0].min;
	range.max_proto = mr->range[0].max;

	return nf_nat_masquerade_ipv4_fn(skb, xt_hooknum(par), &range,
				      xt_out(par));
}

static __nocfi noinline void masquerade_tg_destroy(const struct xt_tgdtor_param *par)
{
	nf_ct_netns_put_fn(par->net, par->family);
}

#if IS_ENABLED(CONFIG_IPV6)
static __nocfi noinline unsigned int
masquerade_tg6(struct sk_buff *skb, const struct xt_action_param *par)
{
	return nf_nat_masquerade_ipv6_fn(skb, par->targinfo, xt_out(par));
}

static __nocfi noinline int masquerade_tg6_checkentry(const struct xt_tgchk_param *par)
{
	const struct nf_nat_range2 *range = par->targinfo;

	if (range->flags & NF_NAT_RANGE_MAP_IPS)
		return -EINVAL;

	return nf_ct_netns_get_fn(par->net, par->family);
}
#endif

static struct xt_target masquerade_tg_reg[] __read_mostly = {
	{
#if IS_ENABLED(CONFIG_IPV6)
		.name		= "MASQUERADE",
		.family		= NFPROTO_IPV6,
		.target		= masquerade_tg6,
		.targetsize	= sizeof(struct nf_nat_range),
		.table		= "nat",
		.hooks		= 1 << NF_INET_POST_ROUTING,
		.checkentry	= masquerade_tg6_checkentry,
		.destroy	= masquerade_tg_destroy,
		.me		= THIS_MODULE,
	}, {
#endif
		.name		= "MASQUERADE",
		.family		= NFPROTO_IPV4,
		.target		= masquerade_tg,
		.targetsize	= sizeof(struct nf_nat_ipv4_multi_range_compat),
		.table		= "nat",
		.hooks		= 1 << NF_INET_POST_ROUTING,
		.checkentry	= masquerade_tg_check,
		.destroy	= masquerade_tg_destroy,
		.me		= THIS_MODULE,
	}
};

int droid_lkm_misc_xt_MASQUERADE_init(void)
{
	int ret;

	nf_ct_netns_get_fn = (void *)droid_lkm_misc_sym("nf_ct_netns_get");
	if (!nf_ct_netns_get_fn) {
		droid_lkm_misc_report("xt/MASQUERADE", "unsupported",
				      "nf_ct_netns_get not resolved");
		return 1;
	}
	nf_ct_netns_put_fn = (void *)droid_lkm_misc_sym("nf_ct_netns_put");
	if (!nf_ct_netns_put_fn) {
		droid_lkm_misc_report("xt/MASQUERADE", "unsupported",
				      "nf_ct_netns_put not resolved");
		return 1;
	}
	nf_nat_masquerade_ipv4_fn = (void *)droid_lkm_misc_sym("nf_nat_masquerade_ipv4");
	if (!nf_nat_masquerade_ipv4_fn) {
		droid_lkm_misc_report("xt/MASQUERADE", "unsupported",
				      "nf_nat_masquerade_ipv4 not resolved");
		return 1;
	}
	nf_nat_masquerade_ipv6_fn = (void *)droid_lkm_misc_sym("nf_nat_masquerade_ipv6");
	if (!nf_nat_masquerade_ipv6_fn) {
		droid_lkm_misc_report("xt/MASQUERADE", "unsupported",
				      "nf_nat_masquerade_ipv6 not resolved");
		return 1;
	}
	xt_register_targets_fn = (void *)droid_lkm_misc_sym("xt_register_targets");
	if (!xt_register_targets_fn) {
		droid_lkm_misc_report("xt/MASQUERADE", "unsupported",
				      "xt_register_targets not resolved");
		return 1;
	}
	xt_unregister_targets_fn = (void *)droid_lkm_misc_sym("xt_unregister_targets");
	if (!xt_unregister_targets_fn) {
		droid_lkm_misc_report("xt/MASQUERADE", "unsupported",
				      "xt_unregister_targets not resolved");
		return 1;
	}

	ret = droid_lkm_xt_register_targets(masquerade_tg_reg, ARRAY_SIZE(masquerade_tg_reg));
	if (ret)
		return ret;

	droid_lkm_misc_report("xt/MASQUERADE", "ready", "MASQUERADE");
	return 0;
}

void droid_lkm_misc_xt_MASQUERADE_exit(void)
{
	droid_lkm_xt_unregister_targets(masquerade_tg_reg, ARRAY_SIZE(masquerade_tg_reg));
}
