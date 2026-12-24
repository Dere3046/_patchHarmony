// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <net/checksum.h>

#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4/ipt_TTL.h>
#include <linux/netfilter_ipv6/ip6t_HL.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* the target half has no thunk in the shared table, so it is resolved here too */
__maybe_unused static int (*xt_register_targets_fn)(struct xt_target *target, unsigned int n);
__maybe_unused static void (*xt_unregister_targets_fn)(struct xt_target *target, unsigned int n);

static unsigned int
ttl_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	struct iphdr *iph;
	const struct ipt_TTL_info *info = par->targinfo;
	int new_ttl;

	if (skb_ensure_writable(skb, sizeof(*iph)))
		return NF_DROP;

	iph = ip_hdr(skb);

	switch (info->mode) {
	case IPT_TTL_SET:
		new_ttl = info->ttl;
		break;
	case IPT_TTL_INC:
		new_ttl = iph->ttl + info->ttl;
		if (new_ttl > 255)
			new_ttl = 255;
		break;
	case IPT_TTL_DEC:
		new_ttl = iph->ttl - info->ttl;
		if (new_ttl < 0)
			new_ttl = 0;
		break;
	default:
		new_ttl = iph->ttl;
		break;
	}

	if (new_ttl != iph->ttl) {
		csum_replace2(&iph->check, htons(iph->ttl << 8),
					   htons(new_ttl << 8));
		iph->ttl = new_ttl;
	}

	return XT_CONTINUE;
}

static unsigned int
hl_tg6(struct sk_buff *skb, const struct xt_action_param *par)
{
	struct ipv6hdr *ip6h;
	const struct ip6t_HL_info *info = par->targinfo;
	int new_hl;

	if (skb_ensure_writable(skb, sizeof(*ip6h)))
		return NF_DROP;

	ip6h = ipv6_hdr(skb);

	switch (info->mode) {
	case IP6T_HL_SET:
		new_hl = info->hop_limit;
		break;
	case IP6T_HL_INC:
		new_hl = ip6h->hop_limit + info->hop_limit;
		if (new_hl > 255)
			new_hl = 255;
		break;
	case IP6T_HL_DEC:
		new_hl = ip6h->hop_limit - info->hop_limit;
		if (new_hl < 0)
			new_hl = 0;
		break;
	default:
		new_hl = ip6h->hop_limit;
		break;
	}

	ip6h->hop_limit = new_hl;

	return XT_CONTINUE;
}

static int ttl_tg_check(const struct xt_tgchk_param *par)
{
	const struct ipt_TTL_info *info = par->targinfo;

	if (info->mode > IPT_TTL_MAXMODE)
		return -EINVAL;
	if (info->mode != IPT_TTL_SET && info->ttl == 0)
		return -EINVAL;
	return 0;
}

static int hl_tg6_check(const struct xt_tgchk_param *par)
{
	const struct ip6t_HL_info *info = par->targinfo;

	if (info->mode > IP6T_HL_MAXMODE)
		return -EINVAL;
	if (info->mode != IP6T_HL_SET && info->hop_limit == 0)
		return -EINVAL;
	return 0;
}

static struct xt_target hl_tg_reg[] __read_mostly = {
	{
		.name		= "TTL",
		.revision	= 0,
		.family		= NFPROTO_IPV4,
		.target		= ttl_tg,
		.targetsize	= sizeof(struct ipt_TTL_info),
		.table		= "mangle",
		.checkentry	= ttl_tg_check,
		.me		= THIS_MODULE,
	},
	{
		.name		= "HL",
		.revision	= 0,
		.family		= NFPROTO_IPV6,
		.target		= hl_tg6,
		.targetsize	= sizeof(struct ip6t_HL_info),
		.table		= "mangle",
		.checkentry	= hl_tg6_check,
		.me		= THIS_MODULE,
	},
};

int droid_lkm_misc_xt_HL_init(void)
{
	int ret;

	xt_register_targets_fn = (void *)droid_lkm_misc_sym("xt_register_targets");
	if (!xt_register_targets_fn) {
		droid_lkm_misc_report("xt/HL", "unsupported",
				      "xt_register_targets not resolved");
		return 1;
	}
	xt_unregister_targets_fn = (void *)droid_lkm_misc_sym("xt_unregister_targets");
	if (!xt_unregister_targets_fn) {
		droid_lkm_misc_report("xt/HL", "unsupported",
				      "xt_unregister_targets not resolved");
		return 1;
	}

	ret = droid_lkm_xt_register_targets(hl_tg_reg, ARRAY_SIZE(hl_tg_reg));
	if (ret)
		return ret;

	droid_lkm_misc_report("xt/HL", "ready", "TTL HL");
	return 0;
}

void droid_lkm_misc_xt_HL_exit(void)
{
	droid_lkm_xt_unregister_targets(hl_tg_reg, ARRAY_SIZE(hl_tg_reg));
}
