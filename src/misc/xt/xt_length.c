// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/ipv6.h>
#include <linux/version.h>
#include <net/ip.h>

#include <linux/netfilter/xt_length.h>
#include <linux/netfilter/x_tables.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

static bool
length_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_length_info *info = par->matchinfo;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 16, 0)
	u32 pktlen = skb_ip_totlen(skb);
#else
	u32 pktlen = ntohs(ip_hdr(skb)->tot_len);
#endif

	return (pktlen >= info->min && pktlen <= info->max) ^ info->invert;
}

static bool
length_mt6(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_length_info *info = par->matchinfo;
	u32 pktlen = skb->len;

	return (pktlen >= info->min && pktlen <= info->max) ^ info->invert;
}

static struct xt_match length_mt_reg[] __read_mostly = {
	{
		.name		= "length",
		.family		= NFPROTO_IPV4,
		.match		= length_mt,
		.matchsize	= sizeof(struct xt_length_info),
		.me		= THIS_MODULE,
	},
	{
		.name		= "length",
		.family		= NFPROTO_IPV6,
		.match		= length_mt6,
		.matchsize	= sizeof(struct xt_length_info),
		.me		= THIS_MODULE,
	},
};

int droid_lkm_misc_xt_length_init(void)
{
	int ret;

	ret = droid_lkm_xt_register_matches(length_mt_reg,
						    ARRAY_SIZE(length_mt_reg));
	if (ret)
		return ret;

	droid_lkm_misc_report("xt/length", "ready", "length");
	return 0;
}

void droid_lkm_misc_xt_length_exit(void)
{
	droid_lkm_xt_unregister_matches(length_mt_reg,
						ARRAY_SIZE(length_mt_reg));
}
