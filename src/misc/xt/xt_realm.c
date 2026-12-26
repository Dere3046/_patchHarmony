// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <net/route.h>

#include <linux/netfilter_ipv4.h>
#include <linux/netfilter/xt_realm.h>
#include <linux/netfilter/x_tables.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_matches(...) droid_lkm_xt_register_matches(__VA_ARGS__)
#define xt_unregister_matches(...) droid_lkm_xt_unregister_matches(__VA_ARGS__)
static bool
realm_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_realm_info *info = par->matchinfo;
	const struct dst_entry *dst = skb_dst(skb);

	return (info->id == (dst->tclassid & info->mask)) ^ info->invert;
}

static struct xt_match realm_mt_reg __read_mostly = {
	.name		= "realm",
	.match		= realm_mt,
	.matchsize	= sizeof(struct xt_realm_info),
	.hooks		= (1 << NF_INET_POST_ROUTING) | (1 << NF_INET_FORWARD) |
			  (1 << NF_INET_LOCAL_OUT) | (1 << NF_INET_LOCAL_IN),
	.family		= NFPROTO_UNSPEC,
	.me		= THIS_MODULE
};

static bool droid_lkm_misc_xt_realm_up;

int droid_lkm_misc_xt_realm_init(void)
{
	int ret;

	ret = xt_register_matches(&realm_mt_reg, 1);
	if (ret) {
		droid_lkm_misc_warn("xt realm register failed: %d\n", ret);
		droid_lkm_misc_report("xt/realm", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_realm_up = true;
	droid_lkm_misc_report_counted("xt/realm", "match", 1);

	return 0;
}

void droid_lkm_misc_xt_realm_exit(void)
{
	if (!droid_lkm_misc_xt_realm_up)
		return;

	xt_unregister_matches(&realm_mt_reg, 1);
	droid_lkm_misc_xt_realm_up = false;
}
