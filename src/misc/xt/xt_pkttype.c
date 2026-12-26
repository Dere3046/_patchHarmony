// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>

#include <linux/netfilter/xt_pkttype.h>
#include <linux/netfilter/x_tables.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_matches(...) droid_lkm_xt_register_matches(__VA_ARGS__)
#define xt_unregister_matches(...) droid_lkm_xt_unregister_matches(__VA_ARGS__)
static bool
pkttype_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_pkttype_info *info = par->matchinfo;
	u_int8_t type;

	if (skb->pkt_type != PACKET_LOOPBACK)
		type = skb->pkt_type;
	else if (xt_family(par) == NFPROTO_IPV4 &&
	    ipv4_is_multicast(ip_hdr(skb)->daddr))
		type = PACKET_MULTICAST;
	else if (xt_family(par) == NFPROTO_IPV6)
		type = PACKET_MULTICAST;
	else
		type = PACKET_BROADCAST;

	return (type == info->pkttype) ^ info->invert;
}

static struct xt_match pkttype_mt_reg __read_mostly = {
	.name		= "pkttype",
	.revision	= 0,
	.family		= NFPROTO_UNSPEC,
	.match		= pkttype_mt,
	.matchsize	= sizeof(struct xt_pkttype_info),
	.me		= THIS_MODULE,
};

static bool droid_lkm_misc_xt_pkttype_up;

int droid_lkm_misc_xt_pkttype_init(void)
{
	int ret;

	ret = xt_register_matches(&pkttype_mt_reg, 1);
	if (ret) {
		droid_lkm_misc_warn("xt pkttype register failed: %d\n", ret);
		droid_lkm_misc_report("xt/pkttype", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_pkttype_up = true;
	droid_lkm_misc_report_counted("xt/pkttype", "match", 1);

	return 0;
}

void droid_lkm_misc_xt_pkttype_exit(void)
{
	if (!droid_lkm_misc_xt_pkttype_up)
		return;

	xt_unregister_matches(&pkttype_mt_reg, 1);
	droid_lkm_misc_xt_pkttype_up = false;
}
