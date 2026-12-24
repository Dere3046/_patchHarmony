// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ported from net/netfilter/xt_DSCP.c (android16-6.12).
 *
 * x_tables module for setting the IPv4/IPv6 DSCP field, Version 1.8
 *
 * (C) 2002 by Harald Welte <laforge@netfilter.org>
 * based on ipt_FTOS.c (C) 2000 by Matthew G. Marsh <mgm@paktronix.com>
 *
 * See RFC2474 for a description of the DSCP field within the IP Header.
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <net/dsfield.h>

#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_DSCP.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

#define XT_DSCP_ECN_MASK	3u

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
struct droid_lkm_misc_xt_DSCP_ksym {
	int (*xt_register_targets)(struct xt_target *target, unsigned int n);
	void (*xt_unregister_targets)(struct xt_target *target, unsigned int n);
	int (*skb_ensure_writable)(struct sk_buff *skb, unsigned int write_len);
};

static struct droid_lkm_misc_xt_DSCP_ksym droid_lkm_misc_xt_DSCP_ks;

#define xt_register_targets(...) droid_lkm_xt_register_targets(__VA_ARGS__)
#define xt_unregister_targets(...) droid_lkm_xt_unregister_targets(__VA_ARGS__)
#define skb_ensure_writable(...)	droid_lkm_misc_xt_DSCP_ks.skb_ensure_writable(__VA_ARGS__)

static int droid_lkm_misc_xt_DSCP_resolve(void)
{
	static const struct {
		const char *name;
		void **slot;
	} syms[] = {
		{ "xt_register_targets",
		  (void **)&droid_lkm_misc_xt_DSCP_ks.xt_register_targets },
		{ "xt_unregister_targets",
		  (void **)&droid_lkm_misc_xt_DSCP_ks.xt_unregister_targets },
		{ "skb_ensure_writable",
		  (void **)&droid_lkm_misc_xt_DSCP_ks.skb_ensure_writable },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = (void *)droid_lkm_misc_sym(syms[i].name);
		if (!*syms[i].slot) {
			droid_lkm_misc_warn("xt_DSCP: %s not found\n", syms[i].name);
			droid_lkm_misc_report("xt/DSCP", "unsupported", syms[i].name);
			return -ENOENT;
		}
	}

	return 0;
}

static __nocfi noinline unsigned int
dscp_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_DSCP_info *dinfo = par->targinfo;
	u_int8_t dscp = ipv4_get_dsfield(ip_hdr(skb)) >> XT_DSCP_SHIFT;

	if (dscp != dinfo->dscp) {
		if (skb_ensure_writable(skb, sizeof(struct iphdr)))
			return NF_DROP;

		ipv4_change_dsfield(ip_hdr(skb), XT_DSCP_ECN_MASK,
				    dinfo->dscp << XT_DSCP_SHIFT);

	}
	return XT_CONTINUE;
}

static __nocfi noinline unsigned int
dscp_tg6(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_DSCP_info *dinfo = par->targinfo;
	u_int8_t dscp = ipv6_get_dsfield(ipv6_hdr(skb)) >> XT_DSCP_SHIFT;

	if (dscp != dinfo->dscp) {
		if (skb_ensure_writable(skb, sizeof(struct ipv6hdr)))
			return NF_DROP;

		ipv6_change_dsfield(ipv6_hdr(skb), XT_DSCP_ECN_MASK,
				    dinfo->dscp << XT_DSCP_SHIFT);
	}
	return XT_CONTINUE;
}

static int dscp_tg_check(const struct xt_tgchk_param *par)
{
	const struct xt_DSCP_info *info = par->targinfo;

	if (info->dscp > XT_DSCP_MAX)
		return -EDOM;
	return 0;
}

static __nocfi noinline unsigned int
tos_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_tos_target_info *info = par->targinfo;
	struct iphdr *iph = ip_hdr(skb);
	u_int8_t orig, nv;

	orig = ipv4_get_dsfield(iph);
	nv   = (orig & ~info->tos_mask) ^ info->tos_value;

	if (orig != nv) {
		if (skb_ensure_writable(skb, sizeof(struct iphdr)))
			return NF_DROP;
		iph = ip_hdr(skb);
		ipv4_change_dsfield(iph, 0, nv);
	}

	return XT_CONTINUE;
}

static __nocfi noinline unsigned int
tos_tg6(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_tos_target_info *info = par->targinfo;
	struct ipv6hdr *iph = ipv6_hdr(skb);
	u_int8_t orig, nv;

	orig = ipv6_get_dsfield(iph);
	nv   = (orig & ~info->tos_mask) ^ info->tos_value;

	if (orig != nv) {
		if (skb_ensure_writable(skb, sizeof(struct iphdr)))
			return NF_DROP;
		iph = ipv6_hdr(skb);
		ipv6_change_dsfield(iph, 0, nv);
	}

	return XT_CONTINUE;
}

static struct xt_target dscp_tg_reg[] __read_mostly = {
	{
		.name		= "DSCP",
		.family		= NFPROTO_IPV4,
		.checkentry	= dscp_tg_check,
		.target		= dscp_tg,
		.targetsize	= sizeof(struct xt_DSCP_info),
		.table		= "mangle",
		.me		= THIS_MODULE,
	},
	{
		.name		= "DSCP",
		.family		= NFPROTO_IPV6,
		.checkentry	= dscp_tg_check,
		.target		= dscp_tg6,
		.targetsize	= sizeof(struct xt_DSCP_info),
		.table		= "mangle",
		.me		= THIS_MODULE,
	},
	{
		.name		= "TOS",
		.revision	= 1,
		.family		= NFPROTO_IPV4,
		.table		= "mangle",
		.target		= tos_tg,
		.targetsize	= sizeof(struct xt_tos_target_info),
		.me		= THIS_MODULE,
	},
	{
		.name		= "TOS",
		.revision	= 1,
		.family		= NFPROTO_IPV6,
		.table		= "mangle",
		.target		= tos_tg6,
		.targetsize	= sizeof(struct xt_tos_target_info),
		.me		= THIS_MODULE,
	},
};

static bool droid_lkm_misc_xt_DSCP_up;

int droid_lkm_misc_xt_DSCP_init(void)
{
	int ret;

	/* a missing symbol is reported here, 1 tells the manifest to skip the file */
	if (droid_lkm_misc_xt_DSCP_resolve())
		return 1;

	ret = xt_register_targets(dscp_tg_reg, ARRAY_SIZE(dscp_tg_reg));
	if (ret)
		return ret;

	droid_lkm_misc_xt_DSCP_up = true;
	droid_lkm_misc_report_counted("xt/DSCP", "targets", ARRAY_SIZE(dscp_tg_reg));

	return 0;
}

void droid_lkm_misc_xt_DSCP_exit(void)
{
	if (!droid_lkm_misc_xt_DSCP_up)
		return;

	xt_unregister_targets(dscp_tg_reg, ARRAY_SIZE(dscp_tg_reg));
	droid_lkm_misc_xt_DSCP_up = false;
}
