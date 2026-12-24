// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ported from net/netfilter/xt_CHECKSUM.c (android16-6.12).
 *
 * iptables module for the packet checksum mangling
 *
 * (C) 2002 by Harald Welte <laforge@netfilter.org>
 * (C) 2010 Red Hat, Inc.
 *
 * Author: Michael S. Tsirkin <mst@redhat.com>
 */

#include <linux/module.h>
#include <linux/skbuff.h>

#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_CHECKSUM.h>

#include <linux/netfilter_ipv4/ip_tables.h>
#include <linux/netfilter_ipv6/ip6_tables.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
struct droid_lkm_misc_xt_CHECKSUM_ksym {
	int (*xt_register_targets)(struct xt_target *target, unsigned int n);
	void (*xt_unregister_targets)(struct xt_target *target, unsigned int n);
	int (*skb_checksum_help)(struct sk_buff *skb);
};

static struct droid_lkm_misc_xt_CHECKSUM_ksym droid_lkm_misc_xt_CHECKSUM_ks;

#define xt_register_targets(...) droid_lkm_xt_register_targets(__VA_ARGS__)
#define xt_unregister_targets(...)						\
	droid_lkm_xt_unregister_targets(__VA_ARGS__)
#define skb_checksum_help(...)		droid_lkm_misc_xt_CHECKSUM_ks.skb_checksum_help(__VA_ARGS__)

static int droid_lkm_misc_xt_CHECKSUM_resolve(void)
{
	static const struct {
		const char *name;
		void **slot;
	} syms[] = {
		{ "xt_register_targets",
		  (void **)&droid_lkm_misc_xt_CHECKSUM_ks.xt_register_targets },
		{ "xt_unregister_targets",
		  (void **)&droid_lkm_misc_xt_CHECKSUM_ks.xt_unregister_targets },
		{ "skb_checksum_help",
		  (void **)&droid_lkm_misc_xt_CHECKSUM_ks.skb_checksum_help },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = (void *)droid_lkm_misc_sym(syms[i].name);
		if (!*syms[i].slot) {
			droid_lkm_misc_warn("xt_CHECKSUM: %s not found\n", syms[i].name);
			droid_lkm_misc_report("xt/CHECKSUM", "unsupported", syms[i].name);
			return -ENOENT;
		}
	}

	return 0;
}

static __nocfi noinline unsigned int
checksum_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	if (skb->ip_summed == CHECKSUM_PARTIAL && !skb_is_gso(skb))
		skb_checksum_help(skb);

	return XT_CONTINUE;
}

static int checksum_tg_check(const struct xt_tgchk_param *par)
{
	const struct xt_CHECKSUM_info *einfo = par->targinfo;
	const struct ip6t_ip6 *i6 = par->entryinfo;
	const struct ipt_ip *i4 = par->entryinfo;

	if (einfo->operation & ~XT_CHECKSUM_OP_FILL) {
		pr_info_ratelimited("unsupported CHECKSUM operation %x\n",
				    einfo->operation);
		return -EINVAL;
	}
	if (!einfo->operation)
		return -EINVAL;

	switch (par->family) {
	case NFPROTO_IPV4:
		if (i4->proto == IPPROTO_UDP &&
		    (i4->invflags & XT_INV_PROTO) == 0)
			return 0;
		break;
	case NFPROTO_IPV6:
		if ((i6->flags & IP6T_F_PROTO) &&
		    i6->proto == IPPROTO_UDP &&
		    (i6->invflags & XT_INV_PROTO) == 0)
			return 0;
		break;
	}

	pr_warn_once("CHECKSUM should be avoided.  If really needed, restrict with \"-p udp\" and only use in OUTPUT\n");
	return 0;
}

static struct xt_target checksum_tg_reg __read_mostly = {
	.name		= "CHECKSUM",
	.family		= NFPROTO_UNSPEC,
	.target		= checksum_tg,
	.targetsize	= sizeof(struct xt_CHECKSUM_info),
	.table		= "mangle",
	.checkentry	= checksum_tg_check,
	.me		= THIS_MODULE,
};

static bool droid_lkm_misc_xt_CHECKSUM_up;

int droid_lkm_misc_xt_CHECKSUM_init(void)
{
	int ret;

	/* a missing symbol is reported here, 1 tells the manifest to skip the file */
	if (droid_lkm_misc_xt_CHECKSUM_resolve())
		return 1;

	ret = xt_register_targets(&checksum_tg_reg, 1);
	if (ret)
		return ret;

	droid_lkm_misc_xt_CHECKSUM_up = true;
	droid_lkm_misc_report_counted("xt/CHECKSUM", "target", 1);

	return 0;
}

void droid_lkm_misc_xt_CHECKSUM_exit(void)
{
	if (!droid_lkm_misc_xt_CHECKSUM_up)
		return;

	xt_unregister_targets(&checksum_tg_reg, 1);
	droid_lkm_misc_xt_CHECKSUM_up = false;
}
