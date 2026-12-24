// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ported from net/netfilter/xt_CLASSIFY.c (android16-6.12).
 *
 * This is a module which is used for setting the skb->priority field
 * of an skb for qdisc classification.
 *
 * (C) 2001-2002 Patrick McHardy <kaber@trash.net>
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <net/checksum.h>

#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_CLASSIFY.h>
#include <linux/netfilter_arp.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
struct droid_lkm_misc_xt_CLASSIFY_ksym {
	int (*xt_register_targets)(struct xt_target *target, unsigned int n);
	void (*xt_unregister_targets)(struct xt_target *target, unsigned int n);
};

static struct droid_lkm_misc_xt_CLASSIFY_ksym droid_lkm_misc_xt_CLASSIFY_ks;

#define xt_register_targets(...) droid_lkm_xt_register_targets(__VA_ARGS__)
#define xt_unregister_targets(...) droid_lkm_xt_unregister_targets(__VA_ARGS__)
static int droid_lkm_misc_xt_CLASSIFY_resolve(void)
{
	static const struct {
		const char *name;
		void **slot;
	} syms[] = {
		{ "xt_register_targets",
		  (void **)&droid_lkm_misc_xt_CLASSIFY_ks.xt_register_targets },
		{ "xt_unregister_targets",
		  (void **)&droid_lkm_misc_xt_CLASSIFY_ks.xt_unregister_targets },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = (void *)droid_lkm_misc_sym(syms[i].name);
		if (!*syms[i].slot) {
			droid_lkm_misc_warn("xt_CLASSIFY: %s not found\n", syms[i].name);
			droid_lkm_misc_report("xt/CLASSIFY", "unsupported", syms[i].name);
			return -ENOENT;
		}
	}

	return 0;
}

static unsigned int
classify_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_classify_target_info *clinfo = par->targinfo;

	skb->priority = clinfo->priority;
	return XT_CONTINUE;
}

static struct xt_target classify_tg_reg[] __read_mostly = {
	{
		.name       = "CLASSIFY",
		.revision   = 0,
		.family     = NFPROTO_UNSPEC,
		.hooks      = (1 << NF_INET_LOCAL_OUT) | (1 << NF_INET_FORWARD) |
		              (1 << NF_INET_POST_ROUTING),
		.target     = classify_tg,
		.targetsize = sizeof(struct xt_classify_target_info),
		.me         = THIS_MODULE,
	},
	{
		.name       = "CLASSIFY",
		.revision   = 0,
		.family     = NFPROTO_ARP,
		.hooks      = (1 << NF_ARP_OUT) | (1 << NF_ARP_FORWARD),
		.target     = classify_tg,
		.targetsize = sizeof(struct xt_classify_target_info),
		.me         = THIS_MODULE,
	},
};

static bool droid_lkm_misc_xt_CLASSIFY_up;

int droid_lkm_misc_xt_CLASSIFY_init(void)
{
	int ret;

	/* a missing symbol is reported here, 1 tells the manifest to skip the file */
	if (droid_lkm_misc_xt_CLASSIFY_resolve())
		return 1;

	ret = xt_register_targets(classify_tg_reg, ARRAY_SIZE(classify_tg_reg));
	if (ret)
		return ret;

	droid_lkm_misc_xt_CLASSIFY_up = true;
	droid_lkm_misc_report_counted("xt/CLASSIFY", "targets", ARRAY_SIZE(classify_tg_reg));

	return 0;
}

void droid_lkm_misc_xt_CLASSIFY_exit(void)
{
	if (!droid_lkm_misc_xt_CLASSIFY_up)
		return;

	xt_unregister_targets(classify_tg_reg, ARRAY_SIZE(classify_tg_reg));
	droid_lkm_misc_xt_CLASSIFY_up = false;
}
