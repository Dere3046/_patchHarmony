// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ported from net/netfilter/xt_CONNSECMARK.c (android16-6.12).
 *
 * This module is used to copy security markings from packets
 * to connections, and restore security markings from connections
 * back to packets.  This would normally be performed in conjunction
 * with the SECMARK target and state match.
 *
 * Based somewhat on CONNMARK:
 *   Copyright (C) 2002,2004 MARA Systems AB <https://www.marasystems.com>
 *    by Henrik Nordstrom <hno@marasystems.com>
 *
 * (C) 2006,2008 Red Hat, Inc., James Morris <jmorris@redhat.com>
 */

/*
 * the ddk builds with CONFIG_NETFILTER_XTABLES_COMPAT and the device kernel without it,
 * the compat fields would move family to an offset the kernel does not read
 */
#undef CONFIG_NETFILTER_XTABLES_COMPAT

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_CONNSECMARK.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_ecache.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
struct droid_lkm_misc_xt_CONNSECMARK_ksym {
	int (*nf_ct_netns_get)(struct net *net, u8 nfproto);
	void (*nf_ct_netns_put)(struct net *net, u8 nfproto);
};

static struct droid_lkm_misc_xt_CONNSECMARK_ksym droid_lkm_misc_xt_CONNSECMARK_ks;

#define nf_ct_netns_get(...)		droid_lkm_misc_xt_CONNSECMARK_ks.nf_ct_netns_get(__VA_ARGS__)
#define nf_ct_netns_put(...)		droid_lkm_misc_xt_CONNSECMARK_ks.nf_ct_netns_put(__VA_ARGS__)

static int droid_lkm_misc_xt_CONNSECMARK_resolve(void)
{
	const struct {
		const char *name;
		void **slot;
		void *val;
	} syms[] = {
		{ "nf_ct_netns_get",
		  (void **)&droid_lkm_misc_xt_CONNSECMARK_ks.nf_ct_netns_get, droid_lkm_xt_ks.nf_ct_netns_get },
		{ "nf_ct_netns_put",
		  (void **)&droid_lkm_misc_xt_CONNSECMARK_ks.nf_ct_netns_put, droid_lkm_xt_ks.nf_ct_netns_put },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = syms[i].val;
		if (!*syms[i].slot) {
			droid_lkm_misc_warn("xt_CONNSECMARK: %s not found\n",
					    syms[i].name);
			droid_lkm_misc_report("xt/CONNSECMARK", "unsupported",
					      syms[i].name);
			return -ENOENT;
		}
	}

	return 0;
}

/*
 * If the packet has a security mark and the connection does not, copy
 * the security mark from the packet to the connection.
 */
static void secmark_save(const struct sk_buff *skb)
{
	if (skb->secmark) {
		struct nf_conn *ct;
		enum ip_conntrack_info ctinfo;

		ct = nf_ct_get(skb, &ctinfo);
		if (ct && !ct->secmark) {
			ct->secmark = skb->secmark;
			nf_conntrack_event_cache(IPCT_SECMARK, ct);
		}
	}
}

/*
 * If packet has no security mark, and the connection does, restore the
 * security mark from the connection to the packet.
 */
static void secmark_restore(struct sk_buff *skb)
{
	if (!skb->secmark) {
		const struct nf_conn *ct;
		enum ip_conntrack_info ctinfo;

		ct = nf_ct_get(skb, &ctinfo);
		if (ct && ct->secmark)
			skb->secmark = ct->secmark;
	}
}

static unsigned int
connsecmark_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_connsecmark_target_info *info = par->targinfo;

	switch (info->mode) {
	case CONNSECMARK_SAVE:
		secmark_save(skb);
		break;

	case CONNSECMARK_RESTORE:
		secmark_restore(skb);
		break;

	default:
		BUG();
	}

	return XT_CONTINUE;
}

static int connsecmark_tg_check(const struct xt_tgchk_param *par)
{
	const struct xt_connsecmark_target_info *info = par->targinfo;
	int ret;

	if (strcmp(par->table, "mangle") != 0 &&
	    strcmp(par->table, "security") != 0) {
		pr_info_ratelimited("only valid in \'mangle\' or \'security\' table, not \'%s\'\n",
				    par->table);
		return -EINVAL;
	}

	switch (info->mode) {
	case CONNSECMARK_SAVE:
	case CONNSECMARK_RESTORE:
		break;

	default:
		pr_info_ratelimited("invalid mode: %hu\n", info->mode);
		return -EINVAL;
	}

	ret = nf_ct_netns_get(par->net, par->family);
	if (ret < 0)
		pr_info_ratelimited("cannot load conntrack support for proto=%u\n",
				    par->family);
	return ret;
}

static void connsecmark_tg_destroy(const struct xt_tgdtor_param *par)
{
	nf_ct_netns_put(par->net, par->family);
}

static struct xt_target connsecmark_tg_reg __read_mostly = {
	.name       = "CONNSECMARK",
	.revision   = 0,
	.family     = NFPROTO_UNSPEC,
	.checkentry = connsecmark_tg_check,
	.destroy    = connsecmark_tg_destroy,
	.target     = connsecmark_tg,
	.targetsize = sizeof(struct xt_connsecmark_target_info),
	.me         = THIS_MODULE,
};

static bool droid_lkm_misc_xt_CONNSECMARK_up;

int droid_lkm_misc_xt_CONNSECMARK_init(void)
{
	int ret;

	/* a missing symbol is reported here, 1 tells the manifest to skip the file */
	if (droid_lkm_misc_xt_CONNSECMARK_resolve())
		return 1;

	ret = droid_lkm_xt_register_targets(&connsecmark_tg_reg, 1);
	if (ret)
		return ret;

	droid_lkm_misc_xt_CONNSECMARK_up = true;
	droid_lkm_misc_report_counted("xt/CONNSECMARK", "target", 1);

	return 0;
}

void droid_lkm_misc_xt_CONNSECMARK_exit(void)
{
	if (!droid_lkm_misc_xt_CONNSECMARK_up)
		return;

	droid_lkm_xt_unregister_targets(&connsecmark_tg_reg, 1);
	droid_lkm_misc_xt_CONNSECMARK_up = false;
}
