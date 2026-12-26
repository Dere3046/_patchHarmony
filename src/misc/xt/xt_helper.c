// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

/*
 * the ddk builds with CONFIG_NETFILTER_XTABLES_COMPAT and the device kernel without it,
 * the compat fields would move family to an offset the kernel does not read
 */
#undef CONFIG_NETFILTER_XTABLES_COMPAT

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/netfilter.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_helper.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_helper.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* the device trims its ksymtab, so every kernel symbol is resolved by name */
static int (*nf_ct_netns_get_fn)(struct net *net, u8 nfproto);
static void (*nf_ct_netns_put_fn)(struct net *net, u8 nfproto);



static bool
helper_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_helper_info *info = par->matchinfo;
	const struct nf_conn *ct;
	const struct nf_conn_help *master_help;
	const struct nf_conntrack_helper *helper;
	enum ip_conntrack_info ctinfo;
	bool ret = info->invert;

	ct = nf_ct_get(skb, &ctinfo);
	if (!ct || !ct->master)
		return ret;

	master_help = nfct_help(ct->master);
	if (!master_help)
		return ret;

	/* rcu_read_lock()ed by nf_hook_thresh */
	helper = rcu_dereference(master_help->helper);
	if (!helper)
		return ret;

	if (info->name[0] == '\0')
		ret = !ret;
	else
		ret ^= !strncmp(helper->name, info->name,
				strlen(helper->name));
	return ret;
}

static int helper_mt_check(const struct xt_mtchk_param *par)
{
	struct xt_helper_info *info = par->matchinfo;
	int ret;

	ret = nf_ct_netns_get_fn(par->net, par->family);
	if (ret < 0) {
		pr_info_ratelimited("cannot load conntrack support for proto=%u\n",
				    par->family);
		return ret;
	}
	info->name[sizeof(info->name) - 1] = '\0';
	return 0;
}

static void helper_mt_destroy(const struct xt_mtdtor_param *par)
{
	nf_ct_netns_put_fn(par->net, par->family);
}

static struct xt_match helper_mt_reg __read_mostly = {
	.name       = "helper",
	.revision   = 0,
	.family     = NFPROTO_UNSPEC,
	.checkentry = helper_mt_check,
	.match      = helper_mt,
	.destroy    = helper_mt_destroy,
	.matchsize  = sizeof(struct xt_helper_info),
	.me         = THIS_MODULE,
};

int droid_lkm_misc_xt_helper_init(void)
{
	int ret;

	nf_ct_netns_get_fn = droid_lkm_xt_ks.nf_ct_netns_get;
	if (!nf_ct_netns_get_fn) {
		droid_lkm_misc_report("xt/helper", "unsupported",
				      "nf_ct_netns_get not resolved");
		return 1;
	}
	nf_ct_netns_put_fn = droid_lkm_xt_ks.nf_ct_netns_put;
	if (!nf_ct_netns_put_fn) {
		droid_lkm_misc_report("xt/helper", "unsupported",
				      "nf_ct_netns_put not resolved");
		return 1;
	}

	ret = droid_lkm_xt_register_matches(&helper_mt_reg, 1);
	if (ret)
		return ret;

	droid_lkm_misc_report("xt/helper", "ready", "helper");
	return 0;
}

void droid_lkm_misc_xt_helper_exit(void)
{
	droid_lkm_xt_unregister_matches(&helper_mt_reg, 1);
}
