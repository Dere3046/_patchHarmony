// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <net/netfilter/nf_conntrack.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_state.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_matches(...) droid_lkm_xt_register_matches(__VA_ARGS__)
#define xt_unregister_matches(...) droid_lkm_xt_unregister_matches(__VA_ARGS__)
#define nf_ct_netns_get(...)		droid_lkm_misc_xt_state_ks.nf_ct_netns_get(__VA_ARGS__)
#define nf_ct_netns_put(...)		droid_lkm_misc_xt_state_ks.nf_ct_netns_put(__VA_ARGS__)

static struct {
	int (*nf_ct_netns_get)(struct net *net, u8 nfproto);
	void (*nf_ct_netns_put)(struct net *net, u8 nfproto);
} droid_lkm_misc_xt_state_ks;

static bool droid_lkm_misc_xt_state_resolve(void)
{
	const struct {
		const char *name;
		void **slot;
		void *val;
	} syms[] = {
		{ "nf_ct_netns_get",	(void **)&droid_lkm_misc_xt_state_ks.nf_ct_netns_get, droid_lkm_xt_ks.nf_ct_netns_get },
		{ "nf_ct_netns_put",	(void **)&droid_lkm_misc_xt_state_ks.nf_ct_netns_put, droid_lkm_xt_ks.nf_ct_netns_put },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = syms[i].val;
		if (!*syms[i].slot) {
			droid_lkm_misc_report("xt/state", "unsupported", syms[i].name);
			return false;
		}
	}

	return true;
}

static bool
state_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_state_info *sinfo = par->matchinfo;
	enum ip_conntrack_info ctinfo;
	unsigned int statebit;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);

	if (ct)
		statebit = XT_STATE_BIT(ctinfo);
	else if (ctinfo == IP_CT_UNTRACKED)
		statebit = XT_STATE_UNTRACKED;
	else
		statebit = XT_STATE_INVALID;

	return (sinfo->statemask & statebit);
}

static __nocfi noinline int state_mt_check(const struct xt_mtchk_param *par)
{
	int ret;

	ret = nf_ct_netns_get(par->net, par->family);
	if (ret < 0)
		pr_info_ratelimited("cannot load conntrack support for proto=%u\n",
				    par->family);
	return ret;
}

static __nocfi noinline void state_mt_destroy(const struct xt_mtdtor_param *par)
{
	nf_ct_netns_put(par->net, par->family);
}

static struct xt_match state_mt_reg __read_mostly = {
	.name		= "state",
	.family		= NFPROTO_UNSPEC,
	.checkentry	= state_mt_check,
	.match		= state_mt,
	.destroy	= state_mt_destroy,
	.matchsize	= sizeof(struct xt_state_info),
	.me		= THIS_MODULE,
};

static bool droid_lkm_misc_xt_state_up;

int droid_lkm_misc_xt_state_init(void)
{
	int ret;

	if (!droid_lkm_misc_xt_state_resolve())
		return 1;

	ret = xt_register_matches(&state_mt_reg, 1);
	if (ret) {
		droid_lkm_misc_warn("xt state register failed: %d\n", ret);
		droid_lkm_misc_report("xt/state", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_state_up = true;
	droid_lkm_misc_report_counted("xt/state", "match", 1);

	return 0;
}

void droid_lkm_misc_xt_state_exit(void)
{
	if (!droid_lkm_misc_xt_state_up)
		return;

	xt_unregister_matches(&state_mt_reg, 1);
	droid_lkm_misc_xt_state_up = false;
}
