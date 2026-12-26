// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/gen_stats.h>

#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_rateest.h>
#include <net/netfilter/xt_rateest.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_matches(...) droid_lkm_xt_register_matches(__VA_ARGS__)
#define xt_unregister_matches(...) droid_lkm_xt_unregister_matches(__VA_ARGS__)
#define gen_estimator_read(...)		droid_lkm_misc_xt_rateest_ks.gen_estimator_read(__VA_ARGS__)

/* the estimator side lives in xt_RATEEST.c of this module, its symbols need no lookup */
bool droid_lkm_misc_xt_RATEEST_ready(void);

static struct {
	bool (*gen_estimator_read)(struct net_rate_estimator __rcu **ptr,
				   struct gnet_stats_rate_est64 *sample);
} droid_lkm_misc_xt_rateest_ks;

static bool droid_lkm_misc_xt_rateest_resolve(void)
{
	const struct {
		const char *name;
		void **slot;
		void *val;
	} syms[] = {
		{ "gen_estimator_read",	(void **)&droid_lkm_misc_xt_rateest_ks.gen_estimator_read, droid_lkm_xt_ks.gen_estimator_read },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = syms[i].val;
		if (!*syms[i].slot) {
			droid_lkm_misc_report("xt/rateest", "unsupported", syms[i].name);
			return false;
		}
	}

	return true;
}

static __nocfi noinline bool
xt_rateest_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_rateest_match_info *info = par->matchinfo;
	struct gnet_stats_rate_est64 sample = {0};
	u_int32_t bps1, bps2, pps1, pps2;
	bool ret = true;

	gen_estimator_read(&info->est1->rate_est, &sample);

	if (info->flags & XT_RATEEST_MATCH_DELTA) {
		bps1 = info->bps1 >= sample.bps ? info->bps1 - sample.bps : 0;
		pps1 = info->pps1 >= sample.pps ? info->pps1 - sample.pps : 0;
	} else {
		bps1 = sample.bps;
		pps1 = sample.pps;
	}

	if (info->flags & XT_RATEEST_MATCH_ABS) {
		bps2 = info->bps2;
		pps2 = info->pps2;
	} else {
		gen_estimator_read(&info->est2->rate_est, &sample);

		if (info->flags & XT_RATEEST_MATCH_DELTA) {
			bps2 = info->bps2 >= sample.bps ? info->bps2 - sample.bps : 0;
			pps2 = info->pps2 >= sample.pps ? info->pps2 - sample.pps : 0;
		} else {
			bps2 = sample.bps;
			pps2 = sample.pps;
		}
	}

	switch (info->mode) {
	case XT_RATEEST_MATCH_LT:
		if (info->flags & XT_RATEEST_MATCH_BPS)
			ret &= bps1 < bps2;
		if (info->flags & XT_RATEEST_MATCH_PPS)
			ret &= pps1 < pps2;
		break;
	case XT_RATEEST_MATCH_GT:
		if (info->flags & XT_RATEEST_MATCH_BPS)
			ret &= bps1 > bps2;
		if (info->flags & XT_RATEEST_MATCH_PPS)
			ret &= pps1 > pps2;
		break;
	case XT_RATEEST_MATCH_EQ:
		if (info->flags & XT_RATEEST_MATCH_BPS)
			ret &= bps1 == bps2;
		if (info->flags & XT_RATEEST_MATCH_PPS)
			ret &= pps1 == pps2;
		break;
	}

	ret ^= info->flags & XT_RATEEST_MATCH_INVERT ? true : false;
	return ret;
}

static int xt_rateest_mt_checkentry(const struct xt_mtchk_param *par)
{
	struct xt_rateest_match_info *info = par->matchinfo;
	struct xt_rateest *est1, *est2;
	int ret = -EINVAL;

	if (hweight32(info->flags & (XT_RATEEST_MATCH_ABS |
				     XT_RATEEST_MATCH_REL)) != 1)
		goto err1;

	if (!(info->flags & (XT_RATEEST_MATCH_BPS | XT_RATEEST_MATCH_PPS)))
		goto err1;

	switch (info->mode) {
	case XT_RATEEST_MATCH_EQ:
	case XT_RATEEST_MATCH_LT:
	case XT_RATEEST_MATCH_GT:
		break;
	default:
		goto err1;
	}

	ret  = -ENOENT;
	est1 = xt_rateest_lookup(par->net, info->name1);
	if (!est1)
		goto err1;

	est2 = NULL;
	if (info->flags & XT_RATEEST_MATCH_REL) {
		est2 = xt_rateest_lookup(par->net, info->name2);
		if (!est2)
			goto err2;
	}

	info->est1 = est1;
	info->est2 = est2;
	return 0;

err2:
	xt_rateest_put(par->net, est1);
err1:
	return ret;
}

static void xt_rateest_mt_destroy(const struct xt_mtdtor_param *par)
{
	struct xt_rateest_match_info *info = par->matchinfo;

	xt_rateest_put(par->net, info->est1);
	if (info->est2)
		xt_rateest_put(par->net, info->est2);
}

static struct xt_match xt_rateest_mt_reg __read_mostly = {
	.name		= "rateest",
	.revision	= 0,
	.family		= NFPROTO_UNSPEC,
	.match		= xt_rateest_mt,
	.checkentry	= xt_rateest_mt_checkentry,
	.destroy	= xt_rateest_mt_destroy,
	.matchsize	= sizeof(struct xt_rateest_match_info),
	.usersize	= offsetof(struct xt_rateest_match_info, est1),
	.me		= THIS_MODULE,
};

static bool droid_lkm_misc_xt_rateest_up;

int droid_lkm_misc_xt_rateest_init(void)
{
	int ret;

	if (!droid_lkm_misc_xt_rateest_resolve())
		return 1;

	/* the lookup names an estimator the RATEEST target owns */
	if (!droid_lkm_misc_xt_RATEEST_ready()) {
		droid_lkm_misc_report("xt/rateest", "unsupported", "RATEEST target absent");
		return 1;
	}

	ret = xt_register_matches(&xt_rateest_mt_reg, 1);
	if (ret) {
		droid_lkm_misc_warn("xt rateest register failed: %d\n", ret);
		droid_lkm_misc_report("xt/rateest", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_rateest_up = true;
	droid_lkm_misc_report_counted("xt/rateest", "match", 1);

	return 0;
}

void droid_lkm_misc_xt_rateest_exit(void)
{
	if (!droid_lkm_misc_xt_rateest_up)
		return;

	xt_unregister_matches(&xt_rateest_mt_reg, 1);
	droid_lkm_misc_xt_rateest_up = false;
}
