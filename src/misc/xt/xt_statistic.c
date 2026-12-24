// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/init.h>
#include <linux/spinlock.h>
#include <linux/skbuff.h>
#include <linux/net.h>
#include <linux/slab.h>

#include <linux/netfilter/xt_statistic.h>
#include <linux/netfilter/x_tables.h>
#include <linux/module.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_matches(...) droid_lkm_xt_register_matches(__VA_ARGS__)
#define xt_unregister_matches(...) droid_lkm_xt_unregister_matches(__VA_ARGS__)
struct xt_statistic_priv {
	atomic_t count;
} ____cacheline_aligned_in_smp;

static bool
statistic_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_statistic_info *info = par->matchinfo;
	bool ret = info->flags & XT_STATISTIC_INVERT;
	int nval, oval;

	switch (info->mode) {
	case XT_STATISTIC_MODE_RANDOM:
		if ((get_random_u32() & 0x7FFFFFFF) < info->u.random.probability)
			ret = !ret;
		break;
	case XT_STATISTIC_MODE_NTH:
		do {
			oval = atomic_read(&info->master->count);
			nval = (oval == info->u.nth.every) ? 0 : oval + 1;
		} while (atomic_cmpxchg(&info->master->count, oval, nval) != oval);
		if (nval == 0)
			ret = !ret;
		break;
	}

	return ret;
}

static int statistic_mt_check(const struct xt_mtchk_param *par)
{
	struct xt_statistic_info *info = par->matchinfo;

	if (info->mode > XT_STATISTIC_MODE_MAX ||
	    info->flags & ~XT_STATISTIC_MASK)
		return -EINVAL;

	info->master = kzalloc(sizeof(*info->master), GFP_KERNEL);
	if (info->master == NULL)
		return -ENOMEM;
	atomic_set(&info->master->count, info->u.nth.count);

	return 0;
}

static void statistic_mt_destroy(const struct xt_mtdtor_param *par)
{
	const struct xt_statistic_info *info = par->matchinfo;

	kfree(info->master);
}

static struct xt_match xt_statistic_mt_reg __read_mostly = {
	.name		= "statistic",
	.revision	= 0,
	.family		= NFPROTO_UNSPEC,
	.match		= statistic_mt,
	.checkentry	= statistic_mt_check,
	.destroy	= statistic_mt_destroy,
	.matchsize	= sizeof(struct xt_statistic_info),
	.usersize	= offsetof(struct xt_statistic_info, master),
	.me		= THIS_MODULE,
};

static bool droid_lkm_misc_xt_statistic_up;

int droid_lkm_misc_xt_statistic_init(void)
{
	int ret;

	ret = xt_register_matches(&xt_statistic_mt_reg, 1);
	if (ret) {
		droid_lkm_misc_warn("xt statistic register failed: %d\n", ret);
		droid_lkm_misc_report("xt/statistic", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_statistic_up = true;
	droid_lkm_misc_report_counted("xt/statistic", "match", 1);

	return 0;
}

void droid_lkm_misc_xt_statistic_exit(void)
{
	if (!droid_lkm_misc_xt_statistic_up)
		return;

	xt_unregister_matches(&xt_statistic_mt_reg, 1);
	droid_lkm_misc_xt_statistic_up = false;
}
