// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/skbuff.h>

#include <linux/netfilter/xt_mark.h>
#include <linux/netfilter/x_tables.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* the target half has no thunk in the shared table, so it is resolved here too */
__maybe_unused static int (*xt_register_targets_fn)(struct xt_target *target, unsigned int n);
__maybe_unused static void (*xt_unregister_targets_fn)(struct xt_target *target, unsigned int n);

static unsigned int
mark_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_mark_tginfo2 *info = par->targinfo;

	skb->mark = (skb->mark & ~info->mask) ^ info->mark;
	return XT_CONTINUE;
}

static bool
mark_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_mark_mtinfo1 *info = par->matchinfo;

	return ((skb->mark & info->mask) == info->mark) ^ info->invert;
}

static struct xt_target mark_tg_reg __read_mostly = {
	.name		= "MARK",
	.revision	= 2,
	.family		= NFPROTO_UNSPEC,
	.target		= mark_tg,
	.targetsize	= sizeof(struct xt_mark_tginfo2),
	.me		= THIS_MODULE,
};

static struct xt_match mark_mt_reg __read_mostly = {
	.name		= "mark",
	.revision	= 1,
	.family		= NFPROTO_UNSPEC,
	.match		= mark_mt,
	.matchsize	= sizeof(struct xt_mark_mtinfo1),
	.me		= THIS_MODULE,
};

int droid_lkm_misc_xt_mark_init(void)
{
	int ret;

	xt_register_targets_fn = (void *)droid_lkm_misc_sym("xt_register_targets");
	if (!xt_register_targets_fn) {
		droid_lkm_misc_report("xt/mark", "unsupported",
				      "xt_register_targets not resolved");
		return 1;
	}
	xt_unregister_targets_fn = (void *)droid_lkm_misc_sym("xt_unregister_targets");
	if (!xt_unregister_targets_fn) {
		droid_lkm_misc_report("xt/mark", "unsupported",
				      "xt_unregister_targets not resolved");
		return 1;
	}

	ret = droid_lkm_xt_register_targets(&mark_tg_reg, 1);
	if (ret)
		return ret;

	ret = droid_lkm_xt_register_matches(&mark_mt_reg, 1);
	if (ret) {
		droid_lkm_xt_unregister_targets(&mark_tg_reg, 1);
		return ret;
	}

	droid_lkm_misc_report("xt/mark", "ready", "mark MARK");
	return 0;
}

void droid_lkm_misc_xt_mark_exit(void)
{
	droid_lkm_xt_unregister_matches(&mark_mt_reg, 1);
	droid_lkm_xt_unregister_targets(&mark_tg_reg, 1);
}
