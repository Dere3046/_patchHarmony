// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/spinlock.h>

#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_quota.h>
#include <linux/module.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_matches(...) droid_lkm_xt_register_matches(__VA_ARGS__)
#define xt_unregister_matches(...) droid_lkm_xt_unregister_matches(__VA_ARGS__)
struct xt_quota_priv {
	spinlock_t	lock;
	uint64_t	quota;
};

static bool
quota_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	struct xt_quota_info *q = (void *)par->matchinfo;
	struct xt_quota_priv *priv = q->master;
	bool ret = q->flags & XT_QUOTA_INVERT;

	spin_lock_bh(&priv->lock);
	if (priv->quota >= skb->len) {
		priv->quota -= skb->len;
		ret = !ret;
	} else {
		/* no packet passes from here on */
		priv->quota = 0;
	}
	spin_unlock_bh(&priv->lock);

	return ret;
}

static int quota_mt_check(const struct xt_mtchk_param *par)
{
	struct xt_quota_info *q = par->matchinfo;

	if (q->flags & ~XT_QUOTA_MASK)
		return -EINVAL;

	q->master = kmalloc(sizeof(*q->master), GFP_KERNEL);
	if (q->master == NULL)
		return -ENOMEM;

	spin_lock_init(&q->master->lock);
	q->master->quota = q->quota;
	return 0;
}

static void quota_mt_destroy(const struct xt_mtdtor_param *par)
{
	const struct xt_quota_info *q = par->matchinfo;

	kfree(q->master);
}

static struct xt_match quota_mt_reg __read_mostly = {
	.name		= "quota",
	.revision	= 0,
	.family		= NFPROTO_UNSPEC,
	.match		= quota_mt,
	.checkentry	= quota_mt_check,
	.destroy	= quota_mt_destroy,
	.matchsize	= sizeof(struct xt_quota_info),
	.usersize	= offsetof(struct xt_quota_info, master),
	.me		= THIS_MODULE,
};

static bool droid_lkm_misc_xt_quota_up;

int droid_lkm_misc_xt_quota_init(void)
{
	int ret;

	ret = xt_register_matches(&quota_mt_reg, 1);
	if (ret) {
		droid_lkm_misc_warn("xt quota register failed: %d\n", ret);
		droid_lkm_misc_report("xt/quota", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_quota_up = true;
	droid_lkm_misc_report_counted("xt/quota", "match", 1);

	return 0;
}

void droid_lkm_misc_xt_quota_exit(void)
{
	if (!droid_lkm_misc_xt_quota_up)
		return;

	xt_unregister_matches(&quota_mt_reg, 1);
	droid_lkm_misc_xt_quota_up = false;
}
