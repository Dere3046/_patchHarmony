// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ported from net/netfilter/xt_comment.c (android16-6.12).
 *
 * Implements a dummy match to allow attaching comments to rules
 *
 * 2003-05-13 Brad Fisher (brad@info-link.net)
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_comment.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_matches(...) droid_lkm_xt_register_matches(__VA_ARGS__)
#define xt_unregister_matches(...) droid_lkm_xt_unregister_matches(__VA_ARGS__)
static bool
comment_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	/* We always match */
	return true;
}

static struct xt_match comment_mt_reg __read_mostly = {
	.name      = "comment",
	.revision  = 0,
	.family    = NFPROTO_UNSPEC,
	.match     = comment_mt,
	.matchsize = sizeof(struct xt_comment_info),
	.me        = THIS_MODULE,
};

int droid_lkm_misc_xt_comment_init(void)
{
	int ret;

	ret = xt_register_matches(&comment_mt_reg, 1);
	if (ret)
		return ret;

	droid_lkm_misc_report_counted("xt/comment", "match", 1);

	return 0;
}

void droid_lkm_misc_xt_comment_exit(void)
{
	xt_unregister_matches(&comment_mt_reg, 1);
}
