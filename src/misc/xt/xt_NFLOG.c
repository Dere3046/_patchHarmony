// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/init.h>
#include <linux/skbuff.h>

#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_NFLOG.h>
#include <net/netfilter/nf_log.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* the target registration entry points have no thunk in the shared table */
__maybe_unused static int (*xt_register_targets_fn)(struct xt_target *target, unsigned int n);
__maybe_unused static void (*xt_unregister_targets_fn)(struct xt_target *target, unsigned int n);

/* the device trims its ksymtab, so every kernel symbol is resolved by name */
static void (*nf_log_packet_fn)(struct net *net, u_int8_t pf, unsigned int hooknum, const struct sk_buff *skb, const struct net_device *in, const struct net_device *out, const struct nf_loginfo *li, const char *fmt, ...);
static int (*nf_logger_find_get_fn)(int pf, enum nf_log_type type);
static void (*nf_logger_put_fn)(int pf, enum nf_log_type type);


static __nocfi noinline unsigned int
nflog_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_nflog_info *info = par->targinfo;
	struct net *net = xt_net(par);
	struct nf_loginfo li;

	li.type		     = NF_LOG_TYPE_ULOG;
	li.u.ulog.copy_len   = info->len;
	li.u.ulog.group	     = info->group;
	li.u.ulog.qthreshold = info->threshold;
	li.u.ulog.flags	     = 0;

	if (info->flags & XT_NFLOG_F_COPY_LEN)
		li.u.ulog.flags |= NF_LOG_F_COPY_LEN;

	nf_log_packet_fn(net, xt_family(par), xt_hooknum(par), skb, xt_in(par),
		      xt_out(par), &li, "%s", info->prefix);

	return XT_CONTINUE;
}

static __nocfi noinline int nflog_tg_check(const struct xt_tgchk_param *par)
{
	const struct xt_nflog_info *info = par->targinfo;
	int ret;

	if (info->flags & ~XT_NFLOG_MASK)
		return -EINVAL;
	if (info->prefix[sizeof(info->prefix) - 1] != '\0')
		return -EINVAL;

	ret = nf_logger_find_get_fn(par->family, NF_LOG_TYPE_ULOG);
	if (ret != 0 && !par->nft_compat) {
		request_module("%s", "nfnetlink_log");

		ret = nf_logger_find_get_fn(par->family, NF_LOG_TYPE_ULOG);
	}

	return ret;
}

static __nocfi noinline void nflog_tg_destroy(const struct xt_tgdtor_param *par)
{
	nf_logger_put_fn(par->family, NF_LOG_TYPE_ULOG);
}

static struct xt_target nflog_tg_reg __read_mostly = {
	.name       = "NFLOG",
	.revision   = 0,
	.family     = NFPROTO_UNSPEC,
	.checkentry = nflog_tg_check,
	.destroy    = nflog_tg_destroy,
	.target     = nflog_tg,
	.targetsize = sizeof(struct xt_nflog_info),
	.me         = THIS_MODULE,
};

int droid_lkm_misc_xt_NFLOG_init(void)
{
	int ret;

	nf_log_packet_fn = (void *)droid_lkm_misc_sym("nf_log_packet");
	if (!nf_log_packet_fn) {
		droid_lkm_misc_report("xt/NFLOG", "unsupported",
				      "nf_log_packet not resolved");
		return 1;
	}
	nf_logger_find_get_fn = (void *)droid_lkm_misc_sym("nf_logger_find_get");
	if (!nf_logger_find_get_fn) {
		droid_lkm_misc_report("xt/NFLOG", "unsupported",
				      "nf_logger_find_get not resolved");
		return 1;
	}
	nf_logger_put_fn = (void *)droid_lkm_misc_sym("nf_logger_put");
	if (!nf_logger_put_fn) {
		droid_lkm_misc_report("xt/NFLOG", "unsupported",
				      "nf_logger_put not resolved");
		return 1;
	}
	xt_register_targets_fn = (void *)droid_lkm_misc_sym("xt_register_targets");
	if (!xt_register_targets_fn) {
		droid_lkm_misc_report("xt/NFLOG", "unsupported",
				      "xt_register_targets not resolved");
		return 1;
	}
	xt_unregister_targets_fn = (void *)droid_lkm_misc_sym("xt_unregister_targets");
	if (!xt_unregister_targets_fn) {
		droid_lkm_misc_report("xt/NFLOG", "unsupported",
				      "xt_unregister_targets not resolved");
		return 1;
	}

	ret = droid_lkm_xt_register_targets(&nflog_tg_reg, 1);
	if (ret)
		return ret;

	droid_lkm_misc_report("xt/NFLOG", "ready", "NFLOG");
	return 0;
}

void droid_lkm_misc_xt_NFLOG_exit(void)
{
	droid_lkm_xt_unregister_targets(&nflog_tg_reg, 1);
}
