// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/spinlock.h>
#include <linux/skbuff.h>
#include <linux/if_arp.h>
#include <linux/ip.h>
#include <net/ipv6.h>
#include <net/icmp.h>
#include <net/udp.h>
#include <net/tcp.h>
#include <net/route.h>

#include <linux/netfilter.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_LOG.h>
#include <linux/netfilter_ipv6/ip6_tables.h>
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
log_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_log_info *loginfo = par->targinfo;
	struct net *net = xt_net(par);
	struct nf_loginfo li;

	li.type = NF_LOG_TYPE_LOG;
	li.u.log.level = loginfo->level;
	li.u.log.logflags = loginfo->logflags;

	nf_log_packet_fn(net, xt_family(par), xt_hooknum(par), skb, xt_in(par),
		      xt_out(par), &li, "%s", loginfo->prefix);
	return XT_CONTINUE;
}

static __nocfi noinline int log_tg_check(const struct xt_tgchk_param *par)
{
	const struct xt_log_info *loginfo = par->targinfo;
	int ret;

	if (par->family != NFPROTO_IPV4 && par->family != NFPROTO_IPV6)
		return -EINVAL;

	if (loginfo->level >= 8) {
		pr_debug("level %u >= 8\n", loginfo->level);
		return -EINVAL;
	}

	if (loginfo->prefix[sizeof(loginfo->prefix)-1] != '\0') {
		pr_debug("prefix is not null-terminated\n");
		return -EINVAL;
	}

	ret = nf_logger_find_get_fn(par->family, NF_LOG_TYPE_LOG);
	if (ret != 0 && !par->nft_compat) {
		request_module("%s", "nf_log_syslog");

		ret = nf_logger_find_get_fn(par->family, NF_LOG_TYPE_LOG);
	}

	return ret;
}

static __nocfi noinline void log_tg_destroy(const struct xt_tgdtor_param *par)
{
	nf_logger_put_fn(par->family, NF_LOG_TYPE_LOG);
}

static struct xt_target log_tg_regs[] __read_mostly = {
	{
		.name		= "LOG",
		.family		= NFPROTO_IPV4,
		.target		= log_tg,
		.targetsize	= sizeof(struct xt_log_info),
		.checkentry	= log_tg_check,
		.destroy	= log_tg_destroy,
		.me		= THIS_MODULE,
	},
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
	{
		.name		= "LOG",
		.family		= NFPROTO_IPV6,
		.target		= log_tg,
		.targetsize	= sizeof(struct xt_log_info),
		.checkentry	= log_tg_check,
		.destroy	= log_tg_destroy,
		.me		= THIS_MODULE,
	},
#endif
};

int droid_lkm_misc_xt_LOG_init(void)
{
	int ret;

	nf_log_packet_fn = (void *)droid_lkm_misc_sym("nf_log_packet");
	if (!nf_log_packet_fn) {
		droid_lkm_misc_report("xt/LOG", "unsupported",
				      "nf_log_packet not resolved");
		return 1;
	}
	nf_logger_find_get_fn = (void *)droid_lkm_misc_sym("nf_logger_find_get");
	if (!nf_logger_find_get_fn) {
		droid_lkm_misc_report("xt/LOG", "unsupported",
				      "nf_logger_find_get not resolved");
		return 1;
	}
	nf_logger_put_fn = (void *)droid_lkm_misc_sym("nf_logger_put");
	if (!nf_logger_put_fn) {
		droid_lkm_misc_report("xt/LOG", "unsupported",
				      "nf_logger_put not resolved");
		return 1;
	}
	xt_register_targets_fn = (void *)droid_lkm_misc_sym("xt_register_targets");
	if (!xt_register_targets_fn) {
		droid_lkm_misc_report("xt/LOG", "unsupported",
				      "xt_register_targets not resolved");
		return 1;
	}
	xt_unregister_targets_fn = (void *)droid_lkm_misc_sym("xt_unregister_targets");
	if (!xt_unregister_targets_fn) {
		droid_lkm_misc_report("xt/LOG", "unsupported",
				      "xt_unregister_targets not resolved");
		return 1;
	}

	ret = droid_lkm_xt_register_targets(log_tg_regs, ARRAY_SIZE(log_tg_regs));
	if (ret)
		return ret;

	droid_lkm_misc_report("xt/LOG", "ready", "LOG");
	return 0;
}

void droid_lkm_misc_xt_LOG_exit(void)
{
	droid_lkm_xt_unregister_targets(log_tg_regs, ARRAY_SIZE(log_tg_regs));
}
