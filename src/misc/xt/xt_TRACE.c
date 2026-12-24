// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/skbuff.h>

#include <linux/netfilter/x_tables.h>
#include <net/netfilter/nf_log.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_targets(...) droid_lkm_xt_register_targets(__VA_ARGS__)
#define xt_unregister_targets(...) droid_lkm_xt_unregister_targets(__VA_ARGS__)
#define nf_logger_find_get(...)		droid_lkm_misc_xt_TRACE_ks.nf_logger_find_get(__VA_ARGS__)
#define nf_logger_put(...)		droid_lkm_misc_xt_TRACE_ks.nf_logger_put(__VA_ARGS__)

static struct {
	int (*xt_register_targets)(struct xt_target *target, unsigned int n);
	void (*xt_unregister_targets)(struct xt_target *target, unsigned int n);
	int (*nf_logger_find_get)(int pf, enum nf_log_type type);
	void (*nf_logger_put)(int pf, enum nf_log_type type);
} droid_lkm_misc_xt_TRACE_ks;

static bool droid_lkm_misc_xt_TRACE_resolve(void)
{
	struct {
		const char *name;
		void **slot;
	} syms[] = {
		{ "xt_register_targets",	(void **)&droid_lkm_misc_xt_TRACE_ks.xt_register_targets },
		{ "xt_unregister_targets",	(void **)&droid_lkm_misc_xt_TRACE_ks.xt_unregister_targets },
		{ "nf_logger_find_get",		(void **)&droid_lkm_misc_xt_TRACE_ks.nf_logger_find_get },
		{ "nf_logger_put",		(void **)&droid_lkm_misc_xt_TRACE_ks.nf_logger_put },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = (void *)droid_lkm_misc_sym(syms[i].name);
		if (!*syms[i].slot) {
			droid_lkm_misc_report("xt/TRACE", "unsupported", syms[i].name);
			return false;
		}
	}

	return true;
}

static __nocfi noinline int trace_tg_check(const struct xt_tgchk_param *par)
{
	return nf_logger_find_get(par->family, NF_LOG_TYPE_LOG);
}

static __nocfi noinline void trace_tg_destroy(const struct xt_tgdtor_param *par)
{
	nf_logger_put(par->family, NF_LOG_TYPE_LOG);
}

static unsigned int
trace_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	skb->nf_trace = 1;
	return XT_CONTINUE;
}

static struct xt_target trace_tg_reg __read_mostly = {
	.name		= "TRACE",
	.revision	= 0,
	.family		= NFPROTO_UNSPEC,
	.table		= "raw",
	.target		= trace_tg,
	.checkentry	= trace_tg_check,
	.destroy	= trace_tg_destroy,
	.me		= THIS_MODULE,
};

static bool droid_lkm_misc_xt_TRACE_up;

int droid_lkm_misc_xt_TRACE_init(void)
{
	int ret;

	if (!droid_lkm_misc_xt_TRACE_resolve())
		return 1;

	ret = xt_register_targets(&trace_tg_reg, 1);
	if (ret) {
		droid_lkm_misc_warn("xt TRACE register failed: %d\n", ret);
		droid_lkm_misc_report("xt/TRACE", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_TRACE_up = true;
	droid_lkm_misc_report_counted("xt/TRACE", "target", 1);

	return 0;
}

void droid_lkm_misc_xt_TRACE_exit(void)
{
	if (!droid_lkm_misc_xt_TRACE_up)
		return;

	xt_unregister_targets(&trace_tg_reg, 1);
	droid_lkm_misc_xt_TRACE_up = false;
}
