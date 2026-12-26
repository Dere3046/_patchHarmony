// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/gfp.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/skbuff.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_string.h>
#include <linux/textsearch.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_matches(...) droid_lkm_xt_register_matches(__VA_ARGS__)
#define xt_unregister_matches(...) droid_lkm_xt_unregister_matches(__VA_ARGS__)
#define skb_find_text(...)		droid_lkm_misc_xt_string_ks.skb_find_text(__VA_ARGS__)
#define textsearch_prepare(...)		droid_lkm_misc_xt_string_ks.textsearch_prepare(__VA_ARGS__)
#define textsearch_destroy(...)		droid_lkm_misc_xt_string_ks.textsearch_destroy(__VA_ARGS__)

static struct {
	unsigned int (*skb_find_text)(struct sk_buff *skb, unsigned int from,
				      unsigned int to, struct ts_config *config);
	struct ts_config *(*textsearch_prepare)(const char *algo,
						const void *pattern,
						unsigned int len, gfp_t gfp_mask,
						int flags);
	void (*textsearch_destroy)(struct ts_config *conf);
} droid_lkm_misc_xt_string_ks;

static bool droid_lkm_misc_xt_string_resolve(void)
{
	const struct {
		const char *name;
		void **slot;
		void *val;
	} syms[] = {
		{ "skb_find_text",	(void **)&droid_lkm_misc_xt_string_ks.skb_find_text, droid_lkm_xt_ks.skb_find_text },
		{ "textsearch_prepare",	(void **)&droid_lkm_misc_xt_string_ks.textsearch_prepare, droid_lkm_xt_ks.textsearch_prepare },
		{ "textsearch_destroy",	(void **)&droid_lkm_misc_xt_string_ks.textsearch_destroy, droid_lkm_xt_ks.textsearch_destroy },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = syms[i].val;
		if (!*syms[i].slot) {
			droid_lkm_misc_report("xt/string", "unsupported", syms[i].name);
			return false;
		}
	}

	return true;
}

static __nocfi noinline bool
string_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_string_info *conf = par->matchinfo;
	bool invert;

	invert = conf->u.v1.flags & XT_STRING_FLAG_INVERT;

	return (skb_find_text((struct sk_buff *)skb, conf->from_offset,
			     conf->to_offset, conf->config)
			     != UINT_MAX) ^ invert;
}

#define STRING_TEXT_PRIV(m) ((struct xt_string_info *)(m))

static __nocfi noinline int string_mt_check(const struct xt_mtchk_param *par)
{
	struct xt_string_info *conf = par->matchinfo;
	struct ts_config *ts_conf;
	int flags = TS_AUTOLOAD;

	if (conf->from_offset > conf->to_offset)
		return -EINVAL;
	if (conf->algo[XT_STRING_MAX_ALGO_NAME_SIZE - 1] != '\0')
		return -EINVAL;
	if (conf->patlen > XT_STRING_MAX_PATTERN_SIZE)
		return -EINVAL;
	if (conf->u.v1.flags &
	    ~(XT_STRING_FLAG_IGNORECASE | XT_STRING_FLAG_INVERT))
		return -EINVAL;
	if (conf->u.v1.flags & XT_STRING_FLAG_IGNORECASE)
		flags |= TS_IGNORECASE;
	ts_conf = textsearch_prepare(conf->algo, conf->pattern, conf->patlen,
				     GFP_KERNEL, flags);
	if (IS_ERR(ts_conf))
		return PTR_ERR(ts_conf);

	conf->config = ts_conf;
	return 0;
}

static __nocfi noinline void string_mt_destroy(const struct xt_mtdtor_param *par)
{
	textsearch_destroy(STRING_TEXT_PRIV(par->matchinfo)->config);
}

static struct xt_match xt_string_mt_reg __read_mostly = {
	.name		= "string",
	.revision	= 1,
	.family		= NFPROTO_UNSPEC,
	.checkentry	= string_mt_check,
	.match		= string_mt,
	.destroy	= string_mt_destroy,
	.matchsize	= sizeof(struct xt_string_info),
	.usersize	= offsetof(struct xt_string_info, config),
	.me		= THIS_MODULE,
};

static bool droid_lkm_misc_xt_string_up;

int droid_lkm_misc_xt_string_init(void)
{
	int ret;

	if (!droid_lkm_misc_xt_string_resolve())
		return 1;

	ret = xt_register_matches(&xt_string_mt_reg, 1);
	if (ret) {
		droid_lkm_misc_warn("xt string register failed: %d\n", ret);
		droid_lkm_misc_report("xt/string", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_string_up = true;
	droid_lkm_misc_report_counted("xt/string", "match", 1);

	return 0;
}

void droid_lkm_misc_xt_string_exit(void)
{
	if (!droid_lkm_misc_xt_string_up)
		return;

	xt_unregister_matches(&xt_string_mt_reg, 1);
	droid_lkm_misc_xt_string_up = false;
}
