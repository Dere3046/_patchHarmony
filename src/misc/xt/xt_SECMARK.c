// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/security.h>
#include <linux/skbuff.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_SECMARK.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_targets(...) droid_lkm_xt_register_targets(__VA_ARGS__)
#define xt_unregister_targets(...) droid_lkm_xt_unregister_targets(__VA_ARGS__)
#define security_secctx_to_secid(...)		droid_lkm_misc_xt_SECMARK_ks.security_secctx_to_secid(__VA_ARGS__)
#define security_secmark_relabel_packet(...)	droid_lkm_misc_xt_SECMARK_ks.security_secmark_relabel_packet(__VA_ARGS__)
#define security_secmark_refcount_inc(...)	droid_lkm_misc_xt_SECMARK_ks.security_secmark_refcount_inc(__VA_ARGS__)
#define security_secmark_refcount_dec(...)	droid_lkm_misc_xt_SECMARK_ks.security_secmark_refcount_dec(__VA_ARGS__)

static struct {
	int (*xt_register_targets)(struct xt_target *target, unsigned int n);
	void (*xt_unregister_targets)(struct xt_target *target, unsigned int n);
	int (*security_secctx_to_secid)(const char *secdata, u32 seclen, u32 *secid);
	int (*security_secmark_relabel_packet)(u32 secid);
	void (*security_secmark_refcount_inc)(void);
	void (*security_secmark_refcount_dec)(void);
} droid_lkm_misc_xt_SECMARK_ks;

static bool droid_lkm_misc_xt_SECMARK_resolve(void)
{
	struct {
		const char *name;
		void **slot;
	} syms[] = {
		{ "xt_register_targets",		(void **)&droid_lkm_misc_xt_SECMARK_ks.xt_register_targets },
		{ "xt_unregister_targets",		(void **)&droid_lkm_misc_xt_SECMARK_ks.xt_unregister_targets },
		{ "security_secctx_to_secid",		(void **)&droid_lkm_misc_xt_SECMARK_ks.security_secctx_to_secid },
		{ "security_secmark_relabel_packet",	(void **)&droid_lkm_misc_xt_SECMARK_ks.security_secmark_relabel_packet },
		{ "security_secmark_refcount_inc",	(void **)&droid_lkm_misc_xt_SECMARK_ks.security_secmark_refcount_inc },
		{ "security_secmark_refcount_dec",	(void **)&droid_lkm_misc_xt_SECMARK_ks.security_secmark_refcount_dec },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = (void *)droid_lkm_misc_sym(syms[i].name);
		if (!*syms[i].slot) {
			droid_lkm_misc_report("xt/SECMARK", "unsupported", syms[i].name);
			return false;
		}
	}

	return true;
}

static u8 mode;

static unsigned int
secmark_tg(struct sk_buff *skb, const struct xt_secmark_target_info_v1 *info)
{
	u32 secmark = 0;

	switch (mode) {
	case SECMARK_MODE_SEL:
		secmark = info->secid;
		break;
	default:
		BUG();
	}

	skb->secmark = secmark;
	return XT_CONTINUE;
}

static __nocfi noinline int checkentry_lsm(struct xt_secmark_target_info_v1 *info)
{
	int err;

	info->secctx[SECMARK_SECCTX_MAX - 1] = '\0';
	info->secid = 0;

	err = security_secctx_to_secid(info->secctx, strlen(info->secctx),
				       &info->secid);
	if (err) {
		if (err == -EINVAL)
			pr_info_ratelimited("invalid security context \'%s\'\n",
					    info->secctx);
		return err;
	}

	if (!info->secid) {
		pr_info_ratelimited("unable to map security context \'%s\'\n",
				    info->secctx);
		return -ENOENT;
	}

	err = security_secmark_relabel_packet(info->secid);
	if (err) {
		pr_info_ratelimited("unable to obtain relabeling permission\n");
		return err;
	}

	security_secmark_refcount_inc();
	return 0;
}

static int
secmark_tg_check(const char *table, struct xt_secmark_target_info_v1 *info)
{
	int err;

	if (strcmp(table, "mangle") != 0 &&
	    strcmp(table, "security") != 0) {
		pr_info_ratelimited("only valid in \'mangle\' or \'security\' table, not \'%s\'\n",
				    table);
		return -EINVAL;
	}

	if (mode && mode != info->mode) {
		pr_info_ratelimited("mode already set to %hu cannot mix with rules for mode %hu\n",
				    mode, info->mode);
		return -EINVAL;
	}

	switch (info->mode) {
	case SECMARK_MODE_SEL:
		break;
	default:
		pr_info_ratelimited("invalid mode: %hu\n", info->mode);
		return -EINVAL;
	}

	err = checkentry_lsm(info);
	if (err)
		return err;

	if (!mode)
		mode = info->mode;
	return 0;
}

static __nocfi noinline void secmark_tg_destroy(const struct xt_tgdtor_param *par)
{
	switch (mode) {
	case SECMARK_MODE_SEL:
		security_secmark_refcount_dec();
	}
}

static int secmark_tg_check_v0(const struct xt_tgchk_param *par)
{
	struct xt_secmark_target_info *info = par->targinfo;
	struct xt_secmark_target_info_v1 newinfo = {
		.mode	= info->mode,
	};
	int ret;

	memcpy(newinfo.secctx, info->secctx, SECMARK_SECCTX_MAX);

	ret = secmark_tg_check(par->table, &newinfo);
	info->secid = newinfo.secid;

	return ret;
}

static unsigned int
secmark_tg_v0(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_secmark_target_info *info = par->targinfo;
	struct xt_secmark_target_info_v1 newinfo = {
		.secid	= info->secid,
	};

	return secmark_tg(skb, &newinfo);
}

static int secmark_tg_check_v1(const struct xt_tgchk_param *par)
{
	return secmark_tg_check(par->table, par->targinfo);
}

static unsigned int
secmark_tg_v1(struct sk_buff *skb, const struct xt_action_param *par)
{
	return secmark_tg(skb, par->targinfo);
}

static struct xt_target secmark_tg_reg[] __read_mostly = {
	{
		.name		= "SECMARK",
		.revision	= 0,
		.family		= NFPROTO_UNSPEC,
		.checkentry	= secmark_tg_check_v0,
		.destroy	= secmark_tg_destroy,
		.target		= secmark_tg_v0,
		.targetsize	= sizeof(struct xt_secmark_target_info),
		.me		= THIS_MODULE,
	},
	{
		.name		= "SECMARK",
		.revision	= 1,
		.family		= NFPROTO_UNSPEC,
		.checkentry	= secmark_tg_check_v1,
		.destroy	= secmark_tg_destroy,
		.target		= secmark_tg_v1,
		.targetsize	= sizeof(struct xt_secmark_target_info_v1),
		.usersize	= offsetof(struct xt_secmark_target_info_v1, secid),
		.me		= THIS_MODULE,
	},
};

static bool droid_lkm_misc_xt_SECMARK_up;

int droid_lkm_misc_xt_SECMARK_init(void)
{
	int ret;

	if (!droid_lkm_misc_xt_SECMARK_resolve())
		return 1;

	ret = xt_register_targets(secmark_tg_reg, ARRAY_SIZE(secmark_tg_reg));
	if (ret) {
		droid_lkm_misc_warn("xt SECMARK register failed: %d\n", ret);
		droid_lkm_misc_report("xt/SECMARK", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_SECMARK_up = true;
	droid_lkm_misc_report_counted("xt/SECMARK", "targets", ARRAY_SIZE(secmark_tg_reg));

	return 0;
}

void droid_lkm_misc_xt_SECMARK_exit(void)
{
	if (!droid_lkm_misc_xt_SECMARK_up)
		return;

	xt_unregister_targets(secmark_tg_reg, ARRAY_SIZE(secmark_tg_reg));
	droid_lkm_misc_xt_SECMARK_up = false;
}
