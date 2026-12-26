// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ported from net/netfilter/xt_connlabel.c (android16-6.12).
 *
 * (C) 2013 Astaro GmbH & Co KG
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_ecache.h>
#include <net/netfilter/nf_conntrack_labels.h>
#include <linux/netfilter/x_tables.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/*
 * every symbol goes through the thunk table, the device trims unused ksymtab entries
 * the label extension itself is a config option, without it nf_connlabels_get is an
 * inline returning success and the match would silently never match
 */
#if IS_ENABLED(CONFIG_NF_CONNTRACK_LABELS)

#define xt_register_matches(...) droid_lkm_xt_register_matches(__VA_ARGS__)
#define xt_unregister_matches(...) droid_lkm_xt_unregister_matches(__VA_ARGS__)
struct droid_lkm_misc_xt_connlabel_ksym {
	int (*nf_ct_netns_get)(struct net *net, u8 nfproto);
	void (*nf_ct_netns_put)(struct net *net, u8 nfproto);
	int (*nf_connlabels_get)(struct net *net, unsigned int bit);
	void (*nf_connlabels_put)(struct net *net);
};

static struct droid_lkm_misc_xt_connlabel_ksym droid_lkm_misc_xt_connlabel_ks;

#define nf_ct_netns_get(...)	droid_lkm_misc_xt_connlabel_ks.nf_ct_netns_get(__VA_ARGS__)
#define nf_ct_netns_put(...)	droid_lkm_misc_xt_connlabel_ks.nf_ct_netns_put(__VA_ARGS__)
#define nf_connlabels_get(...)	droid_lkm_misc_xt_connlabel_ks.nf_connlabels_get(__VA_ARGS__)
#define nf_connlabels_put(...)	droid_lkm_misc_xt_connlabel_ks.nf_connlabels_put(__VA_ARGS__)

static int droid_lkm_misc_xt_connlabel_resolve(void)
{
	const struct {
		const char *name;
		void **slot;
		void *val;
	} syms[] = {
		{ "nf_ct_netns_get", (void **)&droid_lkm_misc_xt_connlabel_ks.nf_ct_netns_get, droid_lkm_xt_ks.nf_ct_netns_get },
		{ "nf_ct_netns_put", (void **)&droid_lkm_misc_xt_connlabel_ks.nf_ct_netns_put, droid_lkm_xt_ks.nf_ct_netns_put },
		{ "nf_connlabels_get", (void **)&droid_lkm_misc_xt_connlabel_ks.nf_connlabels_get, droid_lkm_xt_ks.nf_connlabels_get },
		{ "nf_connlabels_put", (void **)&droid_lkm_misc_xt_connlabel_ks.nf_connlabels_put, droid_lkm_xt_ks.nf_connlabels_put },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = syms[i].val;
		if (!*syms[i].slot) {
			droid_lkm_misc_warn("xt_connlabel: %s not found\n", syms[i].name);
			droid_lkm_misc_report("xt/connlabel", "unsupported", syms[i].name);
			return -ENOENT;
		}
	}

	return 0;
}

static bool
connlabel_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_connlabel_mtinfo *info = par->matchinfo;
	enum ip_conntrack_info ctinfo;
	struct nf_conn_labels *labels;
	struct nf_conn *ct;
	bool invert = info->options & XT_CONNLABEL_OP_INVERT;

	ct = nf_ct_get(skb, &ctinfo);
	if (ct == NULL)
		return invert;

	labels = nf_ct_labels_find(ct);
	if (!labels)
		return invert;

	if (test_bit(info->bit, labels->bits))
		return !invert;

	if (info->options & XT_CONNLABEL_OP_SET) {
		if (!test_and_set_bit(info->bit, labels->bits))
			nf_conntrack_event_cache(IPCT_LABEL, ct);

		return !invert;
	}

	return invert;
}

static __nocfi noinline int connlabel_mt_check(const struct xt_mtchk_param *par)
{
	const int options = XT_CONNLABEL_OP_INVERT |
			    XT_CONNLABEL_OP_SET;
	struct xt_connlabel_mtinfo *info = par->matchinfo;
	int ret;

	if (info->options & ~options) {
		pr_info_ratelimited("Unknown options in mask %x\n",
				    info->options);
		return -EINVAL;
	}

	ret = nf_ct_netns_get(par->net, par->family);
	if (ret < 0) {
		pr_info_ratelimited("cannot load conntrack support for proto=%u\n",
				    par->family);
		return ret;
	}

	ret = nf_connlabels_get(par->net, info->bit);
	if (ret < 0)
		nf_ct_netns_put(par->net, par->family);
	return ret;
}

static __nocfi noinline void connlabel_mt_destroy(const struct xt_mtdtor_param *par)
{
	nf_connlabels_put(par->net);
	nf_ct_netns_put(par->net, par->family);
}

static struct xt_match connlabels_mt_reg __read_mostly = {
	.name           = "connlabel",
	.family         = NFPROTO_UNSPEC,
	.checkentry     = connlabel_mt_check,
	.match          = connlabel_mt,
	.matchsize      = sizeof(struct xt_connlabel_mtinfo),
	.destroy        = connlabel_mt_destroy,
	.me             = THIS_MODULE,
};

static bool droid_lkm_misc_xt_connlabel_up;

int droid_lkm_misc_xt_connlabel_init(void)
{
	int ret;

	/* a missing symbol is reported here, 1 tells the manifest to skip the file */
	if (droid_lkm_misc_xt_connlabel_resolve())
		return 1;

	ret = xt_register_matches(&connlabels_mt_reg, 1);
	if (ret)
		return ret;

	droid_lkm_misc_xt_connlabel_up = true;
	droid_lkm_misc_report_counted("xt/connlabel", "match", 1);

	return 0;
}

void droid_lkm_misc_xt_connlabel_exit(void)
{
	if (!droid_lkm_misc_xt_connlabel_up)
		return;

	xt_unregister_matches(&connlabels_mt_reg, 1);
	droid_lkm_misc_xt_connlabel_up = false;
}

#else /* !CONFIG_NF_CONNTRACK_LABELS */

int droid_lkm_misc_xt_connlabel_init(void)
{
	/* the label extension is compiled out, 1 tells the manifest to skip the file */
	droid_lkm_misc_report("xt/connlabel", "unsupported", "nf_connlabels_get");
	return 1;
}

void droid_lkm_misc_xt_connlabel_exit(void)
{
}

#endif
