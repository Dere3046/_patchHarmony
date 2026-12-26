// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ported from net/netfilter/xt_connlimit.c (android16-6.12).
 *
 * netfilter module to limit the number of parallel tcp
 * connections per IP address.
 *   (c) 2000 Gerd Knorr <kraxel@bytesex.org>
 *   Nov 2002: Martin Bene <martin.bene@icomedias.com>:
 *		only ignore TIME_WAIT or gone connections
 *   (C) CC Computer Consultants GmbH, 2007
 *
 * based on ...
 *
 * Kernel module to match connection tracking information.
 * GPL (C) 1999  Rusty Russell (rusty@rustcorp.com.au).
 */

#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_connlimit.h>

#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_tuple.h>
#include <net/netfilter/nf_conntrack_zones.h>
#include <net/netfilter/nf_conntrack_count.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_matches(...) droid_lkm_xt_register_matches(__VA_ARGS__)
#define xt_unregister_matches(...) droid_lkm_xt_unregister_matches(__VA_ARGS__)
struct droid_lkm_misc_xt_connlimit_ksym {
	int (*nf_ct_netns_get)(struct net *net, u8 nfproto);
	void (*nf_ct_netns_put)(struct net *net, u8 nfproto);
	struct nf_conncount_data *(*nf_conncount_init)(struct net *net,
						       unsigned int keylen);
	void (*nf_conncount_destroy)(struct net *net,
				     struct nf_conncount_data *data);
	unsigned int (*nf_conncount_count)(struct net *net,
					   struct nf_conncount_data *data,
					   const u32 *key,
					   const struct nf_conntrack_tuple *tuple,
					   const struct nf_conntrack_zone *zone);
	bool (*nf_ct_get_tuplepr)(const struct sk_buff *skb, unsigned int nhoff,
				  u_int16_t l3num, struct net *net,
				  struct nf_conntrack_tuple *tuple);
	const struct nf_conntrack_zone *zone_dflt;
};

static struct droid_lkm_misc_xt_connlimit_ksym droid_lkm_misc_xt_connlimit_ks;

#define nf_ct_netns_get(...)		droid_lkm_misc_xt_connlimit_ks.nf_ct_netns_get(__VA_ARGS__)
#define nf_ct_netns_put(...)		droid_lkm_misc_xt_connlimit_ks.nf_ct_netns_put(__VA_ARGS__)
#define nf_conncount_init(...)		droid_lkm_misc_xt_connlimit_ks.nf_conncount_init(__VA_ARGS__)
#define nf_conncount_destroy(...)	droid_lkm_misc_xt_connlimit_ks.nf_conncount_destroy(__VA_ARGS__)
#define nf_conncount_count(...)		droid_lkm_misc_xt_connlimit_ks.nf_conncount_count(__VA_ARGS__)
#define nf_ct_get_tuplepr(...)		droid_lkm_misc_xt_connlimit_ks.nf_ct_get_tuplepr(__VA_ARGS__)

/*
 * with zones compiled out nf_ct_zone and nf_ct_zone_dflt are the same object, and the
 * header spelling of it would become an import, so both go through the resolved pointer
 */
#define nf_ct_zone_dflt			(*droid_lkm_misc_xt_connlimit_ks.zone_dflt)
#ifdef CONFIG_NF_CONNTRACK_ZONES
#define nf_ct_zone(_ct)			(&(_ct)->zone)
#else
#define nf_ct_zone(_ct)			(droid_lkm_misc_xt_connlimit_ks.zone_dflt)
#endif

static int droid_lkm_misc_xt_connlimit_resolve(void)
{
	const struct {
		const char *name;
		void **slot;
		void *val;
	} syms[] = {
		{ "nf_ct_netns_get",
		  (void **)&droid_lkm_misc_xt_connlimit_ks.nf_ct_netns_get, droid_lkm_xt_ks.nf_ct_netns_get },
		{ "nf_ct_netns_put",
		  (void **)&droid_lkm_misc_xt_connlimit_ks.nf_ct_netns_put, droid_lkm_xt_ks.nf_ct_netns_put },
		{ "nf_conncount_init",
		  (void **)&droid_lkm_misc_xt_connlimit_ks.nf_conncount_init, droid_lkm_xt_ks.nf_conncount_init },
		{ "nf_conncount_destroy",
		  (void **)&droid_lkm_misc_xt_connlimit_ks.nf_conncount_destroy, droid_lkm_xt_ks.nf_conncount_destroy },
		{ "nf_conncount_count",
		  (void **)&droid_lkm_misc_xt_connlimit_ks.nf_conncount_count, droid_lkm_xt_ks.nf_conncount_count },
		{ "nf_ct_get_tuplepr",
		  (void **)&droid_lkm_misc_xt_connlimit_ks.nf_ct_get_tuplepr, droid_lkm_xt_ks.nf_ct_get_tuplepr },
#pragma push_macro("nf_ct_zone_dflt")
#undef nf_ct_zone_dflt
		{ "nf_ct_zone_dflt",
		  (void **)&droid_lkm_misc_xt_connlimit_ks.zone_dflt, droid_lkm_xt_ks.nf_ct_zone_dflt },
#pragma pop_macro("nf_ct_zone_dflt")
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = syms[i].val;
		if (!*syms[i].slot) {
			droid_lkm_misc_warn("xt_connlimit: %s not found\n", syms[i].name);
			droid_lkm_misc_report("xt/connlimit", "unsupported", syms[i].name);
			return -ENOENT;
		}
	}

	return 0;
}

static __nocfi noinline bool
connlimit_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	struct net *net = xt_net(par);
	const struct xt_connlimit_info *info = par->matchinfo;
	struct nf_conntrack_tuple tuple;
	const struct nf_conntrack_tuple *tuple_ptr = &tuple;
	const struct nf_conntrack_zone *zone = &nf_ct_zone_dflt;
	enum ip_conntrack_info ctinfo;
	const struct nf_conn *ct;
	unsigned int connections;
	u32 key[5];

	ct = nf_ct_get(skb, &ctinfo);
	if (ct != NULL) {
		tuple_ptr = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
		zone = nf_ct_zone(ct);
	} else if (!nf_ct_get_tuplepr(skb, skb_network_offset(skb),
				      xt_family(par), net, &tuple)) {
		goto hotdrop;
	}

	if (xt_family(par) == NFPROTO_IPV6) {
		const struct ipv6hdr *iph = ipv6_hdr(skb);
		union nf_inet_addr addr;
		unsigned int i;

		memcpy(&addr.ip6, (info->flags & XT_CONNLIMIT_DADDR) ?
		       &iph->daddr : &iph->saddr, sizeof(addr.ip6));

		for (i = 0; i < ARRAY_SIZE(addr.ip6); ++i)
			addr.ip6[i] &= info->mask.ip6[i];
		memcpy(key, &addr, sizeof(addr.ip6));
		key[4] = zone->id;
	} else {
		const struct iphdr *iph = ip_hdr(skb);

		key[0] = (info->flags & XT_CONNLIMIT_DADDR) ?
			 (__force __u32)iph->daddr : (__force __u32)iph->saddr;
		key[0] &= (__force __u32)info->mask.ip;
		key[1] = zone->id;
	}

	connections = nf_conncount_count(net, info->data, key, tuple_ptr,
					 zone);
	if (connections == 0)
		/* kmalloc failed, drop it entirely */
		goto hotdrop;

	return (connections > info->limit) ^ !!(info->flags & XT_CONNLIMIT_INVERT);

 hotdrop:
	par->hotdrop = true;
	return false;
}

static __nocfi noinline int connlimit_mt_check(const struct xt_mtchk_param *par)
{
	struct xt_connlimit_info *info = par->matchinfo;
	unsigned int keylen;
	int ret;

	keylen = sizeof(u32);
	if (par->family == NFPROTO_IPV6)
		keylen += sizeof(struct in6_addr);
	else
		keylen += sizeof(struct in_addr);

	ret = nf_ct_netns_get(par->net, par->family);
	if (ret < 0) {
		pr_info_ratelimited("cannot load conntrack support for proto=%u\n",
				    par->family);
		return ret;
	}

	/* init private data */
	info->data = nf_conncount_init(par->net, keylen);
	if (IS_ERR(info->data))
		nf_ct_netns_put(par->net, par->family);

	return PTR_ERR_OR_ZERO(info->data);
}

static __nocfi noinline void connlimit_mt_destroy(const struct xt_mtdtor_param *par)
{
	const struct xt_connlimit_info *info = par->matchinfo;

	nf_conncount_destroy(par->net, info->data);
	nf_ct_netns_put(par->net, par->family);
}

static struct xt_match connlimit_mt_reg __read_mostly = {
	.name       = "connlimit",
	.revision   = 1,
	.family     = NFPROTO_UNSPEC,
	.checkentry = connlimit_mt_check,
	.match      = connlimit_mt,
	.matchsize  = sizeof(struct xt_connlimit_info),
	.usersize   = offsetof(struct xt_connlimit_info, data),
	.destroy    = connlimit_mt_destroy,
	.me         = THIS_MODULE,
};

static bool droid_lkm_misc_xt_connlimit_up;

int droid_lkm_misc_xt_connlimit_init(void)
{
	int ret;

	/* a missing symbol is reported here, 1 tells the manifest to skip the file */
	if (droid_lkm_misc_xt_connlimit_resolve())
		return 1;

	ret = xt_register_matches(&connlimit_mt_reg, 1);
	if (ret)
		return ret;

	droid_lkm_misc_xt_connlimit_up = true;
	droid_lkm_misc_report_counted("xt/connlimit", "match", 1);

	return 0;
}

void droid_lkm_misc_xt_connlimit_exit(void)
{
	if (!droid_lkm_misc_xt_connlimit_up)
		return;

	xt_unregister_matches(&connlimit_mt_reg, 1);
	droid_lkm_misc_xt_connlimit_up = false;
}
