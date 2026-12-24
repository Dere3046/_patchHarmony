// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ported from net/netfilter/xt_AUDIT.c (android16-6.12).
 *
 * Creates audit record for dropped/accepted packets
 *
 * (C) 2010-2011 Thomas Graf <tgraf@redhat.com>
 * (C) 2010-2011 Red Hat, Inc.
 */

#include <linux/audit.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/if_arp.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_AUDIT.h>
#include <linux/netfilter_bridge/ebtables.h>
#include <net/ipv6.h>
#include <net/ip.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
struct droid_lkm_misc_xt_AUDIT_ksym {
	int (*xt_register_targets)(struct xt_target *target, unsigned int n);
	void (*xt_unregister_targets)(struct xt_target *target, unsigned int n);
	struct audit_buffer *(*audit_log_start)(struct audit_context *ctx,
						gfp_t gfp_mask, int type);
	void (*audit_log_format)(struct audit_buffer *ab, const char *fmt, ...);
	void (*audit_log_end)(struct audit_buffer *ab);
	int (*ipv6_skip_exthdr)(const struct sk_buff *skb, int start,
				u8 *nexthdrp, __be16 *frag_offp);
	u32 *audit_enabled_addr;
};

static struct droid_lkm_misc_xt_AUDIT_ksym droid_lkm_misc_xt_AUDIT_ks;

#define xt_register_targets(...) droid_lkm_xt_register_targets(__VA_ARGS__)
#define xt_unregister_targets(...) droid_lkm_xt_unregister_targets(__VA_ARGS__)
#define audit_log_start(...)		droid_lkm_misc_xt_AUDIT_ks.audit_log_start(__VA_ARGS__)
#define audit_log_format(...)		droid_lkm_misc_xt_AUDIT_ks.audit_log_format(__VA_ARGS__)
#define audit_log_end(...)		droid_lkm_misc_xt_AUDIT_ks.audit_log_end(__VA_ARGS__)
#define ipv6_skip_exthdr(...)		droid_lkm_misc_xt_AUDIT_ks.ipv6_skip_exthdr(__VA_ARGS__)

/* audit_enabled is a data symbol, the lookup returns its address */
#define audit_enabled			(*droid_lkm_misc_xt_AUDIT_ks.audit_enabled_addr)

static int droid_lkm_misc_xt_AUDIT_resolve(void)
{
	static const struct {
		const char *name;
		void **slot;
	} syms[] = {
		{ "xt_register_targets",
		  (void **)&droid_lkm_misc_xt_AUDIT_ks.xt_register_targets },
		{ "xt_unregister_targets",
		  (void **)&droid_lkm_misc_xt_AUDIT_ks.xt_unregister_targets },
		{ "audit_log_start", (void **)&droid_lkm_misc_xt_AUDIT_ks.audit_log_start },
		{ "audit_log_format", (void **)&droid_lkm_misc_xt_AUDIT_ks.audit_log_format },
		{ "audit_log_end", (void **)&droid_lkm_misc_xt_AUDIT_ks.audit_log_end },
		{ "ipv6_skip_exthdr", (void **)&droid_lkm_misc_xt_AUDIT_ks.ipv6_skip_exthdr },
		{ "audit_enabled", (void **)&droid_lkm_misc_xt_AUDIT_ks.audit_enabled_addr },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = (void *)droid_lkm_misc_sym(syms[i].name);
		if (!*syms[i].slot) {
			droid_lkm_misc_warn("xt_AUDIT: %s not found\n", syms[i].name);
			droid_lkm_misc_report("xt/AUDIT", "unsupported", syms[i].name);
			return -ENOENT;
		}
	}

	return 0;
}

static __nocfi noinline bool audit_ip4(struct audit_buffer *ab, struct sk_buff *skb)
{
	struct iphdr _iph;
	const struct iphdr *ih;

	ih = skb_header_pointer(skb, skb_network_offset(skb), sizeof(_iph), &_iph);
	if (!ih)
		return false;

	audit_log_format(ab, " saddr=%pI4 daddr=%pI4 proto=%hhu",
			 &ih->saddr, &ih->daddr, ih->protocol);

	return true;
}

static __nocfi noinline bool audit_ip6(struct audit_buffer *ab, struct sk_buff *skb)
{
	struct ipv6hdr _ip6h;
	const struct ipv6hdr *ih;
	u8 nexthdr;
	__be16 frag_off;

	ih = skb_header_pointer(skb, skb_network_offset(skb), sizeof(_ip6h), &_ip6h);
	if (!ih)
		return false;

	nexthdr = ih->nexthdr;
	ipv6_skip_exthdr(skb, skb_network_offset(skb) + sizeof(_ip6h), &nexthdr, &frag_off);

	audit_log_format(ab, " saddr=%pI6c daddr=%pI6c proto=%hhu",
			 &ih->saddr, &ih->daddr, nexthdr);

	return true;
}

static __nocfi noinline unsigned int
audit_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	struct audit_buffer *ab;
	int fam = -1;

	if (audit_enabled == AUDIT_OFF)
		goto errout;
	ab = audit_log_start(NULL, GFP_ATOMIC, AUDIT_NETFILTER_PKT);
	if (ab == NULL)
		goto errout;

	audit_log_format(ab, "mark=%#x", skb->mark);

	switch (xt_family(par)) {
	case NFPROTO_BRIDGE:
		switch (eth_hdr(skb)->h_proto) {
		case htons(ETH_P_IP):
			fam = audit_ip4(ab, skb) ? NFPROTO_IPV4 : -1;
			break;
		case htons(ETH_P_IPV6):
			fam = audit_ip6(ab, skb) ? NFPROTO_IPV6 : -1;
			break;
		}
		break;
	case NFPROTO_IPV4:
		fam = audit_ip4(ab, skb) ? NFPROTO_IPV4 : -1;
		break;
	case NFPROTO_IPV6:
		fam = audit_ip6(ab, skb) ? NFPROTO_IPV6 : -1;
		break;
	}

	if (fam == -1)
		audit_log_format(ab, " saddr=? daddr=? proto=-1");

	audit_log_end(ab);

errout:
	return XT_CONTINUE;
}

static unsigned int
audit_tg_ebt(struct sk_buff *skb, const struct xt_action_param *par)
{
	audit_tg(skb, par);
	return EBT_CONTINUE;
}

static int audit_tg_check(const struct xt_tgchk_param *par)
{
	const struct xt_audit_info *info = par->targinfo;

	if (info->type > XT_AUDIT_TYPE_MAX) {
		pr_info_ratelimited("Audit type out of range (valid range: 0..%u)\n",
				    XT_AUDIT_TYPE_MAX);
		return -ERANGE;
	}

	return 0;
}

static struct xt_target audit_tg_reg[] __read_mostly = {
	{
		.name		= "AUDIT",
		.family		= NFPROTO_UNSPEC,
		.target		= audit_tg,
		.targetsize	= sizeof(struct xt_audit_info),
		.checkentry	= audit_tg_check,
		.me		= THIS_MODULE,
	},
	{
		.name		= "AUDIT",
		.family		= NFPROTO_BRIDGE,
		.target		= audit_tg_ebt,
		.targetsize	= sizeof(struct xt_audit_info),
		.checkentry	= audit_tg_check,
		.me		= THIS_MODULE,
	},
};

static bool droid_lkm_misc_xt_AUDIT_up;

int droid_lkm_misc_xt_AUDIT_init(void)
{
	int ret;

	/* a missing symbol is reported here, 1 tells the manifest to skip the file */
	if (droid_lkm_misc_xt_AUDIT_resolve())
		return 1;

	ret = xt_register_targets(audit_tg_reg, ARRAY_SIZE(audit_tg_reg));
	if (ret)
		return ret;

	droid_lkm_misc_xt_AUDIT_up = true;
	droid_lkm_misc_report_counted("xt/AUDIT", "targets", ARRAY_SIZE(audit_tg_reg));

	return 0;
}

void droid_lkm_misc_xt_AUDIT_exit(void)
{
	if (!droid_lkm_misc_xt_AUDIT_up)
		return;

	xt_unregister_targets(audit_tg_reg, ARRAY_SIZE(audit_tg_reg));
	droid_lkm_misc_xt_AUDIT_up = false;
}
