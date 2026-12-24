// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <net/ipv6.h>
#include <net/tcp.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_TCPOPTSTRIP.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_targets(...) droid_lkm_xt_register_targets(__VA_ARGS__)
#define xt_unregister_targets(...) droid_lkm_xt_unregister_targets(__VA_ARGS__)
#define ipv6_skip_exthdr(...)		droid_lkm_misc_xt_TCPOPTSTRIP_ks.ipv6_skip_exthdr(__VA_ARGS__)

static struct {
	int (*xt_register_targets)(struct xt_target *target, unsigned int n);
	void (*xt_unregister_targets)(struct xt_target *target, unsigned int n);
	int (*ipv6_skip_exthdr)(const struct sk_buff *skb, int start, u8 *nexthdrp,
				__be16 *frag_offp);
} droid_lkm_misc_xt_TCPOPTSTRIP_ks;

static bool droid_lkm_misc_xt_TCPOPTSTRIP_resolve(void)
{
	struct {
		const char *name;
		void **slot;
	} syms[] = {
		{ "xt_register_targets",	(void **)&droid_lkm_misc_xt_TCPOPTSTRIP_ks.xt_register_targets },
		{ "xt_unregister_targets",	(void **)&droid_lkm_misc_xt_TCPOPTSTRIP_ks.xt_unregister_targets },
		{ "ipv6_skip_exthdr",		(void **)&droid_lkm_misc_xt_TCPOPTSTRIP_ks.ipv6_skip_exthdr },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = (void *)droid_lkm_misc_sym(syms[i].name);
		if (!*syms[i].slot) {
			droid_lkm_misc_report("xt/TCPOPTSTRIP", "unsupported",
					      syms[i].name);
			return false;
		}
	}

	return true;
}

static inline unsigned int optlen(const u_int8_t *opt, unsigned int offset)
{
	/* zero length options still have to make progress */
	if (opt[offset] <= TCPOPT_NOP || opt[offset+1] == 0)
		return 1;
	else
		return opt[offset+1];
}

static unsigned int
tcpoptstrip_mangle_packet(struct sk_buff *skb,
			  const struct xt_action_param *par,
			  unsigned int tcphoff)
{
	const struct xt_tcpoptstrip_target_info *info = par->targinfo;
	struct tcphdr *tcph, _th;
	unsigned int optl, i, j;
	u_int16_t n, o;
	u_int8_t *opt;
	int tcp_hdrlen;

	/* a fragment carries no tcp header */
	if (par->fragoff != 0)
		return XT_CONTINUE;

	tcph = skb_header_pointer(skb, tcphoff, sizeof(_th), &_th);
	if (!tcph)
		return NF_DROP;

	tcp_hdrlen = tcph->doff * 4;
	if (tcp_hdrlen < sizeof(struct tcphdr))
		return NF_DROP;

	if (skb_ensure_writable(skb, tcphoff + tcp_hdrlen))
		return NF_DROP;

	/* tcph may have moved, reload it */
	tcph = (struct tcphdr *)(skb_network_header(skb) + tcphoff);
	opt  = (u8 *)tcph;

	/*
	 * walk every option, a stripped one is overwritten with nop and the
	 * checksum adjusted
	 */
	for (i = sizeof(struct tcphdr); i < tcp_hdrlen - 1; i += optl) {
		optl = optlen(opt, i);

		if (i + optl > tcp_hdrlen)
			break;

		if (!tcpoptstrip_test_bit(info->strip_bmap, opt[i]))
			continue;

		for (j = 0; j < optl; ++j) {
			o = opt[i+j];
			n = TCPOPT_NOP;
			if ((i + j) % 2 == 0) {
				o <<= 8;
				n <<= 8;
			}
			inet_proto_csum_replace2(&tcph->check, skb, htons(o),
						 htons(n), false);
		}
		memset(opt + i, TCPOPT_NOP, optl);
	}

	return XT_CONTINUE;
}

static unsigned int
tcpoptstrip_tg4(struct sk_buff *skb, const struct xt_action_param *par)
{
	return tcpoptstrip_mangle_packet(skb, par, ip_hdrlen(skb));
}

#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
static __nocfi noinline unsigned int
tcpoptstrip_tg6(struct sk_buff *skb, const struct xt_action_param *par)
{
	struct ipv6hdr *ipv6h = ipv6_hdr(skb);
	int tcphoff;
	u_int8_t nexthdr;
	__be16 frag_off;

	nexthdr = ipv6h->nexthdr;
	tcphoff = ipv6_skip_exthdr(skb, sizeof(*ipv6h), &nexthdr, &frag_off);
	if (tcphoff < 0)
		return NF_DROP;

	return tcpoptstrip_mangle_packet(skb, par, tcphoff);
}
#endif

static struct xt_target tcpoptstrip_tg_reg[] __read_mostly = {
	{
		.name		= "TCPOPTSTRIP",
		.family		= NFPROTO_IPV4,
		.table		= "mangle",
		.proto		= IPPROTO_TCP,
		.target		= tcpoptstrip_tg4,
		.targetsize	= sizeof(struct xt_tcpoptstrip_target_info),
		.me		= THIS_MODULE,
	},
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
	{
		.name		= "TCPOPTSTRIP",
		.family		= NFPROTO_IPV6,
		.table		= "mangle",
		.proto		= IPPROTO_TCP,
		.target		= tcpoptstrip_tg6,
		.targetsize	= sizeof(struct xt_tcpoptstrip_target_info),
		.me		= THIS_MODULE,
	},
#endif
};

static bool droid_lkm_misc_xt_TCPOPTSTRIP_up;

int droid_lkm_misc_xt_TCPOPTSTRIP_init(void)
{
	int ret;

	if (!droid_lkm_misc_xt_TCPOPTSTRIP_resolve())
		return 1;

	ret = xt_register_targets(tcpoptstrip_tg_reg,
				  ARRAY_SIZE(tcpoptstrip_tg_reg));
	if (ret) {
		droid_lkm_misc_warn("xt TCPOPTSTRIP register failed: %d\n", ret);
		droid_lkm_misc_report("xt/TCPOPTSTRIP", "unsupported",
				      "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_TCPOPTSTRIP_up = true;
	droid_lkm_misc_report_counted("xt/TCPOPTSTRIP", "targets", ARRAY_SIZE(tcpoptstrip_tg_reg));

	return 0;
}

void droid_lkm_misc_xt_TCPOPTSTRIP_exit(void)
{
	if (!droid_lkm_misc_xt_TCPOPTSTRIP_up)
		return;

	xt_unregister_targets(tcpoptstrip_tg_reg,
			      ARRAY_SIZE(tcpoptstrip_tg_reg));
	droid_lkm_misc_xt_TCPOPTSTRIP_up = false;
}
