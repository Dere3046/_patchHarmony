// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <net/checksum.h>
#include <net/udp.h>
#include <net/tcp.h>
#include <net/inet_sock.h>
#include <net/inet_hashtables.h>
#include <linux/inetdevice.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4/ip_tables.h>

#include <net/netfilter/ipv4/nf_defrag_ipv4.h>

#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
#define XT_TPROXY_HAVE_IPV6 1
#include <net/if_inet6.h>
#include <net/addrconf.h>
#include <net/inet6_hashtables.h>
#include <linux/netfilter_ipv6/ip6_tables.h>
#include <net/netfilter/ipv6/nf_defrag_ipv6.h>
#endif

#include <net/netfilter/nf_tproxy.h>
#include <linux/netfilter/xt_TPROXY.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_targets(...) droid_lkm_xt_register_targets(__VA_ARGS__)
#define xt_unregister_targets(...) droid_lkm_xt_unregister_targets(__VA_ARGS__)
#define nf_tproxy_get_sock_v4(...)		droid_lkm_misc_xt_TPROXY_ks.nf_tproxy_get_sock_v4(__VA_ARGS__)
#define nf_tproxy_laddr4(...)			droid_lkm_misc_xt_TPROXY_ks.nf_tproxy_laddr4(__VA_ARGS__)
#define nf_tproxy_handle_time_wait4(...)	droid_lkm_misc_xt_TPROXY_ks.nf_tproxy_handle_time_wait4(__VA_ARGS__)
#define nf_defrag_ipv4_enable(...)		droid_lkm_misc_xt_TPROXY_ks.nf_defrag_ipv4_enable(__VA_ARGS__)
#define nf_defrag_ipv4_disable(...)		droid_lkm_misc_xt_TPROXY_ks.nf_defrag_ipv4_disable(__VA_ARGS__)
#ifdef XT_TPROXY_HAVE_IPV6
#define nf_tproxy_get_sock_v6(...)		droid_lkm_misc_xt_TPROXY_ks.nf_tproxy_get_sock_v6(__VA_ARGS__)
#define nf_tproxy_laddr6(...)			droid_lkm_misc_xt_TPROXY_ks.nf_tproxy_laddr6(__VA_ARGS__)
#define nf_tproxy_handle_time_wait6(...)	droid_lkm_misc_xt_TPROXY_ks.nf_tproxy_handle_time_wait6(__VA_ARGS__)
#define ipv6_find_hdr(...)			droid_lkm_misc_xt_TPROXY_ks.ipv6_find_hdr(__VA_ARGS__)
#define nf_defrag_ipv6_enable(...)		droid_lkm_misc_xt_TPROXY_ks.nf_defrag_ipv6_enable(__VA_ARGS__)
#define nf_defrag_ipv6_disable(...)		droid_lkm_misc_xt_TPROXY_ks.nf_defrag_ipv6_disable(__VA_ARGS__)
#endif

static struct {
	struct sock *(*nf_tproxy_get_sock_v4)(struct net *net, struct sk_buff *skb,
					      const u8 protocol,
					      const __be32 saddr, const __be32 daddr,
					      const __be16 sport, const __be16 dport,
					      const struct net_device *in,
					      const enum nf_tproxy_lookup_t lookup_type);
	__be32 (*nf_tproxy_laddr4)(struct sk_buff *skb, __be32 user_laddr,
				   __be32 daddr);
	struct sock *(*nf_tproxy_handle_time_wait4)(struct net *net,
						    struct sk_buff *skb,
						    __be32 laddr, __be16 lport,
						    struct sock *sk);
	int (*nf_defrag_ipv4_enable)(struct net *net);
	void (*nf_defrag_ipv4_disable)(struct net *net);
#ifdef XT_TPROXY_HAVE_IPV6
	struct sock *(*nf_tproxy_get_sock_v6)(struct net *net, struct sk_buff *skb,
					      int thoff, const u8 protocol,
					      const struct in6_addr *saddr,
					      const struct in6_addr *daddr,
					      const __be16 sport, const __be16 dport,
					      const struct net_device *in,
					      const enum nf_tproxy_lookup_t lookup_type);
	const struct in6_addr *(*nf_tproxy_laddr6)(struct sk_buff *skb,
						   const struct in6_addr *user_laddr,
						   const struct in6_addr *daddr);
	struct sock *(*nf_tproxy_handle_time_wait6)(struct sk_buff *skb, int tproto,
						    int thoff, struct net *net,
						    const struct in6_addr *laddr,
						    const __be16 lport,
						    struct sock *sk);
	int (*ipv6_find_hdr)(const struct sk_buff *skb, unsigned int *offset,
			     int target, unsigned short *fragoff, int *fragflg);
	int (*nf_defrag_ipv6_enable)(struct net *net);
	void (*nf_defrag_ipv6_disable)(struct net *net);
#endif
} droid_lkm_misc_xt_TPROXY_ks;

static bool droid_lkm_misc_xt_TPROXY_resolve(void)
{
	const struct {
		const char *name;
		void **slot;
		void *val;
	} syms[] = {
		{ "nf_tproxy_get_sock_v4",		(void **)&droid_lkm_misc_xt_TPROXY_ks.nf_tproxy_get_sock_v4, droid_lkm_xt_ks.nf_tproxy_get_sock_v4 },
		{ "nf_tproxy_laddr4",			(void **)&droid_lkm_misc_xt_TPROXY_ks.nf_tproxy_laddr4, droid_lkm_xt_ks.nf_tproxy_laddr4 },
		{ "nf_tproxy_handle_time_wait4",	(void **)&droid_lkm_misc_xt_TPROXY_ks.nf_tproxy_handle_time_wait4, droid_lkm_xt_ks.nf_tproxy_handle_time_wait4 },
		{ "nf_defrag_ipv4_enable",		(void **)&droid_lkm_misc_xt_TPROXY_ks.nf_defrag_ipv4_enable, droid_lkm_xt_ks.nf_defrag_ipv4_enable },
		{ "nf_defrag_ipv4_disable",		(void **)&droid_lkm_misc_xt_TPROXY_ks.nf_defrag_ipv4_disable, droid_lkm_xt_ks.nf_defrag_ipv4_disable },
#ifdef XT_TPROXY_HAVE_IPV6
		{ "nf_tproxy_get_sock_v6",		(void **)&droid_lkm_misc_xt_TPROXY_ks.nf_tproxy_get_sock_v6, droid_lkm_xt_ks.nf_tproxy_get_sock_v6 },
		{ "nf_tproxy_laddr6",			(void **)&droid_lkm_misc_xt_TPROXY_ks.nf_tproxy_laddr6, droid_lkm_xt_ks.nf_tproxy_laddr6 },
		{ "nf_tproxy_handle_time_wait6",	(void **)&droid_lkm_misc_xt_TPROXY_ks.nf_tproxy_handle_time_wait6, droid_lkm_xt_ks.nf_tproxy_handle_time_wait6 },
		{ "ipv6_find_hdr",			(void **)&droid_lkm_misc_xt_TPROXY_ks.ipv6_find_hdr, droid_lkm_xt_ks.ipv6_find_hdr },
		{ "nf_defrag_ipv6_enable",		(void **)&droid_lkm_misc_xt_TPROXY_ks.nf_defrag_ipv6_enable, droid_lkm_xt_ks.nf_defrag_ipv6_enable },
		{ "nf_defrag_ipv6_disable",		(void **)&droid_lkm_misc_xt_TPROXY_ks.nf_defrag_ipv6_disable, droid_lkm_xt_ks.nf_defrag_ipv6_disable },
#endif
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = syms[i].val;
		if (!*syms[i].slot) {
			droid_lkm_misc_report("xt/TPROXY", "unsupported", syms[i].name);
			return false;
		}
	}

	return true;
}

static __nocfi noinline unsigned int
tproxy_tg4(struct net *net, struct sk_buff *skb, __be32 laddr, __be16 lport,
	   u_int32_t mark_mask, u_int32_t mark_value)
{
	const struct iphdr *iph = ip_hdr(skb);
	struct udphdr _hdr, *hp;
	struct sock *sk;

	hp = skb_header_pointer(skb, ip_hdrlen(skb), sizeof(_hdr), &_hdr);
	if (hp == NULL)
		return NF_DROP;

	/*
	 * an ongoing connection on the packet addresses means the redirect
	 * already happened and this packet belongs to it
	 */
	sk = nf_tproxy_get_sock_v4(net, skb, iph->protocol,
				   iph->saddr, iph->daddr,
				   hp->source, hp->dest,
				   skb->dev, NF_TPROXY_LOOKUP_ESTABLISHED);

	laddr = nf_tproxy_laddr4(skb, laddr, iph->daddr);
	if (!lport)
		lport = hp->dest;

	/* udp has no time wait state, so this branch is tcp only */
	if (sk && sk->sk_state == TCP_TIME_WAIT)
		/* reopening a time wait connection needs special handling */
		sk = nf_tproxy_handle_time_wait4(net, skb, laddr, lport, sk);
	else if (!sk)
		/* no established connection, look for a listener on the new tuple */
		sk = nf_tproxy_get_sock_v4(net, skb, iph->protocol,
					   iph->saddr, laddr,
					   hp->source, lport,
					   skb->dev, NF_TPROXY_LOOKUP_LISTENER);

	/* assign_sock consumes our sk reference */
	if (sk && nf_tproxy_sk_is_transparent(sk)) {
		/* this belongs in a target of its own, rules take one only */
		skb->mark = (skb->mark & ~mark_mask) ^ mark_value;
		nf_tproxy_assign_sock(skb, sk);
		return NF_ACCEPT;
	}

	return NF_DROP;
}

static unsigned int
tproxy_tg4_v0(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_tproxy_target_info *tgi = par->targinfo;

	return tproxy_tg4(xt_net(par), skb, tgi->laddr, tgi->lport,
			  tgi->mark_mask, tgi->mark_value);
}

static unsigned int
tproxy_tg4_v1(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_tproxy_target_info_v1 *tgi = par->targinfo;

	return tproxy_tg4(xt_net(par), skb, tgi->laddr.ip, tgi->lport,
			  tgi->mark_mask, tgi->mark_value);
}

#ifdef XT_TPROXY_HAVE_IPV6

static __nocfi noinline unsigned int
tproxy_tg6_v1(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct ipv6hdr *iph = ipv6_hdr(skb);
	const struct xt_tproxy_target_info_v1 *tgi = par->targinfo;
	struct udphdr _hdr, *hp;
	struct sock *sk;
	const struct in6_addr *laddr;
	__be16 lport;
	int thoff = 0;
	int tproto;

	tproto = ipv6_find_hdr(skb, &thoff, -1, NULL, NULL);
	if (tproto < 0)
		return NF_DROP;

	hp = skb_header_pointer(skb, thoff, sizeof(_hdr), &_hdr);
	if (!hp)
		return NF_DROP;

	/*
	 * an ongoing connection on the packet addresses means the redirect
	 * already happened and this packet belongs to it
	 */
	sk = nf_tproxy_get_sock_v6(xt_net(par), skb, thoff, tproto,
				   &iph->saddr, &iph->daddr,
				   hp->source, hp->dest,
				   xt_in(par), NF_TPROXY_LOOKUP_ESTABLISHED);

	laddr = nf_tproxy_laddr6(skb, &tgi->laddr.in6, &iph->daddr);
	lport = tgi->lport ? tgi->lport : hp->dest;

	/* udp has no time wait state, so this branch is tcp only */
	if (sk && sk->sk_state == TCP_TIME_WAIT) {
		const struct xt_tproxy_target_info_v1 *tgi = par->targinfo;
		/* reopening a time wait connection needs special handling */
		sk = nf_tproxy_handle_time_wait6(skb, tproto, thoff,
					      xt_net(par),
					      &tgi->laddr.in6,
					      tgi->lport,
					      sk);
	}
	else if (!sk)
		/* no established connection, look for a listener on the new tuple */
		sk = nf_tproxy_get_sock_v6(xt_net(par), skb, thoff,
					   tproto, &iph->saddr, laddr,
					   hp->source, lport,
					   xt_in(par), NF_TPROXY_LOOKUP_LISTENER);

	/* assign_sock consumes our sk reference */
	if (sk && nf_tproxy_sk_is_transparent(sk)) {
		/* this belongs in a target of its own, rules take one only */
		skb->mark = (skb->mark & ~tgi->mark_mask) ^ tgi->mark_value;
		nf_tproxy_assign_sock(skb, sk);
		return NF_ACCEPT;
	}

	return NF_DROP;
}

static __nocfi noinline int tproxy_tg6_check(const struct xt_tgchk_param *par)
{
	const struct ip6t_ip6 *i = par->entryinfo;
	int err;

	err = nf_defrag_ipv6_enable(par->net);
	if (err)
		return err;

	if ((i->proto == IPPROTO_TCP || i->proto == IPPROTO_UDP) &&
	    !(i->invflags & IP6T_INV_PROTO))
		return 0;

	pr_info_ratelimited("Can be used only with -p tcp or -p udp\n");
	return -EINVAL;
}

static __nocfi noinline void tproxy_tg6_destroy(const struct xt_tgdtor_param *par)
{
	nf_defrag_ipv6_disable(par->net);
}
#endif

static __nocfi noinline int tproxy_tg4_check(const struct xt_tgchk_param *par)
{
	const struct ipt_ip *i = par->entryinfo;
	int err;

	err = nf_defrag_ipv4_enable(par->net);
	if (err)
		return err;

	if ((i->proto == IPPROTO_TCP || i->proto == IPPROTO_UDP)
	    && !(i->invflags & IPT_INV_PROTO))
		return 0;

	pr_info_ratelimited("Can be used only with -p tcp or -p udp\n");
	return -EINVAL;
}

static __nocfi noinline void tproxy_tg4_destroy(const struct xt_tgdtor_param *par)
{
	nf_defrag_ipv4_disable(par->net);
}

static struct xt_target tproxy_tg_reg[] __read_mostly = {
	{
		.name		= "TPROXY",
		.family		= NFPROTO_IPV4,
		.table		= "mangle",
		.target		= tproxy_tg4_v0,
		.revision	= 0,
		.targetsize	= sizeof(struct xt_tproxy_target_info),
		.checkentry	= tproxy_tg4_check,
		.destroy	= tproxy_tg4_destroy,
		.hooks		= 1 << NF_INET_PRE_ROUTING,
		.me		= THIS_MODULE,
	},
	{
		.name		= "TPROXY",
		.family		= NFPROTO_IPV4,
		.table		= "mangle",
		.target		= tproxy_tg4_v1,
		.revision	= 1,
		.targetsize	= sizeof(struct xt_tproxy_target_info_v1),
		.checkentry	= tproxy_tg4_check,
		.destroy	= tproxy_tg4_destroy,
		.hooks		= 1 << NF_INET_PRE_ROUTING,
		.me		= THIS_MODULE,
	},
#ifdef XT_TPROXY_HAVE_IPV6
	{
		.name		= "TPROXY",
		.family		= NFPROTO_IPV6,
		.table		= "mangle",
		.target		= tproxy_tg6_v1,
		.revision	= 1,
		.targetsize	= sizeof(struct xt_tproxy_target_info_v1),
		.checkentry	= tproxy_tg6_check,
		.destroy	= tproxy_tg6_destroy,
		.hooks		= 1 << NF_INET_PRE_ROUTING,
		.me		= THIS_MODULE,
	},
#endif
};

static bool droid_lkm_misc_xt_TPROXY_up;

int droid_lkm_misc_xt_TPROXY_init(void)
{
	int ret;

	if (!droid_lkm_misc_xt_TPROXY_resolve())
		return 1;

	ret = xt_register_targets(tproxy_tg_reg, ARRAY_SIZE(tproxy_tg_reg));
	if (ret) {
		droid_lkm_misc_warn("xt TPROXY register failed: %d\n", ret);
		droid_lkm_misc_report("xt/TPROXY", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_TPROXY_up = true;
	droid_lkm_misc_report_counted("xt/TPROXY", "targets", ARRAY_SIZE(tproxy_tg_reg));

	return 0;
}

void droid_lkm_misc_xt_TPROXY_exit(void)
{
	if (!droid_lkm_misc_xt_TPROXY_up)
		return;

	xt_unregister_targets(tproxy_tg_reg, ARRAY_SIZE(tproxy_tg_reg));
	droid_lkm_misc_xt_TPROXY_up = false;
}
