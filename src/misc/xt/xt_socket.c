// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv4/ip_tables.h>
#include <net/tcp.h>
#include <net/udp.h>
#include <net/icmp.h>
#include <net/sock.h>
#include <net/inet_sock.h>
#include <net/netfilter/ipv4/nf_defrag_ipv4.h>

#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
#include <linux/netfilter_ipv6/ip6_tables.h>
#include <net/inet6_hashtables.h>
#include <net/netfilter/ipv6/nf_defrag_ipv6.h>
#endif

#include <net/netfilter/nf_socket.h>
#include <linux/netfilter/xt_socket.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_matches(...) droid_lkm_xt_register_matches(__VA_ARGS__)
#define xt_unregister_matches(...) droid_lkm_xt_unregister_matches(__VA_ARGS__)
#define nf_sk_lookup_slow_v4(...)	droid_lkm_misc_xt_socket_ks.nf_sk_lookup_slow_v4(__VA_ARGS__)
#define nf_defrag_ipv4_enable(...)	droid_lkm_misc_xt_socket_ks.nf_defrag_ipv4_enable(__VA_ARGS__)
#define nf_defrag_ipv4_disable(...)	droid_lkm_misc_xt_socket_ks.nf_defrag_ipv4_disable(__VA_ARGS__)
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
#define nf_sk_lookup_slow_v6(...)	droid_lkm_misc_xt_socket_ks.nf_sk_lookup_slow_v6(__VA_ARGS__)
#define nf_defrag_ipv6_enable(...)	droid_lkm_misc_xt_socket_ks.nf_defrag_ipv6_enable(__VA_ARGS__)
#define nf_defrag_ipv6_disable(...)	droid_lkm_misc_xt_socket_ks.nf_defrag_ipv6_disable(__VA_ARGS__)
#endif

static struct {
	struct sock *(*nf_sk_lookup_slow_v4)(struct net *net,
					     const struct sk_buff *skb,
					     const struct net_device *indev);
	int (*nf_defrag_ipv4_enable)(struct net *net);
	void (*nf_defrag_ipv4_disable)(struct net *net);
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
	struct sock *(*nf_sk_lookup_slow_v6)(struct net *net,
					     const struct sk_buff *skb,
					     const struct net_device *indev);
	int (*nf_defrag_ipv6_enable)(struct net *net);
	void (*nf_defrag_ipv6_disable)(struct net *net);
#endif
} droid_lkm_misc_xt_socket_ks;

static bool droid_lkm_misc_xt_socket_resolve(void)
{
	const struct {
		const char *name;
		void **slot;
		void *val;
	} syms[] = {
		{ "nf_sk_lookup_slow_v4",	(void **)&droid_lkm_misc_xt_socket_ks.nf_sk_lookup_slow_v4, droid_lkm_xt_ks.nf_sk_lookup_slow_v4 },
		{ "nf_defrag_ipv4_enable",	(void **)&droid_lkm_misc_xt_socket_ks.nf_defrag_ipv4_enable, droid_lkm_xt_ks.nf_defrag_ipv4_enable },
		{ "nf_defrag_ipv4_disable",	(void **)&droid_lkm_misc_xt_socket_ks.nf_defrag_ipv4_disable, droid_lkm_xt_ks.nf_defrag_ipv4_disable },
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
		{ "nf_sk_lookup_slow_v6",	(void **)&droid_lkm_misc_xt_socket_ks.nf_sk_lookup_slow_v6, droid_lkm_xt_ks.nf_sk_lookup_slow_v6 },
		{ "nf_defrag_ipv6_enable",	(void **)&droid_lkm_misc_xt_socket_ks.nf_defrag_ipv6_enable, droid_lkm_xt_ks.nf_defrag_ipv6_enable },
		{ "nf_defrag_ipv6_disable",	(void **)&droid_lkm_misc_xt_socket_ks.nf_defrag_ipv6_disable, droid_lkm_xt_ks.nf_defrag_ipv6_disable },
#endif
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = syms[i].val;
		if (!*syms[i].slot) {
			droid_lkm_misc_report("xt/socket", "unsupported", syms[i].name);
			return false;
		}
	}

	return true;
}

/*
 * "socket" match based redirection, with no specific rule. connections with dynamic
 * endpoints such as ftp data cannot be pinned by an explicit rule, so a generic rule
 * matches them instead. the proxy is trusted to open them. sockets are taken in this
 * order, a fully established connection on the packet tuple first, then a non zero
 * bound listener, zero bound listeners are refused because any local service would
 * then intercept the traffic
 */
static __nocfi noinline bool
socket_match(const struct sk_buff *skb, struct xt_action_param *par,
	     const struct xt_socket_mtinfo1 *info)
{
	struct sk_buff *pskb = (struct sk_buff *)skb;
	struct sock *sk = skb->sk;

	if (sk && !net_eq(xt_net(par), sock_net(sk)))
		sk = NULL;

	if (!sk)
		sk = nf_sk_lookup_slow_v4(xt_net(par), skb, xt_in(par));

	if (sk) {
		bool wildcard;
		bool transparent = true;

		/* ignore sockets listening on INADDR_ANY unless NOWILDCARD is set */
		wildcard = (!(info->flags & XT_SOCKET_NOWILDCARD) &&
			    sk_fullsock(sk) &&
			    inet_sk(sk)->inet_rcv_saddr == 0);

		/* ignore non transparent sockets when TRANSPARENT is used */
		if (info->flags & XT_SOCKET_TRANSPARENT)
			transparent = inet_sk_transparent(sk);

		if (info->flags & XT_SOCKET_RESTORESKMARK && !wildcard &&
		    transparent && sk_fullsock(sk))
			pskb->mark = READ_ONCE(sk->sk_mark);

		if (sk != skb->sk)
			sock_gen_put(sk);

		if (wildcard || !transparent)
			sk = NULL;
	}

	return sk != NULL;
}

static bool
socket_mt4_v0(const struct sk_buff *skb, struct xt_action_param *par)
{
	static struct xt_socket_mtinfo1 xt_info_v0 = {
		.flags = 0,
	};

	return socket_match(skb, par, &xt_info_v0);
}

static bool
socket_mt4_v1_v2_v3(const struct sk_buff *skb, struct xt_action_param *par)
{
	return socket_match(skb, par, par->matchinfo);
}

#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
static __nocfi noinline bool
socket_mt6_v1_v2_v3(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_socket_mtinfo1 *info = (struct xt_socket_mtinfo1 *) par->matchinfo;
	struct sk_buff *pskb = (struct sk_buff *)skb;
	struct sock *sk = skb->sk;

	if (sk && !net_eq(xt_net(par), sock_net(sk)))
		sk = NULL;

	if (!sk)
		sk = nf_sk_lookup_slow_v6(xt_net(par), skb, xt_in(par));

	if (sk) {
		bool wildcard;
		bool transparent = true;

		/* ignore sockets listening on INADDR_ANY unless NOWILDCARD is set */
		wildcard = (!(info->flags & XT_SOCKET_NOWILDCARD) &&
			    sk_fullsock(sk) &&
			    ipv6_addr_any(&sk->sk_v6_rcv_saddr));

		/* ignore non transparent sockets when TRANSPARENT is used */
		if (info->flags & XT_SOCKET_TRANSPARENT)
			transparent = inet_sk_transparent(sk);

		if (info->flags & XT_SOCKET_RESTORESKMARK && !wildcard &&
		    transparent && sk_fullsock(sk))
			pskb->mark = READ_ONCE(sk->sk_mark);

		if (sk != skb->sk)
			sock_gen_put(sk);

		if (wildcard || !transparent)
			sk = NULL;
	}

	return sk != NULL;
}
#endif

static __nocfi noinline int socket_mt_enable_defrag(struct net *net, int family)
{
	switch (family) {
	case NFPROTO_IPV4:
		return nf_defrag_ipv4_enable(net);
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
	case NFPROTO_IPV6:
		return nf_defrag_ipv6_enable(net);
#endif
	}
	WARN_ONCE(1, "Unknown family %d\n", family);
	return 0;
}

static int socket_mt_v1_check(const struct xt_mtchk_param *par)
{
	const struct xt_socket_mtinfo1 *info = (struct xt_socket_mtinfo1 *) par->matchinfo;
	int err;

	err = socket_mt_enable_defrag(par->net, par->family);
	if (err)
		return err;

	if (info->flags & ~XT_SOCKET_FLAGS_V1) {
		pr_info_ratelimited("unknown flags 0x%x\n",
				    info->flags & ~XT_SOCKET_FLAGS_V1);
		return -EINVAL;
	}
	return 0;
}

static int socket_mt_v2_check(const struct xt_mtchk_param *par)
{
	const struct xt_socket_mtinfo2 *info = (struct xt_socket_mtinfo2 *) par->matchinfo;
	int err;

	err = socket_mt_enable_defrag(par->net, par->family);
	if (err)
		return err;

	if (info->flags & ~XT_SOCKET_FLAGS_V2) {
		pr_info_ratelimited("unknown flags 0x%x\n",
				    info->flags & ~XT_SOCKET_FLAGS_V2);
		return -EINVAL;
	}
	return 0;
}

static int socket_mt_v3_check(const struct xt_mtchk_param *par)
{
	const struct xt_socket_mtinfo3 *info =
				    (struct xt_socket_mtinfo3 *)par->matchinfo;
	int err;

	err = socket_mt_enable_defrag(par->net, par->family);
	if (err)
		return err;
	if (info->flags & ~XT_SOCKET_FLAGS_V3) {
		pr_info_ratelimited("unknown flags 0x%x\n",
				    info->flags & ~XT_SOCKET_FLAGS_V3);
		return -EINVAL;
	}
	return 0;
}

static __nocfi noinline void socket_mt_destroy(const struct xt_mtdtor_param *par)
{
	if (par->family == NFPROTO_IPV4)
		nf_defrag_ipv4_disable(par->net);
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
	else if (par->family == NFPROTO_IPV6)
		nf_defrag_ipv6_disable(par->net);
#endif
}

static struct xt_match socket_mt_reg[] __read_mostly = {
	{
		.name		= "socket",
		.revision	= 0,
		.family		= NFPROTO_IPV4,
		.match		= socket_mt4_v0,
		.hooks		= (1 << NF_INET_PRE_ROUTING) |
				  (1 << NF_INET_LOCAL_IN),
		.me		= THIS_MODULE,
	},
	{
		.name		= "socket",
		.revision	= 1,
		.family		= NFPROTO_IPV4,
		.match		= socket_mt4_v1_v2_v3,
		.destroy	= socket_mt_destroy,
		.checkentry	= socket_mt_v1_check,
		.matchsize	= sizeof(struct xt_socket_mtinfo1),
		.hooks		= (1 << NF_INET_PRE_ROUTING) |
				  (1 << NF_INET_LOCAL_IN),
		.me		= THIS_MODULE,
	},
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
	{
		.name		= "socket",
		.revision	= 1,
		.family		= NFPROTO_IPV6,
		.match		= socket_mt6_v1_v2_v3,
		.checkentry	= socket_mt_v1_check,
		.matchsize	= sizeof(struct xt_socket_mtinfo1),
		.destroy	= socket_mt_destroy,
		.hooks		= (1 << NF_INET_PRE_ROUTING) |
				  (1 << NF_INET_LOCAL_IN),
		.me		= THIS_MODULE,
	},
#endif
	{
		.name		= "socket",
		.revision	= 2,
		.family		= NFPROTO_IPV4,
		.match		= socket_mt4_v1_v2_v3,
		.checkentry	= socket_mt_v2_check,
		.destroy	= socket_mt_destroy,
		.matchsize	= sizeof(struct xt_socket_mtinfo1),
		.hooks		= (1 << NF_INET_PRE_ROUTING) |
				  (1 << NF_INET_LOCAL_IN),
		.me		= THIS_MODULE,
	},
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
	{
		.name		= "socket",
		.revision	= 2,
		.family		= NFPROTO_IPV6,
		.match		= socket_mt6_v1_v2_v3,
		.checkentry	= socket_mt_v2_check,
		.destroy	= socket_mt_destroy,
		.matchsize	= sizeof(struct xt_socket_mtinfo1),
		.hooks		= (1 << NF_INET_PRE_ROUTING) |
				  (1 << NF_INET_LOCAL_IN),
		.me		= THIS_MODULE,
	},
#endif
	{
		.name		= "socket",
		.revision	= 3,
		.family		= NFPROTO_IPV4,
		.match		= socket_mt4_v1_v2_v3,
		.checkentry	= socket_mt_v3_check,
		.destroy	= socket_mt_destroy,
		.matchsize	= sizeof(struct xt_socket_mtinfo1),
		.hooks		= (1 << NF_INET_PRE_ROUTING) |
				  (1 << NF_INET_LOCAL_IN),
		.me		= THIS_MODULE,
	},
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
	{
		.name		= "socket",
		.revision	= 3,
		.family		= NFPROTO_IPV6,
		.match		= socket_mt6_v1_v2_v3,
		.checkentry	= socket_mt_v3_check,
		.destroy	= socket_mt_destroy,
		.matchsize	= sizeof(struct xt_socket_mtinfo1),
		.hooks		= (1 << NF_INET_PRE_ROUTING) |
				  (1 << NF_INET_LOCAL_IN),
		.me		= THIS_MODULE,
	},
#endif
};

static bool droid_lkm_misc_xt_socket_up;

int droid_lkm_misc_xt_socket_init(void)
{
	char detail[32];
	int ret;

	if (!droid_lkm_misc_xt_socket_resolve())
		return 1;

	ret = xt_register_matches(socket_mt_reg, ARRAY_SIZE(socket_mt_reg));
	if (ret) {
		droid_lkm_misc_warn("xt socket register failed: %d\n", ret);
		droid_lkm_misc_report("xt/socket", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_socket_up = true;

	/* counted, not written down: the array grows with the ipv6 config */
	scnprintf(detail, sizeof(detail), "%u matches",
		  (unsigned int)ARRAY_SIZE(socket_mt_reg));
	droid_lkm_misc_report("xt/socket", "ready", detail);

	return 0;
}

void droid_lkm_misc_xt_socket_exit(void)
{
	if (!droid_lkm_misc_xt_socket_up)
		return;

	xt_unregister_matches(socket_mt_reg, ARRAY_SIZE(socket_mt_reg));
	droid_lkm_misc_xt_socket_up = false;
}
