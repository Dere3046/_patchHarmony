// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ported from net/ipv6/netfilter/ip6table_nat.c (android16-6.12).
 *
 * Copyright (c) 2011 Patrick McHardy <kaber@trash.net>
 *
 * Based on Rusty Russell's IPv4 NAT code. Development of IPv6 NAT
 * funded by Astaro.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/rcupdate.h>
#include <linux/version.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv6.h>
#include <linux/netfilter/x_tables.h>
#include <linux/netfilter_ipv6/ip6_tables.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/netfilter/nf_nat.h>

#include "misc.h"
#include "misc_proc.h"

#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES) && IS_ENABLED(CONFIG_NF_NAT)

struct droid_lkm_xt_ip6nat_ksym {
	typeof(&ip6t_alloc_initial_table)	ip6t_alloc_initial_table;
	typeof(&ip6t_register_table)		ip6t_register_table;
	typeof(&ip6t_unregister_table_exit)	ip6t_unregister_table_exit;
	typeof(&ip6t_do_table)			ip6t_do_table;
	typeof(&xt_find_table)			xt_find_table;
	typeof(&xt_register_template)		xt_register_template;
	typeof(&xt_unregister_template)		xt_unregister_template;
	typeof(&nf_nat_ipv6_register_fn)	nf_nat_ipv6_register_fn;
	typeof(&nf_nat_ipv6_unregister_fn)	nf_nat_ipv6_unregister_fn;
	typeof(&register_pernet_subsys)		register_pernet_subsys;
	typeof(&unregister_pernet_subsys)	unregister_pernet_subsys;
};

static struct droid_lkm_xt_ip6nat_ksym droid_lkm_xt_ip6nat_ks;

struct ip6table_nat_pernet {
	struct nf_hook_ops *nf_nat_ops;
	bool table_registered;
};

static unsigned int ip6table_nat_net_id __read_mostly;

static const struct xt_table nf_nat_ipv6_table = {
	.name		= "nat",
	.valid_hooks	= (1 << NF_INET_PRE_ROUTING) |
			  (1 << NF_INET_POST_ROUTING) |
			  (1 << NF_INET_LOCAL_OUT) |
			  (1 << NF_INET_LOCAL_IN),
	.me		= THIS_MODULE,
	.af		= NFPROTO_IPV6,
};

static __nocfi noinline unsigned int
droid_lkm_ip6nat_do_table(void *priv, struct sk_buff *skb,
			  const struct nf_hook_state *state)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 16, 0)
	return droid_lkm_xt_ip6nat_ks.ip6t_do_table(skb, state, priv);
#else
	return droid_lkm_xt_ip6nat_ks.ip6t_do_table(priv, skb, state);
#endif
}

static const struct nf_hook_ops nf_nat_ipv6_ops[] = {
	{
		.hook		= droid_lkm_ip6nat_do_table,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_PRE_ROUTING,
		.priority	= NF_IP6_PRI_NAT_DST,
	},
	{
		.hook		= droid_lkm_ip6nat_do_table,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP6_PRI_NAT_SRC,
	},
	{
		.hook		= droid_lkm_ip6nat_do_table,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_LOCAL_OUT,
		.priority	= NF_IP6_PRI_NAT_DST,
	},
	{
		.hook		= droid_lkm_ip6nat_do_table,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_LOCAL_IN,
		.priority	= NF_IP6_PRI_NAT_SRC,
	},
};

static __nocfi noinline int ip6t_nat_register_lookups(struct net *net)
{
	struct ip6table_nat_pernet *xt_nat_net;
	struct nf_hook_ops *ops;
	struct xt_table *table;
	unsigned int i;
	int ret;

	table = droid_lkm_xt_ip6nat_ks.xt_find_table(net, NFPROTO_IPV6, "nat");
	if (WARN_ON_ONCE(!table))
		return -ENOENT;

	xt_nat_net = net_generic(net, ip6table_nat_net_id);
	ops = kmemdup(nf_nat_ipv6_ops, sizeof(nf_nat_ipv6_ops), GFP_KERNEL);
	if (!ops)
		return -ENOMEM;

	for (i = 0; i < ARRAY_SIZE(nf_nat_ipv6_ops); i++) {
		ops[i].priv = table;
		ret = droid_lkm_xt_ip6nat_ks.nf_nat_ipv6_register_fn(net, &ops[i]);
		if (ret) {
			while (i)
				droid_lkm_xt_ip6nat_ks.nf_nat_ipv6_unregister_fn(net, &ops[--i]);

			kfree(ops);
			return ret;
		}
	}

	xt_nat_net->nf_nat_ops = ops;
	return 0;
}

static __nocfi noinline void ip6t_nat_unregister_lookups(struct net *net)
{
	struct ip6table_nat_pernet *xt_nat_net = net_generic(net, ip6table_nat_net_id);
	struct nf_hook_ops *ops = xt_nat_net->nf_nat_ops;
	unsigned int i;

	if (!ops)
		return;

	xt_nat_net->nf_nat_ops = NULL;
	for (i = 0; i < ARRAY_SIZE(nf_nat_ipv6_ops); i++)
		droid_lkm_xt_ip6nat_ks.nf_nat_ipv6_unregister_fn(net, &ops[i]);

	kfree(ops);
}

static __nocfi noinline int ip6table_nat_table_init(struct net *net)
{
	struct ip6table_nat_pernet *xt_nat_net = net_generic(net, ip6table_nat_net_id);
	struct ip6t_replace *repl;
	int ret;

	repl = droid_lkm_xt_ip6nat_ks.ip6t_alloc_initial_table(&nf_nat_ipv6_table);
	if (!repl)
		return -ENOMEM;

	ret = droid_lkm_xt_ip6nat_ks.ip6t_register_table(net, &nf_nat_ipv6_table,
							 repl, NULL);
	if (ret < 0) {
		kfree(repl);
		return ret;
	}

	ret = ip6t_nat_register_lookups(net);
	if (ret < 0)
		droid_lkm_xt_ip6nat_ks.ip6t_unregister_table_exit(net, "nat");
	else
		xt_nat_net->table_registered = true;

	kfree(repl);
	return ret;
}

static void ip6table_nat_net_pre_exit(struct net *net)
{
	ip6t_nat_unregister_lookups(net);
}

static __nocfi noinline void ip6table_nat_net_exit(struct net *net)
{
	struct ip6table_nat_pernet *xt_nat_net = net_generic(net, ip6table_nat_net_id);

	/* Only tear down tables we registered so -EEXIST rollback never touches native nat. */
	if (!xt_nat_net->table_registered)
		return;

	xt_nat_net->table_registered = false;
	droid_lkm_xt_ip6nat_ks.ip6t_unregister_table_exit(net, "nat");
}

static struct pernet_operations ip6table_nat_net_ops = {
	.pre_exit	= ip6table_nat_net_pre_exit,
	.exit		= ip6table_nat_net_exit,
	.id		= &ip6table_nat_net_id,
	.size		= sizeof(struct ip6table_nat_pernet),
};

static int droid_lkm_xt_ip6nat_resolve(void)
{
	struct {
		const char *name;
		void **slot;
	} syms[] = {
		{ "ip6t_alloc_initial_table",	(void **)&droid_lkm_xt_ip6nat_ks.ip6t_alloc_initial_table },
		{ "ip6t_register_table",	(void **)&droid_lkm_xt_ip6nat_ks.ip6t_register_table },
		{ "ip6t_unregister_table_exit",	(void **)&droid_lkm_xt_ip6nat_ks.ip6t_unregister_table_exit },
		{ "ip6t_do_table",		(void **)&droid_lkm_xt_ip6nat_ks.ip6t_do_table },
		{ "xt_find_table",		(void **)&droid_lkm_xt_ip6nat_ks.xt_find_table },
		{ "xt_register_template",	(void **)&droid_lkm_xt_ip6nat_ks.xt_register_template },
		{ "xt_unregister_template",	(void **)&droid_lkm_xt_ip6nat_ks.xt_unregister_template },
		{ "nf_nat_ipv6_register_fn",	(void **)&droid_lkm_xt_ip6nat_ks.nf_nat_ipv6_register_fn },
		{ "nf_nat_ipv6_unregister_fn",	(void **)&droid_lkm_xt_ip6nat_ks.nf_nat_ipv6_unregister_fn },
		{ "register_pernet_subsys",	(void **)&droid_lkm_xt_ip6nat_ks.register_pernet_subsys },
		{ "unregister_pernet_subsys",	(void **)&droid_lkm_xt_ip6nat_ks.unregister_pernet_subsys },
	};
	unsigned int i;

	memset(&droid_lkm_xt_ip6nat_ks, 0, sizeof(droid_lkm_xt_ip6nat_ks));

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = (void *)droid_lkm_misc_sym(syms[i].name);
		if (!*syms[i].slot) {
			droid_lkm_misc_warn("xt ip6nat: %s not found\n", syms[i].name);
			return -ENOENT;
		}
	}

	return 0;
}

__nocfi noinline int droid_lkm_misc_xt_ip6nat_init(void)
{
	int ret;

	ret = droid_lkm_xt_ip6nat_resolve();
	if (ret) {
		droid_lkm_misc_report("xt/ip6nat", "unsupported",
				      "symbol missing");
		return 1;
	}

	ret = droid_lkm_xt_ip6nat_ks.register_pernet_subsys(&ip6table_nat_net_ops);
	if (ret < 0) {
		droid_lkm_misc_warn("xt ip6nat pernet register failed: %d\n", ret);
		droid_lkm_misc_report("xt/ip6nat", "unsupported",
				      "pernet register failed");
		return 1;
	}

	ret = droid_lkm_xt_ip6nat_ks.xt_register_template(&nf_nat_ipv6_table,
							  ip6table_nat_table_init);
	if (ret) {
		droid_lkm_xt_ip6nat_ks.unregister_pernet_subsys(&ip6table_nat_net_ops);
		if (ret == -EEXIST) {
			droid_lkm_misc_info("xt ip6nat already provided by kernel\n");
			droid_lkm_misc_report("xt/ip6nat", "native",
					      "ip6table_nat");
			return 1;
		}
		droid_lkm_misc_warn("xt ip6nat template register failed: %d\n", ret);
		droid_lkm_misc_report("xt/ip6nat", "unsupported",
				      "template register failed");
		return 1;
	}

	droid_lkm_misc_report("xt/ip6nat", "ready", "ip6table_nat");
	return 0;
}

__nocfi noinline void droid_lkm_misc_xt_ip6nat_exit(void)
{
	if (!droid_lkm_xt_ip6nat_ks.xt_unregister_template ||
	    !droid_lkm_xt_ip6nat_ks.unregister_pernet_subsys)
		return;

	droid_lkm_xt_ip6nat_ks.xt_unregister_template(&nf_nat_ipv6_table);
	droid_lkm_xt_ip6nat_ks.unregister_pernet_subsys(&ip6table_nat_net_ops);
	synchronize_rcu();
}

#else

int droid_lkm_misc_xt_ip6nat_init(void)
{
	droid_lkm_misc_report("xt/ip6nat", "unsupported",
			      "kernel config missing");
	return 1;
}

void droid_lkm_misc_xt_ip6nat_exit(void)
{
}

#endif
