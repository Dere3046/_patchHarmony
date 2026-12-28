// SPDX-License-Identifier: GPL-2.0-only
#ifndef DS_NET_DIRECT
#include <linux/netfilter_ipv6/ip6_tables.h>
#include <net/netfilter/nf_nat.h>

#define DS_NET_SYMBOLS(X) \
	X(ip6t_alloc_initial_table) \
	X(ip6t_register_table) \
	X(ip6t_unregister_table_exit) \
	X(ip6t_do_table) \
	X(xt_find_table) \
	X(xt_register_template) \
	X(xt_unregister_template) \
	X(nf_nat_ipv6_register_fn) \
	X(nf_nat_ipv6_unregister_fn)
#include "net_symbols.h"

/* The driver's static hook table needs a constant function address. */
static unsigned int ds_nat_hook(void *priv, struct sk_buff *skb,
				const struct nf_hook_state *state)
{
	return ds_ip6t_do_table(priv, skb, state);
}

#define ip6t_alloc_initial_table       ds_ip6t_alloc_initial_table
#define ip6t_register_table            ds_ip6t_register_table
#define ip6t_unregister_table_exit     ds_ip6t_unregister_table_exit
#define ip6t_do_table                  ds_nat_hook
#define xt_find_table                  ds_xt_find_table
#define xt_register_template           ds_xt_register_template
#define xt_unregister_template         ds_xt_unregister_template
#define nf_nat_ipv6_register_fn        ds_nf_nat_ipv6_register_fn
#define nf_nat_ipv6_unregister_fn      ds_nf_nat_ipv6_unregister_fn
#endif
#include <net/ipv6/netfilter/ip6table_nat.c>
