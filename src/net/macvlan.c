// SPDX-License-Identifier: GPL-2.0-only
#ifndef DS_NET_DIRECT
#include <linux/etherdevice.h>
#include <linux/rtnetlink.h>
#include <net/ip.h>

#define DS_NET_SYMBOLS(X) \
	X(dev_forward_skb) \
	X(__dev_forward_skb) \
	X(dev_mc_add_excl) \
	X(ip_check_defrag) \
	X(ndo_dflt_fdb_dump) \
	X(eth_header_cache) \
	X(eth_header_cache_update)
#include "net_symbols.h"

/* The driver's static ops tables need constant function addresses. */
static int ds_fdb_dump(struct sk_buff *skb, struct netlink_callback *cb,
		       struct net_device *dev, struct net_device *filter_dev, int *idx)
{
	return ds_ndo_dflt_fdb_dump(skb, cb, dev, filter_dev, idx);
}

static int ds_cache(const struct neighbour *neigh, struct hh_cache *hh, __be16 type)
{
	return ds_eth_header_cache(neigh, hh, type);
}

static void ds_cache_update(struct hh_cache *hh, const struct net_device *dev,
			    const unsigned char *addr)
{
	ds_eth_header_cache_update(hh, dev, addr);
}

#define dev_forward_skb         ds_dev_forward_skb
#define __dev_forward_skb       ds___dev_forward_skb
#define dev_mc_add_excl         ds_dev_mc_add_excl
#define ip_check_defrag         ds_ip_check_defrag
#define ndo_dflt_fdb_dump       ds_fdb_dump
#define eth_header_cache        ds_cache
#define eth_header_cache_update ds_cache_update
#endif
#include <drivers/net/macvlan.c>
