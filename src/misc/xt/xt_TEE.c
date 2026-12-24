// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/route.h>
#include <linux/netfilter/x_tables.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include <net/route.h>
#include <net/netfilter/ipv4/nf_dup_ipv4.h>
#include <net/netfilter/ipv6/nf_dup_ipv6.h>
#include <linux/netfilter/xt_TEE.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_targets(...) droid_lkm_xt_register_targets(__VA_ARGS__)
#define xt_unregister_targets(...) droid_lkm_xt_unregister_targets(__VA_ARGS__)
#define nf_dup_ipv4(...)			droid_lkm_misc_xt_TEE_ks.nf_dup_ipv4(__VA_ARGS__)
#define nf_dup_ipv6(...)			droid_lkm_misc_xt_TEE_ks.nf_dup_ipv6(__VA_ARGS__)
#define register_pernet_subsys(...)		droid_lkm_misc_xt_TEE_ks.register_pernet_subsys(__VA_ARGS__)
#define unregister_pernet_subsys(...)		droid_lkm_misc_xt_TEE_ks.unregister_pernet_subsys(__VA_ARGS__)
#define register_netdevice_notifier(...)	droid_lkm_misc_xt_TEE_ks.register_netdevice_notifier(__VA_ARGS__)
#define unregister_netdevice_notifier(...)	droid_lkm_misc_xt_TEE_ks.unregister_netdevice_notifier(__VA_ARGS__)

static struct {
	int (*xt_register_targets)(struct xt_target *target, unsigned int n);
	void (*xt_unregister_targets)(struct xt_target *target, unsigned int n);
	void (*nf_dup_ipv4)(struct net *net, struct sk_buff *skb,
			    unsigned int hooknum, const struct in_addr *gw,
			    int oif);
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
	void (*nf_dup_ipv6)(struct net *net, struct sk_buff *skb,
			    unsigned int hooknum, const struct in6_addr *gw,
			    int oif);
#endif
	int (*register_pernet_subsys)(struct pernet_operations *ops);
	void (*unregister_pernet_subsys)(struct pernet_operations *ops);
	int (*register_netdevice_notifier)(struct notifier_block *nb);
	int (*unregister_netdevice_notifier)(struct notifier_block *nb);
	struct static_key *xt_tee_enabled;
} droid_lkm_misc_xt_TEE_ks;

static bool droid_lkm_misc_xt_TEE_resolve(void)
{
	struct {
		const char *name;
		void **slot;
	} syms[] = {
		{ "xt_register_targets",	(void **)&droid_lkm_misc_xt_TEE_ks.xt_register_targets },
		{ "xt_unregister_targets",	(void **)&droid_lkm_misc_xt_TEE_ks.xt_unregister_targets },
		{ "nf_dup_ipv4",		(void **)&droid_lkm_misc_xt_TEE_ks.nf_dup_ipv4 },
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
		{ "nf_dup_ipv6",		(void **)&droid_lkm_misc_xt_TEE_ks.nf_dup_ipv6 },
#endif
		{ "register_pernet_subsys",	(void **)&droid_lkm_misc_xt_TEE_ks.register_pernet_subsys },
		{ "unregister_pernet_subsys",	(void **)&droid_lkm_misc_xt_TEE_ks.unregister_pernet_subsys },
		{ "register_netdevice_notifier", (void **)&droid_lkm_misc_xt_TEE_ks.register_netdevice_notifier },
		{ "unregister_netdevice_notifier", (void **)&droid_lkm_misc_xt_TEE_ks.unregister_netdevice_notifier },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = (void *)droid_lkm_misc_sym(syms[i].name);
		if (!*syms[i].slot) {
			droid_lkm_misc_report("xt/TEE", "unsupported", syms[i].name);
			return false;
		}
	}

	/* the reentrancy key the duplication path reads, a data symbol */
	droid_lkm_misc_xt_TEE_ks.xt_tee_enabled = (struct static_key *)
		droid_lkm_misc_sym("xt_tee_enabled");
	if (!droid_lkm_misc_xt_TEE_ks.xt_tee_enabled) {
		droid_lkm_misc_report("xt/TEE", "unsupported", "xt_tee_enabled");
		return false;
	}

	return true;
}

struct xt_tee_priv {
	struct list_head	list;
	struct xt_tee_tginfo	*tginfo;
	int			oif;
};

static unsigned int tee_net_id __read_mostly;
static const union nf_inet_addr tee_zero_address;

struct tee_net {
	struct list_head priv_list;
	/* lock protects the priv_list */
	struct mutex lock;
};

static __nocfi noinline unsigned int
tee_tg4(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_tee_tginfo *info = par->targinfo;
	int oif = info->priv ? info->priv->oif : 0;

	nf_dup_ipv4(xt_net(par), skb, xt_hooknum(par), &info->gw.in, oif);

	return XT_CONTINUE;
}

#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
static __nocfi noinline unsigned int
tee_tg6(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_tee_tginfo *info = par->targinfo;
	int oif = info->priv ? info->priv->oif : 0;

	nf_dup_ipv6(xt_net(par), skb, xt_hooknum(par), &info->gw.in6, oif);

	return XT_CONTINUE;
}
#endif

static int tee_netdev_event(struct notifier_block *this, unsigned long event,
			    void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct net *net = dev_net(dev);
	struct tee_net *tn = net_generic(net, tee_net_id);
	struct xt_tee_priv *priv;

	mutex_lock(&tn->lock);
	list_for_each_entry(priv, &tn->priv_list, list) {
		switch (event) {
		case NETDEV_REGISTER:
			if (!strcmp(dev->name, priv->tginfo->oif))
				priv->oif = dev->ifindex;
			break;
		case NETDEV_UNREGISTER:
			if (dev->ifindex == priv->oif)
				priv->oif = -1;
			break;
		case NETDEV_CHANGENAME:
			if (!strcmp(dev->name, priv->tginfo->oif))
				priv->oif = dev->ifindex;
			else if (dev->ifindex == priv->oif)
				priv->oif = -1;
			break;
		}
	}
	mutex_unlock(&tn->lock);

	return NOTIFY_DONE;
}

static int tee_tg_check(const struct xt_tgchk_param *par)
{
	struct tee_net *tn = net_generic(par->net, tee_net_id);
	struct xt_tee_tginfo *info = par->targinfo;
	struct xt_tee_priv *priv;

	/* 0.0.0.0 and :: are not allowed */
	if (memcmp(&info->gw, &tee_zero_address,
		   sizeof(tee_zero_address)) == 0)
		return -EINVAL;

	if (info->oif[0]) {
		struct net_device *dev;

		if (info->oif[sizeof(info->oif)-1] != '\0')
			return -EINVAL;

		priv = kzalloc(sizeof(*priv), GFP_KERNEL);
		if (priv == NULL)
			return -ENOMEM;

		priv->tginfo  = info;
		priv->oif     = -1;
		info->priv    = priv;

		dev = dev_get_by_name(par->net, info->oif);
		if (dev) {
			priv->oif = dev->ifindex;
			dev_put(dev);
		}
		mutex_lock(&tn->lock);
		list_add(&priv->list, &tn->priv_list);
		mutex_unlock(&tn->lock);
	} else
		info->priv = NULL;

	static_key_slow_inc(droid_lkm_misc_xt_TEE_ks.xt_tee_enabled);
	return 0;
}

static void tee_tg_destroy(const struct xt_tgdtor_param *par)
{
	struct tee_net *tn = net_generic(par->net, tee_net_id);
	struct xt_tee_tginfo *info = par->targinfo;

	if (info->priv) {
		mutex_lock(&tn->lock);
		list_del(&info->priv->list);
		mutex_unlock(&tn->lock);
		kfree(info->priv);
	}
	static_key_slow_dec(droid_lkm_misc_xt_TEE_ks.xt_tee_enabled);
}

static struct xt_target tee_tg_reg[] __read_mostly = {
	{
		.name		= "TEE",
		.revision	= 1,
		.family		= NFPROTO_IPV4,
		.target		= tee_tg4,
		.targetsize	= sizeof(struct xt_tee_tginfo),
		.usersize	= offsetof(struct xt_tee_tginfo, priv),
		.checkentry	= tee_tg_check,
		.destroy	= tee_tg_destroy,
		.me		= THIS_MODULE,
	},
#if IS_ENABLED(CONFIG_IP6_NF_IPTABLES)
	{
		.name		= "TEE",
		.revision	= 1,
		.family		= NFPROTO_IPV6,
		.target		= tee_tg6,
		.targetsize	= sizeof(struct xt_tee_tginfo),
		.usersize	= offsetof(struct xt_tee_tginfo, priv),
		.checkentry	= tee_tg_check,
		.destroy	= tee_tg_destroy,
		.me		= THIS_MODULE,
	},
#endif
};

static int __net_init tee_net_init(struct net *net)
{
	struct tee_net *tn = net_generic(net, tee_net_id);

	INIT_LIST_HEAD(&tn->priv_list);
	mutex_init(&tn->lock);
	return 0;
}

static struct pernet_operations tee_net_ops = {
	.init = tee_net_init,
	.id   = &tee_net_id,
	.size = sizeof(struct tee_net),
};

static struct notifier_block tee_netdev_notifier = {
	.notifier_call = tee_netdev_event,
};

static bool droid_lkm_misc_xt_TEE_up;
static bool droid_lkm_misc_xt_TEE_net_up;
static bool droid_lkm_misc_xt_TEE_notifier_up;

__nocfi noinline int droid_lkm_misc_xt_TEE_init(void)
{
	int ret;

	if (!droid_lkm_misc_xt_TEE_resolve())
		return 1;

	ret = register_pernet_subsys(&tee_net_ops);
	if (ret < 0) {
		droid_lkm_misc_warn("xt TEE pernet register failed: %d\n", ret);
		droid_lkm_misc_report("xt/TEE", "unsupported", "pernet register failed");
		return 1;
	}
	droid_lkm_misc_xt_TEE_net_up = true;

	ret = xt_register_targets(tee_tg_reg, ARRAY_SIZE(tee_tg_reg));
	if (ret < 0) {
		droid_lkm_misc_warn("xt TEE register failed: %d\n", ret);
		unregister_pernet_subsys(&tee_net_ops);
		droid_lkm_misc_xt_TEE_net_up = false;
		droid_lkm_misc_report("xt/TEE", "unsupported", "registration failed");
		return 1;
	}
	droid_lkm_misc_xt_TEE_up = true;

	ret = register_netdevice_notifier(&tee_netdev_notifier);
	if (ret < 0) {
		droid_lkm_misc_warn("xt TEE notifier register failed: %d\n", ret);
		xt_unregister_targets(tee_tg_reg, ARRAY_SIZE(tee_tg_reg));
		unregister_pernet_subsys(&tee_net_ops);
		droid_lkm_misc_xt_TEE_up = false;
		droid_lkm_misc_xt_TEE_net_up = false;
		droid_lkm_misc_report("xt/TEE", "unsupported", "notifier register failed");
		return 1;
	}
	droid_lkm_misc_xt_TEE_notifier_up = true;

	droid_lkm_misc_report_counted("xt/TEE", "targets", ARRAY_SIZE(tee_tg_reg));

	return 0;
}

__nocfi noinline void droid_lkm_misc_xt_TEE_exit(void)
{
	if (droid_lkm_misc_xt_TEE_notifier_up) {
		unregister_netdevice_notifier(&tee_netdev_notifier);
		droid_lkm_misc_xt_TEE_notifier_up = false;
	}

	if (droid_lkm_misc_xt_TEE_up) {
		xt_unregister_targets(tee_tg_reg, ARRAY_SIZE(tee_tg_reg));
		droid_lkm_misc_xt_TEE_up = false;
	}

	if (droid_lkm_misc_xt_TEE_net_up) {
		unregister_pernet_subsys(&tee_net_ops);
		droid_lkm_misc_xt_TEE_net_up = false;
	}
}
