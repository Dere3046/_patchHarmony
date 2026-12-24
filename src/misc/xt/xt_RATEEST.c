// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/gen_stats.h>
#include <linux/jhash.h>
#include <linux/rtnetlink.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <net/gen_stats.h>
#include <net/netlink.h>
#include <net/netns/generic.h>

#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_RATEEST.h>
#include <net/netfilter/xt_rateest.h>

#include "misc.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_register_targets(...) droid_lkm_xt_register_targets(__VA_ARGS__)
#define xt_unregister_targets(...) droid_lkm_xt_unregister_targets(__VA_ARGS__)
#define register_pernet_subsys(...)	droid_lkm_misc_xt_RATEEST_ks.register_pernet_subsys(__VA_ARGS__)
#define unregister_pernet_subsys(...)	droid_lkm_misc_xt_RATEEST_ks.unregister_pernet_subsys(__VA_ARGS__)
#define gen_new_estimator(...)		droid_lkm_misc_xt_RATEEST_ks.gen_new_estimator(__VA_ARGS__)
#define gen_kill_estimator(...)		droid_lkm_misc_xt_RATEEST_ks.gen_kill_estimator(__VA_ARGS__)

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 16, 0)
typedef struct gnet_stats_basic_sync xt_rateest_bstats_t;
#else
typedef struct gnet_stats_basic_packed xt_rateest_bstats_t;
#endif

static struct {
	int (*xt_register_targets)(struct xt_target *target, unsigned int n);
	void (*xt_unregister_targets)(struct xt_target *target, unsigned int n);
	int (*register_pernet_subsys)(struct pernet_operations *ops);
	void (*unregister_pernet_subsys)(struct pernet_operations *ops);
	int (*gen_new_estimator)(xt_rateest_bstats_t *bstats,
				 xt_rateest_bstats_t __percpu *cpu_bstats,
				 struct net_rate_estimator __rcu **rate_est,
				 spinlock_t *lock, bool running,
				 struct nlattr *opt);
	void (*gen_kill_estimator)(struct net_rate_estimator __rcu **ptr);
} droid_lkm_misc_xt_RATEEST_ks;

static bool droid_lkm_misc_xt_RATEEST_resolve(void)
{
	struct {
		const char *name;
		void **slot;
	} syms[] = {
		{ "xt_register_targets",	(void **)&droid_lkm_misc_xt_RATEEST_ks.xt_register_targets },
		{ "xt_unregister_targets",	(void **)&droid_lkm_misc_xt_RATEEST_ks.xt_unregister_targets },
		{ "register_pernet_subsys",	(void **)&droid_lkm_misc_xt_RATEEST_ks.register_pernet_subsys },
		{ "unregister_pernet_subsys",	(void **)&droid_lkm_misc_xt_RATEEST_ks.unregister_pernet_subsys },
		{ "gen_new_estimator",		(void **)&droid_lkm_misc_xt_RATEEST_ks.gen_new_estimator },
		{ "gen_kill_estimator",		(void **)&droid_lkm_misc_xt_RATEEST_ks.gen_kill_estimator },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = (void *)droid_lkm_misc_sym(syms[i].name);
		if (!*syms[i].slot) {
			droid_lkm_misc_report("xt/RATEEST", "unsupported", syms[i].name);
			return false;
		}
	}

	return true;
}

#define RATEEST_HSIZE	16

struct xt_rateest_net {
	struct mutex hash_lock;
	struct hlist_head hash[RATEEST_HSIZE];
};

static unsigned int xt_rateest_id;

static unsigned int jhash_rnd __read_mostly;

static unsigned int xt_rateest_hash(const char *name)
{
	return jhash(name, sizeof_field(struct xt_rateest, name), jhash_rnd) &
	       (RATEEST_HSIZE - 1);
}

static void xt_rateest_hash_insert(struct xt_rateest_net *xn,
				   struct xt_rateest *est)
{
	unsigned int h;

	h = xt_rateest_hash(est->name);
	hlist_add_head(&est->list, &xn->hash[h]);
}

static struct xt_rateest *__xt_rateest_lookup(struct xt_rateest_net *xn,
					      const char *name)
{
	struct xt_rateest *est;
	unsigned int h;

	h = xt_rateest_hash(name);
	hlist_for_each_entry(est, &xn->hash[h], list) {
		if (strcmp(est->name, name) == 0) {
			est->refcnt++;
			return est;
		}
	}

	return NULL;
}

/* the rateest match in this module is the only caller */
struct xt_rateest *xt_rateest_lookup(struct net *net, const char *name)
{
	struct xt_rateest_net *xn = net_generic(net, xt_rateest_id);
	struct xt_rateest *est;

	mutex_lock(&xn->hash_lock);
	est = __xt_rateest_lookup(xn, name);
	mutex_unlock(&xn->hash_lock);
	return est;
}

__nocfi noinline void xt_rateest_put(struct net *net, struct xt_rateest *est)
{
	struct xt_rateest_net *xn = net_generic(net, xt_rateest_id);

	mutex_lock(&xn->hash_lock);
	if (--est->refcnt == 0) {
		hlist_del(&est->list);
		gen_kill_estimator(&est->rate_est);
		/*
		 * the estimator timer may still read est->lock or bstats, wait
		 * for a grace period before freeing it
		 */
		kfree_rcu(est, rcu);
	}
	mutex_unlock(&xn->hash_lock);
}

static unsigned int
xt_rateest_tg(struct sk_buff *skb, const struct xt_action_param *par)
{
	const struct xt_rateest_target_info *info = par->targinfo;
	xt_rateest_bstats_t *stats = &info->est->bstats;

	spin_lock_bh(&info->est->lock);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 16, 0)
	u64_stats_add(&stats->bytes, skb->len);
	u64_stats_inc(&stats->packets);
#else
	stats->bytes += skb->len;
	stats->packets++;
#endif
	spin_unlock_bh(&info->est->lock);

	return XT_CONTINUE;
}

static __nocfi noinline int xt_rateest_tg_checkentry(const struct xt_tgchk_param *par)
{
	struct xt_rateest_net *xn = net_generic(par->net, xt_rateest_id);
	struct xt_rateest_target_info *info = par->targinfo;
	struct xt_rateest *est;
	struct {
		struct nlattr		opt;
		struct gnet_estimator	est;
	} cfg;
	int ret;

	if (strnlen(info->name, sizeof(est->name)) >= sizeof(est->name))
		return -ENAMETOOLONG;

	net_get_random_once(&jhash_rnd, sizeof(jhash_rnd));

	mutex_lock(&xn->hash_lock);
	est = __xt_rateest_lookup(xn, info->name);
	if (est) {
		mutex_unlock(&xn->hash_lock);
		/* parameters given twice have to agree with the running estimator */
		if ((!info->interval && !info->ewma_log) ||
		    (info->interval != est->params.interval ||
		     info->ewma_log != est->params.ewma_log)) {
			xt_rateest_put(par->net, est);
			return -EINVAL;
		}
		info->est = est;
		return 0;
	}

	ret = -ENOMEM;
	est = kzalloc(sizeof(*est), GFP_KERNEL);
	if (!est)
		goto err1;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 16, 0)
	gnet_stats_basic_sync_init(&est->bstats);
#endif
	strscpy(est->name, info->name, sizeof(est->name));
	spin_lock_init(&est->lock);
	est->refcnt		= 1;
	est->params.interval	= info->interval;
	est->params.ewma_log	= info->ewma_log;

	cfg.opt.nla_len		= nla_attr_size(sizeof(cfg.est));
	cfg.opt.nla_type	= TCA_STATS_RATE_EST;
	cfg.est.interval	= info->interval;
	cfg.est.ewma_log	= info->ewma_log;

	ret = gen_new_estimator(&est->bstats, NULL, &est->rate_est,
				&est->lock, NULL, &cfg.opt);
	if (ret < 0)
		goto err2;

	info->est = est;
	xt_rateest_hash_insert(xn, est);
	mutex_unlock(&xn->hash_lock);
	return 0;

err2:
	kfree(est);
err1:
	mutex_unlock(&xn->hash_lock);
	return ret;
}

static void xt_rateest_tg_destroy(const struct xt_tgdtor_param *par)
{
	struct xt_rateest_target_info *info = par->targinfo;

	xt_rateest_put(par->net, info->est);
}

static struct xt_target xt_rateest_tg_reg __read_mostly = {
	.name		= "RATEEST",
	.revision	= 0,
	.family		= NFPROTO_UNSPEC,
	.target		= xt_rateest_tg,
	.checkentry	= xt_rateest_tg_checkentry,
	.destroy	= xt_rateest_tg_destroy,
	.targetsize	= sizeof(struct xt_rateest_target_info),
	.usersize	= offsetof(struct xt_rateest_target_info, est),
	.me		= THIS_MODULE,
};

static int __net_init xt_rateest_net_init(struct net *net)
{
	struct xt_rateest_net *xn = net_generic(net, xt_rateest_id);
	int i;

	mutex_init(&xn->hash_lock);
	for (i = 0; i < ARRAY_SIZE(xn->hash); i++)
		INIT_HLIST_HEAD(&xn->hash[i]);
	return 0;
}

static struct pernet_operations xt_rateest_net_ops = {
	.init = xt_rateest_net_init,
	.id   = &xt_rateest_id,
	.size = sizeof(struct xt_rateest_net),
};

static bool droid_lkm_misc_xt_RATEEST_up;
static bool droid_lkm_misc_xt_RATEEST_net_up;

/* the match registers once the estimator side is there, its lookup needs it */
bool droid_lkm_misc_xt_RATEEST_ready(void);

bool droid_lkm_misc_xt_RATEEST_ready(void)
{
	return droid_lkm_misc_xt_RATEEST_up;
}

__nocfi noinline int droid_lkm_misc_xt_RATEEST_init(void)
{
	int ret;

	if (!droid_lkm_misc_xt_RATEEST_resolve())
		return 1;

	ret = register_pernet_subsys(&xt_rateest_net_ops);
	if (ret) {
		droid_lkm_misc_warn("xt RATEEST pernet register failed: %d\n", ret);
		droid_lkm_misc_report("xt/RATEEST", "unsupported", "pernet register failed");
		return 1;
	}
	droid_lkm_misc_xt_RATEEST_net_up = true;

	ret = xt_register_targets(&xt_rateest_tg_reg, 1);
	if (ret) {
		droid_lkm_misc_warn("xt RATEEST register failed: %d\n", ret);
		unregister_pernet_subsys(&xt_rateest_net_ops);
		droid_lkm_misc_xt_RATEEST_net_up = false;
		droid_lkm_misc_report("xt/RATEEST", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_RATEEST_up = true;
	droid_lkm_misc_report_counted("xt/RATEEST", "target", 1);

	return 0;
}

__nocfi noinline void droid_lkm_misc_xt_RATEEST_exit(void)
{
	if (droid_lkm_misc_xt_RATEEST_up) {
		xt_unregister_targets(&xt_rateest_tg_reg, 1);
		droid_lkm_misc_xt_RATEEST_up = false;
	}

	if (droid_lkm_misc_xt_RATEEST_net_up) {
		unregister_pernet_subsys(&xt_rateest_net_ops);
		droid_lkm_misc_xt_RATEEST_net_up = false;
	}
}
