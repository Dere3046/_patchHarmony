// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

/*
 * the ddk builds with CONFIG_NETFILTER_XTABLES_COMPAT and the device kernel without it,
 * the compat fields would move family to an offset the kernel does not read
 */
#undef CONFIG_NETFILTER_XTABLES_COMPAT

#include <linux/init.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/version.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 17, 0)
#define pde_data(inode) PDE_DATA(inode)
#endif
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/ctype.h>
#include <linux/list.h>
#include <linux/random.h>
#include <linux/jhash.h>
#include <linux/bitops.h>
#include <linux/skbuff.h>
#include <linux/inet.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>

#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_recent.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define xt_check_proc_name(...)		droid_lkm_misc_xt_recent_ks.xt_check_proc_name(__VA_ARGS__)
#define register_pernet_subsys(...)	droid_lkm_misc_xt_recent_ks.register_pernet_subsys(__VA_ARGS__)
#define unregister_pernet_subsys(...)	droid_lkm_misc_xt_recent_ks.unregister_pernet_subsys(__VA_ARGS__)
#define in4_pton(...)			droid_lkm_misc_xt_recent_ks.in4_pton(__VA_ARGS__)
#define in6_pton(...)			droid_lkm_misc_xt_recent_ks.in6_pton(__VA_ARGS__)

static struct {
	int (*xt_check_proc_name)(const char *name, unsigned int size);
	int (*register_pernet_subsys)(struct pernet_operations *ops);
	void (*unregister_pernet_subsys)(struct pernet_operations *ops);
	int (*in4_pton)(const char *src, int srclen, u8 *dst, int delim,
			const char **end);
	int (*in6_pton)(const char *src, int srclen, u8 *dst, int delim,
			const char **end);
	struct proc_dir_entry *(*proc_mkdir)(const char *name,
					     struct proc_dir_entry *parent);
	struct proc_dir_entry *(*proc_create_data)(const char *name, umode_t mode,
						   struct proc_dir_entry *parent,
						   const struct proc_ops *proc_ops,
						   void *data);
	void (*remove_proc_entry)(const char *name, struct proc_dir_entry *parent);
	void *(*__seq_open_private)(struct file *file,
				    const struct seq_operations *ops, int psize);
	ssize_t (*seq_read)(struct file *file, char __user *buf, size_t size,
			    loff_t *ppos);
	loff_t (*seq_lseek)(struct file *file, loff_t offset, int whence);
	int (*seq_release_private)(struct inode *inode, struct file *file);
} droid_lkm_misc_xt_recent_ks;

static bool droid_lkm_misc_xt_recent_resolve(void)
{
	const struct {
		const char *name;
		void **slot;
		void *val;
	} syms[] = {
		{ "xt_check_proc_name",		(void **)&droid_lkm_misc_xt_recent_ks.xt_check_proc_name, droid_lkm_xt_ks.xt_check_proc_name },
		{ "register_pernet_subsys",	(void **)&droid_lkm_misc_xt_recent_ks.register_pernet_subsys, droid_lkm_xt_ks.register_pernet_subsys },
		{ "unregister_pernet_subsys",	(void **)&droid_lkm_misc_xt_recent_ks.unregister_pernet_subsys, droid_lkm_xt_ks.unregister_pernet_subsys },
		{ "in4_pton",			(void **)&droid_lkm_misc_xt_recent_ks.in4_pton, droid_lkm_xt_ks.in4_pton },
		{ "in6_pton",			(void **)&droid_lkm_misc_xt_recent_ks.in6_pton, droid_lkm_xt_ks.in6_pton },
		{ "proc_mkdir",			(void **)&droid_lkm_misc_xt_recent_ks.proc_mkdir, droid_lkm_xt_ks.proc_mkdir },
		{ "proc_create_data",		(void **)&droid_lkm_misc_xt_recent_ks.proc_create_data, droid_lkm_xt_ks.proc_create_data },
		{ "remove_proc_entry",		(void **)&droid_lkm_misc_xt_recent_ks.remove_proc_entry, droid_lkm_xt_ks.remove_proc_entry },
		{ "__seq_open_private",		(void **)&droid_lkm_misc_xt_recent_ks.__seq_open_private, droid_lkm_xt_ks.__seq_open_private },
		{ "seq_read",			(void **)&droid_lkm_misc_xt_recent_ks.seq_read, droid_lkm_xt_ks.seq_read },
		{ "seq_lseek",			(void **)&droid_lkm_misc_xt_recent_ks.seq_lseek, droid_lkm_xt_ks.seq_lseek },
		{ "seq_release_private",	(void **)&droid_lkm_misc_xt_recent_ks.seq_release_private, droid_lkm_xt_ks.seq_release_private },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = syms[i].val;
		if (!*syms[i].slot) {
			droid_lkm_misc_report("xt/recent", "unsupported", syms[i].name);
			return false;
		}
	}

	return true;
}

static unsigned int ip_list_tot __read_mostly = 100;
static unsigned int ip_list_hash_size __read_mostly;
static unsigned int ip_list_perms __read_mostly = 0644;

/* kept for backwards compatibility, the old per address packet list */
static unsigned int ip_pkt_list_tot __read_mostly;

#define XT_RECENT_MAX_NSTAMPS	65536

struct recent_entry {
	struct list_head	list;
	struct list_head	lru_list;
	union nf_inet_addr	addr;
	u_int16_t		family;
	u_int8_t		ttl;
	u_int16_t		index;
	u_int16_t		nstamps;
	unsigned long		stamps[];
};

struct recent_table {
	struct list_head	list;
	char			name[XT_RECENT_NAME_LEN];
	union nf_inet_addr	mask;
	unsigned int		refcnt;
	unsigned int		entries;
	u_int16_t		nstamps_max_mask;
	struct list_head	lru_list;
	struct list_head	iphash[];
};

struct recent_net {
	struct list_head	tables;
#ifdef CONFIG_PROC_FS
	struct proc_dir_entry	*xt_recent;
#endif
};

static unsigned int recent_net_id __read_mostly;

static inline struct recent_net *recent_pernet(struct net *net)
{
	return net_generic(net, recent_net_id);
}

static DEFINE_SPINLOCK(recent_lock);
static DEFINE_MUTEX(recent_mutex);

#ifdef CONFIG_PROC_FS
static struct proc_ops recent_mt_proc_ops;
#endif

static u_int32_t hash_rnd __read_mostly;

static inline unsigned int recent_entry_hash4(const union nf_inet_addr *addr)
{
	return jhash_1word((__force u32)addr->ip, hash_rnd) &
	       (ip_list_hash_size - 1);
}

static inline unsigned int recent_entry_hash6(const union nf_inet_addr *addr)
{
	return jhash2((u32 *)addr->ip6, ARRAY_SIZE(addr->ip6), hash_rnd) &
	       (ip_list_hash_size - 1);
}

static struct recent_entry *
recent_entry_lookup(const struct recent_table *table,
		    const union nf_inet_addr *addrp, u_int16_t family,
		    u_int8_t ttl)
{
	struct recent_entry *e;
	unsigned int h;

	if (family == NFPROTO_IPV4)
		h = recent_entry_hash4(addrp);
	else
		h = recent_entry_hash6(addrp);

	list_for_each_entry(e, &table->iphash[h], list)
		if (e->family == family &&
		    memcmp(&e->addr, addrp, sizeof(e->addr)) == 0 &&
		    (ttl == e->ttl || ttl == 0 || e->ttl == 0))
			return e;
	return NULL;
}

static void recent_entry_remove(struct recent_table *t, struct recent_entry *e)
{
	list_del(&e->list);
	list_del(&e->lru_list);
	kfree(e);
	t->entries--;
}

/* drop entries whose timestamps are older than time */
static void recent_entry_reap(struct recent_table *t, unsigned long time,
			      struct recent_entry *working, bool update)
{
	struct recent_entry *e;

	/* the head of the lru list is the oldest entry */
	e = list_entry(t->lru_list.next, struct recent_entry, lru_list);

	/* never reap the entry that is about to be updated */
	if (e == working && update)
		return;

	/* the last stamp is the most recent one */
	if (time_after(time, e->stamps[e->index-1]))
		recent_entry_remove(t, e);
}

static struct recent_entry *
recent_entry_init(struct recent_table *t, const union nf_inet_addr *addr,
		  u_int16_t family, u_int8_t ttl)
{
	struct recent_entry *e;
	unsigned int nstamps_max = t->nstamps_max_mask;

	if (t->entries >= ip_list_tot) {
		e = list_entry(t->lru_list.next, struct recent_entry, lru_list);
		recent_entry_remove(t, e);
	}

	nstamps_max += 1;
	e = kmalloc(struct_size(e, stamps, nstamps_max), GFP_ATOMIC);
	if (e == NULL)
		return NULL;
	memcpy(&e->addr, addr, sizeof(e->addr));
	e->ttl       = ttl;
	e->stamps[0] = jiffies;
	e->nstamps   = 1;
	e->index     = 1;
	e->family    = family;
	if (family == NFPROTO_IPV4)
		list_add_tail(&e->list, &t->iphash[recent_entry_hash4(addr)]);
	else
		list_add_tail(&e->list, &t->iphash[recent_entry_hash6(addr)]);
	list_add_tail(&e->lru_list, &t->lru_list);
	t->entries++;
	return e;
}

static void recent_entry_update(struct recent_table *t, struct recent_entry *e)
{
	e->index &= t->nstamps_max_mask;
	e->stamps[e->index++] = jiffies;
	if (e->index > e->nstamps)
		e->nstamps = e->index;
	list_move_tail(&e->lru_list, &t->lru_list);
}

static struct recent_table *recent_table_lookup(struct recent_net *recent_net,
						const char *name)
{
	struct recent_table *t;

	list_for_each_entry(t, &recent_net->tables, list)
		if (!strcmp(t->name, name))
			return t;
	return NULL;
}

static void recent_table_flush(struct recent_table *t)
{
	struct recent_entry *e, *next;
	unsigned int i;

	for (i = 0; i < ip_list_hash_size; i++)
		list_for_each_entry_safe(e, next, &t->iphash[i], list)
			recent_entry_remove(t, e);
}

static bool
recent_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	struct net *net = xt_net(par);
	struct recent_net *recent_net = recent_pernet(net);
	const struct xt_recent_mtinfo_v1 *info = par->matchinfo;
	struct recent_table *t;
	struct recent_entry *e;
	union nf_inet_addr addr = {}, addr_mask;
	u_int8_t ttl;
	bool ret = info->invert;

	if (xt_family(par) == NFPROTO_IPV4) {
		const struct iphdr *iph = ip_hdr(skb);

		if (info->side == XT_RECENT_DEST)
			addr.ip = iph->daddr;
		else
			addr.ip = iph->saddr;

		ttl = iph->ttl;
	} else {
		const struct ipv6hdr *iph = ipv6_hdr(skb);

		if (info->side == XT_RECENT_DEST)
			memcpy(&addr.in6, &iph->daddr, sizeof(addr.in6));
		else
			memcpy(&addr.in6, &iph->saddr, sizeof(addr.in6));

		ttl = iph->hop_limit;
	}

	/* the ttl is taken as seen before forwarding */
	if (xt_out(par) != NULL &&
	    (!skb->sk || !net_eq(net, sock_net(skb->sk))))
		ttl++;

	spin_lock_bh(&recent_lock);
	t = recent_table_lookup(recent_net, info->name);

	nf_inet_addr_mask(&addr, &addr_mask, &t->mask);

	e = recent_entry_lookup(t, &addr_mask, xt_family(par),
				(info->check_set & XT_RECENT_TTL) ? ttl : 0);
	if (e == NULL) {
		if (!(info->check_set & XT_RECENT_SET))
			goto out;
		e = recent_entry_init(t, &addr_mask, xt_family(par), ttl);
		if (e == NULL)
			par->hotdrop = true;
		ret = !ret;
		goto out;
	}

	if (info->check_set & XT_RECENT_SET)
		ret = !ret;
	else if (info->check_set & XT_RECENT_REMOVE) {
		recent_entry_remove(t, e);
		ret = !ret;
	} else if (info->check_set & (XT_RECENT_CHECK | XT_RECENT_UPDATE)) {
		unsigned long time = jiffies - info->seconds * HZ;
		unsigned int i, hits = 0;

		for (i = 0; i < e->nstamps; i++) {
			if (info->seconds && time_after(time, e->stamps[i]))
				continue;
			if (!info->hit_count || ++hits >= info->hit_count) {
				ret = !ret;
				break;
			}
		}

		/* info->seconds is non zero here */
		if (info->check_set & XT_RECENT_REAP)
			recent_entry_reap(t, time, e,
				info->check_set & XT_RECENT_UPDATE && ret);
	}

	if (info->check_set & XT_RECENT_SET ||
	    (info->check_set & XT_RECENT_UPDATE && ret)) {
		recent_entry_update(t, e);
		e->ttl = ttl;
	}
out:
	spin_unlock_bh(&recent_lock);
	return ret;
}

static void recent_table_free(void *addr)
{
	kvfree(addr);
}

static int recent_mt_check(const struct xt_mtchk_param *par,
			   const struct xt_recent_mtinfo_v1 *info)
{
	struct recent_net *recent_net = recent_pernet(par->net);
	struct recent_table *t;
#ifdef CONFIG_PROC_FS
	struct proc_dir_entry *pde;
#endif
	unsigned int nstamp_mask;
	unsigned int i;
	int ret = -EINVAL;

	net_get_random_once(&hash_rnd, sizeof(hash_rnd));

	if (info->check_set & ~XT_RECENT_VALID_FLAGS) {
		pr_info_ratelimited("Unsupported userspace flags (%08x)\n",
				    info->check_set);
		return -EINVAL;
	}
	if (hweight8(info->check_set &
		     (XT_RECENT_SET | XT_RECENT_REMOVE |
		      XT_RECENT_CHECK | XT_RECENT_UPDATE)) != 1)
		return -EINVAL;
	if ((info->check_set & (XT_RECENT_SET | XT_RECENT_REMOVE)) &&
	    (info->seconds || info->hit_count ||
	    (info->check_set & XT_RECENT_MODIFIERS)))
		return -EINVAL;
	if ((info->check_set & XT_RECENT_REAP) && !info->seconds)
		return -EINVAL;
	if (info->hit_count >= XT_RECENT_MAX_NSTAMPS) {
		pr_info_ratelimited("hitcount (%u) is larger than allowed maximum (%u)\n",
				    info->hit_count, XT_RECENT_MAX_NSTAMPS - 1);
		return -EINVAL;
	}
	ret = xt_check_proc_name(info->name, sizeof(info->name));
	if (ret)
		return ret;

	if (ip_pkt_list_tot && info->hit_count < ip_pkt_list_tot)
		nstamp_mask = roundup_pow_of_two(ip_pkt_list_tot) - 1;
	else if (info->hit_count)
		nstamp_mask = roundup_pow_of_two(info->hit_count) - 1;
	else
		nstamp_mask = 32 - 1;

	mutex_lock(&recent_mutex);
	t = recent_table_lookup(recent_net, info->name);
	if (t != NULL) {
		if (nstamp_mask > t->nstamps_max_mask) {
			spin_lock_bh(&recent_lock);
			recent_table_flush(t);
			t->nstamps_max_mask = nstamp_mask;
			spin_unlock_bh(&recent_lock);
		}

		t->refcnt++;
		ret = 0;
		goto out;
	}

	t = kvzalloc(struct_size(t, iphash, ip_list_hash_size), GFP_KERNEL);
	if (t == NULL) {
		ret = -ENOMEM;
		goto out;
	}
	t->refcnt = 1;
	t->nstamps_max_mask = nstamp_mask;

	memcpy(&t->mask, &info->mask, sizeof(t->mask));
	strcpy(t->name, info->name);
	INIT_LIST_HEAD(&t->lru_list);
	for (i = 0; i < ip_list_hash_size; i++)
		INIT_LIST_HEAD(&t->iphash[i]);
#ifdef CONFIG_PROC_FS
	pde = proc_create_data(t->name, ip_list_perms, recent_net->xt_recent,
			       &recent_mt_proc_ops, t);
	if (pde == NULL) {
		recent_table_free(t);
		ret = -ENOMEM;
		goto out;
	}
#endif
	spin_lock_bh(&recent_lock);
	list_add_tail(&t->list, &recent_net->tables);
	spin_unlock_bh(&recent_lock);
	ret = 0;
out:
	mutex_unlock(&recent_mutex);
	return ret;
}

static int recent_mt_check_v0(const struct xt_mtchk_param *par)
{
	const struct xt_recent_mtinfo_v0 *info_v0 = par->matchinfo;
	struct xt_recent_mtinfo_v1 info_v1;

	/* revision 1 is written from the revision 0 structure */
	memcpy(&info_v1, info_v0, sizeof(struct xt_recent_mtinfo));
	/* the default mask keeps the old behaviour */
	memset(info_v1.mask.all, 0xFF, sizeof(info_v1.mask.all));

	return recent_mt_check(par, &info_v1);
}

static int recent_mt_check_v1(const struct xt_mtchk_param *par)
{
	return recent_mt_check(par, par->matchinfo);
}

static void recent_mt_destroy(const struct xt_mtdtor_param *par)
{
	struct recent_net *recent_net = recent_pernet(par->net);
	const struct xt_recent_mtinfo_v1 *info = par->matchinfo;
	struct recent_table *t;

	mutex_lock(&recent_mutex);
	t = recent_table_lookup(recent_net, info->name);
	if (--t->refcnt == 0) {
		spin_lock_bh(&recent_lock);
		list_del(&t->list);
		spin_unlock_bh(&recent_lock);
#ifdef CONFIG_PROC_FS
		if (recent_net->xt_recent != NULL)
			remove_proc_entry(t->name, recent_net->xt_recent);
#endif
		recent_table_flush(t);
		recent_table_free(t);
	}
	mutex_unlock(&recent_mutex);
}

#ifdef CONFIG_PROC_FS
struct recent_iter_state {
	const struct recent_table *table;
	unsigned int		bucket;
};

static void *recent_seq_start(struct seq_file *seq, loff_t *pos)
	__acquires(recent_lock)
{
	struct recent_iter_state *st = seq->private;
	const struct recent_table *t = st->table;
	struct recent_entry *e;
	loff_t p = *pos;

	spin_lock_bh(&recent_lock);

	for (st->bucket = 0; st->bucket < ip_list_hash_size; st->bucket++)
		list_for_each_entry(e, &t->iphash[st->bucket], list)
			if (p-- == 0)
				return e;
	return NULL;
}

static void *recent_seq_next(struct seq_file *seq, void *v, loff_t *pos)
{
	struct recent_iter_state *st = seq->private;
	const struct recent_table *t = st->table;
	const struct recent_entry *e = v;
	const struct list_head *head = e->list.next;

	(*pos)++;
	while (head == &t->iphash[st->bucket]) {
		if (++st->bucket >= ip_list_hash_size)
			return NULL;
		head = t->iphash[st->bucket].next;
	}
	return list_entry(head, struct recent_entry, list);
}

static void recent_seq_stop(struct seq_file *s, void *v)
	__releases(recent_lock)
{
	spin_unlock_bh(&recent_lock);
}

static int recent_seq_show(struct seq_file *seq, void *v)
{
	const struct recent_entry *e = v;
	struct recent_iter_state *st = seq->private;
	const struct recent_table *t = st->table;
	unsigned int i;

	i = (e->index - 1) & t->nstamps_max_mask;

	if (e->family == NFPROTO_IPV4)
		seq_printf(seq, "src=%pI4 ttl: %u last_seen: %lu oldest_pkt: %u",
			   &e->addr.ip, e->ttl, e->stamps[i], e->index);
	else
		seq_printf(seq, "src=%pI6 ttl: %u last_seen: %lu oldest_pkt: %u",
			   &e->addr.in6, e->ttl, e->stamps[i], e->index);
	for (i = 0; i < e->nstamps; i++)
		seq_printf(seq, "%s %lu", i ? "," : "", e->stamps[i]);
	seq_putc(seq, '\n');
	return 0;
}

static const struct seq_operations recent_seq_ops = {
	.start		= recent_seq_start,
	.next		= recent_seq_next,
	.stop		= recent_seq_stop,
	.show		= recent_seq_show,
};

static int recent_seq_open(struct inode *inode, struct file *file)
{
	struct recent_iter_state *st;

	st = droid_lkm_misc_xt_recent_ks.__seq_open_private(file, &recent_seq_ops,
							    sizeof(*st));
	if (st == NULL)
		return -ENOMEM;

	st->table    = pde_data(inode);
	return 0;
}

static ssize_t
recent_mt_proc_write(struct file *file, const char __user *input,
		     size_t size, loff_t *loff)
{
	struct recent_table *t = pde_data(file_inode(file));
	struct recent_entry *e;
	char buf[sizeof("+b335:1d35:1e55:dead:c0de:1715:255.255.255.255")];
	const char *c = buf;
	union nf_inet_addr addr = {};
	u_int16_t family;
	bool add, succ;

	if (size == 0)
		return 0;
	if (size > sizeof(buf))
		size = sizeof(buf);
	if (copy_from_user(buf, input, size) != 0)
		return -EFAULT;

	/* the protocol is strict, one line, no seek */
	if (*loff != 0)
		return -ESPIPE;
	switch (*c) {
	case '/': /* flush the table */
		spin_lock_bh(&recent_lock);
		recent_table_flush(t);
		spin_unlock_bh(&recent_lock);
		return size;
	case '-': /* remove an address */
		add = false;
		break;
	case '+': /* add an address */
		add = true;
		break;
	default:
		pr_info_ratelimited("Need \"+ip\", \"-ip\" or \"/\"\n");
		return -EINVAL;
	}

	++c;
	--size;
	if (strnchr(c, size, ':') != NULL) {
		family = NFPROTO_IPV6;
		succ   = in6_pton(c, size, (void *)&addr, '\n', NULL);
	} else {
		family = NFPROTO_IPV4;
		succ   = in4_pton(c, size, (void *)&addr, '\n', NULL);
	}

	if (!succ)
		return -EINVAL;

	spin_lock_bh(&recent_lock);
	e = recent_entry_lookup(t, &addr, family, 0);
	if (e == NULL) {
		if (add)
			recent_entry_init(t, &addr, family, 0);
	} else {
		if (add)
			recent_entry_update(t, e);
		else
			recent_entry_remove(t, e);
	}
	spin_unlock_bh(&recent_lock);
	/* one byte was eaten above */
	*loff += size + 1;
	return size + 1;
}

static struct proc_ops recent_mt_proc_ops = {
	.proc_open	= recent_seq_open,
	.proc_write	= recent_mt_proc_write,
};

static int __net_init recent_proc_net_init(struct net *net)
{
	struct recent_net *recent_net = recent_pernet(net);

	recent_net->xt_recent = proc_mkdir("xt_recent", net->proc_net);
	if (!recent_net->xt_recent)
		return -ENOMEM;
	return 0;
}

static void __net_exit recent_proc_net_exit(struct net *net)
{
	struct recent_net *recent_net = recent_pernet(net);
	struct recent_table *t;

	/*
	 * recent_net_exit() runs before recent_mt_destroy(), so the parent entry
	 * has to be empty before it is removed
	 */
	spin_lock_bh(&recent_lock);
	list_for_each_entry(t, &recent_net->tables, list)
	        remove_proc_entry(t->name, recent_net->xt_recent);

	recent_net->xt_recent = NULL;
	spin_unlock_bh(&recent_lock);

	remove_proc_entry("xt_recent", net->proc_net);
}
#else
static inline int recent_proc_net_init(struct net *net)
{
	return 0;
}

static inline void recent_proc_net_exit(struct net *net)
{
}
#endif

static int __net_init recent_net_init(struct net *net)
{
	struct recent_net *recent_net = recent_pernet(net);

	INIT_LIST_HEAD(&recent_net->tables);
	return recent_proc_net_init(net);
}

static void __net_exit recent_net_exit(struct net *net)
{
	recent_proc_net_exit(net);
}

static struct pernet_operations recent_net_ops = {
	.init	= recent_net_init,
	.exit	= recent_net_exit,
	.id	= &recent_net_id,
	.size	= sizeof(struct recent_net),
};

static struct xt_match recent_mt_reg[] __read_mostly = {
	{
		.name		= "recent",
		.revision	= 0,
		.family		= NFPROTO_IPV4,
		.match		= recent_mt,
		.matchsize	= sizeof(struct xt_recent_mtinfo),
		.checkentry	= recent_mt_check_v0,
		.destroy	= recent_mt_destroy,
		.me		= THIS_MODULE,
	},
	{
		.name		= "recent",
		.revision	= 0,
		.family		= NFPROTO_IPV6,
		.match		= recent_mt,
		.matchsize	= sizeof(struct xt_recent_mtinfo),
		.checkentry	= recent_mt_check_v0,
		.destroy	= recent_mt_destroy,
		.me		= THIS_MODULE,
	},
	{
		.name		= "recent",
		.revision	= 1,
		.family		= NFPROTO_IPV4,
		.match		= recent_mt,
		.matchsize	= sizeof(struct xt_recent_mtinfo_v1),
		.checkentry	= recent_mt_check_v1,
		.destroy	= recent_mt_destroy,
		.me		= THIS_MODULE,
	},
	{
		.name		= "recent",
		.revision	= 1,
		.family		= NFPROTO_IPV6,
		.match		= recent_mt,
		.matchsize	= sizeof(struct xt_recent_mtinfo_v1),
		.checkentry	= recent_mt_check_v1,
		.destroy	= recent_mt_destroy,
		.me		= THIS_MODULE,
	}
};

static bool droid_lkm_misc_xt_recent_up;
static bool droid_lkm_misc_xt_recent_net_up;

int droid_lkm_misc_xt_recent_init(void)
{
	int err;

	BUILD_BUG_ON_NOT_POWER_OF_2(XT_RECENT_MAX_NSTAMPS);

	if (!ip_list_tot || ip_pkt_list_tot >= XT_RECENT_MAX_NSTAMPS)
		return 1;

	if (!droid_lkm_misc_xt_recent_resolve())
		return 1;

	ip_list_hash_size = 1 << fls(ip_list_tot);

#ifdef CONFIG_PROC_FS
	/* the seq file helpers are the ones the read and release hooks call */
	recent_mt_proc_ops.proc_read = droid_lkm_misc_xt_recent_ks.seq_read;
	recent_mt_proc_ops.proc_release = droid_lkm_misc_xt_recent_ks.seq_release_private;
	recent_mt_proc_ops.proc_lseek = droid_lkm_misc_xt_recent_ks.seq_lseek;
#endif

	err = register_pernet_subsys(&recent_net_ops);
	if (err) {
		droid_lkm_misc_warn("xt recent pernet register failed: %d\n", err);
		droid_lkm_misc_report("xt/recent", "unsupported", "pernet register failed");
		return 1;
	}
	droid_lkm_misc_xt_recent_net_up = true;

	err = droid_lkm_xt_register_matches(recent_mt_reg, ARRAY_SIZE(recent_mt_reg));
	if (err) {
		droid_lkm_misc_warn("xt recent register failed: %d\n", err);
		unregister_pernet_subsys(&recent_net_ops);
		droid_lkm_misc_xt_recent_net_up = false;
		droid_lkm_misc_report("xt/recent", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_recent_up = true;
	droid_lkm_misc_report_counted("xt/recent", "matches", ARRAY_SIZE(recent_mt_reg));

	return 0;
}

void droid_lkm_misc_xt_recent_exit(void)
{
	if (droid_lkm_misc_xt_recent_up) {
		droid_lkm_xt_unregister_matches(recent_mt_reg, ARRAY_SIZE(recent_mt_reg));
		droid_lkm_misc_xt_recent_up = false;
	}

	if (droid_lkm_misc_xt_recent_net_up) {
		unregister_pernet_subsys(&recent_net_ops);
		droid_lkm_misc_xt_recent_net_up = false;
	}
}
