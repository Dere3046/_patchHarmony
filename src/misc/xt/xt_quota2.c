// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

/*
 * the ddk builds with CONFIG_NETFILTER_XTABLES_COMPAT and the device kernel without it,
 * the compat fields would move family to an offset the kernel does not read
 */
#undef CONFIG_NETFILTER_XTABLES_COMPAT

#include <linux/list.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/skbuff.h>
#include <linux/spinlock.h>
#include <linux/version.h>
#include <asm/atomic.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 17, 0)
#define pde_data(inode) PDE_DATA(inode)
#endif

#include <linux/netfilter/x_tables.h>
#include <linux/netfilter/xt_quota2.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */
#define proc_mkdir(...)			droid_lkm_misc_xt_quota2_ks.proc_mkdir(__VA_ARGS__)
#define proc_create_data(...)		droid_lkm_misc_xt_quota2_ks.proc_create_data(__VA_ARGS__)
#define remove_proc_entry(...)		droid_lkm_misc_xt_quota2_ks.remove_proc_entry(__VA_ARGS__)

static struct {
	struct proc_dir_entry *(*proc_mkdir)(const char *name,
					     struct proc_dir_entry *parent);
	struct proc_dir_entry *(*proc_create_data)(const char *name, umode_t mode,
						   struct proc_dir_entry *parent,
						   const struct proc_ops *proc_ops,
						   void *data);
	void (*remove_proc_entry)(const char *name, struct proc_dir_entry *parent);
	struct net *init_net;
} droid_lkm_misc_xt_quota2_ks;

struct xt_quota_counter {
	u_int64_t quota;
	spinlock_t lock;
	struct list_head list;
	atomic_t ref;
	char name[sizeof(((struct xt_quota_mtinfo2 *)NULL)->name)];
	struct proc_dir_entry *procfs_entry;
};

static LIST_HEAD(counter_list);
static DEFINE_SPINLOCK(counter_list_lock);

static struct proc_dir_entry *proc_xt_quota;
static unsigned int quota_list_perms = 0644;

static bool droid_lkm_misc_xt_quota2_resolve(void)
{
	const struct {
		const char *name;
		void **slot;
		void *val;
	} syms[] = {
		{ "proc_mkdir",		(void **)&droid_lkm_misc_xt_quota2_ks.proc_mkdir, droid_lkm_xt_ks.proc_mkdir },
		{ "proc_create_data",	(void **)&droid_lkm_misc_xt_quota2_ks.proc_create_data, droid_lkm_xt_ks.proc_create_data },
		{ "remove_proc_entry",	(void **)&droid_lkm_misc_xt_quota2_ks.remove_proc_entry, droid_lkm_xt_ks.remove_proc_entry },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = syms[i].val;
		if (!*syms[i].slot) {
			droid_lkm_misc_report("xt/quota2", "unsupported", syms[i].name);
			return false;
		}
	}

	/* the counters hang off init_net's proc tree */
	droid_lkm_misc_xt_quota2_ks.init_net = (struct net *)
		droid_lkm_xt_ks.init_net;
	if (!droid_lkm_misc_xt_quota2_ks.init_net) {
		droid_lkm_misc_report("xt/quota2", "unsupported", "init_net");
		return false;
	}

	return true;
}

static ssize_t quota_proc_read(struct file *file, char __user *buf,
			   size_t size, loff_t *ppos)
{
	struct xt_quota_counter *e = pde_data(file_inode(file));
	char tmp[24];
	size_t tmp_size;

	spin_lock_bh(&e->lock);
	tmp_size = scnprintf(tmp, sizeof(tmp), "%llu\n", e->quota);
	spin_unlock_bh(&e->lock);
	return simple_read_from_buffer(buf, size, ppos, tmp, tmp_size);
}

static ssize_t quota_proc_write(struct file *file, const char __user *input,
                            size_t size, loff_t *ppos)
{
	struct xt_quota_counter *e = pde_data(file_inode(file));
	char buf[sizeof("18446744073709551616")];

	if (size > sizeof(buf))
		size = sizeof(buf);
	if (copy_from_user(buf, input, size) != 0)
		return -EFAULT;
	buf[sizeof(buf)-1] = '\0';
	if (size < sizeof(buf))
		buf[size] = '\0';

	spin_lock_bh(&e->lock);
	e->quota = simple_strtoull(buf, NULL, 0);
	spin_unlock_bh(&e->lock);
	return size;
}

static loff_t quota_proc_lseek(struct file *file, loff_t offset, int whence)
{
	return droid_lkm_misc_proc_llseek_impl(file, offset, whence);
}

static const struct proc_ops q2_counter_fops = {
	.proc_read	= quota_proc_read,
	.proc_write	= quota_proc_write,
	.proc_lseek	= quota_proc_lseek,
};

static struct xt_quota_counter *
q2_new_counter(const struct xt_quota_mtinfo2 *q, bool anon)
{
	struct xt_quota_counter *e;
	unsigned int size;

	/* anonymous counters need none of the procfs members */
	size = anon ? offsetof(typeof(*e), list) : sizeof(*e);
	e = kmalloc(size, GFP_KERNEL);
	if (e == NULL)
		return NULL;

	e->quota = q->quota;
	spin_lock_init(&e->lock);
	if (!anon) {
		INIT_LIST_HEAD(&e->list);
		atomic_set(&e->ref, 1);
		strscpy(e->name, q->name, sizeof(e->name));
	}
	return e;
}

static struct xt_quota_counter *
q2_get_counter(const struct xt_quota_mtinfo2 *q)
{
	struct proc_dir_entry *p;
	struct xt_quota_counter *e = NULL;
	struct xt_quota_counter *new_e;

	if (*q->name == '\0')
		return q2_new_counter(q, true);

	/* the lock is only needed around the list, not around the allocation */
	new_e = q2_new_counter(q, false);
	if (new_e == NULL)
		goto out;

	spin_lock_bh(&counter_list_lock);
	list_for_each_entry(e, &counter_list, list)
		if (strcmp(e->name, q->name) == 0) {
			atomic_inc(&e->ref);
			spin_unlock_bh(&counter_list_lock);
			kfree(new_e);
			return e;
		}
	e = new_e;
	list_add_tail(&e->list, &counter_list);
	/*
	 * an entry with a refcount of 1 cannot be destroyed yet, this function has not
	 * returned it to iptables, so no rule refers to it and nobody touches
	 * e->procfs_entry, the lock can be dropped before proc_create_data
	 */
	spin_unlock_bh(&counter_list_lock);

	p = e->procfs_entry = proc_create_data(e->name, quota_list_perms,
	                      proc_xt_quota, &q2_counter_fops, e);

	if (IS_ERR_OR_NULL(p)) {
		spin_lock_bh(&counter_list_lock);
		list_del(&e->list);
		spin_unlock_bh(&counter_list_lock);
		goto out;
	}
	return e;

 out:
	kfree(e);
	return NULL;
}

static int quota_mt2_check(const struct xt_mtchk_param *par)
{
	struct xt_quota_mtinfo2 *q = par->matchinfo;

	if (q->flags & ~XT_QUOTA_MASK)
		return -EINVAL;

	q->name[sizeof(q->name)-1] = '\0';
	if (*q->name == '.' || strchr(q->name, '/') != NULL) {
		droid_lkm_misc_warn("xt quota2 illegal name\n");
		return -EINVAL;
	}

	q->master = q2_get_counter(q);
	if (q->master == NULL) {
		droid_lkm_misc_warn("xt quota2 alloc failed\n");
		return -ENOMEM;
	}

	return 0;
}

static void quota_mt2_destroy(const struct xt_mtdtor_param *par)
{
	struct xt_quota_mtinfo2 *q = par->matchinfo;
	struct xt_quota_counter *e = q->master;

	if (*q->name == '\0') {
		kfree(e);
		return;
	}

	spin_lock_bh(&counter_list_lock);
	if (!atomic_dec_and_test(&e->ref)) {
		spin_unlock_bh(&counter_list_lock);
		return;
	}

	list_del(&e->list);
	spin_unlock_bh(&counter_list_lock);
	remove_proc_entry(e->name, proc_xt_quota);
	kfree(e);
}

static bool
quota_mt2(const struct sk_buff *skb, struct xt_action_param *par)
{
	struct xt_quota_mtinfo2 *q = (void *)par->matchinfo;
	struct xt_quota_counter *e = q->master;
	int charge = (q->flags & XT_QUOTA_PACKET) ? 1 : skb->len;
	bool no_change = q->flags & XT_QUOTA_NO_CHANGE;
	bool ret = q->flags & XT_QUOTA_INVERT;

	spin_lock_bh(&e->lock);
	if (q->flags & XT_QUOTA_GROW) {
		/*
		 * no_change is pointless while growing, it is honoured anyway so the
		 * two directions behave the same
		 */
		if (!no_change)
			e->quota += charge;
		ret = true; /* does not respect inversion, as upstream */
	} else {
		if (e->quota > charge) {
			if (!no_change)
				e->quota -= charge;
			ret = !ret;
		} else if (e->quota) {
			/* the counter runs out here, no packet passes from now on */
			e->quota = 0;
		}
	}
	spin_unlock_bh(&e->lock);
	return ret;
}

static struct xt_match quota_mt2_reg[] __read_mostly = {
	{
		.name		= "quota2",
		.revision	= 3,
		.family		= NFPROTO_IPV4,
		.checkentry	= quota_mt2_check,
		.match		= quota_mt2,
		.destroy	= quota_mt2_destroy,
		.matchsize	= sizeof(struct xt_quota_mtinfo2),
		.usersize	= offsetof(struct xt_quota_mtinfo2, master),
		.me		= THIS_MODULE,
	},
	{
		.name		= "quota2",
		.revision	= 3,
		.family		= NFPROTO_IPV6,
		.checkentry	= quota_mt2_check,
		.match		= quota_mt2,
		.destroy	= quota_mt2_destroy,
		.matchsize	= sizeof(struct xt_quota_mtinfo2),
		.usersize	= offsetof(struct xt_quota_mtinfo2, master),
		.me		= THIS_MODULE,
	},
};

static bool droid_lkm_misc_xt_quota2_up;

int droid_lkm_misc_xt_quota2_init(void)
{
	int ret;

	if (!droid_lkm_misc_xt_quota2_resolve())
		return 1;

	proc_xt_quota = proc_mkdir("xt_quota", droid_lkm_misc_xt_quota2_ks.init_net->proc_net);
	if (proc_xt_quota == NULL) {
		droid_lkm_misc_report("xt/quota2", "unsupported", "proc dir refused");
		return 1;
	}

	ret = droid_lkm_xt_register_matches(quota_mt2_reg, ARRAY_SIZE(quota_mt2_reg));
	if (ret) {
		droid_lkm_misc_warn("xt quota2 register failed: %d\n", ret);
		remove_proc_entry("xt_quota", droid_lkm_misc_xt_quota2_ks.init_net->proc_net);
		proc_xt_quota = NULL;
		droid_lkm_misc_report("xt/quota2", "unsupported", "registration failed");
		return 1;
	}

	droid_lkm_misc_xt_quota2_up = true;
	droid_lkm_misc_report_counted("xt/quota2", "matches", ARRAY_SIZE(quota_mt2_reg));

	return 0;
}

void droid_lkm_misc_xt_quota2_exit(void)
{
	if (!droid_lkm_misc_xt_quota2_up)
		return;

	droid_lkm_xt_unregister_matches(quota_mt2_reg, ARRAY_SIZE(quota_mt2_reg));
	remove_proc_entry("xt_quota", droid_lkm_misc_xt_quota2_ks.init_net->proc_net);
	proc_xt_quota = NULL;
	droid_lkm_misc_xt_quota2_up = false;
}
