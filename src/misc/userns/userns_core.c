// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/err.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/user_namespace.h>

#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <linux/rcupdate.h>

#include "misc.h"
#include "misc_layout.h"
#include "misc_ksym.h"
#include "misc_proc.h"
#include "userns.h"
#include "ds_proc.h"

#define DROID_LKM_USERNS_MAX 1024

static LIST_HEAD(droid_lkm_userns_list);
static DEFINE_SPINLOCK(droid_lkm_userns_lock);
static unsigned int droid_lkm_userns_count;
static bool droid_lkm_userns_resident;

static inline bool droid_lkm_refcount_dec_and_lock_irqsave(
	refcount_t *r, spinlock_t *lock, unsigned long *flags)
{
	if (refcount_dec_not_one(r))
		return false;

	spin_lock_irqsave(lock, *flags);
	if (!refcount_dec_and_test(r)) {
		spin_unlock_irqrestore(lock, *flags);
		return false;
	}
	return true;
}

static void droid_lkm_userns_free_work(struct work_struct *work)
{
	struct droid_lkm_userns *u = container_of(work, struct droid_lkm_userns, work);
	struct droid_lkm_userns *parent = NULL;

	if (u->uns.parent && u->uns.parent != droid_lkm_userns_init_uns)
		parent = droid_lkm_userns_from_ns(u->uns.parent);

	droid_lkm_misc_ks.proc_free_inum(u->uns.ns.inum);
	kfree(u);

	if (parent)
		droid_lkm_userns_put(parent);
}

static void droid_lkm_userns_free_rcu(struct rcu_head *rcu)
{
	struct droid_lkm_userns *u = container_of(rcu, struct droid_lkm_userns, rcu);

	schedule_work(&u->work);
}

static inline void droid_lkm_userns_queue_rcu_free(struct droid_lkm_userns *u)
{
	call_rcu(&u->rcu, droid_lkm_userns_free_rcu);
}

struct droid_lkm_userns *droid_lkm_userns_get(struct droid_lkm_userns *u)
{
	if (u && !refcount_inc_not_zero(&u->count))
		return NULL;
	return u;
}

void droid_lkm_userns_put(struct droid_lkm_userns *u)
{
	unsigned long flags;

	if (!u)
		return;

	if (droid_lkm_refcount_dec_and_lock_irqsave(&u->count, &droid_lkm_userns_lock, &flags)) {
		list_del_init(&u->link);
		if (droid_lkm_userns_count > 0)
			droid_lkm_userns_count--;
		spin_unlock_irqrestore(&droid_lkm_userns_lock, flags);

		droid_lkm_pidns_detach_user_ns(&u->uns);
		droid_lkm_userns_queue_rcu_free(u);
	}
}

bool droid_lkm_userns_is_ours(const struct user_namespace *uns)
{
	if (!uns || uns == droid_lkm_userns_init_uns)
		return false;

	return uns->ns.ops == droid_lkm_userns_ops();
}

struct droid_lkm_userns *droid_lkm_userns_from_ns(struct user_namespace *uns)
{
	if (!droid_lkm_userns_is_ours(uns))
		return NULL;

	return container_of(uns, struct droid_lkm_userns, uns);
}

struct droid_lkm_userns *droid_lkm_userns_of(struct task_struct *task)
{
	struct droid_lkm_userns *u;
	const struct cred *cred;

	if (!task)
		return NULL;

	rcu_read_lock();
	cred = droid_lkm_misc_task_cred(task);
	u = cred ? droid_lkm_userns_from_ns(cred->user_ns) : NULL;
	rcu_read_unlock();

	return u;
}

struct droid_lkm_userns *droid_lkm_userns_get_of(struct task_struct *task)
{
	struct droid_lkm_userns *u;

	if (!task)
		return NULL;

	rcu_read_lock();
	u = droid_lkm_userns_of(task);
	if (u)
		u = droid_lkm_userns_get(u);
	rcu_read_unlock();

	return u;
}

static bool droid_lkm_userns_creator_privileged(const struct droid_lkm_userns *parent)
{
	if (!parent)
		return ns_capable(&init_user_ns, CAP_SETUID) &&
		       ns_capable(&init_user_ns, CAP_SETGID);

	return parent->privileged && uid_eq(current_euid(), GLOBAL_ROOT_UID);
}

static __nocfi noinline bool droid_lkm_userns_is_chrooted(void)
{
	if (!droid_lkm_misc_ks.current_chrooted)
		return false;
	return droid_lkm_misc_ks.current_chrooted();
}

struct droid_lkm_userns *droid_lkm_userns_create(struct droid_lkm_userns *parent)
{
	struct droid_lkm_userns *u;
	unsigned int inum;
	bool got_parent = false;
	int ret, i;

	if (parent && parent->level > 32)
		return ERR_PTR(-EINVAL);

	if (droid_lkm_userns_is_chrooted())
		return ERR_PTR(-EPERM);

	u = kzalloc(sizeof(*u), GFP_KERNEL);
	if (!u)
		return ERR_PTR(-ENOMEM);

	ret = droid_lkm_misc_ks.proc_alloc_inum(&inum);
	if (ret) {
		kfree(u);
		return ERR_PTR(ret);
	}

	u->level = parent ? parent->level + 1 : 1;
	u->uns.parent = parent ? &parent->uns : &init_user_ns;
	u->uns.level = u->level;
	u->uns.owner = current_euid();
	u->uns.group = current_egid();
	u->uns.flags = (parent ? parent->uns.flags : USERNS_INIT_FLAGS);
	u->uns.parent_could_setfcap = cap_raised(current_cred()->cap_effective,
						 CAP_SETFCAP);
	u->uns.ns.inum = inum;
	u->uns.ns.ops = droid_lkm_userns_ops();
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	u->uns.ns.ns_type = CLONE_NEWUSER;
#endif
	refcount_set(droid_lkm_userns_ns_ref(&u->uns.ns), 1);
	u->uns.ucounts = NULL;

	for (i = 0; i < UCOUNT_COUNTS; i++)
		u->uns.ucount_max[i] = INT_MAX;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	for (i = 0; i < UCOUNT_RLIMIT_COUNTS; i++)
		u->uns.rlimit_max[i] = LONG_MAX;
#endif
	INIT_LIST_HEAD(&u->link);
	refcount_set(&u->count, 1);
	INIT_WORK(&u->work, droid_lkm_userns_free_work);
	if (parent) {
		if (!droid_lkm_userns_get(parent)) {
			ret = -EINVAL;
			goto out_discard;
		}
		got_parent = true;
	}

	u->privileged = droid_lkm_userns_creator_privileged(parent);
	if (u->privileged)
		droid_lkm_userns_map_identity(u);
	else if (!droid_lkm_userns_map_confine(u)) {
		ret = -EPERM;
		goto out_discard;
	}

	{
		unsigned long flags;
		bool room;

		spin_lock_irqsave(&droid_lkm_userns_lock, flags);
		room = droid_lkm_userns_count < DROID_LKM_USERNS_MAX;
		if (room) {
			list_add_tail(&u->link, &droid_lkm_userns_list);
			droid_lkm_userns_count++;
		}
		spin_unlock_irqrestore(&droid_lkm_userns_lock, flags);

		if (!room) {
			ret = -ENOSPC;
			goto out_discard;
		}
	}

	droid_lkm_misc_dbg("userns create %p level=%u inum=%u owner=%u privileged=%u\n", u,
		u->level, inum, __kuid_val(u->uns.owner), u->privileged);

	return u;

out_discard:
	if (got_parent)
		droid_lkm_userns_put(parent);
	droid_lkm_misc_ks.proc_free_inum(inum);
	kfree(u);

	return ERR_PTR(ret);
}

void droid_lkm_userns_destroy(struct droid_lkm_userns *u)
{
	droid_lkm_userns_put(u);
}

static void droid_lkm_userns_objects_detail(char *buf, size_t size)
{
	scnprintf(buf, size, "%u live of %u", droid_lkm_userns_live(),
		  DROID_LKM_USERNS_MAX);
}

void droid_lkm_userns_stay_resident(const char *why)
{
	if (droid_lkm_userns_resident)
		return;

	if (!try_module_get(THIS_MODULE)) {
		droid_lkm_misc_err("userns: no residency reference, unload is unsafe\n");
		return;
	}

	droid_lkm_userns_resident = true;
	droid_lkm_misc_info("userns resident: rmmod now fails with -EBUSY (%s)\n", why);
}

void droid_lkm_userns_release_resident(void)
{

	if (!droid_lkm_userns_resident || droid_lkm_userns_lsm_active())
		return;

	droid_lkm_userns_resident = false;
	module_put(THIS_MODULE);
}

bool droid_lkm_userns_is_resident(void)
{
	return droid_lkm_userns_resident;
}

int droid_lkm_userns_init(void)
{
	int ret;

	if (IS_ENABLED(CONFIG_USER_NS)) {
		droid_lkm_misc_report("userns", "unsupported", "kernel has CONFIG_USER_NS");
		return -EOPNOTSUPP;
	}

	ret = droid_lkm_userns_nsops_init();
	if (ret) {
		droid_lkm_misc_report("userns", "unsupported", "namespace entry failed");
		return ret;
	}

	ret = droid_lkm_userns_owner_init();
	if (ret) {
		droid_lkm_misc_report("userns", "unsupported",
				      "owner init failed (symbols or hooks)");
		droid_lkm_userns_nsops_exit();
		return ret;
	}

	ret = droid_lkm_userns_hooks_init();
	if (ret) {
		droid_lkm_misc_report("userns", "unsupported", "a hook failed");
		droid_lkm_userns_owner_exit();
		droid_lkm_userns_nsops_exit();
		return ret;
	}

	droid_lkm_userns_map_selftest();

	ret = droid_lkm_userns_captrace_init();
	if (ret)
		droid_lkm_misc_warn("cap trace unavailable: %d\n", ret);

	ret = droid_lkm_userns_proc_init();
	if (ret)
		droid_lkm_misc_warn("id map files unavailable: %d\n", ret);

	droid_lkm_misc_report("userns", "ready",
			      "unshare clone namespace entry credential swap mount");
	droid_lkm_misc_report("userns cap trace", droid_lkm_userns_captrace_on ?
			      "on" : "off", "captrace=<bool>");
	droid_lkm_misc_report("userns residency",
			      droid_lkm_userns_is_resident() ? "resident" : "releasable",
			      droid_lkm_userns_is_resident() ?
			      "rmmod -EBUSY: ns inodes are not revocable" :
			      "rmmod allowed");
	droid_lkm_misc_info("userns ready\n");
	droid_lkm_userns_selftest_run();

	droid_lkm_misc_report_live("userns objects", "ready",
				   droid_lkm_userns_objects_detail);

	return 0;
}

unsigned int droid_lkm_userns_live(void)
{
	unsigned long flags;
	unsigned int count;

	spin_lock_irqsave(&droid_lkm_userns_lock, flags);
	count = droid_lkm_userns_count;
	spin_unlock_irqrestore(&droid_lkm_userns_lock, flags);

	return count;
}

void droid_lkm_userns_exit(void)
{
	unsigned int live;

	droid_lkm_userns_proc_exit();
	droid_lkm_userns_captrace_exit();
	droid_lkm_userns_hooks_exit();
	droid_lkm_userns_owner_exit();
	droid_lkm_userns_nsops_exit();

	rcu_barrier();

	live = droid_lkm_userns_live();
	if (live)
		droid_lkm_misc_err("userns: unload with %u live, the references are wrong\n",
				   live);
}
