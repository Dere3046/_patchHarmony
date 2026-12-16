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

#include <linux/atomic.h>
#include <linux/workqueue.h>
#include <linux/rcupdate.h>

#include "misc.h"
#include "misc_layout.h"
#include "misc_ksym.h"
#include "misc_proc.h"
#include "userns.h"
#include "ds_proc.h"

#define DROID_LKM_USERNS_MAX 1024

static atomic_t droid_lkm_userns_count = ATOMIC_INIT(0);
static atomic_t droid_lkm_userns_pending = ATOMIC_INIT(0);
static bool droid_lkm_userns_resident;

static bool userns_reserve(void)
{
	int count = atomic_read(&droid_lkm_userns_count);

	while (count < DROID_LKM_USERNS_MAX) {
		if (atomic_try_cmpxchg(&droid_lkm_userns_count, &count, count + 1))
			return true;
	}
	return false;
}

static __nocfi noinline void droid_lkm_userns_free_work(struct work_struct *work)
{
	struct droid_lkm_userns *u = container_of(work, struct droid_lkm_userns, work);
	struct droid_lkm_userns *parent = NULL;

	if (u->uns.parent && u->uns.parent != droid_lkm_userns_init_uns)
		parent = droid_lkm_userns_from_ns(u->uns.parent);

	droid_lkm_misc_ks.proc_free_inum(u->uns.ns.inum);
	kfree(u);

	if (parent)
		droid_lkm_userns_put(parent);
	atomic_dec(&droid_lkm_userns_pending);
}

static void droid_lkm_userns_free_rcu(struct rcu_head *rcu)
{
	struct droid_lkm_userns *u = container_of(rcu, struct droid_lkm_userns, rcu);

	schedule_work(&u->work);
}

/* queue_rcu_work() is unexported in GKI; call_rcu + schedule_work achieves the same */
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
	if (!u || !refcount_dec_and_test(&u->count))
		return;

	droid_lkm_pidns_detach_user_ns(&u->uns);
	/* Cover both the RCU grace period and the work that releases the inum. */
	atomic_inc(&droid_lkm_userns_pending);
	atomic_dec(&droid_lkm_userns_count);
	droid_lkm_userns_queue_rcu_free(u);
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

	/*
	 * a credential a task is not running on is replaced under RCU and freed from a
	 * callback, so reading one without the read lock can hand back a namespace that is
	 * already gone. current's own is stable, but this is asked about other tasks too:
	 * /proc/<pid>/ns/user resolves a stranger's namespace by pid
	 */
	rcu_read_lock();
	cred = droid_lkm_misc_task_cred(task);
	u = cred ? droid_lkm_userns_from_ns(cred->user_ns) : NULL;
	rcu_read_unlock();

	/* not a reference: the caller may only read through it, or take its own at once */
	return u;
}

/*
 * the lookup with the reference taken before the section that makes the pointer valid
 * ends. the credential it came from is the only thing holding the namespace, and that
 * credential can be replaced the moment the lock is dropped
 */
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

/*
 * the creation-time privilege anchor. a namespace created by a process that held
 * CAP_SETUID and CAP_SETGID over the initial namespace may map anything; a nested one
 * only when its parent was privileged and the creator is the host's root. nothing is
 * re-derived later, so a process that drops its capabilities keeps what it created with
 */
static bool droid_lkm_userns_creator_privileged(const struct droid_lkm_userns *parent)
{
	if (!parent)
		return ns_capable(&init_user_ns, CAP_SETUID) &&
		       ns_capable(&init_user_ns, CAP_SETGID);

	return parent->privileged &&
	       uid_eq(droid_lkm_misc_task_cred(current)->euid, GLOBAL_ROOT_UID);
}

static __nocfi noinline bool droid_lkm_userns_is_chrooted(void)
{
	if (!droid_lkm_misc_ks.current_chrooted)
		return true;
	return droid_lkm_misc_ks.current_chrooted();
}

__nocfi noinline struct droid_lkm_userns *droid_lkm_userns_create(struct droid_lkm_userns *parent)
{
	struct droid_lkm_userns *u;
	const struct cred *cred;
	unsigned int inum;
	bool got_parent = false, privileged;
	int ret, i;

	if (parent && parent->uns.level > 32)
		return ERR_PTR(-EINVAL);

	/*
	 * Mirror create_user_ns() in kernel/user_namespace.c: a chrooted task
	 * must not create a new user namespace (prevents nested chroot escape).
	 */
	if (droid_lkm_userns_is_chrooted())
		return ERR_PTR(-EPERM);

	/* Both clone and unshare must be able to pin NNP before committing. */
	privileged = droid_lkm_userns_creator_privileged(parent);
	if (!privileged && !droid_lkm_misc_task_atomic_flags_ok)
		return ERR_PTR(-EPERM);

	if (!userns_reserve())
		return ERR_PTR(-ENOSPC);
	u = kzalloc(sizeof(*u), GFP_KERNEL);
	if (!u) {
		ret = -ENOMEM;
		goto out_quota;
	}

	ret = droid_lkm_misc_ks.proc_alloc_inum(&inum);
	if (ret)
		goto out_free;

	u->uns.parent = parent ? &parent->uns : &init_user_ns;
	u->uns.level = parent ? parent->uns.level + 1 : 1;
	cred = droid_lkm_misc_task_cred(current);
	u->uns.owner = cred->euid;
	u->uns.group = cred->egid;
	u->uns.flags = (parent ? parent->uns.flags : USERNS_INIT_FLAGS);
	u->uns.parent_could_setfcap = cap_raised(cred->cap_effective, CAP_SETFCAP);
	u->uns.ns.inum = inum;
	u->uns.ns.ops = droid_lkm_userns_ops();
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	u->uns.ns.ns_type = CLONE_NEWUSER;
#endif
	refcount_set(droid_lkm_userns_ns_ref(&u->uns.ns), 1);
	u->uns.ucounts = NULL;
	/*
	 * inc_ucount() walks ns->ucount_max[], which zero would turn into ENOSPC for every
	 * copy_utsname(), copy_mnt_ns() and copy_net_ns(), so mirror create_user_ns(). ucounts stays
	 * NULL, nothing is accounted per user
	 */
	for (i = 0; i < UCOUNT_COUNTS; i++)
		u->uns.ucount_max[i] = INT_MAX;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	for (i = 0; i < UCOUNT_RLIMIT_COUNTS; i++)
		u->uns.rlimit_max[i] = LONG_MAX;
#endif
	refcount_set(&u->count, 1);
	seqcount_init(&u->map_seq);
	INIT_WORK(&u->work, droid_lkm_userns_free_work);
	if (parent) {
		if (!droid_lkm_userns_get(parent)) {
			ret = -EINVAL;
			goto out_discard;
		}
		got_parent = true;
	}

	/*
	 * the default map. a privileged creator gets the identity, a confined one gets
	 * container id 0 mapped to its own host id and nothing else; a creator whose own
	 * id is the host's root is refused rather than handed a root mapping
	 */
	u->privileged = privileged;
	if (u->privileged)
		droid_lkm_userns_map_identity(u);
	else if (!droid_lkm_userns_map_confine(u)) {
		ret = -EPERM;
		goto out_discard;
	}

	droid_lkm_misc_dbg("userns create %p level=%u inum=%u owner=%u privileged=%u\n", u,
		u->uns.level, inum, __kuid_val(u->uns.owner), u->privileged);

	return u;

out_discard:
	if (got_parent)
		droid_lkm_userns_put(parent);
	droid_lkm_misc_ks.proc_free_inum(inum);
out_free:
	kfree(u);
out_quota:
	atomic_dec(&droid_lkm_userns_count);

	return ERR_PTR(ret);
}

/*
 * the count is read on every status read: a snapshot taken at init would report whatever was
 * alive during the load and never move again, which is the opposite of what the line is for
 */
static void droid_lkm_userns_objects_detail(char *buf, size_t size)
{
	scnprintf(buf, size, "%u live of %u", droid_lkm_userns_live(),
		  DROID_LKM_USERNS_MAX);
}

static DROID_LKM_ENTRY void droid_lkm_userns_cleanup_detail(char *buf, size_t size)
{
	scnprintf(buf, size, "pending=%d", atomic_read(&droid_lkm_userns_pending));
}

/*
 * why the module cannot be unloaded once the fake user namespace is offered. the counts
 * this module owns are already safe: credentials and owned namespaces (mnt/uts/net/
 * cgroup/time/ipc) each hold a reference, because get_user_ns() and put_user_ns() are
 * stubs here (fs_context borrows current's cred ref during synchronous mount setup).
 * what no count reaches is the procfs inode -- the pid directory hook and the id map
 * files store this module's operations in inodes that take no reference, cannot be
 * enumerated, and outlive the namespace objects behind them. so the reference is taken
 * at ns kind registration and never given back: delete_module() answers -EBUSY from
 * then on. devtmpfs and xt can still be released through the release parameter; this cannot
 */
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

/* the other half, so an init that fails after registration leaves nothing pinned */
void droid_lkm_userns_release_resident(void)
{
	/* Never release residency once irreversible LSM hooks are spliced in */
	if (!droid_lkm_userns_resident || droid_lkm_userns_lsm_active())
		return;

	droid_lkm_userns_resident = false;
	module_put(THIS_MODULE);
}

bool droid_lkm_userns_is_resident(void)
{
	return droid_lkm_userns_resident;
}

static const char *droid_lkm_userns_native_sym(void)
{
	/*
	 * All live in kernel/user_namespace.c (compiled iff CONFIG_USER_NS=y).
	 * Include address-taken text callbacks (fops/work) so Full LTO +
	 * CONFIG_KALLSYMS_ALL=n + CONFIG_TRIM_UNUSED_KSYMS=y cannot hide them.
	 */
	static const char *const syms[] = {
		"proc_uid_map_write", "proc_setgroups_write", "free_user_ns",
		"create_user_ns", "__put_user_ns", "userns_operations",
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		if (droid_lkm_misc_sym(syms[i]))
			return syms[i];
	}
	return NULL;
}

int droid_lkm_userns_init(void)
{
	const char *native_sym;
	int ret;

	if (IS_ENABLED(CONFIG_USER_NS)) {
		droid_lkm_misc_report("userns", "unsupported", "kernel has CONFIG_USER_NS");
		return -EOPNOTSUPP;
	}

	native_sym = droid_lkm_userns_native_sym();
	if (native_sym) {
		droid_lkm_misc_info("userns: native CONFIG_USER_NS detected (%s), skipping fake userns\n",
				    native_sym);
		droid_lkm_misc_report("userns", "unsupported",
				      "running kernel has CONFIG_USER_NS");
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

	/*
	 * the residency is already taken by now, at nsops_init, where the main module starts
	 * handing out this module's proc_ns_operations. report it rather than take it here:
	 * an operator who cannot rmmod deserves to see why
	 */
	droid_lkm_userns_map_selftest();

	ret = droid_lkm_userns_captrace_init();
	if (ret)
		droid_lkm_misc_warn("cap trace unavailable: %d\n", ret);

	/* the map files are an addition to the namespace, a kernel without them keeps the rest */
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

	/* after the sample, so a namespace it left behind is already counted */
	droid_lkm_misc_report_live("userns objects", "ready",
				   droid_lkm_userns_objects_detail);
	droid_lkm_misc_report_live("userns cleanup", "ready",
				   droid_lkm_userns_cleanup_detail);

	return 0;
}

unsigned int droid_lkm_userns_live(void)
{
	return atomic_read(&droid_lkm_userns_count);
}

/*
 * the teardown is reachable only when init succeeded but the residency could not be taken,
 * which is the try_module_get() failure in stay_resident(). nsops_init() takes it at ns
 * kind registration and nothing gives it back, so a normal load has delete_module() stop
 * before this runs
 *
 * Final put schedules RCU work and owns destruction.
 */
void droid_lkm_userns_exit(void)
{
	unsigned int live;

	droid_lkm_userns_proc_exit();
	droid_lkm_userns_captrace_exit();
	droid_lkm_userns_hooks_exit();
	droid_lkm_userns_owner_exit();
	droid_lkm_userns_nsops_exit();

	/* wait for in-flight call_rcu callbacks before checking live count */
	rcu_barrier();

	live = droid_lkm_userns_live();
	if (live)
		droid_lkm_misc_err("userns: unload with %u live, the references are wrong\n",
				   live);
}
