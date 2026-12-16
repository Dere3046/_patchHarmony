// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2006 Pavel Emelyanov <xemul@openvz.org> OpenVZ, SWsoft Inc.
 */

#include <linux/atomic.h>
#include <linux/module.h>
#include <linux/ipc.h>
#include <linux/msg.h>
#include <linux/ipc_namespace.h>
#include <linux/ns_common.h>
#include <linux/nsproxy.h>
#include <linux/proc_ns.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/user_namespace.h>
#include <linux/sched/task.h>
#include <linux/idr.h>
#include <linux/hashtable.h>
#include <linux/workqueue.h>
#include <linux/seq_file.h>

#include "core.h"
#include "ds.h"
#include "ds_caps.h"
#include "ds_shapes.h"
#include "ds_ksym.h"
#include "ds_hook.h"
#include "ds_ipcns.h"
#include "ipc_sysctl.h"
#include "ipc_mqueue_compat.h"
#include "ds_nsops.h"
#include "ds_proc.h"
#include "ipc_util.h"

/*
 * ns_common carries its own refcount from 5.15 on; 5.10 keeps the count of an
 * ipc namespace in the refcount_t at the top of the struct. one accessor keeps
 * every call site identical on both shapes.
 */
static inline struct ns_common *ipcns_common(struct ipc_namespace *ns)
{
	return droid_lkm_ipcns_field(ns, DROID_LKM_F_IPC_NS_NS);
}

static inline refcount_t *droid_lkm_ipcns_refcount(struct ipc_namespace *ns)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	return &ipcns_common(ns)->__ns_ref;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
	return &ipcns_common(ns)->count;
#else
	return &ns->count;
#endif
}

struct droid_lkm_ipcns_entry {
	struct hlist_node node;
	struct ipc_namespace *ns;
};

/* only module allocations carry metadata after the namespace */
struct droid_lkm_local_ipcns {
	struct ipc_namespace ns;
	struct droid_lkm_ipcns_entry entry;
};

static DEFINE_HASHTABLE(droid_lkm_ipcns_table, 7);
static DEFINE_SPINLOCK(droid_lkm_ipcns_lock);
static atomic_t droid_lkm_ipcns_count = ATOMIC_INIT(0);
/* includes the worker's detached batch until its destructors finish */
static atomic_t ipcns_pending = ATOMIC_INIT(0);
static unsigned int ipcns_peak;
static struct ipc_namespace *droid_lkm_ipcns_host;
static bool droid_lkm_ipcns_kernel_owned;

/* one lock serializes registry removal, retirement and queue shutdown */
static HLIST_HEAD(droid_lkm_ipcns_retired);
static struct workqueue_struct *droid_lkm_ipcns_wq;
static bool droid_lkm_ipcns_wq_open;

static struct ds_hook droid_lkm_copy_ipcs_hook;
static struct ds_hook droid_lkm_put_ipcns_hook;
static struct ds_hook droid_lkm_ipcns_ops_put_hook;
static struct ipc_namespace *(*droid_lkm_copy_ipcs_orig)(
	unsigned long flags, struct user_namespace *user_ns,
	struct ipc_namespace *old_ns);
static void (*droid_lkm_put_ipcns_orig)(struct ipc_namespace *ns);
static void (*droid_lkm_ipcns_ops_put_orig)(struct ns_common *ns);

static const struct proc_ns_operations *droid_lkm_ipcns_neutral_ops;

bool droid_lkm_ipcns_is_kernel_owned(void)
{
	return droid_lkm_ipcns_kernel_owned;
}

static __nocfi noinline void droid_lkm_put_ipcns_call(struct ipc_namespace *ns)
{
	if (!ns)
		return;
	if (droid_lkm_put_ipcns_hook.live && droid_lkm_put_ipcns_orig) {
		bool entered = ds_hook_enter(&droid_lkm_put_ipcns_hook);

		ds_hook_call_orig(&droid_lkm_put_ipcns_hook,
				  droid_lkm_put_ipcns_orig)(ns);
		if (entered)
			ds_hook_leave(&droid_lkm_put_ipcns_hook);
		return;
	}
	if (droid_lkm_ks.put_ipc_ns)
		droid_lkm_ks.put_ipc_ns(ns);
}

/*
 * offsets follow the allocator: the module's own namespaces carry the build
 * layout, only a namespace the kernel allocated follows the running kernel
 */
u32 droid_lkm_ipcns_off(enum droid_lkm_field_id id)
{
	if (droid_lkm_ipcns_kernel_owned)
		return droid_lkm_layout_off(id);

	return droid_lkm_layout_build_off(id);
}

void *droid_lkm_ipcns_field(struct ipc_namespace *ns,
			    enum droid_lkm_field_id id)
{
	return (char *)ns + droid_lkm_ipcns_off(id);
}

u32 droid_lkm_ipcns_ids_size(void)
{
	u32 live;

	if (!droid_lkm_ipcns_kernel_owned)
		return sizeof(struct ipc_ids);

	live = droid_lkm_layout_type_size(DROID_LKM_T_IPC_IDS);
	/* a stride of zero would alias every index onto the first element */
	return live ? live : sizeof(struct ipc_ids);
}

struct ipc_ids *droid_lkm_ipcns_ids(struct ipc_namespace *ns, int which)
{
	void *ids = droid_lkm_ipcns_field(ns, DROID_LKM_F_IPC_NS_IDS);

	return (void *)((char *)ids + which * (int)droid_lkm_ipcns_ids_size());
}

static void droid_lkm_ipcns_trace(const char *where, struct ipc_namespace *ns)
{
	if (droid_lkm_verbose)
		droid_lkm_dbg("ipcns %s %px user_ns %px\n", where, ns,
			      droid_lkm_ipcns_user_ns(ns));
	else if (!droid_lkm_ipcns_user_ns(ns))
		droid_lkm_warn("ipcns %s %px has no user_ns\n", where, ns);
}

static __nocfi noinline void ds_free_ipc_ns(struct ipc_namespace *ns);

static struct ipc_namespace *to_ipc_ns(struct ns_common *ns)
{
	return (struct ipc_namespace *)((char *)ns -
		droid_lkm_ipcns_off(DROID_LKM_F_IPC_NS_NS));
}

static void droid_lkm_ipcns_destroy_ids(struct ipc_namespace *ns)
{
	int i;

	if (droid_lkm_mqueue_ready() && droid_lkm_ipcns_mq_mnt(ns)) {
		droid_lkm_retire_mq_sysctls(ns);
		droid_lkm_mq_clear_sbinfo(ns);
		droid_lkm_mq_put_mnt(ns);
		droid_lkm_ipcns_set_mq_mnt(ns, NULL);
	}

	if (droid_lkm_caps.sysvipc.owner == DROID_LKM_MODULE) {
		for (i = 0; i < DROID_LKM_IPC_IDS_COUNT; i++)
			idr_destroy(&droid_lkm_ipcns_ids(ns, i)->ipcs_idr);
	}
}

static struct user_namespace *
droid_lkm_ipcns_detach_user_ns(struct ipc_namespace *ns)
{
	struct user_namespace **field;
	struct user_namespace *cur, *old_uns;
	struct user_namespace *init_uns = droid_lkm_ks.init_user_ns;

	if (!ns)
		return NULL;
	if (droid_lkm_ipcns_kernel_owned &&
	    (droid_lkm_kernel_user_ns() ||
	     !droid_lkm_layout_ok(DROID_LKM_F_IPC_NS_USER_NS)))
		return NULL;

	field = (struct user_namespace **)droid_lkm_ipcns_field(
		ns, DROID_LKM_F_IPC_NS_USER_NS);
	cur = READ_ONCE(*field);
	if (!cur || cur == init_uns)
		return NULL;

	old_uns = xchg(field, init_uns);
	return (old_uns && old_uns != init_uns) ? old_uns : NULL;
}

static void ipcns_init_ids(struct ipc_namespace *ns)
{
	if (droid_lkm_caps.sysvipc.owner != DROID_LKM_MODULE) {
		return;
	}
	ds_msg_init_ns(ns);
	sem_init_ns(ns);
	shm_init_ns(ns);
}

/* the caller also unwinds a partially initialized namespace on error */
static int ipcns_init_state(struct ipc_namespace *ns)
{
	int err;

	ipcns_init_ids(ns);
	if (droid_lkm_mqueue_ready()) {
		err = droid_lkm_mq_init_ns(ns);
		if (err) {
			return err;
		}
		if (!droid_lkm_setup_mq_sysctls(ns)) {
			return -ENOMEM;
		}
	}
	if (droid_lkm_ipc_sysctls_ok() && !droid_lkm_ipc_sysctls_setup(ns)) {
		return -ENOMEM;
	}
	return 0;
}

static void ipcns_release_state(struct ipc_namespace *ns)
{
	if (droid_lkm_caps.sysvipc.owner == DROID_LKM_MODULE) {
		ds_sem_exit_ns(ns);
		ds_msg_exit_ns(ns);
		ds_shm_exit_ns(ns);
		if (droid_lkm_ipc_sysctls_ok()) {
			droid_lkm_ipc_sysctls_retire(ns);
		}
	}
	droid_lkm_ipcns_destroy_ids(ns);
}

static int ipcns_track(struct droid_lkm_ipcns_entry *e, struct ipc_namespace *ns)
{
	e->ns = ns;
	spin_lock_irq(&droid_lkm_ipcns_lock);
	if (unlikely(!droid_lkm_ipcns_wq_open)) {
		spin_unlock_irq(&droid_lkm_ipcns_lock);
		return -ESHUTDOWN;
	}
	hash_add(droid_lkm_ipcns_table, &e->node, (unsigned long)ns);
	atomic_inc(&droid_lkm_ipcns_count);
	spin_unlock_irq(&droid_lkm_ipcns_lock);
	droid_lkm_keepalive_pin();
	return 0;
}

static void ipcns_release(struct droid_lkm_ipcns_entry *e)
{
	struct ipc_namespace *ns = e->ns;
	struct user_namespace *owner;

	if (droid_lkm_ipcns_kernel_owned) {
		ipcns_release_state(ns);
		owner = droid_lkm_ipcns_detach_user_ns(ns);
		droid_lkm_put_ipcns_call(ns);
		droid_lkm_userns_drop(owner);
		kfree(e);
	} else {
		ds_free_ipc_ns(ns);
	}
	if (atomic_dec_and_test(&droid_lkm_ipcns_count)) {
		droid_lkm_keepalive_changed();
	}
}

/* like free_ipc() in ipc/namespace.c, amortize the grace period over a batch */
static void ipcns_retire_work(struct work_struct *work)
{
	struct droid_lkm_ipcns_entry *e;
	struct hlist_node *next;
	HLIST_HEAD(batch);

	spin_lock_irq(&droid_lkm_ipcns_lock);
	hlist_move_list(&droid_lkm_ipcns_retired, &batch);
	spin_unlock_irq(&droid_lkm_ipcns_lock);

	synchronize_rcu();
	hlist_for_each_entry_safe(e, next, &batch, node) {
		ipcns_release(e);
		atomic_dec(&ipcns_pending);
		cond_resched();
	}
}
static DECLARE_WORK(droid_lkm_ipcns_work, ipcns_retire_work);

static void ipcns_retire_locked(struct droid_lkm_ipcns_entry *e)
{
	bool first = hlist_empty(&droid_lkm_ipcns_retired);
	unsigned int pending = atomic_inc_return(&ipcns_pending);

	if (pending > ipcns_peak) {
		WRITE_ONCE(ipcns_peak, pending);
	}
	hash_del(&e->node);
	hlist_add_head(&e->node, &droid_lkm_ipcns_retired);
	if (first) {
		queue_work(droid_lkm_ipcns_wq, &droid_lkm_ipcns_work);
	}
}

static int droid_lkm_ipcns_adopt_kernel(struct ipc_namespace *ns,
					struct user_namespace *user_ns)
{
	struct droid_lkm_ipcns_entry *e;
	int err;

	e = kzalloc(sizeof(*e), GFP_KERNEL_ACCOUNT);
	if (!e) {
		return -ENOMEM;
	}

	/* A kernel with real user namespaces owns its own get/put pair. */
	if (!droid_lkm_kernel_user_ns() &&
	    droid_lkm_layout_ok(DROID_LKM_F_IPC_NS_USER_NS)) {
		if (!user_ns || user_ns == droid_lkm_ks.init_user_ns)
			user_ns = droid_lkm_task_cred(current)->user_ns;
		if (user_ns && user_ns != droid_lkm_ks.init_user_ns)
			droid_lkm_ipcns_set_user_ns(ns, droid_lkm_userns_hold(user_ns));
	}
	droid_lkm_ipcns_trace("adopt", ns);
	err = ipcns_init_state(ns);
	if (err) {
		goto out_state;
	}

	/* keep the kernel allocation alive until our state has been retired */
	droid_lkm_ipcns_get(ns);
	err = ipcns_track(e, ns);
	if (!err) {
		return 0;
	}
	droid_lkm_put_ipcns_call(ns);
out_state:
	ipcns_release_state(ns);
	droid_lkm_userns_drop(droid_lkm_ipcns_detach_user_ns(ns));
	kfree(e);
	return err;
}

static void droid_lkm_ipcns_maybe_retire(struct ipc_namespace *ns)
{
	struct droid_lkm_ipcns_entry *e;
	unsigned long flags;

	if (!ns || ns == droid_lkm_ipcns_host ||
	    !atomic_read(&droid_lkm_ipcns_count))
		return;

	/* after the kernel put, dereference only a still tracked allocation */
	spin_lock_irqsave(&droid_lkm_ipcns_lock, flags);
	if (droid_lkm_ipcns_wq_open) {
		hash_for_each_possible(droid_lkm_ipcns_table, e, node, (unsigned long)ns) {
			if (e->ns != ns) {
				continue;
			}
			if (refcount_read(droid_lkm_ipcns_refcount(ns)) == 1) {
				ipcns_retire_locked(e);
			}
			break;
		}
	}
	spin_unlock_irqrestore(&droid_lkm_ipcns_lock, flags);
}

DROID_LKM_ENTRY __nocfi noinline struct ipc_namespace *
droid_lkm_copy_ipcs_wrap(unsigned long flags, struct user_namespace *user_ns,
			 struct ipc_namespace *old_ns)
{
	struct ipc_namespace *ns;
	int err;

	ns = ds_hook_call_orig(&droid_lkm_copy_ipcs_hook,
			       droid_lkm_copy_ipcs_orig)(flags, user_ns, old_ns);
	ds_hook_leave(&droid_lkm_copy_ipcs_hook);

	if ((flags & CLONE_NEWIPC) && IS_ERR(ns) && PTR_ERR(ns) == -ENOSPC &&
	    droid_lkm_ipcns_wq) {
		bool entered;

		droid_lkm_flush_workqueue(droid_lkm_ipcns_wq);
		entered = ds_hook_enter(&droid_lkm_copy_ipcs_hook);
		ns = ds_hook_call_orig(&droid_lkm_copy_ipcs_hook,
				       droid_lkm_copy_ipcs_orig)(flags, user_ns,
								 old_ns);
		if (entered)
			ds_hook_leave(&droid_lkm_copy_ipcs_hook);
	}

	if (!(flags & CLONE_NEWIPC) || IS_ERR(ns))
		return ns;

	err = droid_lkm_ipcns_adopt_kernel(ns, user_ns);
	if (err) {
		droid_lkm_put_ipcns_call(ns);
		return ERR_PTR(err);
	}
	return ns;
}

DROID_LKM_ENTRY __nocfi noinline void
droid_lkm_put_ipcns_wrap(struct ipc_namespace *ns)
{
	ds_hook_call_orig(&droid_lkm_put_ipcns_hook,
			  droid_lkm_put_ipcns_orig)(ns);
	ds_hook_leave(&droid_lkm_put_ipcns_hook);

	droid_lkm_ipcns_maybe_retire(ns);
}

/*
 * Clang ThinLTO on 6.1+ can inline put_ipc_ns() into same-TU ipcns_put()
 * (ipcns_operations.put). Covering the nsfs vtable slot alongside put_ipc_ns()
 * ensures pinned /proc/<pid>/ns/ipc fds that outlive their task still retire
 * cleanly on close().
 */
DROID_LKM_ENTRY __nocfi noinline void
droid_lkm_ipcns_ops_put_wrap(struct ns_common *ns)
{
	struct ipc_namespace *ipc = NULL;

	if (ns && droid_lkm_layout_ok(DROID_LKM_F_IPC_NS_NS))
		ipc = to_ipc_ns(ns);

	ds_hook_call_orig(&droid_lkm_ipcns_ops_put_hook,
			  droid_lkm_ipcns_ops_put_orig)(ns);
	ds_hook_leave(&droid_lkm_ipcns_ops_put_hook);

	droid_lkm_ipcns_maybe_retire(ipc);
}

__nocfi noinline struct ipc_namespace *
droid_lkm_ipcns_create_for(struct user_namespace *user_ns)
{
	struct droid_lkm_local_ipcns *local;
	struct ipc_namespace *ns;
	struct user_namespace *want_uns;
	int err;

	// kernel creates via copy_ipcs hook
	if (droid_lkm_ipcns_kernel_owned)
		return ERR_PTR(-EOPNOTSUPP);

	local = kzalloc(sizeof(*local), GFP_KERNEL_ACCOUNT);
	if (!local) {
		return ERR_PTR(-ENOMEM);
	}
	ns = &local->ns;

	err = droid_lkm_ks.proc_alloc_inum(&ns->ns.inum);
	if (err)
		goto out_free;

	droid_lkm_ns_set_ops(&ns->ns, &droid_lkm_ipcns_ops, CLONE_NEWIPC);
	refcount_set(droid_lkm_ipcns_refcount(ns), 1);
	if (droid_lkm_kernel_user_ns() && !IS_ENABLED(CONFIG_USER_NS)) {
		want_uns = droid_lkm_ks.init_user_ns;
	} else {
		want_uns = (user_ns && user_ns != droid_lkm_ks.init_user_ns) ?
				   user_ns :
				   droid_lkm_task_cred(current)->user_ns;
	}
	/* Hold a real ref on fake user_ns when droid_lkm_misc is active */
	droid_lkm_ipcns_set_user_ns(ns, droid_lkm_userns_hold(want_uns));
	droid_lkm_ipcns_trace("create", ns);
	droid_lkm_ns_ptr(ns, DROID_LKM_F_IPC_NS_UCOUNTS, struct ucounts) = NULL;

	err = ipcns_init_state(ns);
	if (err)
		goto out_ids;
	err = ipcns_track(&local->entry, ns);
	if (err) {
		goto out_ids;
	}

	droid_lkm_dbg("ipcns %p created inum=%u\n", ns, ns->ns.inum);
	return ns;

out_ids:
	ds_free_ipc_ns(ns);
	return ERR_PTR(err);
out_free:
	kfree(local);
	return ERR_PTR(err);
}

struct ipc_namespace *droid_lkm_ipcns_create(void)
{
	return droid_lkm_ipcns_create_for(NULL);
}

static __nocfi noinline void ds_free_ipc_ns(struct ipc_namespace *ns)
{
	if (!ns)
		return;

	droid_lkm_dbg("ipcns %p released\n", ns);

	ipcns_release_state(ns);
	droid_lkm_userns_drop(droid_lkm_ipcns_detach_user_ns(ns));
	if (ns->ns.inum)
		droid_lkm_ks.proc_free_inum(ns->ns.inum);
	kfree(container_of(ns, struct droid_lkm_local_ipcns, ns));
}

bool droid_lkm_ipcns_is_ours(struct ipc_namespace *ns)
{
	if (!ns || droid_lkm_ipcns_kernel_owned)
		return false;
	if (ns == droid_lkm_ipcns_host)
		return true;
	if (!atomic_read(&droid_lkm_ipcns_count)) {
		return false;
	}
	return READ_ONCE(ns->ns.ops) == &droid_lkm_ipcns_ops;
}

bool droid_lkm_ipcns_is_host(struct ipc_namespace *ns)
{
	return ns && ns == droid_lkm_ipcns_host;
}

/* the namespace the module serves as the host, the kernel's own when it has one */
struct ipc_namespace *droid_lkm_ipcns_host_ns(void)
{
	return droid_lkm_ipcns_host;
}

struct ipc_namespace *droid_lkm_ipcns_get(struct ipc_namespace *ns)
{
	if (ns)
		refcount_inc(droid_lkm_ipcns_refcount(ns));
	return ns;
}

struct ipc_namespace *droid_lkm_ipcns_get_not_zero(struct ipc_namespace *ns)
{
	return ns && refcount_inc_not_zero(droid_lkm_ipcns_refcount(ns)) ?
		ns : NULL;
}

__nocfi noinline void droid_lkm_ipcns_put(struct ipc_namespace *ns)
{
	struct droid_lkm_local_ipcns *local;
	unsigned long flags;

	if (!ns)
		return;

	/* the kernel frees its own object, its put is the one that runs */
	if (droid_lkm_ipcns_kernel_owned) {
		droid_lkm_put_ipcns_call(ns);
		droid_lkm_ipcns_maybe_retire(ns);
		return;
	}

	if (!refcount_dec_and_test(droid_lkm_ipcns_refcount(ns)))
		return;

	/*
	 * the last nsproxy that used it is gone, so nothing can reach it any more.
	 * the host object is the one namespace the module itself owns
	 */
	if (ns == droid_lkm_ipcns_host) {
		droid_lkm_warn("ipcns %p: the host reference was dropped, keeping it\n",
			       ns);
		refcount_set(droid_lkm_ipcns_refcount(ns), 1);
		return;
	}

	local = container_of(ns, struct droid_lkm_local_ipcns, ns);
	spin_lock_irqsave(&droid_lkm_ipcns_lock, flags);
	if (droid_lkm_ipcns_wq_open) {
		ipcns_retire_locked(&local->entry);
	}
	spin_unlock_irqrestore(&droid_lkm_ipcns_lock, flags);
}

/*
 * proc_ns_operations: /proc/<pid>/ns/ipc
 */

struct ipc_namespace *droid_lkm_ipcns_task_ns(struct task_struct *task)
{
	struct ipc_namespace *ns = NULL;
	struct nsproxy *nsproxy;

	if (task == current)
		return droid_lkm_ipcns_current();

	task_lock(task);
	nsproxy = droid_lkm_task_nsproxy(task);
	if (nsproxy)
		ns = droid_lkm_nsproxy_ipc_ns(nsproxy);
	task_unlock(task);

	if (!ns)
		ns = droid_lkm_ipcns_host;
	return ns;
}

struct ipc_namespace *droid_lkm_ipcns_task_ns_get(struct task_struct *task)
{
	struct ipc_namespace *ns = NULL;
	struct nsproxy *nsproxy;

	task_lock(task);
	nsproxy = droid_lkm_task_nsproxy(task);
	if (nsproxy)
		ns = droid_lkm_nsproxy_ipc_ns(nsproxy);
	if (!ns)
		ns = droid_lkm_ipcns_host;
	ns = droid_lkm_ipcns_get_not_zero(ns);
	task_unlock(task);

	return ns;
}

static struct ns_common *droid_lkm_ipcns_get_task(struct task_struct *task)
{
	struct ipc_namespace *ns = droid_lkm_ipcns_task_ns_get(task);

	return ns ? ipcns_common(ns) : NULL;
}

static void droid_lkm_ipcns_put_common(struct ns_common *ns)
{
	droid_lkm_ipcns_put(to_ipc_ns(ns));
}

static int droid_lkm_ipcns_install(struct nsset *nsset, struct ns_common *new)
{
	struct nsproxy *nsproxy = nsset->nsproxy;
	struct ipc_namespace *ns = to_ipc_ns(new);
	struct ipc_namespace *old;

	droid_lkm_dbg("setns(ipc): %s[%d] -> ns=%p\n",
	       droid_lkm_task_comm(current), droid_lkm_task_pid(current), ns);
	droid_lkm_ipcns_trace("setns", ns);

	if (!ns_capable(droid_lkm_ipcns_user_ns(ns), CAP_SYS_ADMIN) ||
	    !ns_capable(nsset->cred->user_ns, CAP_SYS_ADMIN))
		return -EPERM;

	old = droid_lkm_nsproxy_ipc_ns(nsproxy);
	if (old != ns) {
		if (droid_lkm_ipcns_is_ours(ns))
			droid_lkm_ipcns_get(ns);
		droid_lkm_nsproxy_set_ipc_ns(nsproxy, ns);
		if (droid_lkm_ipcns_is_ours(old))
			droid_lkm_ipcns_put(old);
	}
	return 0;
}

static struct user_namespace *droid_lkm_ipcns_owner(struct ns_common *ns)
{
	return droid_lkm_ipcns_user_ns(to_ipc_ns(ns));
}

const struct proc_ns_operations droid_lkm_ipcns_ops = {
	.name = "ipc",
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
	.type = CLONE_NEWIPC,
#endif
	.get = droid_lkm_ipcns_get_task,
	.put = droid_lkm_ipcns_put_common,
	.install = droid_lkm_ipcns_install,
	.owner = droid_lkm_ipcns_owner,
};

struct ipc_namespace *droid_lkm_ipcns_current(void)
{
	struct nsproxy *nsproxy = droid_lkm_task_nsproxy(current);
	struct ipc_namespace *ns = NULL;

	if (nsproxy)
		ns = droid_lkm_nsproxy_ipc_ns(nsproxy);
	if (!ns)
		ns = droid_lkm_ipcns_host;
	return ns;
}

bool droid_lkm_ipcns_ready(void)
{
	return droid_lkm_ipcns_host != NULL;
}

void droid_lkm_ipcns_stats(struct seq_file *m)
{
	seq_printf(m, "ipcns objects %d tracked, %d pending, %u peak pending\n",
		   atomic_read(&droid_lkm_ipcns_count), atomic_read(&ipcns_pending),
		   READ_ONCE(ipcns_peak));
}

bool droid_lkm_ipcns_busy(void)
{
	struct ipc_namespace *host = droid_lkm_ipcns_host;
	int i;

	/* includes objects awaiting workqueue retirement and nsfs only references */
	if (atomic_read(&droid_lkm_ipcns_count)) {
		return true;
	}
	if (!host || droid_lkm_caps.sysvipc.owner != DROID_LKM_MODULE) {
		return false;
	}
	for (i = 0; i < DROID_LKM_IPC_IDS_COUNT; i++) {
		if (READ_ONCE(droid_lkm_ipcns_ids(host, i)->in_use)) {
			return true;
		}
	}
	return false;
}

int droid_lkm_ipcns_init(void)
{
	struct nsproxy *init_nsp;
	struct ipc_namespace *host = NULL;
	int ret;

	if (!droid_lkm_ks.call_rcu || !droid_lkm_ks.rcu_barrier ||
	    !droid_lkm_ks.proc_remove ||
	    !droid_lkm_ks.queue_work_on || !droid_lkm_ks.flush_wq ||
	    !droid_lkm_ks.destroy_workqueue || !droid_lkm_ks.alloc_wq) {
		droid_lkm_err("ipcns: cleanup helpers unavailable\n");
		return -ENODATA;
	}
	ret = droid_lkm_msgutil_init();
	if (ret) {
		return ret;
	}

	if (droid_lkm_caps.ipc_ns.owner == DROID_LKM_KERNEL) {
		init_nsp = (struct nsproxy *)droid_lkm_sym("init_nsproxy");
		if (!init_nsp) {
			return -ENODATA;
		}
		host = droid_lkm_nsproxy_ipc_ns(init_nsp);
		if (!host) {
			droid_lkm_caps.ipc_ns.owner = DROID_LKM_MODULE;
			droid_lkm_caps.ipc_ns.reason = "init_nsproxy has no IPC namespace";
		}
	}

	droid_lkm_ipcns_kernel_owned = host != NULL;
	if (!host) {
		host = &init_ipc_ns;
		droid_lkm_ipcns_set_user_ns(host, droid_lkm_ks.init_user_ns);
		droid_lkm_ipcns_neutral_ops = droid_lkm_ns_ops_alias("ipc", CLONE_NEWIPC);
		if (!droid_lkm_ipcns_neutral_ops) {
			return -ENOMEM;
		}
		/* a kernel with global SysV IPC cannot isolate private namespaces */
		if (droid_lkm_caps.sysvipc.owner == DROID_LKM_KERNEL) {
			droid_lkm_caps.sysvipc.owner = DROID_LKM_MODULE;
			droid_lkm_caps.sysvipc.reason = "kernel SysV IPC lacks namespace support";
		}
	}

	droid_lkm_ipcns_wq = droid_lkm_alloc_workqueue("droid_lkm_ipcns",
						 WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
	if (!droid_lkm_ipcns_wq) {
		return -ENOMEM;
	}
	droid_lkm_ipcns_wq_open = true;
	droid_lkm_ipcns_host = host;
	ipcns_init_ids(host);
	if (droid_lkm_caps.sysvipc.owner == DROID_LKM_MODULE) {
		droid_lkm_ipc_proc_init();
		droid_lkm_ipc_sysctls_init();
	}
	droid_lkm_info("ipcns: host=%s sysv=%s mqueue=%s\n",
		       droid_lkm_owner_name(droid_lkm_caps.ipc_ns.owner),
		       droid_lkm_owner_name(droid_lkm_caps.sysvipc.owner),
		       droid_lkm_owner_name(droid_lkm_caps.posix_mqueue.owner));

	if (droid_lkm_ipcns_kernel_owned &&
	    droid_lkm_caps.sysvipc.owner == DROID_LKM_MODULE) {
		int err;

		if (!droid_lkm_ks.copy_ipcs || !droid_lkm_ks.put_ipc_ns) {
			droid_lkm_err("kernel ipcns missing copy_ipcs or put_ipc_ns\n");
			droid_lkm_ipcns_exit();
			return -ENODATA;
		}

		err = ds_hook_install_guard(&droid_lkm_put_ipcns_hook, "put_ipc_ns",
					     "droid_lkm_put_ipcns_wrap",
					     DS_HOOK_GUARD_CALLER,
					     (void **)&droid_lkm_put_ipcns_orig);
		if (err) {
			droid_lkm_err("put_ipc_ns hook failed: %d\n", err);
			droid_lkm_ipcns_exit();
			return err;
		}
		{
			struct proc_ns_operations *kops =
				(struct proc_ns_operations *)droid_lkm_sym(
					"ipcns_operations");
			struct proc_ns_operations ops_copy;
			char name_buf[8] = { };

			if (kops &&
			    !safe_read(&ops_copy, kops, sizeof(ops_copy)) &&
			    ops_copy.name &&
			    !safe_read(name_buf, ops_copy.name, 4) &&
			    !memcmp(name_buf, "ipc", 3) && ops_copy.put &&
			    ds_hook_install_slot_guard(
				    &droid_lkm_ipcns_ops_put_hook,
				    (void **)&kops->put,
				    droid_lkm_ipcns_ops_put_wrap,
				    "ipcns_put",
				    "droid_lkm_ipcns_ops_put_wrap",
				    DS_HOOK_GUARD_CALLER,
				    (void **)&droid_lkm_ipcns_ops_put_orig)) {
				droid_lkm_warn("ipcns_operations.put slot hook unavailable, relying on put_ipc_ns\n");
			}
		}
		err = ds_hook_install_guard(&droid_lkm_copy_ipcs_hook, "copy_ipcs",
					     "droid_lkm_copy_ipcs_wrap",
					     DS_HOOK_GUARD_CALLER,
					     (void **)&droid_lkm_copy_ipcs_orig);
		if (err) {
			droid_lkm_err("copy_ipcs hook failed: %d\n", err);
			droid_lkm_ipcns_exit();
			return err;
		}
	}
	return 0;
}

static void ipcns_drain(void)
{
	struct droid_lkm_ipcns_entry *e;
	struct hlist_node *next;
	unsigned long flags;
	unsigned int bucket;
	HLIST_HEAD(left);

	spin_lock_irqsave(&droid_lkm_ipcns_lock, flags);
	droid_lkm_ipcns_wq_open = false;
	hash_for_each_safe(droid_lkm_ipcns_table, bucket, next, e, node) {
		hash_del(&e->node);
		hlist_add_head(&e->node, &left);
	}
	spin_unlock_irqrestore(&droid_lkm_ipcns_lock, flags);

	synchronize_rcu();
	destroy_workqueue(droid_lkm_ipcns_wq);
	droid_lkm_ipcns_wq = NULL;
	hlist_for_each_entry_safe(e, next, &left, node) {
		if (!droid_lkm_ipcns_kernel_owned &&
		    (droid_lkm_ns_stashed(&e->ns->ns) ||
		     refcount_read(droid_lkm_ipcns_refcount(e->ns)))) {
			droid_lkm_warn("ipcns %p still referenced at shutdown\n", e->ns);
			droid_lkm_ns_neutralize(&e->ns->ns, droid_lkm_ipcns_neutral_ops);
			continue;
		}
		ipcns_release(e);
	}
}

void droid_lkm_ipcns_exit(void)
{
	if (!droid_lkm_ipcns_wq) {
		return;
	}

	if (droid_lkm_copy_ipcs_hook.live &&
	    !ds_hook_remove(&droid_lkm_copy_ipcs_hook)) {
		WRITE_ONCE(droid_lkm_copy_ipcs_orig, NULL);
	}
	droid_lkm_ipc_proc_exit();
	droid_lkm_reset_task_ns_refs();
	/* retire kernel allocations while their original put is still callable */
	ipcns_drain();
	if (droid_lkm_ipcns_ops_put_hook.live &&
	    !ds_hook_remove(&droid_lkm_ipcns_ops_put_hook)) {
		WRITE_ONCE(droid_lkm_ipcns_ops_put_orig, NULL);
	}
	if (droid_lkm_put_ipcns_hook.live &&
	    !ds_hook_remove(&droid_lkm_put_ipcns_hook)) {
		WRITE_ONCE(droid_lkm_put_ipcns_orig, NULL);
	}

	droid_lkm_ipc_sysctls_exit();
	ipcns_release_state(droid_lkm_ipcns_host);
	rcu_barrier();
}
