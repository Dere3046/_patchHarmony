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
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/workqueue.h>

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
static inline refcount_t *droid_lkm_ipcns_refcount(struct ipc_namespace *ns)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	return &ns->ns.__ns_ref;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
	return &ns->ns.count;
#else
	return &ns->count;
#endif
}

struct droid_lkm_ipcns_entry {
	struct list_head node;
	struct ipc_namespace *ns;
	struct work_struct retire_work;
	// holds one ref to retire module state before kernel free
	bool kernel_owned;
};

static LIST_HEAD(droid_lkm_ipcns_list);
static DEFINE_SPINLOCK(droid_lkm_ipcns_lock);
static atomic_t droid_lkm_ipcns_created_count = ATOMIC_INIT(0);
static atomic_t droid_lkm_ipcns_adopted_count = ATOMIC_INIT(0);
static struct droid_lkm_ipcns_entry droid_lkm_ipcns_init_entry;

static struct ipc_namespace *droid_lkm_ipcns_host;
static struct ipc_namespace *droid_lkm_ipcns_orig;
/* set when the running kernel owns ipc namespaces, see the classification in ds_caps.c */
static bool droid_lkm_ipcns_kernel_owned;

static struct workqueue_struct *droid_lkm_ipcns_wq;
/* guarded by droid_lkm_ipcns_lock */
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

static struct nsproxy *droid_lkm_init_nsproxy;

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
	return container_of(ns, struct ipc_namespace, ns);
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
	    !droid_lkm_layout_ok(DROID_LKM_F_IPC_NS_USER_NS))
		return NULL;

	field = (struct user_namespace **)droid_lkm_ipcns_field(
		ns, DROID_LKM_F_IPC_NS_USER_NS);
	cur = READ_ONCE(*field);
	if (!cur || cur == init_uns)
		return NULL;

	old_uns = xchg(field, init_uns);
	return (old_uns && old_uns != init_uns) ? old_uns : NULL;
}

void droid_lkm_ipcns_rebind_user_ns(struct ipc_namespace *ns,
				    struct user_namespace *user_ns)
{
	struct user_namespace **field;
	struct user_namespace *init_uns = droid_lkm_ks.init_user_ns;
	struct user_namespace *held, *old_uns;

	if (!ns || !user_ns || user_ns == init_uns)
		return;
	if (droid_lkm_ipcns_kernel_owned &&
	    !droid_lkm_layout_ok(DROID_LKM_F_IPC_NS_USER_NS))
		return;

	field = (struct user_namespace **)droid_lkm_ipcns_field(
		ns, DROID_LKM_F_IPC_NS_USER_NS);
	if (READ_ONCE(*field) == user_ns)
		return;

	held = droid_lkm_userns_hold(user_ns);
	if (!held || held == init_uns)
		return;

	old_uns = xchg(field, held);
	if (old_uns && old_uns != init_uns)
		droid_lkm_userns_drop(old_uns);
}

static void droid_lkm_ipcns_retire_kernel(struct ipc_namespace *ns)
{
	if (droid_lkm_caps.sysvipc.owner == DROID_LKM_MODULE) {
		ds_sem_exit_ns(ns);
		ds_msg_exit_ns(ns);
		ds_shm_exit_ns(ns);
	}
	droid_lkm_ipc_sysctls_retire(ns);
	droid_lkm_ipcns_destroy_ids(ns);
}

static void droid_lkm_ipcns_retire_work(struct work_struct *work)
{
	struct droid_lkm_ipcns_entry *e =
		container_of(work, struct droid_lkm_ipcns_entry, retire_work);
	struct user_namespace *old_uns;

	droid_lkm_ipcns_retire_kernel(e->ns);
	/*
	 * Reset kernel-owned ipc_ns->user_ns back to init_user_ns before
	 * dropping the final kernel ref, then drop the fake userns ref after
	 * free_ipc_ns() completes.
	 */
	old_uns = droid_lkm_ipcns_detach_user_ns(e->ns);
	droid_lkm_put_ipcns_call(e->ns);
	droid_lkm_userns_drop(old_uns);
	kfree(e);
}

static int droid_lkm_ipcns_adopt_kernel(struct ipc_namespace *ns,
					struct user_namespace *user_ns)
{
	struct droid_lkm_ipcns_entry *e;
	int err;

	if (droid_lkm_caps.sysvipc.owner != DROID_LKM_MODULE &&
	    !droid_lkm_mqueue_ready())
		return 0;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;

	/*
	 * Under CONFIG_USER_NS=n, kernel create_ipc_ns() sets ns->user_ns to
	 * &init_user_ns via the get_user_ns() stub. Attach the fake userns
	 * owner with a real ref before initializing sysctls and mqueue so
	 * capability checks and NS_GET_USERNS work identically to 6.6.
	 */
	if (droid_lkm_layout_ok(DROID_LKM_F_IPC_NS_USER_NS)) {
		struct user_namespace *want_uns = user_ns;

		if (!want_uns || want_uns == droid_lkm_ks.init_user_ns)
			want_uns = droid_lkm_task_cred(current)->user_ns;
		if (want_uns && want_uns != droid_lkm_ks.init_user_ns) {
			struct user_namespace *held =
				droid_lkm_userns_hold(want_uns);

			if (held && held != droid_lkm_ks.init_user_ns)
				droid_lkm_ipcns_set_user_ns(ns, held);
		}
	}
	droid_lkm_ipcns_trace("adopt", ns);

	if (droid_lkm_caps.sysvipc.owner == DROID_LKM_MODULE) {
		err = msg_init_ns(ns);
		if (err)
			goto out_free;
		sem_init_ns(ns);
		shm_init_ns(ns);
	}

	if (droid_lkm_mqueue_ready()) {
		err = droid_lkm_mq_init_ns(ns);
		if (err)
			goto out_retire;
		if (!droid_lkm_setup_mq_sysctls(ns)) {
			droid_lkm_warn("ipcns %p: mq sysctls required but registration failed\n",
				       ns);
			err = -ENOMEM;
			goto out_retire;
		}
	}

	if (droid_lkm_caps.sysvipc.owner == DROID_LKM_MODULE &&
	    droid_lkm_ipc_sysctls_ok() && !droid_lkm_ipc_sysctls_setup(ns)) {
		droid_lkm_warn("ipcns %p: sysctls required but registration failed\n",
			       ns);
		err = -ENOMEM;
		goto out_retire;
	}

	refcount_inc(droid_lkm_ipcns_refcount(ns));
	e->ns = ns;
	e->kernel_owned = true;
	INIT_LIST_HEAD(&e->node);
	INIT_WORK(&e->retire_work, droid_lkm_ipcns_retire_work);

	spin_lock_irq(&droid_lkm_ipcns_lock);
	list_add_tail(&e->node, &droid_lkm_ipcns_list);
	atomic_inc(&droid_lkm_ipcns_adopted_count);
	spin_unlock_irq(&droid_lkm_ipcns_lock);
	droid_lkm_keepalive_pin();

	droid_lkm_dbg("ipcns %p kernel created, module state filled in\n", ns);
	return 0;

out_retire:
	droid_lkm_ipcns_retire_kernel(ns);
out_free:
	droid_lkm_userns_drop(droid_lkm_ipcns_detach_user_ns(ns));
	kfree(e);
	return err;
}

static void droid_lkm_ipcns_maybe_retire(struct ipc_namespace *ns)
{
	struct droid_lkm_ipcns_entry *iter;
	unsigned long flags;

	if (!ns || ns == droid_lkm_ipcns_host ||
	    !atomic_read(&droid_lkm_ipcns_adopted_count))
		return;

	spin_lock_irqsave(&droid_lkm_ipcns_lock, flags);
	if (droid_lkm_ipcns_wq_open && droid_lkm_ipcns_wq) {
		list_for_each_entry(iter, &droid_lkm_ipcns_list, node) {
			if (iter != &droid_lkm_ipcns_init_entry &&
			    iter->kernel_owned && iter->ns == ns) {
				if (refcount_read(droid_lkm_ipcns_refcount(ns)) == 1) {
					list_del_init(&iter->node);
					atomic_dec(&droid_lkm_ipcns_adopted_count);
					queue_work(droid_lkm_ipcns_wq, &iter->retire_work);
				}
				break;
			}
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

		flush_workqueue(droid_lkm_ipcns_wq);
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
 * Clang ThinLTO on 6.1+ inlines put_ipc_ns() into same-TU ipcns_put()
 * (ipcns_operations.put). Covering the nsfs vtable slot alongside put_ipc_ns()
 * ensures pinned /proc/<pid>/ns/ipc fds that outlive their task still trigger
 * idempotent retirement and userns refcount release on close().
 */
DROID_LKM_ENTRY __nocfi noinline void
droid_lkm_ipcns_ops_put_wrap(struct ns_common *ns)
{
	struct ipc_namespace *ipc = NULL;

	if (ns && droid_lkm_layout_ok(DROID_LKM_F_IPC_NS_NS))
		ipc = (struct ipc_namespace *)((char *)ns -
					       droid_lkm_ipcns_off(
						       DROID_LKM_F_IPC_NS_NS));

	ds_hook_call_orig(&droid_lkm_ipcns_ops_put_hook,
			  droid_lkm_ipcns_ops_put_orig)(ns);
	ds_hook_leave(&droid_lkm_ipcns_ops_put_hook);

	droid_lkm_ipcns_maybe_retire(ipc);
}

__nocfi noinline struct ipc_namespace *
droid_lkm_ipcns_create_for(struct user_namespace *user_ns)
{
	struct droid_lkm_ipcns_entry *e;
	struct ipc_namespace *ns;
	struct user_namespace *want_uns;
	int err;

	// kernel creates via copy_ipcs hook
	if (droid_lkm_ipcns_kernel_owned)
		return ERR_PTR(-EOPNOTSUPP);

	ns = kzalloc(sizeof(*ns), GFP_KERNEL_ACCOUNT);
	if (!ns)
		return ERR_PTR(-ENOMEM);

	err = droid_lkm_ks.proc_alloc_inum(&ns->ns.inum);
	if (err)
		goto out_free;

	droid_lkm_ns_set_ops(&ns->ns, &droid_lkm_ipcns_ops, CLONE_NEWIPC);
	refcount_set(droid_lkm_ipcns_refcount(ns), 1);
	want_uns = (user_ns && user_ns != droid_lkm_ks.init_user_ns) ?
			   user_ns :
			   droid_lkm_task_cred(current)->user_ns;
	/* Hold a real ref on fake user_ns when droid_lkm_misc is active */
	droid_lkm_ipcns_set_user_ns(ns, droid_lkm_userns_hold(want_uns));
	droid_lkm_ipcns_trace("create", ns);
	droid_lkm_ns_ptr(ns, DROID_LKM_F_IPC_NS_UCOUNTS, struct ucounts) = NULL;

	err = msg_init_ns(ns);
	if (err)
		goto out_inum;
	sem_init_ns(ns);
	shm_init_ns(ns);

	if (droid_lkm_mqueue_ready()) {
		err = droid_lkm_mq_init_ns(ns);
		if (err)
			goto out_ids;
		if (!droid_lkm_setup_mq_sysctls(ns)) {
			droid_lkm_warn("ipcns %p: mq sysctls required but registration failed\n",
				       ns);
			err = -ENOMEM;
			goto out_ids;
		}
	}

	if (droid_lkm_ipc_sysctls_ok() && !droid_lkm_ipc_sysctls_setup(ns)) {
		droid_lkm_warn("ipcns %p: sysctls required but registration failed, refusing to create a half namespace\n",
			       ns);
		err = -ENOMEM;
		goto out_ids;
	}

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e) {
		err = -ENOMEM;
		goto out_ids;
	}
	e->ns = ns;
	INIT_LIST_HEAD(&e->node);

	spin_lock_irq(&droid_lkm_ipcns_lock);
	list_add_tail(&e->node, &droid_lkm_ipcns_list);
	atomic_inc(&droid_lkm_ipcns_created_count);
	spin_unlock_irq(&droid_lkm_ipcns_lock);
	droid_lkm_keepalive_pin();

	droid_lkm_dbg("ipcns %p created inum=%u\n", ns, ns->ns.inum);
	return ns;

out_ids:
	ds_free_ipc_ns(ns);
	return ERR_PTR(err);
out_inum:
	droid_lkm_userns_drop(droid_lkm_ipcns_detach_user_ns(ns));
	droid_lkm_ks.proc_free_inum(ns->ns.inum);
out_free:
	kfree(ns);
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

	/*
	 * only the classes this module serves are freed with our callbacks. a
	 * device that carries the kernel's sysv keeps its own objects, and taking
	 * them apart here would free them through a body it never ran
	 */
	if (droid_lkm_caps.sysvipc.owner == DROID_LKM_MODULE) {
		ds_sem_exit_ns(ns);
		ds_msg_exit_ns(ns);
		ds_shm_exit_ns(ns);
	}

	droid_lkm_ipc_sysctls_retire(ns);
	droid_lkm_ipcns_destroy_ids(ns);

	droid_lkm_userns_drop(droid_lkm_ipcns_detach_user_ns(ns));
	if (ns->ns.inum)
		droid_lkm_ks.proc_free_inum(ns->ns.inum);
	kfree(ns);
}

bool droid_lkm_ipcns_is_ours(struct ipc_namespace *ns)
{
	if (!ns || droid_lkm_ipcns_kernel_owned)
		return false;
	if (ns == droid_lkm_ipcns_host)
		return true;
	if (!atomic_read(&droid_lkm_ipcns_created_count))
		return false;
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

bool droid_lkm_ipcns_task_is_host(struct task_struct *task)
{
	return droid_lkm_ipcns_is_host(droid_lkm_ipcns_task_ns(task));
}

struct ipc_namespace *droid_lkm_ipcns_get(struct ipc_namespace *ns)
{
	if (ns)
		refcount_inc(droid_lkm_ipcns_refcount(ns));
	return ns;
}

__nocfi noinline void droid_lkm_ipcns_put(struct ipc_namespace *ns)
{
	struct droid_lkm_ipcns_entry *e = NULL, *iter;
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

	spin_lock_irqsave(&droid_lkm_ipcns_lock, flags);
	list_for_each_entry(iter, &droid_lkm_ipcns_list, node) {
		if (iter->ns == ns) {
			e = iter;
			list_del_init(&e->node);
			if (e != &droid_lkm_ipcns_init_entry)
				atomic_dec(&droid_lkm_ipcns_created_count);
			break;
		}
	}
	spin_unlock_irqrestore(&droid_lkm_ipcns_lock, flags);
	if (e && e != &droid_lkm_ipcns_init_entry)
		kfree(e);

	synchronize_rcu();
	ds_free_ipc_ns(ns);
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
	if (ns && !refcount_inc_not_zero(droid_lkm_ipcns_refcount(ns)))
		ns = NULL;
	task_unlock(task);

	return ns;
}

static struct ns_common *droid_lkm_ipcns_get_task(struct task_struct *task)
{
	struct ipc_namespace *ns = droid_lkm_ipcns_task_ns_get(task);

	return ns ? &ns->ns : NULL;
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

bool droid_lkm_ipcns_in_use(struct ipc_namespace *ns)
{
	int i;

	if (!ns)
		return false;

	for (i = 0; i < DROID_LKM_IPC_IDS_COUNT; i++) {
		struct ipc_ids *ids = droid_lkm_ipcns_ids(ns, i);
		bool used;

		down_read(&ids->rwsem);
		used = ids->in_use > 0;
		up_read(&ids->rwsem);
		if (used)
			return true;
	}
	return false;
}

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

static bool droid_lkm_ipcns_ids_used(struct ipc_namespace *ns)
{
	int i;

	for (i = 0; i < DROID_LKM_IPC_IDS_COUNT; i++) {
		if (READ_ONCE(droid_lkm_ipcns_ids(ns, i)->in_use) > 0)
			return true;
	}
	return false;
}

bool droid_lkm_ipcns_ready(void)
{
	return droid_lkm_ipcns_host != NULL;
}

bool droid_lkm_ipcns_busy(void)
{
	struct droid_lkm_ipcns_entry *e;
	unsigned long flags;
	bool host_used = false;
	bool created_used = false;

	spin_lock_irqsave(&droid_lkm_ipcns_lock, flags);
	list_for_each_entry(e, &droid_lkm_ipcns_list, node) {
		if (!droid_lkm_ipcns_ids_used(e->ns))
			continue;
		if (e->ns == droid_lkm_ipcns_host) {
			host_used = true;
			break;
		}
		created_used = true;
	}
	spin_unlock_irqrestore(&droid_lkm_ipcns_lock, flags);

	if (host_used)
		return true;

	return created_used && droid_lkm_any_task_ns_refs();
}

int droid_lkm_msgutil_init(void);
int droid_lkm_ipc_util_init(void);
void droid_lkm_ipc_proc_exit(void);

int droid_lkm_ipcns_init(void)
{
	int ret;

	ret = droid_lkm_msgutil_init();
	if (ret) {
		droid_lkm_err("msgutil init failed: %d\n", ret);
		return ret;
	}
	ret = droid_lkm_ipc_util_init();
	if (ret) {
		droid_lkm_err("ipc util init failed: %d\n", ret);
		return ret;
	}

	droid_lkm_ipcns_neutral_ops = droid_lkm_ns_ops_alias("ipc", CLONE_NEWIPC);
	if (!droid_lkm_ipcns_neutral_ops) {
		droid_lkm_err("cannot build neutral ipc ns ops\n");
		return -ENOMEM;
	}

	shm_init_ns(&init_ipc_ns);

	droid_lkm_ipcns_host = &init_ipc_ns;
	
	droid_lkm_ipcns_host->ns.inum = PROC_IPC_INIT_INO;
	
	droid_lkm_ns_set_ops(&droid_lkm_ipcns_host->ns, &droid_lkm_ipcns_ops,
			     CLONE_NEWIPC);
	refcount_set(droid_lkm_ipcns_refcount(droid_lkm_ipcns_host), 1);
	droid_lkm_ipcns_set_user_ns(droid_lkm_ipcns_host,
				    droid_lkm_ks.init_user_ns);
	droid_lkm_ipcns_trace("host", droid_lkm_ipcns_host);

	droid_lkm_ipcns_init_entry.ns = droid_lkm_ipcns_host;
	INIT_LIST_HEAD(&droid_lkm_ipcns_init_entry.node);
	spin_lock_irq(&droid_lkm_ipcns_lock);
	list_add_tail(&droid_lkm_ipcns_init_entry.node, &droid_lkm_ipcns_list);
	spin_unlock_irq(&droid_lkm_ipcns_lock);

	droid_lkm_init_nsproxy = (struct nsproxy *)droid_lkm_sym("init_nsproxy");
	if (!droid_lkm_init_nsproxy) {
		droid_lkm_err("init_nsproxy not found\n");
		droid_lkm_ipcns_exit();
		return -ENODATA;
	}
	/*
	 * whether this kernel has ipc namespace wiring is a property of the running
	 * kernel, not of the config this module was built with: stock GKI turns it
	 * on, the device trees turn it off. a preprocessor choice puts us on the
	 * adopt branch there, where the field may not even exist, so the answer
	 * comes from the classification in ds_caps.c, which probes the image for
	 * ipcns_operations
	 */
	if (droid_lkm_caps.ipc_ns.owner == DROID_LKM_KERNEL &&
	    droid_lkm_nsproxy_ipc_ns(droid_lkm_init_nsproxy)) {
	/*
	 * the kernel's own init ipc namespace is the one every task already
	 * points at, so serve it rather than install a substitute. only the sysv
	 * and mqueue state has to be filled in, because the trees that turn
	 * CONFIG_IPC_NS on leave CONFIG_SYSVIPC off. the namespace itself stays
	 * the kernel's, which keeps its free_ipc_ns() and mq_open() consistent.
	 */
	droid_lkm_ipcns_kernel_owned = true;
	droid_lkm_ipcns_orig = droid_lkm_nsproxy_ipc_ns(droid_lkm_init_nsproxy);
	droid_lkm_ipcns_host = droid_lkm_ipcns_orig;
	/*
	 * only the half the kernel did not build, and only when the module is the
	 * one serving it: with SYSVIPC on the kernel ran
	 * msg_init_ns/sem_init_ns/shm_init_ns over this namespace at boot, and
	 * initialising an ids array twice trips __list_add_valid
	 */
	if (droid_lkm_caps.sysvipc.owner != DROID_LKM_KERNEL) {
		msg_init_ns(droid_lkm_ipcns_host);
		sem_init_ns(droid_lkm_ipcns_host);
		shm_init_ns(droid_lkm_ipcns_host);
	}
	if (droid_lkm_mqueue_ready() &&
	    droid_lkm_mq_init_ns(droid_lkm_ipcns_host))
		droid_lkm_warn("host ipcns: mqueue mount failed, POSIX mqueue stays off\n");
	droid_lkm_ipcns_init_entry.ns = droid_lkm_ipcns_host;
	droid_lkm_ipcns_init_entry.kernel_owned = true;
	droid_lkm_info("host ipcns %p is the kernel's own, sysv=%s mqueue=%s\n",
		       droid_lkm_ipcns_host,
		       droid_lkm_owner_name(droid_lkm_caps.sysvipc.owner),
		       droid_lkm_owner_name(droid_lkm_caps.posix_mqueue.owner));
	} else {
		/*
		 * a tree can compile ipc namespaces and never wire them, which leaves
		 * the pointer null instead of the symbol absent. the load used to be
		 * refused there; serving our own keeps the features that do not need
		 * the kernel's object
		 */
		if (droid_lkm_caps.ipc_ns.owner == DROID_LKM_KERNEL) {
			droid_lkm_caps.ipc_ns.owner = DROID_LKM_MODULE;
			droid_lkm_caps.ipc_ns.reason = "the kernel carries ipc namespaces but wires none, the module serves its own";
			droid_lkm_warn("the kernel carries ipc namespaces but init_nsproxy has none, serving the module's own\n");
		}
		/*
		 * no ipc namespace in this kernel, so there is no field to install into
		 * either: the nsproxy pointers are laid out for the namespaces the tree
		 * enabled, and writing the slot ipc_ns would land on a neighbour. the
		 * module serves its own namespace out of its own tables
		 */
		droid_lkm_info("host ipcns %p served by the module, the kernel has no ipc namespace\n",
			       droid_lkm_ipcns_host);
	}

	if (droid_lkm_caps.sysvipc.owner != DROID_LKM_KERNEL)
		droid_lkm_ipc_sysctls_init();

	if (droid_lkm_ipcns_kernel_owned &&
	    (droid_lkm_caps.sysvipc.owner == DROID_LKM_MODULE ||
	     droid_lkm_caps.posix_mqueue.owner == DROID_LKM_MODULE ||
	     droid_lkm_mqueue_ready())) {
		int err;
		unsigned long flags;

		if (!droid_lkm_ks.copy_ipcs || !droid_lkm_ks.put_ipc_ns) {
			droid_lkm_err("kernel ipcns hooks missing symbols (copy_ipcs=%p put_ipc_ns=%p)\n",
				      droid_lkm_ks.copy_ipcs,
				      droid_lkm_ks.put_ipc_ns);
			droid_lkm_ipcns_exit();
			return -ENODATA;
		}
		droid_lkm_ipcns_wq =
			alloc_workqueue("droid_lkm_ipcns", WQ_UNBOUND, 0);
		if (!droid_lkm_ipcns_wq) {
			droid_lkm_ipcns_exit();
			return -ENOMEM;
		}
		spin_lock_irqsave(&droid_lkm_ipcns_lock, flags);
		droid_lkm_ipcns_wq_open = true;
		spin_unlock_irqrestore(&droid_lkm_ipcns_lock, flags);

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

__nocfi noinline void droid_lkm_ipcns_exit(void)
{
	struct droid_lkm_ipcns_entry *e;
	unsigned long flags;
	int leaked = 0;

	if (!droid_lkm_layout_trusted())
		return;

	if (droid_lkm_copy_ipcs_hook.live &&
	    !ds_hook_remove(&droid_lkm_copy_ipcs_hook))
		WRITE_ONCE(droid_lkm_copy_ipcs_orig, NULL);
	if (droid_lkm_ipcns_ops_put_hook.live &&
	    !ds_hook_remove(&droid_lkm_ipcns_ops_put_hook))
		WRITE_ONCE(droid_lkm_ipcns_ops_put_orig, NULL);
	if (droid_lkm_put_ipcns_hook.live &&
	    !ds_hook_remove(&droid_lkm_put_ipcns_hook))
		WRITE_ONCE(droid_lkm_put_ipcns_orig, NULL);

	spin_lock_irqsave(&droid_lkm_ipcns_lock, flags);
	droid_lkm_ipcns_wq_open = false;
	spin_unlock_irqrestore(&droid_lkm_ipcns_lock, flags);

	if (droid_lkm_ipcns_wq) {
		synchronize_rcu();
		flush_workqueue(droid_lkm_ipcns_wq);
		destroy_workqueue(droid_lkm_ipcns_wq);
		droid_lkm_ipcns_wq = NULL;
	}

	droid_lkm_ipc_proc_exit();

	droid_lkm_ipc_sysctls_exit();

	if (droid_lkm_caps.ipc_ns.owner == DROID_LKM_KERNEL && droid_lkm_init_nsproxy &&
	    droid_lkm_ipcns_is_ours(
		    droid_lkm_nsproxy_ipc_ns(droid_lkm_init_nsproxy)))
		droid_lkm_nsproxy_set_ipc_ns(droid_lkm_init_nsproxy,
					     droid_lkm_ipcns_orig);
	droid_lkm_reset_task_ns_refs();

	rcu_barrier();

	for (;;) {
		spin_lock_irqsave(&droid_lkm_ipcns_lock, flags);
		if (list_empty(&droid_lkm_ipcns_list)) {
			spin_unlock_irqrestore(&droid_lkm_ipcns_lock, flags);
			break;
		}
		e = list_first_entry(&droid_lkm_ipcns_list, struct droid_lkm_ipcns_entry, node);
		list_del_init(&e->node);
		if (e != &droid_lkm_ipcns_init_entry) {
			if (e->kernel_owned)
				atomic_dec(&droid_lkm_ipcns_adopted_count);
			else
				atomic_dec(&droid_lkm_ipcns_created_count);
		}
		spin_unlock_irqrestore(&droid_lkm_ipcns_lock, flags);

		if (e == &droid_lkm_ipcns_init_entry || droid_lkm_ipcns_is_host(e->ns)) {
			if (!droid_lkm_ipcns_in_use(e->ns)) {
				if (droid_lkm_caps.sysvipc.owner == DROID_LKM_MODULE) {
					ds_sem_exit_ns(e->ns);
					ds_msg_exit_ns(e->ns);
					ds_shm_exit_ns(e->ns);
				}
				droid_lkm_ipcns_destroy_ids(e->ns);
			}
			continue;
		}

		if (e->kernel_owned) {
			struct user_namespace *old_uns;

			droid_lkm_ipcns_retire_kernel(e->ns);
			old_uns = droid_lkm_ipcns_detach_user_ns(e->ns);
			droid_lkm_put_ipcns_call(e->ns);
			droid_lkm_userns_drop(old_uns);
			kfree(e);
			continue;
		}

		if (droid_lkm_ns_stashed(&e->ns->ns) ||
		    refcount_read(droid_lkm_ipcns_refcount(e->ns)) > 0 ||
		    droid_lkm_ipcns_in_use(e->ns)) {
			
			droid_lkm_warn("ipcns %p neutralized+leaked (stashed=%p count=%d in_use=%d)\n",
				e->ns, droid_lkm_ns_stash_ptr(&e->ns->ns),
				refcount_read(droid_lkm_ipcns_refcount(e->ns)),
				droid_lkm_ipcns_in_use(e->ns) ? 1 : 0);
			droid_lkm_ns_neutralize(&e->ns->ns, droid_lkm_ipcns_neutral_ops);
			leaked++;
			continue;
		}

		ds_free_ipc_ns(e->ns);
		kfree(e);
	}

	if (leaked)
		droid_lkm_warn("%d ipcns leaked on unload\n", leaked);
}
