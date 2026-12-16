// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */


#include <linux/kernel.h>
#include <linux/atomic.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/hashtable.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>

#include "ds.h"
#include "ds_caps.h"
#include "ds_ksym.h"
#include "ds_ipc_compat.h"
#include "ds_ipcns.h"

#define DROID_LKM_TASK_IPC_BITS 8

struct droid_lkm_task_ipc {
	struct hlist_node node;       
	struct list_head defer_node;  
	struct task_struct *task;
	void *undo_list;
	struct list_head shm_clist;
	struct ipc_namespace *exit_ns;
	bool defer_queued;
};

static DEFINE_HASHTABLE(droid_lkm_task_ipc_ht, DROID_LKM_TASK_IPC_BITS);
static DEFINE_SPINLOCK(droid_lkm_task_ipc_lock);
static atomic_t droid_lkm_task_ipc_count = ATOMIC_INIT(0);
static atomic_t droid_lkm_task_ipc_retiring = ATOMIC_INIT(0);

static LIST_HEAD(droid_lkm_deferred_list);
static DEFINE_SPINLOCK(droid_lkm_deferred_lock);


static struct droid_lkm_task_ipc *droid_lkm_task_ipc_find_locked(struct task_struct *tsk)
{
	struct droid_lkm_task_ipc *e;

	hash_for_each_possible(droid_lkm_task_ipc_ht, e, node, (unsigned long)tsk) {
		if (e->task == tsk)
			return e;
	}
	return NULL;
}

static struct droid_lkm_task_ipc *droid_lkm_task_ipc_get(struct task_struct *tsk, bool create)
{
	struct droid_lkm_task_ipc *e;
	struct droid_lkm_task_ipc *dup;

	if (!create && !atomic_read(&droid_lkm_task_ipc_count))
		return NULL;

	spin_lock(&droid_lkm_task_ipc_lock);
	e = droid_lkm_task_ipc_find_locked(tsk);
	spin_unlock(&droid_lkm_task_ipc_lock);
	if (e || !create)
		return e;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return NULL;

	e->task = tsk;
	INIT_LIST_HEAD(&e->shm_clist);
	INIT_LIST_HEAD(&e->defer_node);

	spin_lock(&droid_lkm_task_ipc_lock);
	dup = droid_lkm_task_ipc_find_locked(tsk);
	if (dup) {
		spin_unlock(&droid_lkm_task_ipc_lock);
		kfree(e);
		return dup;
	}
	hash_add(droid_lkm_task_ipc_ht, &e->node, (unsigned long)tsk);
	atomic_inc(&droid_lkm_task_ipc_count);
	spin_unlock(&droid_lkm_task_ipc_lock);

	return e;
}

__nocfi noinline unsigned long droid_lkm_do_mmap(struct file *file, unsigned long addr,
			 unsigned long len, unsigned long prot,
			 unsigned long flags, unsigned long vm_flags,
			 unsigned long pgoff, unsigned long *populate,
			 struct list_head *uf)
{
	/* vm_flags landed in the middle of the argument list in 6.6 */
	if (droid_lkm_caps.mmap_takes_vm_flags)
		return droid_lkm_ks.do_mmap(file, addr, len, prot, flags,
					    vm_flags, pgoff, populate, uf);
	if (!droid_lkm_ks.do_mmap_legacy)
		return -ENOSYS;
	return droid_lkm_ks.do_mmap_legacy(file, addr, len, prot, flags, pgoff,
					   populate, uf);
}

void *droid_lkm_task_undo_list(struct task_struct *tsk)
{
	struct droid_lkm_task_ipc *e;
	void *ul = NULL;

	if (!atomic_read(&droid_lkm_task_ipc_count))
		return NULL;

	spin_lock(&droid_lkm_task_ipc_lock);
	e = droid_lkm_task_ipc_find_locked(tsk);
	if (e)
		ul = e->undo_list;
	spin_unlock(&droid_lkm_task_ipc_lock);

	return ul;
}

void droid_lkm_task_undo_list_set(struct task_struct *tsk, void *ul)
{
	struct droid_lkm_task_ipc *e = droid_lkm_task_ipc_get(tsk, ul != NULL);

	if (e) {
		spin_lock(&droid_lkm_task_ipc_lock);
		e->undo_list = ul;
		spin_unlock(&droid_lkm_task_ipc_lock);
	}
}


struct list_head *droid_lkm_task_shm_clist(struct task_struct *tsk)
{
	struct droid_lkm_task_ipc *e = droid_lkm_task_ipc_get(tsk, true);

	return e ? &e->shm_clist : NULL;
}


struct list_head *droid_lkm_task_shm_clist_peek(struct task_struct *tsk)
{
	struct droid_lkm_task_ipc *e = droid_lkm_task_ipc_get(tsk, false);

	return e ? &e->shm_clist : NULL;
}


unsigned int droid_lkm_task_ipc_pending(void)
{
	return atomic_read(&droid_lkm_task_ipc_retiring);
}

bool droid_lkm_task_ipc_exit_defer(struct task_struct *tsk)
{
	struct droid_lkm_task_ipc *e;

	if (likely(!atomic_read(&droid_lkm_task_ipc_count)))
		return false;

	spin_lock(&droid_lkm_task_ipc_lock);
	e = droid_lkm_task_ipc_find_locked(tsk);
	if (!e || e->defer_queued) {
		spin_unlock(&droid_lkm_task_ipc_lock);
		return false;
	}
	e->defer_queued = true;
	/* Count once, through cleanup, not just while linked on deferred_list. */
	atomic_inc(&droid_lkm_task_ipc_retiring);
	spin_unlock(&droid_lkm_task_ipc_lock);

	e->exit_ns = droid_lkm_ipcns_task_ns_get(tsk);
	get_task_struct(tsk);
	spin_lock(&droid_lkm_deferred_lock);
	list_add_tail(&e->defer_node, &droid_lkm_deferred_list);
	spin_unlock(&droid_lkm_deferred_lock);

	return true;
}

void droid_lkm_task_ipc_deferred_run(void)
{
	for (;;) {
		struct droid_lkm_task_ipc *e;
		struct task_struct *tsk;
		struct ipc_namespace *ns;

		spin_lock(&droid_lkm_deferred_lock);
		if (list_empty(&droid_lkm_deferred_list)) {
			spin_unlock(&droid_lkm_deferred_lock);
			break;
		}
		e = list_first_entry(&droid_lkm_deferred_list, struct droid_lkm_task_ipc,
				     defer_node);
		list_del_init(&e->defer_node);
		spin_unlock(&droid_lkm_deferred_lock);

		tsk = e->task;
		ns = e->exit_ns;
		e->exit_ns = NULL;
		if (ns)
			droid_lkm_exit_sem_ns(tsk, ns);
		droid_lkm_exit_shm(tsk);
		if (ns)
			droid_lkm_ipcns_put(ns);

		spin_lock(&droid_lkm_task_ipc_lock);
		hash_del(&e->node);
		atomic_dec(&droid_lkm_task_ipc_count);
		spin_unlock(&droid_lkm_task_ipc_lock);
		kfree(e);
		put_task_struct(tsk);
		atomic_dec(&droid_lkm_task_ipc_retiring);
	}
}
