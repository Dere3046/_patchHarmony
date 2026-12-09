// SPDX-License-Identifier: GPL-2.0-only

#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/module.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/nsproxy.h>
#include <linux/proc_ns.h>
#include <linux/user_namespace.h>

#include "misc.h"
#include "misc_layout.h"
#include "misc_ksym.h"
#include "userns.h"
#include "ds_proc.h"

static struct ns_common *droid_lkm_userns_host_placeholder;
static struct proc_ns_operations *droid_lkm_userns_host_ops;

static struct ns_common *droid_lkm_userns_nsops_get(struct task_struct *task)
{
	struct droid_lkm_userns *u = droid_lkm_userns_get_of(task);

	if (u)
		return &u->uns.ns;

	return droid_lkm_userns_host_placeholder;
}

static void droid_lkm_userns_nsops_put(struct ns_common *ns)
{
	struct user_namespace *uns;
	struct droid_lkm_userns *u;

	if (!ns || ns == droid_lkm_userns_host_placeholder)
		return;

	uns = container_of(ns, struct user_namespace, ns);
	u = droid_lkm_userns_from_ns(uns);
	if (u)
		droid_lkm_userns_put(u);
}

static int droid_lkm_userns_install(struct nsset *nsset, struct ns_common *ns)
{
	struct user_namespace *uns = container_of(ns, struct user_namespace, ns);
	struct droid_lkm_userns *u;
	struct cred *cred;

	if (uns == droid_lkm_userns_init_uns)
		return -EPERM;

	u = droid_lkm_userns_from_ns(uns);
	if (!u || !nsset)
		return -EINVAL;

	if (current_cred()->user_ns == &u->uns)
		return -EINVAL;

	if (!thread_group_empty(current))
		return -EINVAL;

	{
		struct fs_struct *fs = droid_lkm_misc_task_fs(current);

		if (!droid_lkm_misc_fs_users_ok || !fs ||
		    droid_lkm_misc_fs_users(fs) != 1)
			return -EINVAL;
	}
	if (!u->privileged && !droid_lkm_misc_task_atomic_flags_ok)
		return -EPERM;

	if (!ns_capable(current_cred()->user_ns, CAP_SYS_ADMIN) ||
	    !ns_capable(&u->uns, CAP_SYS_ADMIN))
		return -EPERM;

	cred = nsset_cred(nsset);
	if (!cred)
		return -EINVAL;

	if (droid_lkm_userns_install_cred(cred, u))
		return -EINVAL;

	droid_lkm_misc_ks.commit_creds(cred);
	nsset->cred = NULL;

	if (!u->privileged)
		(void)droid_lkm_misc_task_set_nnp(current);

	return 0;
}

static struct user_namespace *droid_lkm_userns_owner(struct ns_common *ns)
{
	return container_of(ns, struct user_namespace, ns)->parent;
}

static struct ns_common *droid_lkm_userns_get_parent(struct ns_common *ns)
{
	struct user_namespace *uns = container_of(ns, struct user_namespace, ns);
	struct droid_lkm_userns *parent_u;

	if (uns->parent && uns->parent != droid_lkm_userns_init_uns) {
		parent_u = droid_lkm_userns_from_ns(uns->parent);
		if (parent_u && droid_lkm_userns_get(parent_u))
			return &uns->parent->ns;
	}

	return ERR_PTR(-EPERM);
}

static const struct proc_ns_operations droid_lkm_userns_ops_real = {
	.name = "user",
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
	.type = CLONE_NEWUSER,
#endif
	.get = droid_lkm_userns_nsops_get,
	.put = droid_lkm_userns_nsops_put,
	.install = droid_lkm_userns_install,
	.owner = droid_lkm_userns_owner,
	.get_parent = droid_lkm_userns_get_parent,
};

static struct ns_common *droid_lkm_userns_host_get(struct task_struct *task)
{
	return droid_lkm_userns_host_placeholder;
}

static void droid_lkm_userns_host_put(struct ns_common *ns)
{
}

static int droid_lkm_userns_host_install(struct nsset *nsset, struct ns_common *ns)
{
	return -EINVAL;
}

static struct user_namespace *droid_lkm_userns_host_owner(struct ns_common *ns)
{

	return NULL;
}

static struct ns_common *droid_lkm_userns_host_get_parent(struct ns_common *ns)
{
	return ERR_PTR(-EPERM);
}

const struct proc_ns_operations *droid_lkm_userns_ops(void)
{
	return &droid_lkm_userns_ops_real;
}

DROID_LKM_ENTRY const struct proc_ns_operations *
droid_lkm_userns_ops_for(struct task_struct *task)
{
	if (task && droid_lkm_userns_of(task))
		return &droid_lkm_userns_ops_real;

	return droid_lkm_userns_host_ops;
}

static DROID_LKM_ENTRY __nocfi noinline struct user_namespace *
droid_lkm_userns_ref_get(struct user_namespace *ns)
{
	struct droid_lkm_userns *u = droid_lkm_userns_from_ns(ns);

	if (u && droid_lkm_userns_get(u))
		return &u->uns;
	return NULL;
}

static DROID_LKM_ENTRY __nocfi noinline void
droid_lkm_userns_ref_put(struct user_namespace *ns)
{
	struct droid_lkm_userns *u = droid_lkm_userns_from_ns(ns);

	if (u)
		droid_lkm_userns_put(u);
}

static const struct droid_lkm_ns_kind_reg droid_lkm_userns_kind = {
	.name = "user",
	.ops_for = droid_lkm_userns_ops_for,
	.get_user_ns = droid_lkm_userns_ref_get,
	.put_user_ns = droid_lkm_userns_ref_put,
};

int droid_lkm_userns_nsops_init(void)
{
	struct ns_common *ns;
	int ret;

	droid_lkm_userns_host_ops = kzalloc(sizeof(*droid_lkm_userns_host_ops),
					    GFP_KERNEL);
	ns = kzalloc(sizeof(*ns), GFP_KERNEL);
	if (!droid_lkm_userns_host_ops || !ns) {
		kfree(droid_lkm_userns_host_ops);
		droid_lkm_userns_host_ops = NULL;
		kfree(ns);
		return -ENOMEM;
	}

	droid_lkm_userns_host_ops->name = "user";
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
	droid_lkm_userns_host_ops->type = CLONE_NEWUSER;
#endif
	droid_lkm_userns_host_ops->get = droid_lkm_userns_host_get;
	droid_lkm_userns_host_ops->put = droid_lkm_userns_host_put;
	droid_lkm_userns_host_ops->install = droid_lkm_userns_host_install;
	droid_lkm_userns_host_ops->owner = droid_lkm_userns_host_owner;
	droid_lkm_userns_host_ops->get_parent = droid_lkm_userns_host_get_parent;

	ns->inum = PROC_USER_INIT_INO;
	ns->ops = droid_lkm_userns_host_ops;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	ns->ns_type = CLONE_NEWUSER;
#endif
	refcount_set(droid_lkm_userns_ns_ref(ns), 1);
	droid_lkm_userns_host_placeholder = ns;

	ret = droid_lkm_ns_kind_register(&droid_lkm_userns_kind);
	if (ret)
		goto err_free;

	droid_lkm_userns_stay_resident(
		"proc_ns_operations cached in /proc/<pid>/ns/user inodes");

	return 0;

err_free:
	kfree(droid_lkm_userns_host_placeholder);
	droid_lkm_userns_host_placeholder = NULL;
	kfree(droid_lkm_userns_host_ops);
	droid_lkm_userns_host_ops = NULL;
	return ret;
}

void droid_lkm_userns_nsops_exit(void)
{
	droid_lkm_ns_kind_unregister(&droid_lkm_userns_kind);

	droid_lkm_userns_release_resident();

	if (!droid_lkm_userns_is_resident()) {
		kfree(droid_lkm_userns_host_placeholder);
		droid_lkm_userns_host_placeholder = NULL;
		kfree(droid_lkm_userns_host_ops);
		droid_lkm_userns_host_ops = NULL;
	}
}
