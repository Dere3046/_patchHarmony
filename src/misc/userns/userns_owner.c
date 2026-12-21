// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 *
 * The owners the kernel filled in through a stub.
 *
 * get_user_ns() and current_user_ns() are both compiled against
 * CONFIG_USER_NS. Without it the first returns the initial namespace whatever
 * it is handed, and the second does not read the credential at all. Every
 * object the kernel fills in through one of them, and every decision it makes
 * from one of them, therefore names the host where it should name the
 * container.
 *
 * may_mount() is the sharp end. It is one line, so the compiler inlines it into
 * path_mount() and no hook can reach the copy that runs, while ns_capable()
 * refuses a capability question about the initial namespace to a credential
 * that sits below it - the level test that makes a user namespace an isolation
 * boundary in the first place. A container that owns a user namespace then
 * cannot mount anything, so the state is corrected here instead of the
 * decisions.
 *
 * copy_mnt_ns() is the one place a task's mount namespace is created and the
 * kernel hands it the owner it means to record. fs_context_for_mount() is where
 * a mount configuration gets its owner, which mount_capable() then asks about
 * and which becomes the superblock's s_user_ns. Both are given the container's
 * own namespace.
 *
 * The namespace and owner fields are located through Type_info.
 */

#include <linux/sched.h>
#include <linux/hashtable.h>
#include <linux/idr.h>
#include <linux/slab.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/mnt_namespace.h>
#include <linux/ns_common.h>
#include <linux/nsproxy.h>
#include <linux/proc_ns.h>
#include <linux/user_namespace.h>
#include <net/net_namespace.h>

#include "misc.h"
#include "misc_layout.h"
#include "misc_ksym.h"
#include "misc_proc.h"
#include "userns.h"
/* how far above the text base a resolved callback is allowed to sit */
#define DROID_LKM_USERNS_TEXT_WIN (64UL << 20)

typedef struct user_namespace *(*droid_lkm_userns_owner_t)(struct ns_common *ns);

struct uts_namespace;
struct cgroup_namespace;
struct time_namespace;

struct user_namespace *droid_lkm_userns_init_uns;

/*
 * Immortal non-init tombstone written into net->user_ns during pernet .exit.
 *
 * setup_net() writes net->user_ns = user_ns BEFORE running pernet_list .init,
 * so built-in uevent_net_init() skips list_add_tail(&ue_sk->list, ...) when
 * net->user_ns != &init_user_ns.  During reverse-order cleanup_net(), our
 * module pernet_ops.exit runs BEFORE uevent_net_exit().  Swapping net->user_ns
 * to &droid_lkm_userns_dead_uns (immortal static storage) keeps the invariant
 * net->user_ns != &init_user_ns
 * across uevent_net_exit() while dropping the fake userns ref with zero UAF.
 */
static struct user_namespace droid_lkm_userns_dead_uns;

static struct dlm_hook droid_lkm_userns_copymntns_hook;
static struct dlm_hook droid_lkm_userns_fsctx_hook;
static struct dlm_hook droid_lkm_userns_copyuts_hook;
static struct dlm_hook droid_lkm_userns_copycgroup_hook;
static struct dlm_hook droid_lkm_userns_copytime_hook;

static bool droid_lkm_userns_pernet_registered;

static struct mnt_namespace *(*droid_lkm_userns_copymntns_orig)(
		unsigned long flags, struct mnt_namespace *ns,
		struct user_namespace *user_ns, struct fs_struct *new_fs);
static struct fs_context *(*droid_lkm_userns_fsctx_orig)(
		struct file_system_type *type, unsigned int sb_flags);
static struct uts_namespace *(*droid_lkm_userns_copyuts_orig)(
		unsigned long flags, struct user_namespace *user_ns,
		struct uts_namespace *old_ns);
static struct cgroup_namespace *(*droid_lkm_userns_copycgroup_orig)(
		unsigned long flags, struct user_namespace *user_ns,
		struct cgroup_namespace *old_ns);
static struct time_namespace *(*droid_lkm_userns_copytime_orig)(
		unsigned long flags, struct user_namespace *user_ns,
		struct time_namespace *old_ns);

static droid_lkm_userns_owner_t droid_lkm_userns_mnt_owner;

static unsigned long droid_lkm_userns_kernel_base;

static bool droid_lkm_userns_is_text(unsigned long addr)
{
	if (droid_lkm_userns_kernel_base)
		return addr >= droid_lkm_userns_kernel_base &&
		       addr - droid_lkm_userns_kernel_base < DROID_LKM_USERNS_TEXT_WIN &&
		       !(addr & (sizeof(u32) - 1));

	return addr >= 0xffff000000000000UL && !(addr & (sizeof(u32) - 1));
}

/*
 * the layout is checked before use: name reads "mnt" and type is CLONE_NEWNS, which pins the
 * two fields the offset follows from
 */
static int droid_lkm_userns_mnt_ops_resolve(void)
{
	struct proc_ns_operations ops;
	char text[8] = { };
	unsigned long addr;

	addr = droid_lkm_misc_sym("mntns_operations");
	if (!addr) {
		droid_lkm_misc_warn("mntns_operations not found\n");
		return -ENOENT;
	}

	if (safe_read(&ops, (void *)addr, sizeof(ops))) {
		droid_lkm_misc_warn("mntns_operations safe_read failed\n");
		return -EFAULT;
	}

	if (!ops.name || safe_read(text, ops.name, 4) || memcmp(text, "mnt", 3)) {
		droid_lkm_misc_warn("mntns_operations name mismatch: text='%s'\n", text);
		return -EINVAL;
	}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
	if (ops.type != CLONE_NEWNS) {
		droid_lkm_misc_warn("mntns_operations type mismatch: type=0x%x expected=0x%x\n",
				    ops.type, CLONE_NEWNS);
		return -EINVAL;
	}
#endif

	if (!ops.owner || !droid_lkm_userns_is_text((unsigned long)ops.owner)) {
		droid_lkm_misc_warn("mntns_operations owner invalid: owner=0x%lx\n",
				    (unsigned long)ops.owner);
		return -EINVAL;
	}

	droid_lkm_userns_mnt_owner = ops.owner;

	return 0;
}

__nocfi noinline struct user_namespace *droid_lkm_userns_mntns_owner(struct mnt_namespace *mnt_ns)
{
	struct ns_common *ns;

	if (!mnt_ns || !droid_lkm_userns_mnt_owner || !droid_lkm_misc_mntns_ns_ok)
		return NULL;

	ns = (struct ns_common *)((char *)mnt_ns + droid_lkm_misc_mntns_ns_off);
	return droid_lkm_userns_mnt_owner(ns);
}

/*
 * An nsfs fd, a second nsproxy or a failed create can own the last put.
 * Full LTO even folds free_uts_ns/free_time_ns and proc_free_inum into
 * those callers. All four kinds return their unique dynamic proc inum
 * to proc_inum_ida exactly once, after the last namespace reference.
 * Remove the binding BEFORE the ID can be recycled. Never touch the
 * namespace from the release callback, or guess which put will be last.
 */
#define DROID_LKM_PROC_DYNAMIC_FIRST 0xf0000000U
struct userns_binding {
	struct hlist_node node;
	unsigned int id;
	struct droid_lkm_userns *owner;
};

static DEFINE_HASHTABLE(userns_bindings, 8);
static DEFINE_SPINLOCK(userns_bindings_lock);
static struct ida *proc_ids;
static struct dlm_hook droid_lkm_userns_ida_hook;
static typeof(&ida_free) droid_lkm_userns_ida_orig;

static struct userns_binding *userns_prepare_binding(struct user_namespace *hint)
{
	struct droid_lkm_userns *u = droid_lkm_userns_from_ns(hint);
	struct userns_binding *binding;

	if (!u)
		u = droid_lkm_userns_of(current);
	if (!u)
		return NULL;
	binding = kmalloc(sizeof(*binding), GFP_KERNEL);
	if (!binding)
		return ERR_PTR(-ENOMEM);
	binding->owner = droid_lkm_userns_get(u);
	if (!binding->owner) {
		kfree(binding);
		return ERR_PTR(-EINVAL);
	}
	return binding;
}

static void userns_drop_binding(struct userns_binding *binding)
{
	if (binding) {
		droid_lkm_userns_put(binding->owner);
		kfree(binding);
	}
}

static void userns_publish_binding(struct userns_binding *binding, void *obj,
				   u32 ns_off, u32 owner_off)
{
	struct ns_common *ns;
	struct user_namespace **field;
	unsigned long flags;

	if (!binding)
		return;
	if (IS_ERR_OR_NULL(obj)) {
		userns_drop_binding(binding);
		return;
	}
	ns = (struct ns_common *)((char *)obj + ns_off);
	field = (struct user_namespace **)((char *)obj + owner_off);
	if (unlikely(ns->inum < DROID_LKM_PROC_DYNAMIC_FIRST)) {
		/* A copied owner may already point at the fake namespace. No
		 * dynamic ID means no release event, so keep that reference safe.
		 */
		if (READ_ONCE(*field) == &binding->owner->uns) {
			droid_lkm_misc_warn("userns: static inum %u, retaining owner\n",
					    ns->inum);
			kfree(binding);
		} else {
			userns_drop_binding(binding);
		}
		return;
	}
	binding->id = ns->inum - DROID_LKM_PROC_DYNAMIC_FIRST;
	spin_lock_irqsave(&userns_bindings_lock, flags);
	hash_add(userns_bindings, &binding->node, binding->id);
	spin_unlock_irqrestore(&userns_bindings_lock, flags);
	WRITE_ONCE(*field, &binding->owner->uns);
}

static struct userns_binding *userns_take_binding(unsigned int id)
{
	struct userns_binding *binding;
	unsigned long flags;

	spin_lock_irqsave(&userns_bindings_lock, flags);
	hash_for_each_possible(userns_bindings, binding, node, id) {
		if (binding->id == id) {
			hash_del(&binding->node);
			spin_unlock_irqrestore(&userns_bindings_lock, flags);
			return binding;
		}
	}
	spin_unlock_irqrestore(&userns_bindings_lock, flags);
	return NULL;
}

DROID_LKM_ENTRY __nocfi noinline void
droid_lkm_userns_ida_wrap(struct ida *ida, unsigned int id)
{
	typeof(droid_lkm_userns_ida_orig) orig = dlm_hook_call_orig(
		&droid_lkm_userns_ida_hook, droid_lkm_userns_ida_orig);
	struct userns_binding *binding = NULL;

	if (orig) {
		if (unlikely(ida == proc_ids))
			binding = userns_take_binding(id);
		orig(ida, id);
		userns_drop_binding(binding);
	}
	dlm_hook_leave(&droid_lkm_userns_ida_hook);
}

DROID_LKM_ENTRY __nocfi noinline struct uts_namespace *
droid_lkm_userns_copyuts_wrap(unsigned long flags,
			      struct user_namespace *user_ns,
			      struct uts_namespace *old_ns)
{
	typeof(droid_lkm_userns_copyuts_orig) orig = dlm_hook_call_orig(
		&droid_lkm_userns_copyuts_hook, droid_lkm_userns_copyuts_orig);
	struct uts_namespace *new_ns;
	struct userns_binding *binding = NULL;

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_copyuts_hook);
		return ERR_PTR(-EAGAIN);
	}

	if (flags & CLONE_NEWUTS) {
		binding = userns_prepare_binding(user_ns);
		if (IS_ERR(binding)) {
			dlm_hook_leave(&droid_lkm_userns_copyuts_hook);
			return ERR_CAST(binding);
		}
	}
	new_ns = orig(flags, user_ns, old_ns);
	userns_publish_binding(binding, new_ns, droid_lkm_misc_utsns_ns_off,
			       droid_lkm_misc_utsns_user_ns_off);
	dlm_hook_leave(&droid_lkm_userns_copyuts_hook);
	return new_ns;
}

static DROID_LKM_ENTRY __nocfi noinline int
droid_lkm_userns_pernet_init(struct net *net)
{
	struct user_namespace *uns;
	struct droid_lkm_userns *u;

	if (!net || !droid_lkm_misc_netns_user_ns_ok)
		return 0;

	uns = READ_ONCE(*(struct user_namespace **)((char *)net +
						    droid_lkm_misc_netns_user_ns_off));
	if (likely(uns == droid_lkm_userns_init_uns))
		return 0;

	u = droid_lkm_userns_from_ns(uns);
	if (!u)
		return 0;

	if (!droid_lkm_userns_get(u))
		return -ENOMEM;

	return 0;
}

static DROID_LKM_ENTRY __nocfi noinline void
droid_lkm_userns_pernet_exit(struct net *net)
{
	void **field;
	struct user_namespace *cur_uns, *old_uns;
	struct droid_lkm_userns *u;

	if (!net || !droid_lkm_misc_netns_user_ns_ok)
		return;

	field = (void **)((char *)net + droid_lkm_misc_netns_user_ns_off);
	cur_uns = READ_ONCE(*field);
	if (likely(cur_uns == droid_lkm_userns_init_uns ||
		   cur_uns == &droid_lkm_userns_dead_uns))
		return;

	old_uns = xchg(field, &droid_lkm_userns_dead_uns);
	u = droid_lkm_userns_from_ns(old_uns);
	if (u)
		droid_lkm_userns_put(u);
}

static struct pernet_operations droid_lkm_userns_pernet_ops = {
	.init = droid_lkm_userns_pernet_init,
	.exit = droid_lkm_userns_pernet_exit,
};

static __nocfi noinline int
droid_lkm_userns_pernet_register(struct pernet_operations *ops)
{
	if (!droid_lkm_misc_ks.register_pernet_subsys ||
	    !droid_lkm_misc_ks.unregister_pernet_subsys)
		return -ENOENT;
	return droid_lkm_misc_ks.register_pernet_subsys(ops);
}

static __nocfi noinline void
droid_lkm_userns_pernet_unregister(struct pernet_operations *ops)
{
	if (droid_lkm_misc_ks.unregister_pernet_subsys)
		droid_lkm_misc_ks.unregister_pernet_subsys(ops);
}

DROID_LKM_ENTRY __nocfi noinline struct cgroup_namespace *
droid_lkm_userns_copycgroup_wrap(unsigned long flags,
				 struct user_namespace *user_ns,
				 struct cgroup_namespace *old_ns)
{
	typeof(droid_lkm_userns_copycgroup_orig) orig = dlm_hook_call_orig(
		&droid_lkm_userns_copycgroup_hook,
		droid_lkm_userns_copycgroup_orig);
	struct cgroup_namespace *new_ns;
	struct userns_binding *binding = NULL;

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_copycgroup_hook);
		return ERR_PTR(-EAGAIN);
	}

	if (flags & CLONE_NEWCGROUP) {
		binding = userns_prepare_binding(user_ns);
		if (IS_ERR(binding)) {
			dlm_hook_leave(&droid_lkm_userns_copycgroup_hook);
			return ERR_CAST(binding);
		}
	}
	new_ns = orig(flags, user_ns, old_ns);
	userns_publish_binding(binding, new_ns, droid_lkm_misc_cgroupns_ns_off,
			       droid_lkm_misc_cgroupns_user_ns_off);
	dlm_hook_leave(&droid_lkm_userns_copycgroup_hook);
	return new_ns;
}

DROID_LKM_ENTRY __nocfi noinline struct time_namespace *
droid_lkm_userns_copytime_wrap(unsigned long flags,
			       struct user_namespace *user_ns,
			       struct time_namespace *old_ns)
{
	typeof(droid_lkm_userns_copytime_orig) orig = dlm_hook_call_orig(
		&droid_lkm_userns_copytime_hook, droid_lkm_userns_copytime_orig);
	struct time_namespace *new_ns;
	struct userns_binding *binding = NULL;

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_copytime_hook);
		return ERR_PTR(-EAGAIN);
	}

	if (flags & CLONE_NEWTIME) {
		binding = userns_prepare_binding(user_ns);
		if (IS_ERR(binding)) {
			dlm_hook_leave(&droid_lkm_userns_copytime_hook);
			return ERR_CAST(binding);
		}
	}
	new_ns = orig(flags, user_ns, old_ns);
	userns_publish_binding(binding, new_ns, droid_lkm_misc_timens_ns_off,
			       droid_lkm_misc_timens_user_ns_off);
	dlm_hook_leave(&droid_lkm_userns_copytime_hook);
	return new_ns;
}

DROID_LKM_ENTRY __nocfi noinline struct mnt_namespace *
droid_lkm_userns_copymntns_wrap(unsigned long flags, struct mnt_namespace *ns,
				struct user_namespace *user_ns,
				struct fs_struct *new_fs)
{
	struct mnt_namespace *new_ns;
	typeof(droid_lkm_userns_copymntns_orig) orig = dlm_hook_call_orig(
		&droid_lkm_userns_copymntns_hook,
		droid_lkm_userns_copymntns_orig);
	struct userns_binding *binding = NULL;

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_copymntns_hook);
		return ERR_PTR(-EAGAIN);
	}

	if (flags & CLONE_NEWNS) {
		binding = userns_prepare_binding(user_ns);
		if (IS_ERR(binding)) {
			dlm_hook_leave(&droid_lkm_userns_copymntns_hook);
			return ERR_CAST(binding);
		}
	}
	new_ns = orig(flags, ns, user_ns, new_fs);
	userns_publish_binding(binding, new_ns, droid_lkm_misc_mntns_ns_off,
			       droid_lkm_misc_mntns_user_ns_off);
	dlm_hook_leave(&droid_lkm_userns_copymntns_hook);
	return new_ns;
}

DROID_LKM_ENTRY __nocfi noinline struct fs_context *
droid_lkm_userns_fsctx_wrap(struct file_system_type *type, unsigned int sb_flags)
{
	struct fs_context *fc;
	struct droid_lkm_userns *u;
	typeof(droid_lkm_userns_fsctx_orig) orig = dlm_hook_call_orig(
		&droid_lkm_userns_fsctx_hook, droid_lkm_userns_fsctx_orig);

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_fsctx_hook);
		return ERR_PTR(-EAGAIN);
	}

	fc = orig(type, sb_flags);
	dlm_hook_leave(&droid_lkm_userns_fsctx_hook);

	/*
	 * alloc_fs_context() took the owner from current_user_ns() and get_user_ns() took no
	 * reference, so replacing the field is all
	 */
	u = IS_ERR(fc) ? NULL : droid_lkm_userns_of(current);
	if (u && fc->user_ns != &u->uns) {
		fc->user_ns = &u->uns;
		droid_lkm_misc_dbg("fs_context for %s owned by the container\n", type->name);
	}

	return fc;
}

static void droid_lkm_userns_remove_ns_hook(struct dlm_hook *h, void **orig)
{
	if (h->live && !dlm_hook_remove(h))
		WRITE_ONCE(*orig, NULL);
}

int droid_lkm_userns_owner_init(void)
{
	int ret;

	droid_lkm_userns_kernel_base = (unsigned long)droid_lkm_misc_sym("_text");

	droid_lkm_userns_init_uns = (struct user_namespace *)
		droid_lkm_misc_sym("init_user_ns");
	if (!droid_lkm_userns_init_uns) {
		droid_lkm_misc_warn("init_user_ns not found\n");
		return -ENOENT;
	}

	/* Initialize immortal non-init tombstone for net->user_ns teardown */
	droid_lkm_userns_dead_uns.parent = droid_lkm_userns_init_uns;
	droid_lkm_userns_dead_uns.level = 1;
	droid_lkm_userns_dead_uns.owner = GLOBAL_ROOT_UID;
	droid_lkm_userns_dead_uns.group = GLOBAL_ROOT_GID;
	droid_lkm_userns_dead_uns.flags = USERNS_INIT_FLAGS;
	refcount_set(droid_lkm_userns_ns_ref(&droid_lkm_userns_dead_uns.ns), 1);

	ret = droid_lkm_userns_mnt_ops_resolve();
	if (ret) {
		droid_lkm_misc_warn("mntns_operations unusable: %d\n", ret);
		return ret;
	}

	if (!droid_lkm_misc_mntns_ns_ok || !droid_lkm_misc_mntns_user_ns_ok ||
	    !droid_lkm_misc_utsns_user_ns_ok || !droid_lkm_misc_cgroupns_user_ns_ok ||
	    !droid_lkm_misc_timens_user_ns_ok || !droid_lkm_misc_netns_user_ns_ok)
		return -EOPNOTSUPP;
	proc_ids = (struct ida *)droid_lkm_misc_sym("proc_inum_ida");
	if (!proc_ids)
		return -ENOENT;

	/* Install the common consumer before any producer. */
	ret = dlm_hook_install_guard(&droid_lkm_userns_ida_hook, "ida_free",
				    "droid_lkm_userns_ida_wrap",
				    DLM_HOOK_GUARD_CALLER,
				    (void **)&droid_lkm_userns_ida_orig);
	if (ret)
		goto fail;
	ret = dlm_hook_install_guard(&droid_lkm_userns_copymntns_hook, "copy_mnt_ns",
				    "droid_lkm_userns_copymntns_wrap",
				    DLM_HOOK_GUARD_CALLER,
				    (void **)&droid_lkm_userns_copymntns_orig);
	if (ret)
		goto fail;
	ret = dlm_hook_install_guard(&droid_lkm_userns_copyuts_hook, "copy_utsname",
				    "droid_lkm_userns_copyuts_wrap",
				    DLM_HOOK_GUARD_CALLER,
				    (void **)&droid_lkm_userns_copyuts_orig);
	if (ret)
		goto fail;
	ret = dlm_hook_install_guard(&droid_lkm_userns_copycgroup_hook, "copy_cgroup_ns",
				    "droid_lkm_userns_copycgroup_wrap",
				    DLM_HOOK_GUARD_CALLER,
				    (void **)&droid_lkm_userns_copycgroup_orig);
	if (ret)
		goto fail;
	ret = dlm_hook_install_guard(&droid_lkm_userns_copytime_hook, "copy_time_ns",
				    "droid_lkm_userns_copytime_wrap",
				    DLM_HOOK_GUARD_CALLER,
				    (void **)&droid_lkm_userns_copytime_orig);
	if (ret)
		goto fail;
	ret = dlm_hook_install_guard(&droid_lkm_userns_fsctx_hook, "fs_context_for_mount",
				    "droid_lkm_userns_fsctx_wrap",
				    DLM_HOOK_GUARD_CALLER,
				    (void **)&droid_lkm_userns_fsctx_orig);
	if (ret)
		goto fail;
	ret = droid_lkm_userns_pernet_register(&droid_lkm_userns_pernet_ops);
	if (ret)
		goto fail;
	droid_lkm_userns_pernet_registered = true;
	droid_lkm_misc_report("userns mount owner", "ready", "Type_info + proc inum");
	droid_lkm_misc_report("userns ns owners", "ready", "mnt ipc uts net cgroup time");
	return 0;
fail:
	droid_lkm_userns_owner_exit();
	return ret;
}

void droid_lkm_userns_owner_exit(void)
{
	/* Remove producers first, then teardown accounting */
	droid_lkm_userns_remove_ns_hook(&droid_lkm_userns_copytime_hook,
					(void **)&droid_lkm_userns_copytime_orig);
	droid_lkm_userns_remove_ns_hook(&droid_lkm_userns_copycgroup_hook,
					(void **)&droid_lkm_userns_copycgroup_orig);
	if (droid_lkm_userns_pernet_registered) {
		droid_lkm_userns_pernet_unregister(&droid_lkm_userns_pernet_ops);
		droid_lkm_userns_pernet_registered = false;
	}
	droid_lkm_userns_remove_ns_hook(&droid_lkm_userns_copyuts_hook,
					(void **)&droid_lkm_userns_copyuts_orig);
	droid_lkm_userns_remove_ns_hook(&droid_lkm_userns_fsctx_hook,
					(void **)&droid_lkm_userns_fsctx_orig);
	droid_lkm_userns_remove_ns_hook(&droid_lkm_userns_copymntns_hook,
					(void **)&droid_lkm_userns_copymntns_orig);
	droid_lkm_userns_remove_ns_hook(&droid_lkm_userns_ida_hook,
					(void **)&droid_lkm_userns_ida_orig);
}
