// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */
#include <linux/kernel.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/ns_common.h>
#include <linux/sched/signal.h>
#include <linux/wait.h>
#include <linux/user_namespace.h>

#include "ds.h"
#include "ds_caps.h"
#include "ds_ksym.h"
#include "native_compat.h"

static struct pid_namespace *(*droid_native_real_copy_pid_ns_fn)(
	droid_native_ns_flags_t flags, struct user_namespace *user_ns,
	struct pid_namespace *old_ns);
static void (*droid_native_real_put_pid_ns_fn)(struct pid_namespace *ns);
static void (*droid_native_do_exit_fn)(long code);
static struct ucounts *(*droid_native_inc_ucount_fn)(struct user_namespace *ns,
						     kuid_t uid,
						     enum ucount_type type);
static void (*droid_native_dec_ucount_fn)(struct ucounts *ucounts,
					  enum ucount_type type);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
static int (*droid_native_ns_common_init_fn)(struct ns_common *ns, u32 flags,
					     const struct proc_ns_operations *ops,
					     int inum);
static void (*droid_native_ns_common_free_fn)(struct ns_common *ns);
static void *droid_native_pid_ns_tree;
static u64 (*droid_native_ns_tree_gen_id_fn)(struct ns_common *ns);
static void (*droid_native_ns_tree_add_raw_fn)(struct ns_common *ns, void *tree);
static void (*droid_native_ns_tree_remove_fn)(struct ns_common *ns, void *tree);
static int (*droid_native_register_pidns_sysctls_fn)(struct pid_namespace *ns);
static void (*droid_native_unregister_pidns_sysctls_fn)(struct pid_namespace *ns);
#endif
static bool droid_native_pidns_runtime_checked;
static bool droid_native_pidns_runtime;

void droid_native_shim_init(void)
{
	(void)droid_native_pidns_runtime_supported();
	droid_native_do_exit_fn = (void *)droid_lkm_sym("do_exit");
	droid_native_inc_ucount_fn = (void *)droid_lkm_sym("inc_ucount");
	droid_native_dec_ucount_fn = (void *)droid_lkm_sym("dec_ucount");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	droid_native_ns_common_init_fn = (void *)droid_lkm_sym("__ns_common_init");
	droid_native_ns_common_free_fn = (void *)droid_lkm_sym("__ns_common_free");
	droid_native_pid_ns_tree = (void *)droid_lkm_sym("pid_ns_tree");
	droid_native_ns_tree_gen_id_fn = (void *)droid_lkm_sym("ns_tree_gen_id");
	droid_native_ns_tree_add_raw_fn = (void *)droid_lkm_sym("__ns_tree_add_raw");
	droid_native_ns_tree_remove_fn = (void *)droid_lkm_sym("__ns_tree_remove");
	droid_native_register_pidns_sysctls_fn =
		(void *)droid_lkm_sym("register_pidns_sysctls");
	droid_native_unregister_pidns_sysctls_fn =
		(void *)droid_lkm_sym("unregister_pidns_sysctls");
#endif
}

bool droid_native_pidns_runtime_supported(void)
{
	if (!droid_native_pidns_runtime_checked) {
		droid_native_real_copy_pid_ns_fn = (void *)droid_lkm_sym("copy_pid_ns");
		droid_native_real_put_pid_ns_fn = (void *)droid_lkm_sym("put_pid_ns");
		droid_native_pidns_runtime =
			droid_native_real_copy_pid_ns_fn &&
			droid_native_real_put_pid_ns_fn;
		droid_native_pidns_runtime_checked = true;
	}
	return droid_native_pidns_runtime;
}

__nocfi noinline struct pid_namespace *droid_native_real_copy_pid_ns(
	droid_native_ns_flags_t flags, struct user_namespace *user_ns,
	struct pid_namespace *old_ns)
{
	return droid_native_real_copy_pid_ns_fn(flags, user_ns, old_ns);
}

__nocfi noinline void droid_native_real_put_pid_ns(struct pid_namespace *ns)
{
	droid_native_real_put_pid_ns_fn(ns);
}

__nocfi noinline int droid_native_ns_alloc_inum(struct ns_common *ns)
{
	return droid_lkm_ks.proc_alloc_inum(&ns->inum);
}

__nocfi noinline void droid_native_ns_free_inum(struct ns_common *ns)
{
	droid_lkm_ks.proc_free_inum(ns->inum);
}

__nocfi noinline void droid_native_disable_pid_allocation(struct pid_namespace *ns)
{
	droid_lkm_ks.disable_pid_allocation(ns);
}

__nocfi noinline int droid_native_group_send_sig_info(int sig, struct kernel_siginfo *info,
				     struct task_struct *p, enum pid_type type)
{
	return droid_lkm_ks.group_send_sig_info(sig, info, p, type);
}

__nocfi noinline long droid_native_kernel_wait4(pid_t upid, int __user *stat_addr, int options,
			       struct rusage __user *ru)
{
	return droid_lkm_ks.kernel_wait4(upid, stat_addr, options, ru);
}

__nocfi noinline void droid_native_do_exit(long code)
{
	if (droid_native_do_exit_fn)
		droid_native_do_exit_fn(code);
}

__nocfi noinline struct ucounts *droid_native_inc_ucount(struct user_namespace *ns, kuid_t uid,
				       enum ucount_type type)
{
	if (droid_lkm_kernel_user_ns() && !IS_ENABLED(CONFIG_USER_NS))
		ns = droid_lkm_ks.init_user_ns;
	return droid_native_inc_ucount_fn ?
		droid_native_inc_ucount_fn(ns, uid, type) : NULL;
}

__nocfi noinline void droid_native_dec_ucount(struct ucounts *ucounts, enum ucount_type type)
{
	if (droid_native_dec_ucount_fn)
		droid_native_dec_ucount_fn(ucounts, type);
}

__nocfi noinline struct user_namespace *droid_native_get_user_ns(struct user_namespace *ns)
{
	return droid_lkm_get_user_ns(ns);
}

__nocfi noinline void droid_native_put_user_ns(struct user_namespace *ns)
{
	put_user_ns(ns);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
extern const struct proc_ns_operations droid_native_pidns_operations;

__nocfi noinline int droid_native_ns_common_init(struct ns_common *ns)
{
	return droid_native_ns_common_init_fn ?
		droid_native_ns_common_init_fn(ns, CLONE_NEWPID,
					       &droid_native_pidns_operations, 0) :
		-ENOSYS;
}

__nocfi noinline void droid_native_ns_common_free(struct ns_common *ns)
{
	if (droid_native_ns_common_free_fn)
		droid_native_ns_common_free_fn(ns);
}
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
__nocfi noinline int droid_native_ns_tree_add_raw(struct ns_common *ns)
{
	if (!droid_native_pid_ns_tree || !droid_native_ns_tree_gen_id_fn ||
	    !droid_native_ns_tree_add_raw_fn)
		return -ENOSYS;
	droid_native_ns_tree_gen_id_fn(ns);
	droid_native_ns_tree_add_raw_fn(ns, droid_native_pid_ns_tree);
	return 0;
}

__nocfi noinline void droid_native_ns_tree_remove_raw(struct ns_common *ns)
{
	if (droid_native_pid_ns_tree && droid_native_ns_tree_remove_fn)
		droid_native_ns_tree_remove_fn(ns, droid_native_pid_ns_tree);
}

__nocfi noinline int droid_native_pidns_sysctl_register_raw(struct pid_namespace *ns)
{
	return droid_native_register_pidns_sysctls_fn ?
		droid_native_register_pidns_sysctls_fn(ns) : -ENOSYS;
}

__nocfi noinline void droid_native_pidns_sysctl_unregister_raw(struct pid_namespace *ns)
{
	if (droid_native_unregister_pidns_sysctls_fn)
		droid_native_unregister_pidns_sysctls_fn(ns);
}
#endif
