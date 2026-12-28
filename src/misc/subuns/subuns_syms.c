// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/string.h>

#include "misc.h"
#include "misc_svc.h"
#include "subuns_layout.h"
#include "subuns_syms.h"

struct subuns_syms subuns_ks;

#define SUBUNS_SYM_OPT(field)						\
	do {								\
		subuns_ks.field = (typeof(subuns_ks.field))dlm_sym(#field); \
	} while (0)

#define SUBUNS_SYM_REQ(field)						\
	do {								\
		subuns_ks.field = (typeof(subuns_ks.field))dlm_sym(#field); \
		if (!subuns_ks.field) {					\
			droid_lkm_misc_err("missing required sym %s\n", \
			       #field);					\
			return -ENOENT;					\
		}							\
	} while (0)

int subuns_syms_init(void)
{
	memset(&subuns_ks, 0, sizeof(subuns_ks));

	SUBUNS_SYM_OPT(swapper_pg_dir);
	SUBUNS_SYM_OPT(kimage_voffset);
	SUBUNS_SYM_OPT(set_swapper_pgd);
	SUBUNS_SYM_OPT(init_task);
	SUBUNS_SYM_OPT(init_user_ns);
	SUBUNS_SYM_OPT(user_path_at);
	SUBUNS_SYM_OPT(user_path_at_empty);
	SUBUNS_SYM_OPT(__vfs_getxattr);
	SUBUNS_SYM_OPT(vfs_setxattr);
	SUBUNS_SYM_OPT(nop_mnt_idmap);
	SUBUNS_SYM_OPT(proc_create);
	SUBUNS_SYM_OPT(remove_proc_entry);

	SUBUNS_SYM_REQ(kernel_clone);

	SUBUNS_SYM_REQ(prepare_creds);
	SUBUNS_SYM_OPT(override_creds);
	SUBUNS_SYM_OPT(revert_creds);
	SUBUNS_SYM_REQ(__put_cred);
	SUBUNS_SYM_REQ(anon_inode_getfd);
	SUBUNS_SYM_REQ(fget);
	SUBUNS_SYM_REQ(fget_raw);
	SUBUNS_SYM_REQ(fput);
	SUBUNS_SYM_REQ(find_task_by_vpid);
	SUBUNS_SYM_REQ(vfs_fstatat);
	SUBUNS_SYM_REQ(vfs_fstat);
	SUBUNS_SYM_REQ(kern_path);
	SUBUNS_SYM_REQ(path_put);
	SUBUNS_SYM_REQ(invoke_syscall);
	SUBUNS_SYM_REQ(wake_up_new_task);
	SUBUNS_SYM_REQ(release_task);

	droid_lkm_misc_info("syms ready swapper=%lx voff=%px set_pgd=%px init_task=%px\n",
		subuns_ks.swapper_pg_dir, subuns_ks.kimage_voffset,
		subuns_ks.set_swapper_pgd, subuns_ks.init_task);
	return 0;
}

int __nocfi subuns_user_path_at(int dfd, const char __user *name,
				unsigned int flags, struct path *path)
{
	if (subuns_ks.user_path_at) {
		return subuns_ks.user_path_at(dfd, name, flags, path);
	}
	if (subuns_ks.user_path_at_empty) {
		return subuns_ks.user_path_at_empty(dfd, name, flags, path,
						    NULL);
	}
	return -ENOSYS;
}

const struct cred *__nocfi subuns_override_creds(const struct cred *new)
{
	const struct cred __rcu **slot;
	const struct cred *old;

	if (subuns_ks.override_creds) {
		return subuns_ks.override_creds(new);
	}
	slot = (const struct cred __rcu **)((char *)current +
					    subuns_lo.task_cred_off);
	old = rcu_dereference_raw(*slot);
	rcu_assign_pointer(*slot, new);
	return old;
}

void __nocfi subuns_revert_creds(const struct cred *old)
{
	const struct cred __rcu **slot;

	if (subuns_ks.revert_creds) {
		subuns_ks.revert_creds(old);
		return;
	}
	slot = (const struct cred __rcu **)((char *)current +
					    subuns_lo.task_cred_off);
	rcu_assign_pointer(*slot, old);
}
