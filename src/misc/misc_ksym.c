// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include "misc.h"
#include "misc_ksym.h"

struct droid_lkm_misc_ksym droid_lkm_misc_ks = { };

static bool droid_lkm_misc_thunk_missing;

static unsigned long __nocfi droid_lkm_misc_resolve(const char *name)
{
	return droid_lkm_misc_sym(name);
}

/* Some 5.15 KMIs export only the uninterruptible acquire operations */
__nocfi noinline int droid_lkm_misc_mutex_lock_killable(struct mutex *lock)
{
	if (droid_lkm_misc_ks.mutex_lock_killable)
		return droid_lkm_misc_ks.mutex_lock_killable(lock);
	mutex_lock(lock);
	return 0;
}

#define DROID_LKM_MISC_THUNK(_field, _name, _type)                                    \
	do {                                                                          \
		droid_lkm_misc_ks._field = (_type)droid_lkm_misc_resolve(_name);       \
		if (!droid_lkm_misc_ks._field) {                                      \
			droid_lkm_misc_warn("thunk missing: %s\n", _name);             \
			droid_lkm_misc_thunk_missing = true;                          \
		}                                                                     \
	} while (0)

#define DROID_LKM_MISC_THUNK_OPT(_field, _name, _type)                                \
	do {                                                                          \
		droid_lkm_misc_ks._field = (_type)droid_lkm_misc_resolve(_name);       \
		if (!droid_lkm_misc_ks._field)                                        \
			droid_lkm_misc_warn("optional thunk missing: %s\n", _name);    \
	} while (0)

int droid_lkm_misc_ksym_init(void)
{
	droid_lkm_misc_thunk_missing = false;

	DROID_LKM_MISC_THUNK_OPT(register_pernet_subsys, "register_pernet_subsys",
		typeof(droid_lkm_misc_ks.register_pernet_subsys));
	DROID_LKM_MISC_THUNK_OPT(unregister_pernet_subsys, "unregister_pernet_subsys",
		typeof(droid_lkm_misc_ks.unregister_pernet_subsys));
	DROID_LKM_MISC_THUNK_OPT(mutex_lock_killable, "mutex_lock_killable",
		typeof(droid_lkm_misc_ks.mutex_lock_killable));

	DROID_LKM_MISC_THUNK(proc_alloc_inum, "proc_alloc_inum",
		typeof(droid_lkm_misc_ks.proc_alloc_inum));
	DROID_LKM_MISC_THUNK(proc_free_inum, "proc_free_inum",
		typeof(droid_lkm_misc_ks.proc_free_inum));
	DROID_LKM_MISC_THUNK(prepare_creds, "prepare_creds",
		typeof(droid_lkm_misc_ks.prepare_creds));
	DROID_LKM_MISC_THUNK(commit_creds, "commit_creds",
		typeof(droid_lkm_misc_ks.commit_creds));
	DROID_LKM_MISC_THUNK_OPT(key_put, "key_put", typeof(droid_lkm_misc_ks.key_put));
	DROID_LKM_MISC_THUNK_OPT(current_chrooted, "current_chrooted",
		typeof(droid_lkm_misc_ks.current_chrooted));
	DROID_LKM_MISC_THUNK(unshare_nsproxy_namespaces, "unshare_nsproxy_namespaces",
		typeof(droid_lkm_misc_ks.unshare_nsproxy_namespaces));
	DROID_LKM_MISC_THUNK(switch_task_namespaces, "switch_task_namespaces",
		typeof(droid_lkm_misc_ks.switch_task_namespaces));
	DROID_LKM_MISC_THUNK(free_nsproxy, "free_nsproxy",
		typeof(droid_lkm_misc_ks.free_nsproxy));
	DROID_LKM_MISC_THUNK(copy_fs_struct, "copy_fs_struct",
		typeof(droid_lkm_misc_ks.copy_fs_struct));
	DROID_LKM_MISC_THUNK(free_fs_struct, "free_fs_struct",
		typeof(droid_lkm_misc_ks.free_fs_struct));
	DROID_LKM_MISC_THUNK(set_fs_root, "set_fs_root",
		typeof(droid_lkm_misc_ks.set_fs_root));
	DROID_LKM_MISC_THUNK(set_fs_pwd, "set_fs_pwd",
		typeof(droid_lkm_misc_ks.set_fs_pwd));

	droid_lkm_misc_ks.init_task = (typeof(droid_lkm_misc_ks.init_task))
		droid_lkm_misc_resolve("init_task");
	if (!droid_lkm_misc_ks.init_task) {
		droid_lkm_misc_warn("thunk missing: init_task\n");
		droid_lkm_misc_thunk_missing = true;
	}

	droid_lkm_misc_ks.nop_mnt_idmap = (typeof(droid_lkm_misc_ks.nop_mnt_idmap))
		droid_lkm_misc_resolve("nop_mnt_idmap");
	if (!droid_lkm_misc_ks.nop_mnt_idmap)
		droid_lkm_misc_warn("optional thunk missing: nop_mnt_idmap\n");

	/* capability trace only, a kernel without it loses the trace and nothing else */
	droid_lkm_misc_ks.cap_capable = (typeof(droid_lkm_misc_ks.cap_capable))
		droid_lkm_misc_resolve("cap_capable");
	droid_lkm_misc_ks.security_capable = (typeof(droid_lkm_misc_ks.security_capable))
		droid_lkm_misc_resolve("security_capable");

	/* userns optional symbols, never fail init when absent */
	DROID_LKM_MISC_THUNK_OPT(alloc_ucounts, "alloc_ucounts", unsigned long);
	DROID_LKM_MISC_THUNK_OPT(set_cred_ucounts, "set_cred_ucounts", unsigned long);
	DROID_LKM_MISC_THUNK_OPT(chown_common, "chown_common", unsigned long);
	DROID_LKM_MISC_THUNK_OPT(sys_fchown, "__arm64_sys_fchown", unsigned long);
	DROID_LKM_MISC_THUNK_OPT(sys_fchownat, "__arm64_sys_fchownat", unsigned long);
	DROID_LKM_MISC_THUNK_OPT(sys_chroot, "__arm64_sys_chroot", unsigned long);
	DROID_LKM_MISC_THUNK_OPT(security_cred_free, "security_cred_free", unsigned long);
	DROID_LKM_MISC_THUNK_OPT(security_transfer_creds, "security_transfer_creds",
		unsigned long);
	DROID_LKM_MISC_THUNK_OPT(security_hook_heads, "security_hook_heads",
		unsigned long);
	DROID_LKM_MISC_THUNK_OPT(mntns_operations, "mntns_operations", unsigned long);
	DROID_LKM_MISC_THUNK_OPT(kernel_text, "_text", unsigned long);
	DROID_LKM_MISC_THUNK_OPT(init_user_ns, "init_user_ns",
		typeof(droid_lkm_misc_ks.init_user_ns));
	DROID_LKM_MISC_THUNK_OPT(proc_inum_ida, "proc_inum_ida",
		typeof(droid_lkm_misc_ks.proc_inum_ida));
	DROID_LKM_MISC_THUNK_OPT(proc_pid_make_inode, "proc_pid_make_inode",
		typeof(droid_lkm_misc_ks.proc_pid_make_inode));
	DROID_LKM_MISC_THUNK_OPT(pid_update_inode, "pid_update_inode",
		typeof(droid_lkm_misc_ks.pid_update_inode));
	DROID_LKM_MISC_THUNK_OPT(name_to_int, "name_to_int",
		typeof(droid_lkm_misc_ks.name_to_int));
	DROID_LKM_MISC_THUNK_OPT(find_task_by_pid_ns, "find_task_by_pid_ns",
		typeof(droid_lkm_misc_ks.find_task_by_pid_ns));
	DROID_LKM_MISC_THUNK_OPT(d_splice_alias, "d_splice_alias",
		typeof(droid_lkm_misc_ks.d_splice_alias));
	DROID_LKM_MISC_THUNK_OPT(d_set_d_op, "d_set_d_op",
		typeof(droid_lkm_misc_ks.d_set_d_op));
	DROID_LKM_MISC_THUNK_OPT(pid_dentry_operations, "pid_dentry_operations",
		typeof(droid_lkm_misc_ks.pid_dentry_operations));
	DROID_LKM_MISC_THUNK_OPT(proc_tgid_base_inode_operations,
		"proc_tgid_base_inode_operations",
		typeof(droid_lkm_misc_ks.proc_tgid_base_inode_operations));
	DROID_LKM_MISC_THUNK_OPT(proc_tid_base_inode_operations,
		"proc_tid_base_inode_operations",
		typeof(droid_lkm_misc_ks.proc_tid_base_inode_operations));
	DROID_LKM_MISC_THUNK_OPT(ksys_unshare, "ksys_unshare",
		typeof(droid_lkm_misc_ks.ksys_unshare));

	if (droid_lkm_misc_thunk_missing)
		return -ENOENT;

	return 0;
}

/*
 * probe list for symbols later stages need, verbose builds only, so a device side bisect
 * can tell a missing symbol from a failed hook
 */
static const char *const droid_lkm_misc_probe_syms[] = {
	"ksys_unshare",
	"copy_creds",
	"__arm64_sys_chroot",
	"current_chrooted",
	"capable_wrt_inode_uidgid",
	"copy_mnt_ns",
	"mntns_operations",
	"fs_context_for_mount",
	"cap_capable",
	"init_user_ns",
	"proc_tgid_base_lookup",
	"proc_tid_base_lookup",
	"proc_pid_make_inode",
	"name_to_int",
	"find_task_by_pid_ns",
	"pid_dentry_operations",
	"d_splice_alias",
	"d_set_d_op",
	/* the registration helper the pid dirs use, inlined away on this kernel */
	"proc_pid_make_base_inode",
	"cgroup_can_fork",
	"cgroup_cancel_fork",
	"cgroup_post_fork",
	"devcgroup_check_permission",
};

void droid_lkm_misc_ksym_probe(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(droid_lkm_misc_probe_syms); i++)
		droid_lkm_misc_dbg("sym %-32s = 0x%lx\n", droid_lkm_misc_probe_syms[i],
			droid_lkm_misc_resolve(droid_lkm_misc_probe_syms[i]));
}
