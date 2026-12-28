// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs_struct.h>
#include <linux/mount.h>
#include <linux/net.h>
#include <linux/ns_common.h>
#include <linux/nsproxy.h>
#include <linux/printk.h>
#include <linux/proc_ns.h>
#include <linux/sched.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/version.h>
#include <net/sock.h>

#include "misc.h"
#include "misc_svc.h"
#include "subuns_layout.h"

struct subuns_layout subuns_lo;

static void subuns_lo_field(bool has_btf, const char *type, const char *member,
			    u32 fallback, bool required,
			    u32 *off_out, bool *ok_out)
{
	u32 off = 0;
	u32 sz = 0;
	int ret;

	if (!has_btf) {
		*off_out = fallback;
		*ok_out = true;
		return;
	}

	ret = dlm_ti_member_offset(type, member, &off, &sz);
	if (!ret) {
		*off_out = off;
		*ok_out = true;
		return;
	}

	if (!required) {
		*off_out = fallback;
		*ok_out = true;
		droid_lkm_misc_info("btf miss %s.%s (%d), fallback off=%u\n",
			type, member, ret, fallback);
		return;
	}

	*off_out = 0;
	*ok_out = false;
	droid_lkm_misc_err("btf miss required %s.%s (%d)\n",
	       type, member, ret);
}

static void subuns_lo_btf_only(bool has_btf, const char *type,
			       const char *member, u32 *off_out, bool *ok_out)
{
	u32 off = 0;
	u32 sz = 0;
	int ret;

	if (!has_btf) {
		*off_out = 0;
		*ok_out = false;
		return;
	}

	ret = dlm_ti_member_offset(type, member, &off, &sz);
	if (!ret) {
		*off_out = off;
		*ok_out = true;
		return;
	}

	*off_out = 0;
	*ok_out = false;
	droid_lkm_misc_info("btf only miss %s.%s (%d)\n",
		type, member, ret);
}

int subuns_layout_init(void)
{
	bool has_btf;
	bool eff_ok = false;
	bool prm_ok = false;
	bool inh_ok = false;
	bool fsu_ok = false;
	bool fsg_ok = false;
	bool sf_ok = false;
	bool sk_ok = false;
	bool sn_ok = false;

	memset(&subuns_lo, 0, sizeof(subuns_lo));
	has_btf = dlm_ti_btf_available();

	subuns_lo_field(has_btf, "task_struct", "cred",
			(u32)offsetof(struct task_struct, cred), true,
			&subuns_lo.task_cred_off, &subuns_lo.task_cred_ok);
	subuns_lo_field(has_btf, "task_struct", "real_cred",
			(u32)offsetof(struct task_struct, real_cred), true,
			&subuns_lo.task_real_cred_off,
			&subuns_lo.task_real_cred_ok);
	subuns_lo_field(has_btf, "task_struct", "nsproxy",
			(u32)offsetof(struct task_struct, nsproxy), true,
			&subuns_lo.task_nsproxy_off,
			&subuns_lo.task_nsproxy_ok);
	subuns_lo_field(has_btf, "task_struct", "atomic_flags",
			(u32)offsetof(struct task_struct, atomic_flags), false,
			&subuns_lo.task_atomic_flags_off,
			&subuns_lo.task_atomic_flags_ok);
	subuns_lo_field(has_btf, "task_struct", "fs",
			(u32)offsetof(struct task_struct, fs), false,
			&subuns_lo.task_fs_off, &subuns_lo.task_fs_ok);
	subuns_lo_field(has_btf, "fs_struct", "users",
			(u32)offsetof(struct fs_struct, users), false,
			&subuns_lo.fs_users_off, &subuns_lo.fs_users_ok);
	subuns_lo_field(has_btf, "vfsmount", "mnt_flags",
			(u32)offsetof(struct vfsmount, mnt_flags), false,
			&subuns_lo.vfsmount_flags_off,
			&subuns_lo.vfsmount_flags_ok);

	subuns_lo_field(has_btf, "nsproxy", "mnt_ns",
			(u32)offsetof(struct nsproxy, mnt_ns), false,
			&subuns_lo.nsproxy_mnt_off, &subuns_lo.nsproxy_mnt_ok);
	subuns_lo_field(has_btf, "nsproxy", "uts_ns",
			(u32)offsetof(struct nsproxy, uts_ns), false,
			&subuns_lo.nsproxy_uts_off, &subuns_lo.nsproxy_uts_ok);
	subuns_lo_field(has_btf, "nsproxy", "ipc_ns",
			(u32)offsetof(struct nsproxy, ipc_ns), false,
			&subuns_lo.nsproxy_ipc_off, &subuns_lo.nsproxy_ipc_ok);
	subuns_lo_field(has_btf, "nsproxy", "net_ns",
			(u32)offsetof(struct nsproxy, net_ns), false,
			&subuns_lo.nsproxy_net_off, &subuns_lo.nsproxy_net_ok);
	subuns_lo_field(has_btf, "nsproxy", "cgroup_ns",
			(u32)offsetof(struct nsproxy, cgroup_ns), false,
			&subuns_lo.nsproxy_cgroup_off,
			&subuns_lo.nsproxy_cgroup_ok);
	subuns_lo_field(has_btf, "nsproxy", "pid_ns_for_children",
			(u32)offsetof(struct nsproxy, pid_ns_for_children),
			false, &subuns_lo.nsproxy_pid_off,
			&subuns_lo.nsproxy_pid_ok);
	subuns_lo_field(has_btf, "ns_common", "ops",
			(u32)offsetof(struct ns_common, ops), false,
			&subuns_lo.ns_common_ops_off,
			&subuns_lo.ns_common_ops_ok);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	subuns_lo_field(has_btf, "ns_common", "ns_type",
			(u32)offsetof(struct ns_common, ns_type), false,
			&subuns_lo.ns_common_type_off,
			&subuns_lo.ns_common_type_ok);
#else
	subuns_lo_field(has_btf, "proc_ns_operations", "type",
			(u32)offsetof(struct proc_ns_operations, type), false,
			&subuns_lo.proc_ns_ops_type_off,
			&subuns_lo.proc_ns_ops_type_ok);
	subuns_lo_btf_only(has_btf, "ns_common", "ns_type",
			   &subuns_lo.ns_common_type_off,
			   &subuns_lo.ns_common_type_ok);
#endif

	subuns_lo_btf_only(has_btf, "mnt_namespace", "ns",
			   &subuns_lo.mnt_ns_ns_off, &subuns_lo.mnt_ns_ns_ok);
	subuns_lo_btf_only(has_btf, "net", "ns",
			   &subuns_lo.net_ns_off, &subuns_lo.net_ns_ok);
	subuns_lo_btf_only(has_btf, "uts_namespace", "ns",
			   &subuns_lo.uts_ns_ns_off, &subuns_lo.uts_ns_ns_ok);
	subuns_lo_btf_only(has_btf, "ipc_namespace", "ns",
			   &subuns_lo.ipc_ns_ns_off, &subuns_lo.ipc_ns_ns_ok);
	subuns_lo_btf_only(has_btf, "cgroup_namespace", "ns",
			   &subuns_lo.cgroup_ns_ns_off,
			   &subuns_lo.cgroup_ns_ns_ok);
	subuns_lo_btf_only(has_btf, "pid_namespace", "ns",
			   &subuns_lo.pid_ns_ns_off, &subuns_lo.pid_ns_ns_ok);

	subuns_lo_field(has_btf, "cred", "cap_effective",
			(u32)offsetof(struct cred, cap_effective), true,
			&subuns_lo.cred_cap_eff_off, &eff_ok);
	subuns_lo_field(has_btf, "cred", "cap_permitted",
			(u32)offsetof(struct cred, cap_permitted), true,
			&subuns_lo.cred_cap_prm_off, &prm_ok);
	subuns_lo_field(has_btf, "cred", "cap_inheritable",
			(u32)offsetof(struct cred, cap_inheritable), true,
			&subuns_lo.cred_cap_inh_off, &inh_ok);
	subuns_lo.cred_caps_ok = eff_ok && prm_ok && inh_ok;

	subuns_lo_field(has_btf, "cred", "fsuid",
			(u32)offsetof(struct cred, fsuid), false,
			&subuns_lo.cred_fsuid_off, &fsu_ok);
	subuns_lo_field(has_btf, "cred", "fsgid",
			(u32)offsetof(struct cred, fsgid), false,
			&subuns_lo.cred_fsgid_off, &fsg_ok);
	subuns_lo.cred_fsids_ok = fsu_ok && fsg_ok;

	subuns_lo_field(has_btf, "socket", "file",
			(u32)offsetof(struct socket, file), false,
			&subuns_lo.socket_file_off, &sf_ok);
	subuns_lo_field(has_btf, "socket", "sk",
			(u32)offsetof(struct socket, sk), false,
			&subuns_lo.socket_sk_off, &sk_ok);
	subuns_lo_field(has_btf, "sock_common", "skc_net",
			(u32)offsetof(struct sock_common, skc_net), false,
			&subuns_lo.sock_common_net_off, &sn_ok);
	subuns_lo.sock_net_ok = sf_ok && sk_ok && sn_ok;

	droid_lkm_misc_info("layout btf=%d cred=%u real=%u nsp=%u flags=%u fs=%u/%u mntf=%u cap=%u/%u/%u nsops=%u/%u\n",
		has_btf ? 1 : 0,
		subuns_lo.task_cred_off, subuns_lo.task_real_cred_off,
		subuns_lo.task_nsproxy_off, subuns_lo.task_atomic_flags_off,
		subuns_lo.task_fs_off, subuns_lo.fs_users_off,
		subuns_lo.vfsmount_flags_off,
		subuns_lo.cred_cap_eff_off, subuns_lo.cred_cap_prm_off,
		subuns_lo.cred_cap_inh_off,
		subuns_lo.ns_common_ops_off, subuns_lo.proc_ns_ops_type_off);

	if (!subuns_lo.task_cred_ok || !subuns_lo.task_real_cred_ok ||
	    !subuns_lo.task_nsproxy_ok || !subuns_lo.cred_caps_ok) {
		return -EINVAL;
	}
	return 0;
}
