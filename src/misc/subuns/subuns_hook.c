// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/pid_namespace.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/socket.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/xarray.h>
#include <uapi/linux/magic.h>
#include <uapi/linux/mount.h>
#include <uapi/linux/nsfs.h>
#include <uapi/linux/ptrace.h>
#include <uapi/linux/sched.h>
#include <uapi/linux/un.h>
#include <asm/ptrace.h>
#include <asm/unistd.h>

#include "misc.h"
#include "misc_svc.h"
#include "subuns_abi.h"
#include "subuns_compat.h"
#include "subuns_exec.h"
#include "subuns_fs.h"
#include "subuns_hook.h"
#include "subuns_layout.h"
#include "subuns_mem.h"
#include "subuns_proc.h"
#include "subuns_syms.h"

#ifndef CLONE_NEWNS
#define CLONE_NEWNS 0x00020000
#endif
#ifndef CLONE_NEWUTS
#define CLONE_NEWUTS 0x04000000
#endif
#ifndef CLONE_NEWIPC
#define CLONE_NEWIPC 0x08000000
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif
#ifndef CLONE_NEWPID
#define CLONE_NEWPID 0x20000000
#endif
#ifndef CLONE_NEWNET
#define CLONE_NEWNET 0x40000000
#endif
#ifndef CLONE_THREAD
#define CLONE_THREAD 0x00010000
#endif
#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif
#ifndef NS_GET_USERNS
#define NS_GET_USERNS _IO(0xb7, 0x1)
#endif

#ifndef __NR_mount_setattr
#define __NR_mount_setattr 442
#endif
#ifndef __NR_add_key
#define __NR_add_key 217
#endif
#ifndef __NR_keyctl
#define __NR_keyctl 219
#endif
#ifndef __NR_fchmodat2
#define __NR_fchmodat2 452
#endif
#ifndef SCM_CREDENTIALS
#define SCM_CREDENTIALS 0x02
#endif
#ifndef SO_PEERGROUPS
#define SO_PEERGROUPS 59
#endif
#ifndef PTRACE_ATTACH
#define PTRACE_ATTACH 16
#endif
#ifndef PTRACE_SEIZE
#define PTRACE_SEIZE 0x4206
#endif
#ifndef __NR_recvmsg
#define __NR_recvmsg 212
#endif
#ifndef __NR_recvmmsg
#define __NR_recvmmsg 243
#endif
#ifndef __NR_process_vm_readv
#define __NR_process_vm_readv 270
#endif
#ifndef __NR_process_vm_writev
#define __NR_process_vm_writev 271
#endif

#define SU_CLONE_OTHER_NS (CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | \
			   CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWCGROUP)

typedef void (*subuns_invoke_t)(struct pt_regs *regs, unsigned int scno,
				 u64 sc_nr,
				 const void *syscall_table);
typedef void (*subuns_task_t)(struct task_struct *p);

struct subuns_pending_clone {
	bool new_userns;
	const struct cred *orig_cred;
	u64 old_ns[SU_NS_COUNT];
};

struct subuns_cap_header {
	u32 version;
	int pid;
};

struct subuns_cap_data {
	u32 effective;
	u32 permitted;
	u32 inheritable;
};

struct subuns_ucred {
	s32 pid;
	u32 uid;
	u32 gid;
};

void *subuns_orig_invoke_fn;

static bool g_ctl_ready;

static DEFINE_XARRAY_FLAGS(g_guest_tasks, XA_FLAGS_LOCK_IRQ);
static DEFINE_XARRAY_FLAGS(g_clone_pending, XA_FLAGS_LOCK_IRQ);
static atomic_t g_guest_count = ATOMIC_INIT(0);
static atomic_t g_inflight = ATOMIC_INIT(0);

static bool subuns_has_dotdot(const char *path);
static __nocfi bool subuns_fd_dpath(unsigned int fd, char *buf, size_t cap,
				    char **out, bool *is_proc_out);

static struct dlm_hook g_invoke_hook;
static struct dlm_hook g_wake_hook;
static struct dlm_hook g_rel_hook;
static void *g_orig_wake_fn;
static void *g_orig_rel_fn;

static __nocfi void subuns_put_cred(const struct cred *c)
{
	if (c && subuns_cred_ref_dec_and_test((struct cred *)c) &&
	    subuns_ks.__put_cred) {
		subuns_ks.__put_cred((struct cred *)c);
	}
}

static inline const struct cred *subuns_get_cred(const struct cred *c)
{
	if (c) {
		subuns_cred_ref_inc((struct cred *)c);
	}
	return c;
}

static inline const struct cred __rcu **
subuns_task_real_cred_slot(struct task_struct *t)
{
	if (!t || !subuns_lo.task_real_cred_ok) {
		return NULL;
	}
	return (const struct cred __rcu **)((char *)t +
					    subuns_lo.task_real_cred_off);
}

static inline const struct cred __rcu **
subuns_task_cred_slot(struct task_struct *t)
{
	if (!t || !subuns_lo.task_cred_ok) {
		return NULL;
	}
	return (const struct cred __rcu **)((char *)t +
					    subuns_lo.task_cred_off);
}

static inline const struct cred *subuns_read_real_cred(struct task_struct *t)
{
	const struct cred __rcu **slot = subuns_task_real_cred_slot(t);

	if (slot) {
		return rcu_dereference_raw(*slot);
	}
	return rcu_dereference_raw(t->real_cred);
}

static __nocfi struct cred *subuns_prepare_cap_cred(u64 cap_mask)
{
	struct cred *tmp;

	if (!subuns_ks.prepare_creds || !subuns_lo.cred_caps_ok) {
		return NULL;
	}
	tmp = subuns_ks.prepare_creds();
	if (!tmp) {
		return NULL;
	}
	subuns_cred_add_caps(tmp, cap_mask);
	return tmp;
}

static __nocfi void
subuns_invoke_with_cap_fsid(subuns_invoke_t orig_invoke, struct pt_regs *regs,
			    unsigned int scno, u64 sc_nr,
			    const void *syscall_table, u64 cap_mask,
			    bool override_fsid, u32 fsuid, u32 fsgid)
{
	struct cred *tmp;
	const struct cred *old;

	if (!cap_mask && !override_fsid) {
		orig_invoke(regs, scno, sc_nr, syscall_table);
		return;
	}
	tmp = subuns_prepare_cap_cred(cap_mask);
	if (!tmp) {
		regs->regs[0] = (u64)-ENOMEM;
		return;
	}
	if (override_fsid) {
		subuns_cred_set_fsids(tmp, fsuid, fsgid);
	}
	old = subuns_override_creds(tmp);
	orig_invoke(regs, scno, sc_nr, syscall_table);
	subuns_revert_creds(old);
	subuns_put_cred(tmp);
}

static __nocfi void
subuns_invoke_with_cap(subuns_invoke_t orig_invoke, struct pt_regs *regs,
		       unsigned int scno, u64 sc_nr,
		       const void *syscall_table, u64 cap_mask)
{
	subuns_invoke_with_cap_fsid(orig_invoke, regs, scno, sc_nr,
				    syscall_table, cap_mask, false, 0, 0);
}

bool subuns_is_guest_task(struct task_struct *task)
{
	if (!task || atomic_read(&g_guest_count) == 0) {
		return false;
	}
	return xa_load(&g_guest_tasks, (unsigned long)task) != NULL;
}

static void subuns_fill_ns_ptrs(u64 ns_ptrs[SU_NS_COUNT],
				const struct task_struct *task)
{
	const struct nsproxy *ns;

	memset(ns_ptrs, 0, sizeof(u64) * SU_NS_COUNT);
	if (!task) {
		return;
	}
	rcu_read_lock();
	ns = subuns_task_nsproxy(task);
	if (ns) {
		ns_ptrs[SU_NS_MNT - 1] =
			(u64)(unsigned long)subuns_nsproxy_mnt(ns);
		ns_ptrs[SU_NS_NET - 1] =
			(u64)(unsigned long)subuns_nsproxy_net(ns);
		ns_ptrs[SU_NS_UTS - 1] =
			(u64)(unsigned long)subuns_nsproxy_uts(ns);
		ns_ptrs[SU_NS_IPC - 1] =
			(u64)(unsigned long)subuns_nsproxy_ipc(ns);
		ns_ptrs[SU_NS_PID - 1] =
			(u64)(unsigned long)subuns_nsproxy_pid(ns);
		ns_ptrs[SU_NS_CGROUP - 1] =
			(u64)(unsigned long)subuns_nsproxy_cgroup(ns);
	}
	rcu_read_unlock();
}

static void subuns_register_new_ns(struct task_struct *task,
				   const u64 old_ns[SU_NS_COUNT])
{
	u64 cur_ns[SU_NS_COUNT];
	u64 init_ns[SU_NS_COUNT];
	struct su_ctl_req req;
	unsigned int i;

	if (!task || !subuns_ks.init_task) {
		return;
	}
	subuns_fill_ns_ptrs(cur_ns, task);
	subuns_fill_ns_ptrs(init_ns, subuns_ks.init_task);
	for (i = 0; i < SU_NS_COUNT; i++) {
		if (cur_ns[i] && cur_ns[i] != old_ns[i] &&
		    cur_ns[i] != init_ns[i]) {
			memset(&req, 0, sizeof(req));
			req.op = SU_CTL_REGISTER_NS;
			req.task_id = (u64)(unsigned long)task;
			req.extra = i + 1;
			req.args[0] = cur_ns[i];
			subuns_ctl_call(&req);
		}
	}
}

static bool subuns_check_kuid_kgid_mapped(kuid_t uid, kgid_t gid)
{
	struct su_ctl_req req;

	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_CHECK_INODE;
	req.task_id = (u64)(unsigned long)current;
	req.host_uid = from_kuid(&init_user_ns, uid);
	req.host_gid = from_kgid(&init_user_ns, gid);
	subuns_fill_ns_ptrs(req.ns_ptrs, current);
	return subuns_ctl_call(&req) == 1;
}

static __nocfi bool subuns_check_dentry_mapped(struct dentry *d)
{
	struct inode *inode;

	if (!d) {
		return false;
	}
	inode = d->d_inode;
	if (!inode) {
		return false;
	}
	return subuns_check_kuid_kgid_mapped(inode->i_uid, inode->i_gid);
}

static __nocfi bool subuns_check_inode_mapped(int dfd,
					      const char __user *upath,
					      int fd, int flags, bool by_fd)
{
	struct kstat st;
	int err;

	memset(&st, 0, sizeof(st));
	if (by_fd) {
		if (!subuns_ks.vfs_fstat || fd < 0) {
			return false;
		}
		err = subuns_ks.vfs_fstat(fd, &st);
	} else {
		if (!subuns_ks.vfs_fstatat || !upath) {
			return false;
		}
		err = subuns_ks.vfs_fstatat(dfd, upath, &st, flags);
	}
	if (err) {
		return false;
	}
	return subuns_check_kuid_kgid_mapped(st.uid, st.gid);
}

static bool subuns_extract_parent(const char *kpath, char *parent, size_t cap)
{
	size_t len;

	len = strnlen(kpath, cap);
	if (len == 0 || len >= cap) {
		return false;
	}
	memcpy(parent, kpath, len + 1);
	while (len > 1 && parent[len - 1] == '/') {
		parent[--len] = '\0';
	}
	while (len > 0 && parent[len - 1] != '/') {
		len--;
	}
	if (len == 0) {
		parent[0] = '.';
		parent[1] = '\0';
	} else if (len == 1) {
		parent[1] = '\0';
	} else {
		parent[len - 1] = '\0';
	}
	return true;
}

static __nocfi bool subuns_check_parent_mapped(const char *kpath)
{
	char parent[256];
	struct path pp;
	bool ok;

	if (!subuns_ks.kern_path || !subuns_ks.path_put) {
		return false;
	}
	if (!subuns_extract_parent(kpath, parent, sizeof(parent))) {
		return false;
	}
	if (subuns_ks.kern_path(parent, LOOKUP_FOLLOW, &pp) != 0) {
		return false;
	}
	ok = subuns_check_dentry_mapped(pp.dentry);
	subuns_ks.path_put(&pp);
	return ok;
}

static __nocfi bool subuns_check_kpath_mapped(const char *kpath)
{
	struct path p;
	struct path cp;
	struct cred *tmp;
	const struct cred *old;
	int err;

	if (!kpath || !kpath[0] || !subuns_ks.kern_path || !subuns_ks.path_put) {
		return false;
	}
	err = subuns_ks.kern_path(kpath, LOOKUP_FOLLOW, &p);
	if (err == 0) {
		bool ok = subuns_check_dentry_mapped(p.dentry);

		subuns_ks.path_put(&p);
		return ok;
	}
	if (err != -EACCES && err != -ENOENT) {
		return false;
	}
	if (!subuns_check_parent_mapped(kpath)) {
		return false;
	}

	tmp = subuns_prepare_cap_cred(1ULL << CAP_DAC_READ_SEARCH);
	if (!tmp) {
		return false;
	}
	old = subuns_override_creds(tmp);
	err = subuns_ks.kern_path(kpath, LOOKUP_FOLLOW, &cp);
	subuns_revert_creds(old);
	subuns_put_cred(tmp);

	if (err == -ENOENT) {
		return true;
	}
	if (err == 0) {
		bool ok = subuns_check_dentry_mapped(cp.dentry);

		subuns_ks.path_put(&cp);
		return ok;
	}
	return false;
}

static __nocfi bool subuns_check_upath_retry(int dfd, const char __user *upath,
					     int follow_flags,
					     bool allow_create)
{
	struct kstat st;
	char kpath[128];
	struct cred *tmp;
	const struct cred *old;
	long n;
	int err;

	if (!upath || !subuns_ks.vfs_fstatat) {
		return false;
	}
	memset(&st, 0, sizeof(st));
	err = subuns_ks.vfs_fstatat(dfd, upath, &st, follow_flags);
	if (err == 0) {
		return subuns_check_kuid_kgid_mapped(st.uid, st.gid);
	}
	if (err != -EACCES && err != -ENOENT) {
		return false;
	}
	n = strncpy_from_user(kpath, upath, sizeof(kpath));
	if (n <= 0 || n >= (long)sizeof(kpath)) {
		return false;
	}
	if (kpath[0] == '/' || dfd == AT_FDCWD) {
		if (!subuns_check_parent_mapped(kpath)) {
			return false;
		}
	} else {
		if (dfd < 0 ||
		    !subuns_check_inode_mapped(-1, NULL, dfd, 0, true)) {
			return false;
		}
		if (subuns_has_dotdot(kpath)) {
			char dbuf[128];
			char joined[256];
			char *dp;
			int jlen;

			if (!subuns_fd_dpath((unsigned int)dfd, dbuf,
					     sizeof(dbuf), &dp, NULL)) {
				return false;
			}
			jlen = snprintf(joined, sizeof(joined), "%s/%s",
					dp, kpath);
			if (jlen <= 0 || jlen >= (int)sizeof(joined)) {
				return false;
			}
			if (!subuns_check_kpath_mapped(joined)) {
				return false;
			}
		} else if (allow_create && strchr(kpath, '/')) {
			char dbuf[128];
			char joined[256];
			char *dp;
			int jlen;

			if (subuns_fd_dpath((unsigned int)dfd, dbuf,
					    sizeof(dbuf), &dp, NULL)) {
				jlen = snprintf(joined, sizeof(joined), "%s/%s",
						dp, kpath);
				if (jlen > 0 && jlen < (int)sizeof(joined) &&
				    !subuns_check_parent_mapped(joined)) {
					return false;
				}
			}
		}
	}

	tmp = subuns_prepare_cap_cred(1ULL << CAP_DAC_READ_SEARCH);
	if (!tmp) {
		return false;
	}
	old = subuns_override_creds(tmp);
	memset(&st, 0, sizeof(st));
	err = subuns_ks.vfs_fstatat(dfd, upath, &st, follow_flags);
	subuns_revert_creds(old);
	subuns_put_cred(tmp);

	if (err == 0) {
		return subuns_check_kuid_kgid_mapped(st.uid, st.gid);
	}
	if (err == -ENOENT) {
		return allow_create;
	}
	return false;
}

static bool subuns_fstype_allowed(const char __user *ufstype)
{
	static const char *const allow[] = {
		"tmpfs", "proc", "sysfs", "devpts", "ramfs",
		"cgroup", "cgroup2", "mqueue", "overlay",
		"fuse", "fusectl", "autofs",
	};
	char buf[32];
	long n;
	size_t i;

	if (!ufstype) {
		return false;
	}
	n = strncpy_from_user(buf, ufstype, sizeof(buf));
	if (n <= 0 || n >= (long)sizeof(buf)) {
		return false;
	}
	for (i = 0; i < ARRAY_SIZE(allow); i++) {
		if (strcmp(buf, allow[i]) == 0) {
			return true;
		}
	}
	return false;
}

static __nocfi bool subuns_remount_allowed(const struct pt_regs *regs)
{
	const char __user *utarget = (const char __user *)regs->regs[1];
	unsigned long req_f = regs->regs[3];
	char target[256];
	struct path p;
	long n;
	int mf;

	if (!utarget || !subuns_ks.kern_path || !subuns_ks.path_put) {
		return false;
	}
	n = strncpy_from_user(target, utarget, sizeof(target));
	if (n <= 0 || n >= (long)sizeof(target)) {
		return false;
	}
	if (subuns_ks.kern_path(target, LOOKUP_FOLLOW, &p) != 0) {
		return false;
	}
	mf = subuns_vfsmount_flags(p.mnt);
	subuns_ks.path_put(&p);
	if (mf < 0) {
		return false;
	}
	if ((mf & MNT_READONLY) && !(req_f & MS_RDONLY)) {
		return false;
	}
	if ((mf & MNT_NOSUID) && !(req_f & MS_NOSUID)) {
		return false;
	}
	if ((mf & MNT_NODEV) && !(req_f & MS_NODEV)) {
		return false;
	}
	if ((mf & MNT_NOEXEC) && !(req_f & MS_NOEXEC)) {
		return false;
	}
	return true;
}

static __nocfi bool subuns_overlay_opts_mapped(const char __user *udata)
{
	char *buf;
	char *cur;
	char *opt;
	unsigned int checked = 0;
	long n;

	if (!udata) {
		return false;
	}
	buf = kzalloc(512, GFP_KERNEL);
	if (!buf) {
		return false;
	}
	n = strncpy_from_user(buf, udata, 511);
	if (n <= 0 || n >= 511) {
		kfree(buf);
		return false;
	}
	buf[n] = '\0';
	cur = buf;
	while ((opt = strsep(&cur, ",")) != NULL) {
		if (strncmp(opt, "lowerdir=", 9) == 0) {
			const char *s = opt + 9;

			if (!*s) {
				kfree(buf);
				return false;
			}
			while (*s) {
				char path[256];
				size_t pi = 0;

				while (*s && *s != ':') {
					if (*s == '\\' && s[1]) {
						s++;
					}
					if (pi + 1 >= sizeof(path)) {
						kfree(buf);
						return false;
					}
					path[pi++] = *s++;
				}
				path[pi] = '\0';
				if (pi == 0 ||
				    !subuns_check_kpath_mapped(path)) {
					kfree(buf);
					return false;
				}
				checked++;
				if (*s == ':') {
					s++;
					if (!*s) {
						kfree(buf);
						return false;
					}
				}
			}
		} else if (strncmp(opt, "upperdir=", 9) == 0) {
			const char *val = opt + 9;

			if (!*val || !subuns_check_kpath_mapped(val)) {
				kfree(buf);
				return false;
			}
			checked++;
		} else if (strncmp(opt, "workdir=", 8) == 0) {
			const char *val = opt + 8;

			if (!*val || !subuns_check_kpath_mapped(val)) {
				kfree(buf);
				return false;
			}
			checked++;
		}
	}
	kfree(buf);
	return checked > 0;
}

static bool subuns_mount_allowed(const struct pt_regs *regs, unsigned int scno)
{
	switch (scno) {
	case __NR_mount: {
		unsigned long flags = regs->regs[3];

		if (flags & MS_REMOUNT) {
			return subuns_remount_allowed(regs);
		}
		if (flags & (MS_BIND | MS_MOVE | MS_SHARED | MS_PRIVATE |
			     MS_SLAVE | MS_UNBINDABLE)) {
			return true;
		}
		return subuns_fstype_allowed((const char __user *)regs->regs[2]);
	}
	case __NR_fsopen:
		return subuns_fstype_allowed((const char __user *)regs->regs[0]);
	case __NR_umount2:
	case __NR_pivot_root:
	case __NR_open_tree:
	case __NR_move_mount:
	case __NR_fsconfig:
	case __NR_fsmount:
	case __NR_fspick:
	case __NR_mount_setattr:
		return true;
	default:
		return false;
	}
}

static bool subuns_is_overlay_mount(const struct pt_regs *regs,
				    unsigned int scno)
{
	char fs[16];
	const char __user *ufs;
	long n;

	if (scno == __NR_mount) {
		ufs = (const char __user *)regs->regs[2];
	} else if (scno == __NR_fsopen) {
		ufs = (const char __user *)regs->regs[0];
	} else {
		return false;
	}
	if (!ufs) {
		return false;
	}
	n = strncpy_from_user(fs, ufs, sizeof(fs));
	return n > 0 && n < (long)sizeof(fs) && strcmp(fs, "overlay") == 0;
}

static bool subuns_parse_uint(const char *s, unsigned int *out)
{
	unsigned int val = 0;

	if (!s || !*s) {
		return false;
	}
	while (*s) {
		if (*s < '0' || *s > '9') {
			return false;
		}
		if (val > (UINT_MAX / 10U)) {
			return false;
		}
		val = val * 10U + (unsigned int)(*s - '0');
		s++;
	}
	*out = val;
	return true;
}

static bool subuns_has_dotdot(const char *path)
{
	const char *p = path;

	while (*p) {
		if (p[0] == '.' && p[1] == '.' &&
		    (p[2] == '\0' || p[2] == '/') &&
		    (p == path || p[-1] == '/')) {
			return true;
		}
		p++;
	}
	return false;
}

static __nocfi bool subuns_fd_dpath(unsigned int fd, char *buf, size_t cap,
				    char **out, bool *is_proc_out)
{
	struct file *f;
	char *p;

	if (!subuns_ks.fget_raw || !subuns_ks.fput) {
		return false;
	}
	f = subuns_ks.fget_raw(fd);
	if (!f) {
		return false;
	}
	if (is_proc_out) {
		*is_proc_out = f->f_path.mnt && f->f_path.mnt->mnt_sb &&
			       f->f_path.mnt->mnt_sb->s_magic == PROC_SUPER_MAGIC;
	}
	p = d_path(&f->f_path, buf, (int)cap);
	if (IS_ERR(p)) {
		subuns_ks.fput(f);
		return false;
	}
	memmove(buf, p, strlen(p) + 1);
	subuns_ks.fput(f);
	*out = buf;
	return true;
}

static __nocfi bool subuns_fd_is_proc_sys_net(unsigned int fd)
{
	static const char p1[] = "/proc/sys/net";
	static const char p2[] = "/sys/net";
	const size_t l1 = sizeof(p1) - 1;
	const size_t l2 = sizeof(p2) - 1;
	bool is_proc = false;
	char buf[128];
	char *p;

	if (!subuns_fd_dpath(fd, buf, sizeof(buf), &p, &is_proc) || !is_proc) {
		return false;
	}
	if (strncmp(p, p1, l1) == 0 && (p[l1] == '\0' || p[l1] == '/')) {
		return true;
	}
	if (strncmp(p, p2, l2) == 0 && (p[l2] == '\0' || p[l2] == '/')) {
		return true;
	}
	return false;
}

static __nocfi bool subuns_is_proc_sys_net(unsigned int scno, u64 orig_x0,
					   const struct pt_regs *regs)
{
	static const char prefix[] = "/proc/sys/net/";
	static const char self_fd[] = "/proc/self/fd/";
	static const char thrd_fd[] = "/proc/thread-self/fd/";
	const size_t plen = sizeof(prefix) - 1;
	const size_t sflen = sizeof(self_fd) - 1;
	const size_t tflen = sizeof(thrd_fd) - 1;

	if (scno == __NR_openat || scno == __NR_openat2) {
		char path[128];
		char dbuf[128];
		char *dp;
		const char __user *upath = (const char __user *)regs->regs[1];
		unsigned int target_fd = 0;
		long n;

		if (!upath) {
			return false;
		}
		n = strncpy_from_user(path, upath, sizeof(path));
		if (n < 0 || n >= (long)sizeof(path)) {
			return false;
		}
		if (n >= (long)plen && strncmp(path, prefix, plen) == 0) {
			return true;
		}
		if (n == 0 && (int)orig_x0 >= 0) {
			return subuns_fd_is_proc_sys_net((unsigned int)orig_x0);
		}
		if (n > (long)sflen && strncmp(path, self_fd, sflen) == 0 &&
		    subuns_parse_uint(path + sflen, &target_fd)) {
			return subuns_fd_is_proc_sys_net(target_fd);
		}
		if (n > (long)tflen && strncmp(path, thrd_fd, tflen) == 0 &&
		    subuns_parse_uint(path + tflen, &target_fd)) {
			return subuns_fd_is_proc_sys_net(target_fd);
		}
		if ((int)orig_x0 >= 0 && subuns_parse_uint(path, &target_fd)) {
			bool is_proc = false;

			if (subuns_fd_dpath((unsigned int)orig_x0, dbuf,
					    sizeof(dbuf), &dp, &is_proc) &&
			    is_proc) {
				size_t dlen = strlen(dp);

				if (dlen >= 3 &&
				    strcmp(dp + dlen - 3, "/fd") == 0) {
					return subuns_fd_is_proc_sys_net(target_fd);
				}
			}
		}
		if ((int)orig_x0 >= 0 && !subuns_has_dotdot(path) &&
		    subuns_fd_is_proc_sys_net((unsigned int)orig_x0)) {
			return true;
		}
		return false;
	}
	if (scno == __NR_write || scno == __NR_pwrite64) {
		return subuns_fd_is_proc_sys_net((unsigned int)orig_x0);
	}
	return false;
}

static void subuns_mark_guest_task(struct task_struct *task, gfp_t gfp)
{
	void *old;

	old = xa_store(&g_guest_tasks, (unsigned long)task, (void *)1UL, gfp);
	if (!xa_is_err(old) && !old) {
		atomic_inc(&g_guest_count);
	}
}

static __nocfi void
subuns_do_bridge_clone(subuns_invoke_t orig_invoke, struct pt_regs *regs,
		       unsigned int scno, u64 sc_nr,
		       const void *syscall_table, bool new_userns)
{
	struct subuns_pending_clone *pc;
	struct cred *tmp;
	const struct cred *old;

	pc = kzalloc(sizeof(*pc), GFP_KERNEL);
	if (!pc) {
		regs->regs[0] = (u64)-ENOMEM;
		return;
	}
	pc->new_userns = new_userns;
	pc->orig_cred = subuns_get_cred(subuns_read_real_cred(current));
	subuns_fill_ns_ptrs(pc->old_ns, current);

	tmp = subuns_prepare_cap_cred(1ULL << CAP_SYS_ADMIN);
	if (!tmp) {
		subuns_put_cred(pc->orig_cred);
		kfree(pc);
		regs->regs[0] = (u64)-ENOMEM;
		return;
	}
	old = subuns_override_creds(tmp);
	xa_store(&g_clone_pending, (unsigned long)current, pc, GFP_KERNEL);
	orig_invoke(regs, scno, sc_nr, syscall_table);
	xa_erase(&g_clone_pending, (unsigned long)current);
	subuns_revert_creds(old);
	subuns_put_cred(tmp);
	subuns_put_cred(pc->orig_cred);
	kfree(pc);
}

static __nocfi void
subuns_handle_unshare_userns(subuns_invoke_t orig_invoke, struct pt_regs *regs,
			     unsigned int scno, u64 sc_nr,
			     const void *syscall_table, bool is_guest)
{
	u64 old_ns[SU_NS_COUNT];
	struct su_ctl_req req;
	u64 flags = regs->regs[0];
	u64 rem = flags & ~((u64)CLONE_NEWUSER);
	su_s64 rc;

	if (!subuns_task_fs_single(current)) {
		regs->regs[0] = (u64)-EINVAL;
		return;
	}
	if (subuns_mem_ensure_awake() < 0) {
		regs->regs[0] = (u64)-ENOMEM;
		return;
	}
	subuns_mem_ensure_headroom();
	subuns_fill_ns_ptrs(old_ns, current);

	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_UNSHARE_USERNS;
	req.task_id = (u64)(unsigned long)current;
	req.host_uid = from_kuid(&init_user_ns, current_uid());
	req.host_gid = from_kgid(&init_user_ns, current_gid());
	memcpy(req.ns_ptrs, old_ns, sizeof(old_ns));
	rc = subuns_ctl_call(&req);
	if (rc < 0) {
		regs->regs[0] = (u64)rc;
		return;
	}
	if (!is_guest) {
		subuns_mark_guest_task(current, GFP_KERNEL);
	}
	if (rem == 0) {
		regs->regs[0] = 0;
		return;
	}
	regs->regs[0] = rem;
	subuns_invoke_with_cap(orig_invoke, regs, scno, sc_nr, syscall_table,
			       1ULL << CAP_SYS_ADMIN);
	if ((long)regs->regs[0] == 0) {
		subuns_register_new_ns(current, old_ns);
	}
}

static int subuns_copy_clone_args_from_user(struct kernel_clone_args *kargs,
					   struct clone_args __user *uargs,
					   size_t usize)
{
	struct clone_args args;
	pid_t *kset_tid = kargs->set_tid;
	int err;

	if (unlikely(usize > PAGE_SIZE)) {
		return -E2BIG;
	}
	if (unlikely(usize < CLONE_ARGS_SIZE_VER0)) {
		return -EINVAL;
	}
	err = copy_struct_from_user(&args, sizeof(args), uargs, usize);
	if (err) {
		return err;
	}
	if (unlikely(args.set_tid_size > MAX_PID_NS_LEVEL)) {
		return -EINVAL;
	}
	if (unlikely(!args.set_tid && args.set_tid_size > 0)) {
		return -EINVAL;
	}
	if (unlikely(args.set_tid && args.set_tid_size == 0)) {
		return -EINVAL;
	}
	if (unlikely((args.exit_signal & ~((u64)CSIGNAL)) ||
		     !valid_signal(args.exit_signal))) {
		return -EINVAL;
	}
	if ((args.flags & CLONE_INTO_CGROUP) &&
	    (args.cgroup > INT_MAX || usize < CLONE_ARGS_SIZE_VER2)) {
		return -EINVAL;
	}

	memset(kargs, 0, sizeof(*kargs));
	kargs->flags = args.flags;
	kargs->pidfd = u64_to_user_ptr(args.pidfd);
	kargs->child_tid = u64_to_user_ptr(args.child_tid);
	kargs->parent_tid = u64_to_user_ptr(args.parent_tid);
	kargs->exit_signal = args.exit_signal;
	kargs->stack = args.stack;
	kargs->stack_size = args.stack_size;
	kargs->tls = args.tls;
	kargs->set_tid_size = args.set_tid_size;
	kargs->cgroup = args.cgroup;

	if (args.set_tid &&
	    copy_from_user(kset_tid, u64_to_user_ptr(args.set_tid),
			   kargs->set_tid_size * sizeof(pid_t))) {
		return -EFAULT;
	}
	kargs->set_tid = kset_tid;
	return 0;
}

static bool subuns_clone3_args_valid(struct kernel_clone_args *kargs)
{
	if (kargs->flags &
	    ~(CLONE_LEGACY_FLAGS | CLONE_CLEAR_SIGHAND | CLONE_INTO_CGROUP)) {
		return false;
	}
	if (kargs->flags & (CLONE_DETACHED | (CSIGNAL & (~CLONE_NEWTIME)))) {
		return false;
	}
	if ((kargs->flags & (CLONE_SIGHAND | CLONE_CLEAR_SIGHAND)) ==
	    (CLONE_SIGHAND | CLONE_CLEAR_SIGHAND)) {
		return false;
	}
	if ((kargs->flags & (CLONE_THREAD | CLONE_PARENT)) &&
	    kargs->exit_signal) {
		return false;
	}
	if (kargs->stack == 0) {
		if (kargs->stack_size > 0) {
			return false;
		}
	} else {
		if (kargs->stack_size == 0) {
			return false;
		}
		if (!access_ok((void __user *)kargs->stack,
			       kargs->stack_size)) {
			return false;
		}
#ifndef CONFIG_STACK_GROWSUP
		kargs->stack += kargs->stack_size;
#endif
	}
	return true;
}

static __nocfi noinline long
subuns_exec_kernel_clone(struct kernel_clone_args *kargs, bool new_userns,
			 bool bridge_cap)
{
	struct subuns_pending_clone *pc;
	struct cred *tmp = NULL;
	const struct cred *old = NULL;
	long ret;

	pc = kzalloc(sizeof(*pc), GFP_KERNEL);
	if (!pc) {
		return -ENOMEM;
	}
	pc->new_userns = new_userns;
	subuns_fill_ns_ptrs(pc->old_ns, current);

	if (bridge_cap) {
		pc->orig_cred = subuns_get_cred(subuns_read_real_cred(current));
		tmp = subuns_prepare_cap_cred(1ULL << CAP_SYS_ADMIN);
		if (!tmp) {
			subuns_put_cred(pc->orig_cred);
			kfree(pc);
			return -ENOMEM;
		}
		old = subuns_override_creds(tmp);
	}

	xa_store(&g_clone_pending, (unsigned long)current, pc, GFP_KERNEL);
	ret = (long)subuns_ks.kernel_clone(kargs);
	xa_erase(&g_clone_pending, (unsigned long)current);

	if (bridge_cap) {
		subuns_revert_creds(old);
		subuns_put_cred(tmp);
		subuns_put_cred(pc->orig_cred);
	}
	kfree(pc);
	return ret;
}

static __nocfi noinline bool subuns_handle_clone3_userns(struct pt_regs *regs)
{
	struct kernel_clone_args kargs;
	pid_t set_tid[MAX_PID_NS_LEVEL];
	int err;

	kargs.set_tid = set_tid;
	err = subuns_copy_clone_args_from_user(&kargs,
					       (struct clone_args __user *)regs->regs[0],
					       (size_t)regs->regs[1]);
	if (err) {
		return false;
	}
	if (!(kargs.flags & CLONE_NEWUSER)) {
		return false;
	}
	if (kargs.flags & (CLONE_THREAD | CLONE_FS | CLONE_SIGHAND)) {
		regs->regs[0] = (u64)-EINVAL;
		return true;
	}
	if (!subuns_clone3_args_valid(&kargs)) {
		regs->regs[0] = (u64)-EINVAL;
		return true;
	}
	if (subuns_mem_ensure_awake() < 0) {
		regs->regs[0] = (u64)-ENOMEM;
		return true;
	}
	subuns_mem_ensure_headroom();

	kargs.flags &= ~((u64)CLONE_NEWUSER);
	regs->regs[0] = (u64)subuns_exec_kernel_clone(
		&kargs, true, (kargs.flags & SU_CLONE_OTHER_NS) != 0);
	return true;
}

static __nocfi noinline void subuns_do_bridge_clone3(struct pt_regs *regs)
{
	struct kernel_clone_args kargs;
	pid_t set_tid[MAX_PID_NS_LEVEL];
	int err;

	if (!regs->regs[0]) {
		regs->regs[0] = (u64)-EFAULT;
		return;
	}
	kargs.set_tid = set_tid;
	err = subuns_copy_clone_args_from_user(&kargs,
					       (struct clone_args __user *)regs->regs[0],
					       (size_t)regs->regs[1]);
	if (err) {
		regs->regs[0] = (u64)err;
		return;
	}
	if ((kargs.flags & CLONE_NEWUSER) ||
	    !subuns_clone3_args_valid(&kargs)) {
		regs->regs[0] = (u64)-EINVAL;
		return;
	}
	regs->regs[0] = (u64)subuns_exec_kernel_clone(
		&kargs, false, (kargs.flags & SU_CLONE_OTHER_NS) != 0);
}

static __nocfi bool
subuns_handle_clone_userns(subuns_invoke_t orig_invoke, struct pt_regs *regs,
			   unsigned int scno, u64 sc_nr,
			   const void *syscall_table)
{
	u64 orig_flags = 0;
	u64 stripped;

	if (scno == __NR_clone) {
		orig_flags = regs->regs[0];
		if (!(orig_flags & CLONE_NEWUSER)) {
			return false;
		}
		if (orig_flags & CLONE_THREAD) {
			regs->regs[0] = (u64)-EINVAL;
			return true;
		}
		if (subuns_mem_ensure_awake() < 0) {
			regs->regs[0] = (u64)-ENOMEM;
			return true;
		}
		subuns_mem_ensure_headroom();
		stripped = orig_flags & ~((u64)CLONE_NEWUSER);
		regs->regs[0] = stripped;
		if (stripped & SU_CLONE_OTHER_NS) {
			subuns_do_bridge_clone(orig_invoke, regs, scno, sc_nr,
					       syscall_table, true);
		} else {
			struct subuns_pending_clone *pc;

			pc = kzalloc(sizeof(*pc), GFP_KERNEL);
			if (!pc) {
				regs->regs[0] = (u64)-ENOMEM;
				return true;
			}
			pc->new_userns = true;
			subuns_fill_ns_ptrs(pc->old_ns, current);
			xa_store(&g_clone_pending, (unsigned long)current, pc,
				 GFP_KERNEL);
			orig_invoke(regs, scno, sc_nr, syscall_table);
			xa_erase(&g_clone_pending, (unsigned long)current);
			kfree(pc);
		}
		return true;
	}

	if (scno == __NR_clone3 && regs->regs[0]) {
		return subuns_handle_clone3_userns(regs);
	}

	return false;
}

static long __nocfi subuns_validate_cap_hdr(struct pt_regs *regs, bool is_set,
					    u64 *target_task_id_out)
{
	struct subuns_cap_header hdr;

	if (!regs->regs[0]) {
		return -EFAULT;
	}
	if (copy_from_user(&hdr, (void __user *)regs->regs[0], sizeof(hdr))) {
		return -EFAULT;
	}
	if (hdr.version != 0x20080522U && hdr.version != 0x20071026U &&
	    hdr.version != 0x19980330U) {
		hdr.version = 0x20080522U;
		if (copy_to_user((void __user *)regs->regs[0], &hdr,
				 sizeof(hdr))) {
			return -EFAULT;
		}
		if (!is_set && !regs->regs[1]) {
			return 2;
		}
		return -EINVAL;
	}
	if (hdr.pid != 0 && hdr.pid != task_pid_vnr(current)) {
		struct task_struct *target;
		bool is_target_guest;

		if (is_set) {
			return -EPERM;
		}
		if (!subuns_ks.find_task_by_vpid) {
			return -ESRCH;
		}
		rcu_read_lock();
		target = subuns_ks.find_task_by_vpid(hdr.pid);
		if (!target) {
			rcu_read_unlock();
			return -ESRCH;
		}
		is_target_guest = subuns_is_guest_task(target);
		if (is_target_guest && target_task_id_out) {
			*target_task_id_out = (u64)(unsigned long)target;
		}
		rcu_read_unlock();
		if (!is_target_guest) {
			return 1;
		}
	}
	return 0;
}

static void subuns_translate_stat_out(unsigned int scno,
				      const struct pt_regs *regs,
				      bool is_guest, u64 stat_mnt)
{
	struct su_ctl_req req;

	if (!is_guest && stat_mnt == 0) {
		return;
	}
	if (scno == __NR_newfstatat || scno == __NR_fstat) {
		struct stat __user *ust =
			(struct stat __user *)((scno == __NR_fstat) ?
					       regs->regs[1] : regs->regs[2]);
		u32 uid = 0;
		u32 gid = 0;

		if (!ust) {
			return;
		}
		if (get_user(uid, &ust->st_uid) ||
		    get_user(gid, &ust->st_gid)) {
			return;
		}
		memset(&req, 0, sizeof(req));
		req.op = SU_CTL_TRANSLATE_UID;
		req.task_id = is_guest ? (u64)(unsigned long)current : 0;
		req.args[0] = stat_mnt;
		req.out_u32[0] = uid;
		req.out_u32[1] = gid;
		if (is_guest) {
			subuns_fill_ns_ptrs(req.ns_ptrs, current);
		}
		if (subuns_ctl_call(&req) == 0) {
			if (req.out_u32[0] != uid) {
				(void)put_user(req.out_u32[0], &ust->st_uid);
			}
			if (req.out_u32[1] != gid) {
				(void)put_user(req.out_u32[1], &ust->st_gid);
			}
		}
	} else if (scno == __NR_statx) {
		struct statx __user *ustx =
			(struct statx __user *)regs->regs[4];
		u32 uid = 0;
		u32 gid = 0;

		if (!ustx) {
			return;
		}
		if (get_user(uid, &ustx->stx_uid) ||
		    get_user(gid, &ustx->stx_gid)) {
			return;
		}
		memset(&req, 0, sizeof(req));
		req.op = SU_CTL_TRANSLATE_UID;
		req.task_id = is_guest ? (u64)(unsigned long)current : 0;
		req.args[0] = stat_mnt;
		req.out_u32[0] = uid;
		req.out_u32[1] = gid;
		if (is_guest) {
			subuns_fill_ns_ptrs(req.ns_ptrs, current);
		}
		if (subuns_ctl_call(&req) == 0) {
			if (req.out_u32[0] != uid) {
				(void)put_user(req.out_u32[0], &ustx->stx_uid);
			}
			if (req.out_u32[1] != gid) {
				(void)put_user(req.out_u32[1], &ustx->stx_gid);
			}
		}
	}
}

static void subuns_translate_msghdr_cmsgs(struct user_msghdr __user *umsg)
{
	struct user_msghdr mh;
	struct su_ctl_req req;
	size_t total;
	size_t off = 0;
	unsigned int steps = 0;

	if (!umsg) {
		return;
	}
	if (copy_from_user(&mh, umsg, sizeof(mh))) {
		return;
	}
	if (!mh.msg_control || mh.msg_controllen < sizeof(struct cmsghdr)) {
		return;
	}
	total = mh.msg_controllen;
	if (total > 65536UL) {
		total = 65536UL;
	}
	while (steps < 64U && off + sizeof(struct cmsghdr) <= total) {
		struct cmsghdr __user *ucmsg =
			(struct cmsghdr __user *)((char __user *)mh.msg_control + off);
		struct cmsghdr ch;
		size_t step;

		if (copy_from_user(&ch, ucmsg, sizeof(ch))) {
			break;
		}
		if (ch.cmsg_len < sizeof(struct cmsghdr) ||
		    ch.cmsg_len > total - off) {
			break;
		}
		if (ch.cmsg_level == SOL_SOCKET &&
		    ch.cmsg_type == SCM_CREDENTIALS &&
		    ch.cmsg_len >= CMSG_LEN(sizeof(struct subuns_ucred))) {
			struct subuns_ucred __user *ucred_ptr =
				(struct subuns_ucred __user *)((char __user *)ucmsg +
							       sizeof(struct cmsghdr));
			struct subuns_ucred uc;

			if (!copy_from_user(&uc, ucred_ptr, sizeof(uc))) {
				u32 orig_uid = uc.uid;
				u32 orig_gid = uc.gid;

				memset(&req, 0, sizeof(req));
				req.op = SU_CTL_TRANSLATE_UID;
				req.task_id = (u64)(unsigned long)current;
				req.out_u32[0] = orig_uid;
				req.out_u32[1] = orig_gid;
				subuns_fill_ns_ptrs(req.ns_ptrs, current);
				if (subuns_ctl_call(&req) == 0 &&
				    (req.out_u32[0] != orig_uid ||
				     req.out_u32[1] != orig_gid)) {
					uc.uid = req.out_u32[0];
					uc.gid = req.out_u32[1];
					(void)copy_to_user(ucred_ptr, &uc,
							   sizeof(uc));
				}
			}
		}
		step = CMSG_ALIGN(ch.cmsg_len);
		if (step == 0 || step > total - off) {
			break;
		}
		off += step;
		steps++;
	}
}

static void subuns_translate_recvmmsg(struct mmsghdr __user *umm, long count)
{
	long i;

	if (!umm || count <= 0) {
		return;
	}
	if (count > 1024) {
		count = 1024;
	}
	for (i = 0; i < count; i++) {
		subuns_translate_msghdr_cmsgs(&umm[i].msg_hdr);
	}
}

static void subuns_translate_peergroups(u32 __user *ugids,
					const int __user *opt_len_ptr)
{
	struct su_ctl_req req;
	int olen = 0;
	unsigned int ng;
	unsigned int i;

	if (!ugids || !opt_len_ptr) {
		return;
	}
	if (get_user(olen, opt_len_ptr) || olen <= 0) {
		return;
	}
	ng = (unsigned int)olen / sizeof(u32);
	if (ng > 64U) {
		ng = 64U;
	}
	for (i = 0; i < ng; i++) {
		u32 g = 0;

		if (get_user(g, &ugids[i])) {
			break;
		}
		memset(&req, 0, sizeof(req));
		req.op = SU_CTL_TRANSLATE_UID;
		req.task_id = (u64)(unsigned long)current;
		req.out_u32[0] = 0;
		req.out_u32[1] = g;
		subuns_fill_ns_ptrs(req.ns_ptrs, current);
		if (subuns_ctl_call(&req) == 0 && req.out_u32[1] != g) {
			(void)put_user(req.out_u32[1], &ugids[i]);
		}
	}
}

static __nocfi long subuns_check_task_access(unsigned int scno,
					     const struct pt_regs *regs)
{
	pid_t pid = 0;
	u32 extra = 0;
	struct task_struct *target;
	u64 target_id = 0;
	bool is_target_guest = false;
	struct su_ctl_req req;
	su_s64 rc;

	if (!subuns_ks.find_task_by_vpid) {
		return 0;
	}
	if (scno == __NR_kill || scno == __NR_tkill) {
		pid = (pid_t)regs->regs[0];
		extra = 0;
	} else if (scno == __NR_tgkill) {
		pid_t tgid = (pid_t)regs->regs[0];
		pid_t tid = (pid_t)regs->regs[1];

		if (tgid <= 0) {
			return 0;
		}
		pid = tid > 0 ? tid : tgid;
		extra = 0;
	} else if (scno == __NR_ptrace) {
		unsigned long request = regs->regs[0];

		if (request != PTRACE_ATTACH && request != PTRACE_SEIZE) {
			return 0;
		}
		pid = (pid_t)regs->regs[1];
		extra = 1;
	} else if (scno == __NR_process_vm_readv ||
		   scno == __NR_process_vm_writev) {
		pid = (pid_t)regs->regs[0];
		extra = 1;
	} else {
		return 0;
	}
	if (pid <= 0) {
		return 0;
	}
	rcu_read_lock();
	target = subuns_ks.find_task_by_vpid(pid);
	if (target) {
		is_target_guest = subuns_is_guest_task(target);
		if (is_target_guest) {
			target_id = (u64)(unsigned long)target;
		}
	}
	rcu_read_unlock();
	if (!is_target_guest || !target_id) {
		return 0;
	}
	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_CHECK_TASK_ACCESS;
	req.task_id = (u64)(unsigned long)current;
	req.parent_id = target_id;
	req.extra = extra;
	rc = subuns_ctl_call(&req);
	if (rc < 0) {
		return (long)rc;
	}
	return 0;
}

static void subuns_copy_cap_in(struct su_ctl_req *req, struct pt_regs *regs)
{
	struct subuns_cap_data data[2];

	if (!regs->regs[1]) {
		return;
	}
	memset(data, 0, sizeof(data));
	if (!copy_from_user(data, (void __user *)regs->regs[1], sizeof(data))) {
		req->out_u32[0] = data[0].effective;
		req->out_u32[1] = data[0].permitted;
		req->out_u32[2] = data[0].inheritable;
		req->out_u32[3] = data[1].effective;
		req->out_u32[4] = data[1].permitted;
		req->out_u32[5] = data[1].inheritable;
	}
}

static long subuns_copy_cap_out(const struct su_ctl_req *req,
				struct pt_regs *regs)
{
	struct subuns_cap_data data[2];
	struct subuns_cap_header hdr;

	if (!regs->regs[0]) {
		return -EFAULT;
	}
	if (copy_from_user(&hdr, (void __user *)regs->regs[0], sizeof(hdr))) {
		return -EFAULT;
	}
	if (hdr.version != 0x20080522U && hdr.version != 0x20071026U &&
	    hdr.version != 0x19980330U) {
		hdr.version = 0x20080522U;
		if (copy_to_user((void __user *)regs->regs[0], &hdr,
				 sizeof(hdr))) {
			return -EFAULT;
		}
		if (!regs->regs[1]) {
			return 0;
		}
		return -EINVAL;
	}
	if (!regs->regs[1]) {
		return 0;
	}
	data[0].effective = req->out_u32[0];
	data[0].permitted = req->out_u32[1];
	data[0].inheritable = req->out_u32[2];
	data[1].effective = req->out_u32[3];
	data[1].permitted = req->out_u32[4];
	data[1].inheritable = req->out_u32[5];
	if (copy_to_user((void __user *)regs->regs[1], data,
			 hdr.version == 0x19980330U ?
			 sizeof(data[0]) : sizeof(data))) {
		return -EFAULT;
	}
	return 0;
}

static bool subuns_inode_cap_target(unsigned int scno,
				    const struct pt_regs *regs,
				    int *dfd_out, const char __user **path_out,
				    int *fd_out, int *flags_out,
				    bool *by_fd_out)
{
	switch (scno) {
	case __NR_fchmodat:
	case __NR_fchmodat2:
		*by_fd_out = false;
		*dfd_out = (int)regs->regs[0];
		*path_out = (const char __user *)regs->regs[1];
		*fd_out = -1;
		*flags_out = (scno == __NR_fchmodat2) ?
			     ((int)regs->regs[3] & AT_SYMLINK_NOFOLLOW) : 0;
		return true;
	case __NR_fchmod:
	case __NR_fsetxattr:
	case __NR_fremovexattr:
		*by_fd_out = true;
		*dfd_out = -1;
		*path_out = NULL;
		*fd_out = (int)regs->regs[0];
		*flags_out = 0;
		return true;
	case __NR_setxattr:
	case __NR_removexattr:
		*by_fd_out = false;
		*dfd_out = AT_FDCWD;
		*path_out = (const char __user *)regs->regs[0];
		*fd_out = -1;
		*flags_out = 0;
		return true;
	case __NR_lsetxattr:
	case __NR_lremovexattr:
		*by_fd_out = false;
		*dfd_out = AT_FDCWD;
		*path_out = (const char __user *)regs->regs[0];
		*fd_out = -1;
		*flags_out = AT_SYMLINK_NOFOLLOW;
		return true;
	default:
		return false;
	}
}

static __nocfi u64 subuns_fd_sock_net(unsigned int fd)
{
	struct file *f;
	void *snet = NULL;

	if (!subuns_ks.fget || !subuns_ks.fput || !subuns_lo.sock_net_ok) {
		return 0;
	}
	f = subuns_ks.fget(fd);
	if (!f) {
		return 0;
	}
	if (f->f_inode && S_ISSOCK(f->f_inode->i_mode) && f->private_data) {
		snet = subuns_socket_net(f->private_data, f);
	}
	subuns_ks.fput(f);
	return (u64)(unsigned long)snet;
}

static bool subuns_handle_setns_userns(subuns_invoke_t orig_invoke,
				       struct pt_regs *regs,
				       unsigned int scno, u64 sc_nr,
				       const void *syscall_table,
				       bool is_guest)
{
	struct su_ctl_req req;
	u64 old_ns[SU_NS_COUNT];
	u64 rem;
	u32 uid_ns = 0;
	su_s64 rc;

	if (scno != __NR_setns ||
	    ((regs->regs[1] & CLONE_NEWUSER) == 0 && regs->regs[1] != 0)) {
		return false;
	}
	if (subuns_proc_is_host_userns_fd((int)regs->regs[0])) {
		regs->regs[0] = (u64)(is_guest ? -EPERM : -EINVAL);
		return true;
	}
	if (!subuns_proc_get_userns_id((int)regs->regs[0], &uid_ns)) {
		return false;
	}
	if (!subuns_task_fs_single(current)) {
		regs->regs[0] = (u64)-EINVAL;
		return true;
	}

	subuns_fill_ns_ptrs(old_ns, current);
	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_SETNS;
	req.task_id = (u64)(unsigned long)current;
	req.extra = uid_ns;
	req.host_uid = from_kuid(&init_user_ns, current_euid());
	req.host_gid = from_kgid(&init_user_ns, current_egid());
	if (!is_guest && subuns_cred_has_cap(current_cred(), CAP_SYS_ADMIN)) {
		req.flags |= SU_CTL_F_HOST_CAP_SYS_ADMIN;
	}
	memcpy(req.ns_ptrs, old_ns, sizeof(old_ns));
	rc = subuns_ctl_call(&req);
	if (rc == 0 && !is_guest) {
		subuns_mark_guest_task(current, GFP_KERNEL);
	}
	rem = regs->regs[1] & ~((u64)CLONE_NEWUSER);
	if (rc < 0 || rem == 0) {
		regs->regs[0] = (u64)rc;
		return true;
	}
	regs->regs[1] = rem;
	subuns_invoke_with_cap(orig_invoke, regs, scno, sc_nr, syscall_table,
			       1ULL << CAP_SYS_ADMIN);
	if ((long)regs->regs[0] == 0) {
		subuns_register_new_ns(current, old_ns);
	}
	return true;
}

static bool __nocfi subuns_handle_ioctl_ns_get_userns(struct pt_regs *regs,
						      unsigned int scno,
						      bool is_guest)
{
	struct file *f;
	u64 ns_ptr = 0;
	u32 ns_kind = 0;
	struct su_ctl_req req;
	su_s64 rc;

	if (scno != __NR_ioctl || regs->regs[1] != NS_GET_USERNS ||
	    !subuns_ks.fget || !subuns_ks.fput) {
		return false;
	}
	f = subuns_ks.fget((unsigned int)regs->regs[0]);
	if (!f) {
		return false;
	}
	if (!subuns_nsfs_file_info(f, &ns_ptr, &ns_kind)) {
		subuns_ks.fput(f);
		return false;
	}
	subuns_ks.fput(f);
	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_GET_OWNER_USERNS;
	req.task_id = (u64)(unsigned long)current;
	req.extra = ns_kind;
	req.args[0] = ns_ptr;
	subuns_fill_ns_ptrs(req.ns_ptrs, current);
	rc = subuns_ctl_call(&req);
	if (rc < 0) {
		if (is_guest) {
			regs->regs[0] = (u64)-EPERM;
			return true;
		}
		return false;
	}
	regs->regs[0] = (u64)subuns_proc_open_userns_fd(req.out_u32[0],
							 O_CLOEXEC);
	return true;
}

static __nocfi void subuns_invoke_syscall_inner(struct pt_regs *regs,
						unsigned int scno,
						u64 sc_nr,
						const void *syscall_table)
{
	subuns_invoke_t orig_invoke;
	struct su_ctl_req req;
	bool is_guest;
	su_s64 rc;

	orig_invoke = (subuns_invoke_t)READ_ONCE(subuns_orig_invoke_fn);
	if (!orig_invoke) {
		return;
	}
	if (!g_ctl_ready) {
		orig_invoke(regs, scno, sc_nr, syscall_table);
		return;
	}

	is_guest = subuns_is_guest_task(current);

	if (!is_guest) {
		if (scno == __NR_delete_module) {
			orig_invoke(regs, scno, sc_nr, syscall_table);
			return;
		}
		if (scno == __NR_unshare && (regs->regs[0] & CLONE_NEWUSER)) {
			subuns_handle_unshare_userns(orig_invoke, regs, scno,
						     sc_nr, syscall_table,
						     false);
			return;
		}
		if ((scno == __NR_clone || scno == __NR_clone3) &&
		    subuns_handle_clone_userns(orig_invoke, regs, scno, sc_nr,
					       syscall_table)) {
			return;
		}
		if (subuns_proc_try_intercept(regs, scno)) {
			return;
		}
		if (scno == __NR_setns &&
		    subuns_handle_setns_userns(orig_invoke, regs, scno,
					       sc_nr, syscall_table, false)) {
			return;
		}
		if (atomic_read(&g_guest_count) > 0) {
			if (subuns_handle_ioctl_ns_get_userns(regs, scno,
							      false)) {
				return;
			}
			if (scno == __NR_mount_setattr &&
			    subuns_fs_handle_mount_setattr_idmap(regs, false)) {
				return;
			}
			if (subuns_fs_has_idmaps() &&
			    (scno == __NR_newfstatat || scno == __NR_fstat ||
			     scno == __NR_statx)) {
				u64 stat_mnt = subuns_fs_resolve_stat_mnt(
					scno, regs);

				orig_invoke(regs, scno, sc_nr, syscall_table);
				if ((long)regs->regs[0] == 0 && stat_mnt) {
					subuns_translate_stat_out(scno, regs,
								  false,
								  stat_mnt);
				}
				return;
			}
		}
		orig_invoke(regs, scno, sc_nr, syscall_table);
		return;
	}

	if (scno == __NR_unshare && (regs->regs[0] & CLONE_NEWUSER)) {
		subuns_handle_unshare_userns(orig_invoke, regs, scno, sc_nr,
					     syscall_table, true);
		return;
	}
	if ((scno == __NR_clone || scno == __NR_clone3) &&
	    subuns_handle_clone_userns(orig_invoke, regs, scno, sc_nr,
				       syscall_table)) {
		return;
	}
	if (subuns_proc_try_intercept(regs, scno)) {
		return;
	}
	if (scno == __NR_kill || scno == __NR_tkill || scno == __NR_tgkill ||
	    scno == __NR_ptrace || scno == __NR_process_vm_readv ||
	    scno == __NR_process_vm_writev) {
		long aerr = subuns_check_task_access(scno, regs);

		if (aerr < 0) {
			regs->regs[0] = (u64)aerr;
			return;
		}
	}
	if (subuns_handle_setns_userns(orig_invoke, regs, scno, sc_nr,
				       syscall_table, true)) {
		return;
	}
	if (subuns_handle_ioctl_ns_get_userns(regs, scno, true)) {
		return;
	}
	if (subuns_fs_handle_key_pre(scno, regs)) {
		return;
	}

	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_SYSCALL;
	req.task_id = (u64)(unsigned long)current;
	req.scno = scno;
	req.args[0] = regs->regs[0];
	req.args[1] = regs->regs[1];
	req.args[2] = regs->regs[2];
	req.args[3] = regs->regs[3];
	req.args[4] = regs->regs[4];
	req.args[5] = regs->regs[5];
	subuns_fill_ns_ptrs(req.ns_ptrs, current);
	if (scno == __NR_setns && !(regs->regs[1] & CLONE_NEWUSER) &&
	    subuns_ks.fget && subuns_ks.fput) {
		struct file *nf = subuns_ks.fget((unsigned int)regs->regs[0]);

		if (nf) {
			u64 ns_ptr = 0;
			u32 ns_kind = 0;

			if (subuns_nsfs_file_info(nf, &ns_ptr, &ns_kind)) {
				req.args[3] = ns_ptr;
				req.args[4] = ns_kind;
			}
			subuns_ks.fput(nf);
		}
	}
	if (scno == __NR_sendto || scno == __NR_sendmsg) {
		u64 snet = subuns_fd_sock_net((unsigned int)regs->regs[0]);

		if (snet) {
			req.ns_ptrs[SU_NS_NET - 1] = snet;
		}
	}
	if (subuns_task_has_nnp(current)) {
		req.flags |= SU_CTL_F_NO_NEW_PRIVS;
	}

	if (scno == __NR_capset || scno == __NR_capget) {
		u64 target_id = req.task_id;
		long verr = subuns_validate_cap_hdr(regs, scno == __NR_capset,
						    &target_id);

		if (verr < 0) {
			regs->regs[0] = (u64)verr;
			return;
		}
		if (verr == 2) {
			regs->regs[0] = 0;
			return;
		}
		if (verr == 1) {
			orig_invoke(regs, scno, sc_nr, syscall_table);
			return;
		}
		req.task_id = target_id;
		if (scno == __NR_capset) {
			subuns_copy_cap_in(&req, regs);
		}
	} else if (scno == __NR_setgroups && regs->regs[0] > 0 &&
		   regs->regs[0] <= SU_MAX_GROUPS && regs->regs[1]) {
		u32 ng = (u32)regs->regs[0];

		if (!copy_from_user(req.buf, (void __user *)regs->regs[1],
				    (size_t)(ng * sizeof(u32)))) {
			req.buf_len = ng;
		}
	} else if (scno == __NR_unshare) {
		subuns_mem_ensure_headroom();
	} else if (scno == __NR_clone && (regs->regs[0] & SU_CLONE_OTHER_NS)) {
		subuns_mem_ensure_headroom();
		req.flags |= SU_CTL_F_CLONE_NEWNS;
	} else if (scno == __NR_clone3 && regs->regs[0]) {
		u64 cflags = 0;

		subuns_mem_ensure_headroom();
		if (!copy_from_user(&cflags, (void __user *)regs->regs[0],
				    sizeof(cflags)) &&
		    (cflags & SU_CLONE_OTHER_NS)) {
			req.flags |= SU_CTL_F_CLONE_NEWNS;
		}
	} else if (scno == __NR_clone) {
		subuns_mem_ensure_headroom();
	}

	rc = subuns_ctl_call(&req);
	if (rc < 0) {
		orig_invoke(regs, scno, sc_nr, syscall_table);
		return;
	}

	switch (req.decision) {
	case SU_DECIDE_HANDLED:
		if (req.ret == 0 &&
		    (scno == __NR_getresuid || scno == __NR_getresgid)) {
			if (put_user(req.out_u32[0],
				     (u32 __user *)regs->regs[0]) ||
			    put_user(req.out_u32[1],
				     (u32 __user *)regs->regs[1]) ||
			    put_user(req.out_u32[2],
				     (u32 __user *)regs->regs[2])) {
				regs->regs[0] = (u64)-EFAULT;
				return;
			}
		} else if (scno == __NR_capget && req.ret == 0) {
			regs->regs[0] = (u64)subuns_copy_cap_out(&req, regs);
			return;
		} else if (scno == __NR_getgroups && req.ret > 0 &&
			   regs->regs[0] > 0 && regs->regs[1]) {
			u32 n = req.buf_len;

			if (n > SU_MAX_GROUPS) {
				n = SU_MAX_GROUPS;
			}
			if (n > (u32)regs->regs[0]) {
				n = (u32)regs->regs[0];
			}
			if (copy_to_user((void __user *)regs->regs[1],
					 req.buf, n * sizeof(u32))) {
				regs->regs[0] = (u64)-EFAULT;
				return;
			}
		}
		regs->regs[0] = (u64)req.ret;
		return;

	case SU_DECIDE_BRIDGE_CAP: {
		u64 old_ns[SU_NS_COUNT];
		bool track_ns = (scno == __NR_unshare);

		if (track_ns) {
			subuns_fill_ns_ptrs(old_ns, current);
		}
		subuns_invoke_with_cap(orig_invoke, regs, scno, sc_nr,
				       syscall_table, req.cap_mask);
		if (track_ns && (long)regs->regs[0] == 0) {
			subuns_register_new_ns(current, old_ns);
		}
		return;
	}

	case SU_DECIDE_BRIDGE_CLONE:
		if (scno == __NR_clone3) {
			subuns_do_bridge_clone3(regs);
			return;
		}
		subuns_do_bridge_clone(orig_invoke, regs, scno, sc_nr,
				       syscall_table, false);
		return;

	case SU_DECIDE_XLATE_CHOWN: {
		bool mapped;
		u64 saved_a;
		u64 saved_b;

		if (scno == __NR_fchownat) {
			mapped = subuns_check_upath_retry(
				(int)regs->regs[0],
				(const char __user *)regs->regs[1],
				(int)regs->regs[4] & AT_SYMLINK_NOFOLLOW,
				false);
		} else if (scno == __NR_fchown) {
			mapped = subuns_check_inode_mapped(-1, NULL,
							   (int)regs->regs[0],
							   0, true);
		} else {
			mapped = false;
		}
		if (!mapped) {
			regs->regs[0] = (u64)-EPERM;
			return;
		}
		if (scno == __NR_fchownat) {
			saved_a = regs->regs[2];
			saved_b = regs->regs[3];
			regs->regs[2] = req.out_u32[0];
			regs->regs[3] = req.out_u32[1];
			subuns_invoke_with_cap(orig_invoke, regs, scno, sc_nr,
					       syscall_table, req.cap_mask);
			regs->regs[2] = saved_a;
			regs->regs[3] = saved_b;
		} else {
			saved_a = regs->regs[1];
			saved_b = regs->regs[2];
			regs->regs[1] = req.out_u32[0];
			regs->regs[2] = req.out_u32[1];
			subuns_invoke_with_cap(orig_invoke, regs, scno, sc_nr,
					       syscall_table, req.cap_mask);
			regs->regs[1] = saved_a;
			regs->regs[2] = saved_b;
		}
		return;
	}

	case SU_DECIDE_CHECK_INODE_CAP: {
		int dfd = -1;
		const char __user *upath = NULL;
		int fd = -1;
		int flags = 0;
		bool by_fd = false;
		bool ov_fsid = (req.flags & SU_CTL_F_OVERRIDE_FSID) != 0;
		u32 hfsuid = req.out_u32[6];
		u32 hfsgid = req.out_u32[7];

		if (subuns_exec_try_setxattr_cap(scno, regs, req.cap_mask,
						 ov_fsid, hfsuid, hfsgid)) {
			return;
		}
		if (subuns_inode_cap_target(scno, regs, &dfd, &upath, &fd,
					    &flags, &by_fd) &&
		    (by_fd ? subuns_check_inode_mapped(-1, NULL, fd, 0, true) :
			     subuns_check_upath_retry(dfd, upath, flags,
						      false))) {
			subuns_invoke_with_cap_fsid(orig_invoke, regs, scno,
						    sc_nr, syscall_table,
						    req.cap_mask,
						    ov_fsid, hfsuid, hfsgid);
		} else {
			subuns_invoke_with_cap_fsid(orig_invoke, regs, scno,
						    sc_nr, syscall_table,
						    0, ov_fsid, hfsuid, hfsgid);
		}
		return;
	}

	case SU_DECIDE_MOUNT_CHECK:
		if (scno == __NR_mount_setattr &&
		    subuns_fs_handle_mount_setattr_idmap(regs, true)) {
			return;
		}
		if (!subuns_mount_allowed(regs, scno)) {
			regs->regs[0] = (u64)-EPERM;
			return;
		}
		{
			u64 mcap = req.cap_mask;

			if (subuns_is_overlay_mount(regs, scno)) {
				if (scno == __NR_mount &&
				    !subuns_overlay_opts_mapped(
					    (const char __user *)regs->regs[4])) {
					regs->regs[0] = (u64)-EPERM;
					return;
				}
				mcap |= (1ULL << CAP_DAC_OVERRIDE) |
					(1ULL << CAP_FOWNER) |
					(1ULL << CAP_CHOWN);
			}
			subuns_invoke_with_cap(orig_invoke, regs, scno, sc_nr,
					       syscall_table, mcap);
			if (scno == __NR_mount && (long)regs->regs[0] == 0) {
				subuns_fs_note_mount_sb(regs);
			}
		}
		return;

	case SU_DECIDE_OPEN_RETRY: {
		u64 retry_cap = req.cap_mask;
		u64 orig_x0 = regs->regs[0];
		bool ov_fsid = (req.flags & SU_CTL_F_OVERRIDE_FSID) != 0;
		u32 hfsuid = req.out_u32[6];
		u32 hfsgid = req.out_u32[7];
		u64 stat_mnt = 0;
		long res;

		if (scno == __NR_newfstatat || scno == __NR_fstat ||
		    scno == __NR_statx) {
			stat_mnt = subuns_fs_resolve_stat_mnt(scno, regs);
		}
		subuns_invoke_with_cap_fsid(orig_invoke, regs, scno, sc_nr,
					    syscall_table, 0,
					    ov_fsid, hfsuid, hfsgid);
		res = (long)regs->regs[0];
		if (res == 0) {
			subuns_translate_stat_out(scno, regs, true, stat_mnt);
			return;
		}
		if (res != -EACCES && res != -EPERM) {
			return;
		}
		if (subuns_is_proc_sys_net(scno, orig_x0, regs)) {
			memset(&req, 0, sizeof(req));
			req.op = SU_CTL_CHECK_NET_OWNER;
			req.task_id = (u64)(unsigned long)current;
			subuns_fill_ns_ptrs(req.ns_ptrs, current);
			if (subuns_ctl_call(&req) == 1) {
				regs->regs[0] = orig_x0;
				subuns_invoke_with_cap(orig_invoke, regs, scno,
						       sc_nr, syscall_table,
						       (1ULL << CAP_DAC_OVERRIDE) |
						       (1ULL << CAP_NET_ADMIN));
			}
			return;
		}
		if (scno == __NR_bind || scno == __NR_connect) {
			struct sockaddr_un sun;
			int alen = (int)regs->regs[2];

			if (!regs->regs[1] || alen < (int)sizeof(sun.sun_family) + 2) {
				return;
			}
			if (alen > (int)sizeof(sun)) {
				alen = (int)sizeof(sun);
			}
			memset(&sun, 0, sizeof(sun));
			if (copy_from_user(&sun, (const void __user *)regs->regs[1],
					   (size_t)alen)) {
				return;
			}
			sun.sun_path[sizeof(sun.sun_path) - 1] = '\0';
			if (sun.sun_family != AF_UNIX || !sun.sun_path[0]) {
				return;
			}
			if (!subuns_check_kpath_mapped(sun.sun_path)) {
				return;
			}
		} else if (scno == __NR_openat) {
			int ff = (regs->regs[2] & O_NOFOLLOW) ?
				 AT_SYMLINK_NOFOLLOW : 0;
			bool ac = (regs->regs[2] & O_CREAT) != 0;

			if (!subuns_check_upath_retry((int)orig_x0,
						      (const char __user *)regs->regs[1],
						      ff, ac)) {
				return;
			}
		} else if (scno == __NR_openat2) {
			u64 how_flags = 0;
			int ff;
			bool ac;

			if (regs->regs[2] && regs->regs[3] >= 8 &&
			    copy_from_user(&how_flags,
					   (const void __user *)regs->regs[2],
					   sizeof(how_flags))) {
				return;
			}
			ff = (how_flags & O_NOFOLLOW) ?
			     AT_SYMLINK_NOFOLLOW : 0;
			ac = (how_flags & O_CREAT) != 0;
			if (!subuns_check_upath_retry((int)orig_x0,
						      (const char __user *)regs->regs[1],
						      ff, ac)) {
				return;
			}
		} else if (scno == __NR_newfstatat) {
			if (!subuns_check_upath_retry((int)orig_x0,
						      (const char __user *)regs->regs[1],
						      (int)regs->regs[3] & AT_SYMLINK_NOFOLLOW,
						      false)) {
				return;
			}
		} else if (scno == __NR_statx) {
			if (!subuns_check_upath_retry((int)orig_x0,
						      (const char __user *)regs->regs[1],
						      (int)regs->regs[2] & AT_SYMLINK_NOFOLLOW,
						      false)) {
				return;
			}
		} else if (scno == __NR_faccessat) {
			if (!subuns_check_upath_retry((int)orig_x0,
						      (const char __user *)regs->regs[1],
						      0, false)) {
				return;
			}
		} else if (scno == __NR_faccessat2) {
			if (!subuns_check_upath_retry((int)orig_x0,
						      (const char __user *)regs->regs[1],
						      (int)regs->regs[3] & AT_SYMLINK_NOFOLLOW,
						      false)) {
				return;
			}
		} else if (scno == __NR_mkdirat) {
			if (!subuns_check_upath_retry((int)orig_x0,
						      (const char __user *)regs->regs[1],
						      AT_SYMLINK_NOFOLLOW,
						      true)) {
				return;
			}
		} else if (scno == __NR_unlinkat || scno == __NR_readlinkat) {
			if (!subuns_check_upath_retry((int)orig_x0,
						      (const char __user *)regs->regs[1],
						      AT_SYMLINK_NOFOLLOW,
						      false)) {
				return;
			}
		} else if (scno == __NR_chdir) {
			if (!subuns_check_upath_retry(AT_FDCWD,
						      (const char __user *)orig_x0,
						      0, false)) {
				return;
			}
		} else if (scno == __NR_renameat || scno == __NR_renameat2) {
			if (!subuns_check_upath_retry((int)orig_x0,
						      (const char __user *)regs->regs[1],
						      AT_SYMLINK_NOFOLLOW,
						      false) ||
			    !subuns_check_upath_retry((int)regs->regs[2],
						      (const char __user *)regs->regs[3],
						      AT_SYMLINK_NOFOLLOW,
						      true)) {
				return;
			}
		} else if (scno == __NR_write || scno == __NR_pwrite64 ||
			   scno == __NR_getdents64) {
			if (!subuns_check_inode_mapped(-1, NULL, (int)orig_x0,
						       0, true)) {
				return;
			}
		} else {
			return;
		}
		regs->regs[0] = orig_x0;
		subuns_invoke_with_cap_fsid(orig_invoke, regs, scno, sc_nr,
					    syscall_table, retry_cap,
					    ov_fsid, hfsuid, hfsgid);
		if ((long)regs->regs[0] == 0) {
			subuns_translate_stat_out(scno, regs, true, stat_mnt);
		}
		return;
	}

	case SU_DECIDE_PASS_HOST:
	default: {
		u64 orig_x0 = regs->regs[0];
		u64 opt_lvl = regs->regs[1];
		u64 opt_name = regs->regs[2];
		u64 opt_val = regs->regs[3];
		u64 opt_len = regs->regs[4];
		u64 msg_ptr = regs->regs[1];
		bool ov_fsid = (req.flags & SU_CTL_F_OVERRIDE_FSID) != 0;
		u32 hfsuid = req.out_u32[6];
		u32 hfsgid = req.out_u32[7];
		struct subuns_exec_info einfo;
		bool is_exec = (scno == __NR_execve || scno == __NR_execveat);
		u64 stat_mnt = 0;

		if (is_exec) {
			subuns_exec_inspect(scno, regs, &einfo);
		}
		if (scno == __NR_newfstatat || scno == __NR_fstat ||
		    scno == __NR_statx) {
			stat_mnt = subuns_fs_resolve_stat_mnt(scno, regs);
		}
		subuns_invoke_with_cap_fsid(orig_invoke, regs, scno, sc_nr,
					    syscall_table, 0,
					    ov_fsid, hfsuid, hfsgid);
		if ((long)regs->regs[0] == 0 &&
		    (scno == __NR_newfstatat || scno == __NR_fstat ||
		     scno == __NR_statx)) {
			subuns_translate_stat_out(scno, regs, true, stat_mnt);
		}
		if (is_exec && (long)regs->regs[0] == 0) {
			subuns_exec_apply(&einfo);
		} else if (scno == __NR_add_key || scno == __NR_keyctl) {
			subuns_fs_handle_key_post(scno, regs, orig_x0,
						  opt_lvl, opt_name, opt_val);
		} else if (scno == __NR_recvmsg && (long)regs->regs[0] >= 0 &&
			   msg_ptr) {
			subuns_translate_msghdr_cmsgs(
				(struct user_msghdr __user *)msg_ptr);
		} else if (scno == __NR_recvmmsg && (long)regs->regs[0] > 0 &&
			   msg_ptr) {
			subuns_translate_recvmmsg(
				(struct mmsghdr __user *)msg_ptr,
				(long)regs->regs[0]);
		} else if (scno == __NR_getsockopt && (long)regs->regs[0] == 0 &&
			   opt_lvl == SOL_SOCKET && opt_name == SO_PEERCRED &&
			   opt_val) {
			struct subuns_ucred uc;

			if (!copy_from_user(&uc, (void __user *)opt_val,
					    sizeof(uc))) {
				memset(&req, 0, sizeof(req));
				req.op = SU_CTL_TRANSLATE_UID;
				req.task_id = (u64)(unsigned long)current;
				req.out_u32[0] = uc.uid;
				req.out_u32[1] = uc.gid;
				subuns_fill_ns_ptrs(req.ns_ptrs, current);
				if (subuns_ctl_call(&req) == 0) {
					uc.uid = req.out_u32[0];
					uc.gid = req.out_u32[1];
					(void)copy_to_user((void __user *)opt_val,
							   &uc, sizeof(uc));
				}
			}
		} else if (scno == __NR_getsockopt && (long)regs->regs[0] == 0 &&
			   opt_lvl == SOL_SOCKET && opt_name == SO_PEERGROUPS &&
			   opt_val && opt_len) {
			subuns_translate_peergroups(
				(u32 __user *)opt_val,
				(const int __user *)opt_len);
		}
		return;
	}
	}
}

__nocfi noinline void subuns_invoke_syscall_c(struct pt_regs *regs,
					      unsigned int scno,
					      u64 sc_nr,
					      const void *syscall_table)
{
	atomic_inc(&g_inflight);
	subuns_invoke_syscall_inner(regs, scno, sc_nr, syscall_table);
	atomic_dec(&g_inflight);
}

__nocfi noinline void subuns_wake_up_new_task_wrap(struct task_struct *p)
{
	subuns_task_t orig_wake;
	struct subuns_pending_clone *pc;
	bool parent_guest;

	atomic_inc(&g_inflight);
	pc = xa_load(&g_clone_pending, (unsigned long)current);
	parent_guest = subuns_is_guest_task(current);

	if (pc && pc->orig_cred) {
		const struct cred __rcu **real_slot =
			subuns_task_real_cred_slot(p);
		const struct cred __rcu **cred_slot =
			subuns_task_cred_slot(p);

		if (real_slot && cred_slot) {
			const struct cred *old_real =
				rcu_dereference_raw(*real_slot);
			const struct cred *old_cred =
				rcu_dereference_raw(*cred_slot);

			rcu_assign_pointer(*real_slot,
					   subuns_get_cred(pc->orig_cred));
			rcu_assign_pointer(*cred_slot,
					   subuns_get_cred(pc->orig_cred));
			subuns_put_cred(old_cred);
			subuns_put_cred(old_real);
		}
	}

	if (g_ctl_ready && (parent_guest || (pc && pc->new_userns))) {
		struct su_ctl_req req;

		memset(&req, 0, sizeof(req));
		req.op = SU_CTL_FORK;
		req.parent_id = (u64)(unsigned long)current;
		req.task_id = (u64)(unsigned long)p;
		req.flags = (pc && pc->new_userns) ? SU_CTL_F_NEW_USERNS : 0;
		req.host_uid = from_kuid(&init_user_ns,
					 (pc && pc->orig_cred) ?
					 pc->orig_cred->uid : task_uid(p));
		req.host_gid = from_kgid(&init_user_ns,
					 (pc && pc->orig_cred) ?
					 pc->orig_cred->gid : current_gid());
		subuns_fill_ns_ptrs(req.ns_ptrs, p);
		if (subuns_ctl_call(&req) == 0) {
			subuns_mark_guest_task(p, GFP_ATOMIC);
			if (pc) {
				subuns_register_new_ns(p, pc->old_ns);
			}
		}
	}

	orig_wake = (subuns_task_t)dlm_hook_orig(&g_wake_hook,
						  &g_orig_wake_fn);
	if (orig_wake) {
		orig_wake(p);
	}
	atomic_dec(&g_inflight);
}

__nocfi noinline void subuns_release_task_wrap(struct task_struct *p)
{
	subuns_task_t orig_rel;

	atomic_inc(&g_inflight);
	if (xa_erase(&g_guest_tasks, (unsigned long)p)) {
		struct su_ctl_req req;
		int rem;

		rem = atomic_dec_return(&g_guest_count);
		if (g_ctl_ready && subuns_mem_is_active()) {
			memset(&req, 0, sizeof(req));
			req.op = SU_CTL_EXIT;
			req.task_id = (u64)(unsigned long)p;
			subuns_ctl_call(&req);
		}
		subuns_mem_note_exit(rem);
	}

	orig_rel = (subuns_task_t)dlm_hook_orig(&g_rel_hook, &g_orig_rel_fn);
	if (orig_rel) {
		orig_rel(p);
	}
	atomic_dec(&g_inflight);
}

int subuns_hook_guest_count(void)
{
	return atomic_read(&g_guest_count);
}

int subuns_hook_init(void)
{
	int err;

	if (!subuns_ks.prepare_creds || !subuns_ks.__put_cred ||
	    !subuns_lo.task_cred_ok || !subuns_lo.cred_caps_ok) {
		droid_lkm_misc_err("missing cred syms or layout\n");
		return -ENOENT;
	}

	g_ctl_ready = true;

	err = subuns_hook_install(&g_invoke_hook, "invoke_syscall",
				  "subuns_invoke_syscall_wrap",
				  &subuns_orig_invoke_fn);
	if (err) {
		droid_lkm_misc_err("hook invoke_syscall failed: %d\n", err);
		goto err_ready;
	}

	err = subuns_hook_install(&g_wake_hook, "wake_up_new_task",
				  "subuns_wake_up_new_task_wrap",
				  &g_orig_wake_fn);
	if (err) {
		droid_lkm_misc_err("hook wake_up_new_task failed: %d\n", err);
		goto err_invoke;
	}

	err = subuns_hook_install(&g_rel_hook, "release_task",
				  "subuns_release_task_wrap",
				  &g_orig_rel_fn);
	if (err) {
		droid_lkm_misc_err("hook release_task failed: %d\n", err);
		goto err_wake;
	}

	droid_lkm_misc_info("hooks ready\n");
	return 0;

err_wake:
	subuns_hook_remove(&g_wake_hook);
err_invoke:
	subuns_hook_remove(&g_invoke_hook);
err_ready:
	g_ctl_ready = false;
	return err;
}

void subuns_hook_exit(void)
{
	int waited = 0;

	g_ctl_ready = false;
	subuns_hook_remove(&g_rel_hook);
	subuns_hook_remove(&g_wake_hook);
	subuns_hook_remove(&g_invoke_hook);
	synchronize_rcu();
	while (atomic_read(&g_inflight) > 0 && waited < 2000) {
		msleep(1);
		waited++;
	}
}

void subuns_hook_log_stats(void)
{
	struct subuns_mem_stats ms;
	struct su_ctl_req req;
	u64 handled;
	u64 bridged;
	u64 forks;
	u64 exits;
	u64 tasks = 0;
	u64 uns = 0;

	subuns_mem_get_stats(&ms);
	handled = ms.last_handled;
	bridged = ms.last_bridged;
	forks = ms.last_forks;
	exits = ms.last_exits;

	if (ms.state == SUBUNS_MEM_ACTIVE) {
		memset(&req, 0, sizeof(req));
		req.op = SU_CTL_STATS;
		if (subuns_ctl_call(&req) == 0) {
			tasks = req.stats[0];
			uns = req.stats[1];
			handled = req.stats[2];
			bridged = req.stats[3];
			forks = req.stats[4];
			exits = req.stats[5];
		}
	}
	droid_lkm_misc_info("stats tasks=%llu uns=%llu handled=%llu bridged=%llu forks=%llu exits=%llu\n",
			    tasks, uns, handled, bridged, forks, exits);
	droid_lkm_misc_info("mem peak_pages=%u grows=%llu shrinks=%llu wakes=%llu sleeps=%llu\n",
			    ms.peak_pages, ms.grows, ms.shrinks,
			    ms.wakes, ms.sleeps);
}
