// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <uapi/linux/keyctl.h>
#include <uapi/linux/mount.h>
#include <asm/ptrace.h>
#include <asm/unistd.h>

#include "subuns_abi.h"
#include "subuns_fs.h"
#include "subuns_layout.h"
#include "subuns_mem.h"
#include "subuns_proc.h"
#include "subuns_syms.h"

#ifndef __NR_add_key
#define __NR_add_key		217
#endif
#ifndef __NR_keyctl
#define __NR_keyctl		219
#endif
#ifndef __NR_mount_setattr
#define __NR_mount_setattr	442
#endif

static atomic_t g_subuns_idmap_count = ATOMIC_INIT(0);

bool subuns_fs_has_idmaps(void)
{
	return atomic_read(&g_subuns_idmap_count) > 0;
}

bool __nocfi subuns_fs_handle_mount_setattr_idmap(struct pt_regs *regs,
						  bool is_guest)
{
	struct mount_attr mattr;
	struct mount_attr __user *uattr;
	struct path path;
	struct file *f = NULL;
	struct vfsmount *mnt = NULL;
	bool put_path = false;
	bool put_file = false;
	struct su_ctl_req req;
	u32 target_uns_id = 0;
	size_t usize;
	int dfd;
	int flags;
	su_s64 rc;

	if ((unsigned int)regs->regs[2] == 0 && !regs->regs[3]) {
		return false;
	}
	uattr = (struct mount_attr __user *)regs->regs[3];
	usize = (size_t)regs->regs[4];
	if (!uattr || usize < MOUNT_ATTR_SIZE_VER0) {
		return false;
	}
	memset(&mattr, 0, sizeof(mattr));
	if (copy_from_user(&mattr, uattr, sizeof(mattr))) {
		return false;
	}
	if (!(mattr.attr_set & MOUNT_ATTR_IDMAP)) {
		return false;
	}
	if (!subuns_proc_get_userns_id((int)mattr.userns_fd, &target_uns_id)) {
		return false;
	}

	dfd = (int)regs->regs[0];
	flags = (int)regs->regs[2];
	if (flags & AT_EMPTY_PATH) {
		if (!subuns_ks.fget_raw || !subuns_ks.fput) {
			regs->regs[0] = (u64)-ENOSYS;
			return true;
		}
		f = subuns_ks.fget_raw((unsigned int)dfd);
		if (!f) {
			regs->regs[0] = (u64)-EBADF;
			return true;
		}
		put_file = true;
		mnt = f->f_path.mnt;
	} else {
		unsigned int lf = (flags & AT_SYMLINK_NOFOLLOW) ?
				  0 : LOOKUP_FOLLOW;

		if (!subuns_has_user_path_at()) {
			regs->regs[0] = (u64)-ENOSYS;
			return true;
		}
		if (subuns_user_path_at(dfd,
					(const char __user *)regs->regs[1],
					lf, &path) != 0) {
			regs->regs[0] = (u64)-ENOENT;
			return true;
		}
		put_path = true;
		mnt = path.mnt;
	}

	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_IDMAP_SET;
	req.task_id = is_guest ? (u64)(unsigned long)current : 0;
	req.extra = target_uns_id;
	req.args[0] = (u64)(unsigned long)mnt;
	if (!is_guest && subuns_cred_has_cap(current_cred(), CAP_SYS_ADMIN)) {
		req.flags |= SU_CTL_F_HOST_CAP_SYS_ADMIN;
	}
	rc = subuns_ctl_call(&req);
	if (rc == 0) {
		atomic_inc(&g_subuns_idmap_count);
	}

	if (put_path && subuns_ks.path_put) {
		subuns_ks.path_put(&path);
	}
	if (put_file && subuns_ks.fput) {
		subuns_ks.fput(f);
	}
	regs->regs[0] = (u64)rc;
	return true;
}

u64 __nocfi subuns_fs_resolve_stat_mnt(unsigned int scno,
				       const struct pt_regs *regs)
{
	struct path path;
	struct file *f;
	u64 mnt_ptr = 0;

	if (!subuns_fs_has_idmaps()) {
		return 0;
	}
	if (scno == __NR_fstat) {
		if (!subuns_ks.fget || !subuns_ks.fput) {
			return 0;
		}
		f = subuns_ks.fget((unsigned int)regs->regs[0]);
		if (f) {
			mnt_ptr = (u64)(unsigned long)f->f_path.mnt;
			subuns_ks.fput(f);
		}
		return mnt_ptr;
	}
	if (scno == __NR_newfstatat || scno == __NR_statx) {
		unsigned int lf = 0;

		if (!subuns_has_user_path_at()) {
			return 0;
		}
		if (scno == __NR_newfstatat) {
			lf = ((int)regs->regs[3] & AT_SYMLINK_NOFOLLOW) ?
			     0 : LOOKUP_FOLLOW;
		} else {
			lf = ((int)regs->regs[2] & AT_SYMLINK_NOFOLLOW) ?
			     0 : LOOKUP_FOLLOW;
		}
		if (subuns_user_path_at((int)regs->regs[0],
					(const char __user *)regs->regs[1],
					lf, &path) == 0) {
			mnt_ptr = (u64)(unsigned long)path.mnt;
			subuns_ks.path_put(&path);
		}
	}
	return mnt_ptr;
}

void __nocfi subuns_fs_note_mount_sb(const struct pt_regs *regs)
{
	struct path path;
	struct su_ctl_req req;

	if (!subuns_has_user_path_at()) {
		return;
	}
	if (subuns_user_path_at(AT_FDCWD,
				(const char __user *)regs->regs[1],
				LOOKUP_FOLLOW, &path) != 0) {
		return;
	}
	if (path.mnt && path.mnt->mnt_sb) {
		memset(&req, 0, sizeof(req));
		req.op = SU_CTL_SB_REGISTER;
		req.task_id = (u64)(unsigned long)current;
		req.args[0] = (u64)(unsigned long)path.mnt->mnt_sb;
		(void)subuns_ctl_call(&req);
	}
	subuns_ks.path_put(&path);
}

static bool subuns_keyctl_takes_serial(int cmd)
{
	switch (cmd) {
	case KEYCTL_UPDATE:
	case KEYCTL_REVOKE:
	case KEYCTL_CHOWN:
	case KEYCTL_SETPERM:
	case KEYCTL_DESCRIBE:
	case KEYCTL_LINK:
	case KEYCTL_UNLINK:
	case KEYCTL_SEARCH:
	case KEYCTL_READ:
	case KEYCTL_SET_TIMEOUT:
	case KEYCTL_INVALIDATE:
		return true;
	default:
		return false;
	}
}

bool subuns_fs_handle_key_pre(unsigned int scno, struct pt_regs *regs)
{
	struct su_ctl_req req;
	int cmd;
	s32 serial;

	if (scno != __NR_keyctl) {
		return false;
	}
	cmd = (int)regs->regs[0];
	if (!subuns_keyctl_takes_serial(cmd)) {
		return false;
	}
	serial = (s32)regs->regs[1];
	if (serial <= 0) {
		return false;
	}
	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_KEY_CHECK;
	req.task_id = (u64)(unsigned long)current;
	req.extra = (u32)serial;
	if (subuns_ctl_call(&req) < 0) {
		regs->regs[0] = (u64)-EACCES;
		return true;
	}
	return false;
}

static void subuns_translate_key_desc(char __user *ubuf, size_t max_len,
				      long ret_len)
{
	char kbuf[256];
	char out[256];
	char *s1;
	char *s2;
	char *s3;
	struct su_ctl_req req;
	u32 uid = 0;
	u32 gid = 0;
	size_t n;
	int olen;

	if (!ubuf || ret_len <= 0 || max_len == 0) {
		return;
	}
	n = (size_t)ret_len;
	if (n > max_len) {
		n = max_len;
	}
	if (n >= sizeof(kbuf)) {
		return;
	}
	if (copy_from_user(kbuf, ubuf, n)) {
		return;
	}
	kbuf[n] = '\0';

	s1 = strchr(kbuf, ';');
	if (!s1) {
		return;
	}
	s2 = strchr(s1 + 1, ';');
	if (!s2) {
		return;
	}
	s3 = strchr(s2 + 1, ';');
	if (!s3) {
		return;
	}
	*s1 = '\0';
	*s2 = '\0';
	*s3 = '\0';
	if (kstrtou32(s1 + 1, 10, &uid) || kstrtou32(s2 + 1, 10, &gid)) {
		return;
	}

	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_TRANSLATE_UID;
	req.task_id = (u64)(unsigned long)current;
	req.out_u32[0] = uid;
	req.out_u32[1] = gid;
	if (subuns_ctl_call(&req) != 0) {
		return;
	}
	olen = scnprintf(out, sizeof(out), "%s;%u;%u;%s",
			 kbuf, (unsigned int)req.out_u32[0],
			 (unsigned int)req.out_u32[1], s3 + 1);
	if (olen > 0 && (size_t)(olen + 1) <= max_len) {
		(void)copy_to_user(ubuf, out, (size_t)(olen + 1));
	}
}

void subuns_fs_handle_key_post(unsigned int scno, const struct pt_regs *regs,
			       u64 orig_x0, u64 orig_x1, u64 orig_x2,
			       u64 orig_x3)
{
	struct su_ctl_req req;
	long res = (long)regs->regs[0];

	(void)orig_x1;
	if (scno == __NR_add_key && res > 0) {
		memset(&req, 0, sizeof(req));
		req.op = SU_CTL_KEY_REGISTER;
		req.task_id = (u64)(unsigned long)current;
		req.extra = (u32)(s32)res;
		(void)subuns_ctl_call(&req);
		return;
	}
	if (scno == __NR_keyctl && (int)orig_x0 == KEYCTL_DESCRIBE &&
	    res > 0 && orig_x2) {
		subuns_translate_key_desc((char __user *)orig_x2,
					  (size_t)orig_x3, res);
	}
}
