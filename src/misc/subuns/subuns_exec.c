// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <uapi/linux/capability.h>
#include <asm/ptrace.h>
#include <asm/unistd.h>

#include "subuns_abi.h"
#include "subuns_exec.h"
#include "subuns_layout.h"
#include "subuns_mem.h"
#include "subuns_syms.h"

#define SUBUNS_XATTR_CAP_NAME	"security.capability"

static inline u32 subuns_get_le32(const u8 *p)
{
	return (u32)p[0] | ((u32)p[1] << 8) |
	       ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static inline void subuns_put_le32(u32 v, u8 *p)
{
	p[0] = (u8)(v & 0xffU);
	p[1] = (u8)((v >> 8) & 0xffU);
	p[2] = (u8)((v >> 16) & 0xffU);
	p[3] = (u8)((v >> 24) & 0xffU);
}

void __nocfi subuns_exec_inspect(unsigned int scno, const struct pt_regs *regs,
				 struct subuns_exec_info *info)
{
	struct path path;
	struct file *f = NULL;
	struct inode *inode = NULL;
	struct dentry *dentry = NULL;
	struct vfsmount *mnt = NULL;
	bool put_path = false;
	bool put_file = false;
	int err = -ENOENT;

	memset(info, 0, sizeof(*info));
	if (!regs) {
		return;
	}
	if (scno == __NR_execve) {
		if (!subuns_has_user_path_at()) {
			return;
		}
		err = subuns_user_path_at(AT_FDCWD,
					  (const char __user *)regs->regs[0],
					  LOOKUP_FOLLOW, &path);
		if (!err) {
			put_path = true;
			mnt = path.mnt;
			dentry = path.dentry;
			inode = d_inode(dentry);
		}
	} else if (scno == __NR_execveat) {
		int flags = (int)regs->regs[4];

		if (flags & AT_EMPTY_PATH) {
			if (!subuns_ks.fget || !subuns_ks.fput) {
				return;
			}
			f = subuns_ks.fget((unsigned int)regs->regs[0]);
			if (f) {
				put_file = true;
				mnt = f->f_path.mnt;
				dentry = f->f_path.dentry;
				inode = f->f_inode;
				err = 0;
			}
		} else if (subuns_has_user_path_at()) {
			unsigned int lf = (flags & AT_SYMLINK_NOFOLLOW) ?
					  0 : LOOKUP_FOLLOW;

			err = subuns_user_path_at((int)regs->regs[0],
						  (const char __user *)regs->regs[1],
						  lf, &path);
			if (!err) {
				put_path = true;
				mnt = path.mnt;
				dentry = path.dentry;
				inode = d_inode(dentry);
			}
		}
	}
	if (err || !inode) {
		goto out;
	}

	info->has_file = true;
	info->nosuid = mnt && (subuns_vfsmount_flags(mnt) & MNT_NOSUID) != 0;
	info->mode = inode->i_mode;
	info->uid = from_kuid(&init_user_ns, inode->i_uid);
	info->gid = from_kgid(&init_user_ns, inode->i_gid);

	if (subuns_ks.__vfs_getxattr && dentry) {
		ssize_t xl = subuns_ks.__vfs_getxattr(dentry, inode,
						      SUBUNS_XATTR_CAP_NAME,
						      info->xattr,
						      sizeof(info->xattr));

		if (xl >= 20 && xl <= (ssize_t)sizeof(info->xattr)) {
			info->xattr_len = (u32)xl;
		}
	}

out:
	if (put_path && subuns_ks.path_put) {
		subuns_ks.path_put(&path);
	}
	if (put_file && subuns_ks.fput) {
		subuns_ks.fput(f);
	}
}

void subuns_exec_apply(const struct subuns_exec_info *info)
{
	struct su_ctl_req req;

	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_EXEC;
	req.task_id = (u64)(unsigned long)current;
	if (info && info->has_file) {
		req.flags |= SU_CTL_F_EXEC_HAS_FILE;
		if (info->nosuid) {
			req.flags |= SU_CTL_F_EXEC_NOSUID;
		}
		req.extra = info->mode;
		req.host_uid = info->uid;
		req.host_gid = info->gid;
		if (info->xattr_len > 0U &&
		    info->xattr_len <= sizeof(info->xattr)) {
			memcpy(req.buf, info->xattr, info->xattr_len);
			req.buf_len = info->xattr_len;
		}
	}
	(void)subuns_ctl_call(&req);
}

static __nocfi bool subuns_exec_inode_mapped(const struct inode *inode)
{
	struct su_ctl_req req;

	if (!inode) {
		return false;
	}
	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_CHECK_INODE;
	req.task_id = (u64)(unsigned long)current;
	req.host_uid = from_kuid(&init_user_ns, inode->i_uid);
	req.host_gid = from_kgid(&init_user_ns, inode->i_gid);
	return subuns_ctl_call(&req) == 1;
}

bool __nocfi subuns_exec_try_setxattr_cap(unsigned int scno,
					  struct pt_regs *regs,
					  u64 cap_mask,
					  bool override_fsid,
					  u32 fsuid, u32 fsgid)
{
	const char __user *uname;
	const void __user *uval;
	size_t size;
	int flags;
	char name[32];
	u8 raw[32];
	u8 v3[24];
	u32 magic;
	u32 rev;
	u32 host_rootid;
	struct su_ctl_req req;
	struct path path;
	struct file *f = NULL;
	struct dentry *dentry = NULL;
	struct inode *inode = NULL;
	bool put_path = false;
	bool put_file = false;
	struct cred *tmp;
	const struct cred *old;
	void *idmap;
	int ret;

	if (scno != __NR_setxattr && scno != __NR_lsetxattr &&
	    scno != __NR_fsetxattr) {
		return false;
	}
	uname = (const char __user *)regs->regs[1];
	if (!uname || strncpy_from_user(name, uname, sizeof(name)) <= 0) {
		return false;
	}
	name[sizeof(name) - 1] = '\0';
	if (strcmp(name, SUBUNS_XATTR_CAP_NAME) != 0) {
		return false;
	}
	idmap = subuns_ks.nop_mnt_idmap ? subuns_ks.nop_mnt_idmap :
					  subuns_ks.init_user_ns;
	if (!subuns_ks.vfs_setxattr || !idmap) {
		return false;
	}

	uval = (const void __user *)regs->regs[2];
	size = (size_t)regs->regs[3];
	flags = (int)regs->regs[4];
	if (!uval || (size != 20 && size != 24)) {
		regs->regs[0] = (u64)-EINVAL;
		return true;
	}
	if (copy_from_user(raw, uval, size)) {
		regs->regs[0] = (u64)-EFAULT;
		return true;
	}
	magic = subuns_get_le32(raw);
	rev = magic & 0xff000000U;
	if ((rev == 0x02000000U && size != 20) ||
	    (rev == 0x03000000U && size != 24) ||
	    (rev != 0x02000000U && rev != 0x03000000U)) {
		regs->regs[0] = (u64)-EINVAL;
		return true;
	}

	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_MAP_DOWN;
	req.task_id = (u64)(unsigned long)current;
	req.out_u32[0] = (rev == 0x03000000U) ? subuns_get_le32(raw + 20) : 0U;
	req.out_u32[1] = 0xffffffffU;
	if (subuns_ctl_call(&req) != 0 || req.out_u32[0] == 0xffffffffU) {
		regs->regs[0] = (u64)-EINVAL;
		return true;
	}
	host_rootid = req.out_u32[0];

	// convert v2 or v3 filecap into host scoped v3 cap
	memcpy(v3, raw, 20);
	magic = (0x03000000U) | (magic & 0x00ffffffU);
	subuns_put_le32(magic, v3);
	subuns_put_le32(host_rootid, v3 + 20);

	if (scno == __NR_fsetxattr) {
		if (!subuns_ks.fget || !subuns_ks.fput) {
			regs->regs[0] = (u64)-ENOSYS;
			return true;
		}
		f = subuns_ks.fget((unsigned int)regs->regs[0]);
		if (!f) {
			regs->regs[0] = (u64)-EBADF;
			return true;
		}
		put_file = true;
		dentry = f->f_path.dentry;
		inode = f->f_inode;
	} else {
		unsigned int lf = (scno == __NR_lsetxattr) ? 0 : LOOKUP_FOLLOW;

		if (!subuns_has_user_path_at()) {
			regs->regs[0] = (u64)-ENOSYS;
			return true;
		}
		ret = subuns_user_path_at(AT_FDCWD,
					  (const char __user *)regs->regs[0],
					  lf, &path);
		if (ret) {
			regs->regs[0] = (u64)ret;
			return true;
		}
		put_path = true;
		dentry = path.dentry;
		inode = d_inode(dentry);
	}

	if (!subuns_exec_inode_mapped(inode)) {
		ret = -EPERM;
		goto out;
	}

	tmp = subuns_ks.prepare_creds();
	if (!tmp) {
		ret = -ENOMEM;
		goto out;
	}
	subuns_cred_add_caps(tmp, cap_mask | BIT_ULL(CAP_SETFCAP) |
			     BIT_ULL(CAP_FOWNER) | BIT_ULL(CAP_DAC_OVERRIDE));
	if (override_fsid) {
		subuns_cred_set_fsids(tmp, fsuid, fsgid);
	}
	old = subuns_override_creds(tmp);
	ret = subuns_ks.vfs_setxattr(idmap, dentry,
				     SUBUNS_XATTR_CAP_NAME, v3, sizeof(v3),
				     flags);
	subuns_revert_creds(old);
	if (subuns_cred_ref_dec_and_test(tmp) && subuns_ks.__put_cred) {
		subuns_ks.__put_cred(tmp);
	}

out:
	if (put_path && subuns_ks.path_put) {
		subuns_ks.path_put(&path);
	}
	if (put_file && subuns_ks.fput) {
		subuns_ks.fput(f);
	}
	regs->regs[0] = (u64)ret;
	return true;
}
