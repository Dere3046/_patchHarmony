// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/completion.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/device.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/kdev_t.h>
#include <linux/kobject.h>
#include <linux/kthread.h>
#include <linux/list.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/printk.h>
#include <linux/rwsem.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/user_namespace.h>
#include <linux/version.h>
#include <linux/wait.h>
#include <uapi/linux/mount.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#include <linux/mnt_idmapping.h>
#endif

#include "core.h"
#include "devtmpfs.h"
#include "ds_client.h"

#define devtmpfs_info(fmt, ...) pr_info("[I] [droid_lkm_devtmpfs] " fmt, ##__VA_ARGS__)
#define devtmpfs_warn(fmt, ...) pr_warn("[W] [droid_lkm_devtmpfs] " fmt, ##__VA_ARGS__)
#define devtmpfs_err(fmt, ...)  pr_err("[E] [droid_lkm_devtmpfs] " fmt, ##__VA_ARGS__)

struct mnt_idmap;

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
int reconfigure_single(struct super_block *s, int flags, void *data);
#endif

struct droid_lkm_devtmpfs_ksym {
	typeof(&vfs_kern_mount)		vfs_kern_mount;
	typeof(&register_filesystem)	register_filesystem;
	typeof(&unregister_filesystem)	unregister_filesystem;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
	typeof(&fs_context_for_reconfigure) fs_context_for_reconfigure;
	int (*parse_monolithic_mount_data)(struct fs_context *fc, void *data);
	int (*reconfigure_super)(struct fs_context *fc);
	typeof(&put_fs_context)		put_fs_context;
#else
	typeof(&reconfigure_single)	reconfigure_single;
#endif
	typeof(&deactivate_locked_super) deactivate_locked_super;
	typeof(&kern_unmount)		kern_unmount;
	typeof(&shmem_init_fs_context)	shmem_init_fs_context;
	typeof(&kill_litter_super)	kill_litter_super;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
	typeof(&lookup_noperm)		lookup_noperm;
#else
	typeof(&lookup_one_len)		lookup_one_len;
#endif
	typeof(&dget_parent)		dget_parent;
	typeof(&vfs_mknod)		vfs_mknod;
	typeof(&vfs_mkdir)		vfs_mkdir;
	typeof(&notify_change)		notify_change;
	typeof(&vfs_unlink)		vfs_unlink;
	typeof(&vfs_rmdir)		vfs_rmdir;
	typeof(&vfs_getattr)		vfs_getattr;
	const char *(*device_get_devnode)(struct device *dev, umode_t *mode,
					  kuid_t *uid, kgid_t *gid,
					  const char **tmp);
	typeof(&get_task_cred)		get_task_cred;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 13, 0)
	const struct cred *(*override_creds)(const struct cred *new);
	void (*revert_creds)(const struct cred *old);
#endif
	typeof(&down_write_killable)	down_write_killable;
	const struct mnt_idmap		*nop_mnt_idmap;
	const struct class		*block_class;
	struct kset			*devices_kset;
};

static struct droid_lkm_devtmpfs_ksym droid_lkm_devtmpfs_ks;

static struct task_struct *droid_lkm_devtmpfs_thread;
static struct vfsmount *droid_lkm_devtmpfs_mnt;
static bool droid_lkm_devtmpfs_registered;
static atomic_long_t droid_lkm_devtmpfs_nodes = ATOMIC_LONG_INIT(0);
static const struct cred *droid_lkm_devtmpfs_node_cred;

static struct ds_host_hook droid_lkm_devtmpfs_add_hook;
static struct ds_host_hook droid_lkm_devtmpfs_del_hook;
static int (*droid_lkm_devtmpfs_add_orig)(struct device *dev);
static void (*droid_lkm_devtmpfs_del_orig)(struct device *dev);
static atomic_t droid_lkm_devtmpfs_inflight = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(droid_lkm_devtmpfs_inflight_wq);

static DEFINE_SPINLOCK(droid_lkm_devtmpfs_req_lock);

struct droid_lkm_devtmpfs_req {
	struct droid_lkm_devtmpfs_req *next;
	struct completion done;
	int err;
	const char *name;
	umode_t mode;
	kuid_t uid;
	kgid_t gid;
	struct device *dev;
};

static struct droid_lkm_devtmpfs_req *droid_lkm_devtmpfs_requests;
static DEFINE_MUTEX(droid_lkm_devtmpfs_lock);

static __nocfi noinline int
droid_lkm_devtmpfs_down_write_killable(struct rw_semaphore *sem)
{
	if (droid_lkm_devtmpfs_ks.down_write_killable)
		return droid_lkm_devtmpfs_ks.down_write_killable(sem);
	down_write(sem);
	return 0;
}

static bool droid_lkm_devtmpfs_is_blockdev(struct device *dev)
{
	return droid_lkm_devtmpfs_ks.block_class &&
	       dev->class == droid_lkm_devtmpfs_ks.block_class;
}

static __nocfi noinline int
droid_lkm_devtmpfs_mkdir(struct inode *dir, struct dentry **dentryp,
			 umode_t mode)
{
	struct dentry *dentry = *dentryp;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
	dentry = droid_lkm_devtmpfs_ks.vfs_mkdir(
		(struct mnt_idmap *)droid_lkm_devtmpfs_ks.nop_mnt_idmap,
		dir, dentry, mode);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);
	*dentryp = dentry;
	return 0;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return droid_lkm_devtmpfs_ks.vfs_mkdir(
		(struct mnt_idmap *)droid_lkm_devtmpfs_ks.nop_mnt_idmap,
		dir, dentry, mode);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return droid_lkm_devtmpfs_ks.vfs_mkdir(&init_user_ns, dir, dentry, mode);
#else
	return droid_lkm_devtmpfs_ks.vfs_mkdir(dir, dentry, mode);
#endif
}

static __nocfi noinline int
droid_lkm_devtmpfs_mknod(struct inode *dir, struct dentry *dentry,
			 umode_t mode, dev_t devt)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return droid_lkm_devtmpfs_ks.vfs_mknod(
		(struct mnt_idmap *)droid_lkm_devtmpfs_ks.nop_mnt_idmap,
		dir, dentry, mode, devt);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return droid_lkm_devtmpfs_ks.vfs_mknod(&init_user_ns, dir, dentry,
					       mode, devt);
#else
	return droid_lkm_devtmpfs_ks.vfs_mknod(dir, dentry, mode, devt);
#endif
}

static __nocfi noinline int
droid_lkm_devtmpfs_rmdir(struct inode *dir, struct dentry *dentry)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return droid_lkm_devtmpfs_ks.vfs_rmdir(
		(struct mnt_idmap *)droid_lkm_devtmpfs_ks.nop_mnt_idmap,
		dir, dentry);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return droid_lkm_devtmpfs_ks.vfs_rmdir(&init_user_ns, dir, dentry);
#else
	return droid_lkm_devtmpfs_ks.vfs_rmdir(dir, dentry);
#endif
}

static __nocfi noinline int
droid_lkm_devtmpfs_unlink(struct inode *dir, struct dentry *dentry)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return droid_lkm_devtmpfs_ks.vfs_unlink(
		(struct mnt_idmap *)droid_lkm_devtmpfs_ks.nop_mnt_idmap,
		dir, dentry, NULL);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return droid_lkm_devtmpfs_ks.vfs_unlink(&init_user_ns, dir, dentry,
						NULL);
#else
	return droid_lkm_devtmpfs_ks.vfs_unlink(dir, dentry, NULL);
#endif
}

static __nocfi noinline int
droid_lkm_devtmpfs_notify_change(struct dentry *dentry, struct iattr *attr)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return droid_lkm_devtmpfs_ks.notify_change(
		(struct mnt_idmap *)droid_lkm_devtmpfs_ks.nop_mnt_idmap,
		dentry, attr, NULL);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return droid_lkm_devtmpfs_ks.notify_change(&init_user_ns, dentry, attr,
						   NULL);
#else
	return droid_lkm_devtmpfs_ks.notify_change(dentry, attr, NULL);
#endif
}

static __nocfi noinline const struct cred *
droid_lkm_devtmpfs_override_creds(const struct cred *new)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
	return override_creds(new);
#else
	if (droid_lkm_devtmpfs_ks.override_creds)
		return droid_lkm_devtmpfs_ks.override_creds(new);
	return NULL;
#endif
}

static __nocfi noinline void
droid_lkm_devtmpfs_revert_creds(const struct cred *old)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
	revert_creds(old);
#else
	if (droid_lkm_devtmpfs_ks.revert_creds)
		droid_lkm_devtmpfs_ks.revert_creds(old);
#endif
}

static __nocfi noinline struct dentry *
droid_lkm_devtmpfs_lookup(const char *name, struct dentry *parent, int len)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
	struct qstr q = QSTR_LEN(name, len);

	return droid_lkm_devtmpfs_ks.lookup_noperm(&q, parent);
#else
	return droid_lkm_devtmpfs_ks.lookup_one_len(name, parent, len);
#endif
}

static __nocfi noinline int
droid_lkm_devtmpfs_reconfigure(struct super_block *s, int flags, void *data)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
	struct fs_context *fc;
	int ret;

	fc = droid_lkm_devtmpfs_ks.fs_context_for_reconfigure(s->s_root, flags,
							      SB_RDONLY | SB_SYNCHRONOUS |
							      SB_MANDLOCK | SB_DIRSYNC |
							      SB_LAZYTIME);
	if (IS_ERR(fc))
		return PTR_ERR(fc);
	ret = droid_lkm_devtmpfs_ks.parse_monolithic_mount_data(fc, data);
	if (ret >= 0)
		ret = droid_lkm_devtmpfs_ks.reconfigure_super(fc);
	droid_lkm_devtmpfs_ks.put_fs_context(fc);
	return ret;
#else
	return droid_lkm_devtmpfs_ks.reconfigure_single(s, flags, data);
#endif
}

static DROID_LKM_ENTRY __nocfi noinline struct dentry *
droid_lkm_devtmpfs_public_mount(struct file_system_type *fs_type, int flags,
				const char *dev_name, void *data)
{
	struct super_block *s;
	struct dentry *root;
	int err;

	mutex_lock(&droid_lkm_devtmpfs_lock);

	if (!droid_lkm_devtmpfs_mnt) {
		mutex_unlock(&droid_lkm_devtmpfs_lock);
		return ERR_PTR(-ENODEV);
	}

	s = droid_lkm_devtmpfs_mnt->mnt_sb;
	atomic_inc(&s->s_active);
	if (droid_lkm_devtmpfs_down_write_killable(&s->s_umount)) {
		devtmpfs_warn("mount interrupted waiting for s_umount\n");
		atomic_dec(&s->s_active);
		mutex_unlock(&droid_lkm_devtmpfs_lock);
		return ERR_PTR(-EINTR);
	}

	err = droid_lkm_devtmpfs_reconfigure(s, flags, data);
	if (err < 0) {
		atomic_dec(&s->s_active);
		up_write(&s->s_umount);
		mutex_unlock(&droid_lkm_devtmpfs_lock);
		return ERR_PTR(err);
	}

	root = dget(s->s_root);
	mutex_unlock(&droid_lkm_devtmpfs_lock);
	return root;
}

static DROID_LKM_ENTRY __nocfi noinline int
droid_lkm_devtmpfs_init_fs_context(struct fs_context *fc)
{
	return droid_lkm_devtmpfs_ks.shmem_init_fs_context(fc);
}

static DROID_LKM_ENTRY __nocfi noinline void
droid_lkm_devtmpfs_kill_sb(struct super_block *sb)
{
	droid_lkm_devtmpfs_ks.kill_litter_super(sb);
}

static struct file_system_type droid_lkm_devtmpfs_internal_type = {
	.name		= "devtmpfs",
	.init_fs_context = droid_lkm_devtmpfs_init_fs_context,
	.kill_sb	= droid_lkm_devtmpfs_kill_sb,
	.owner		= THIS_MODULE,
};

static struct file_system_type droid_lkm_devtmpfs_type = {
	.name		= "devtmpfs",
	.mount		= droid_lkm_devtmpfs_public_mount,
};

static int droid_lkm_devtmpfs_submit(struct droid_lkm_devtmpfs_req *req,
				     const char *tmp)
{
	init_completion(&req->done);

	spin_lock(&droid_lkm_devtmpfs_req_lock);
	if (!droid_lkm_devtmpfs_thread) {
		spin_unlock(&droid_lkm_devtmpfs_req_lock);
		kfree(tmp);
		return -ENODEV;
	}
	req->next = droid_lkm_devtmpfs_requests;
	droid_lkm_devtmpfs_requests = req;
	wake_up_process(droid_lkm_devtmpfs_thread);
	spin_unlock(&droid_lkm_devtmpfs_req_lock);

	wait_for_completion(&req->done);
	kfree(tmp);
	return req->err;
}

static __nocfi noinline int droid_lkm_devtmpfs_create_node(struct device *dev)
{
	const char *tmp = NULL;
	struct droid_lkm_devtmpfs_req req;

	if (!droid_lkm_devtmpfs_thread)
		return 0;

	req.mode = 0;
	req.uid = GLOBAL_ROOT_UID;
	req.gid = GLOBAL_ROOT_GID;
	req.name = droid_lkm_devtmpfs_ks.device_get_devnode(dev, &req.mode,
							    &req.uid, &req.gid,
							    &tmp);
	if (!req.name)
		return -ENOMEM;

	if (req.mode == 0)
		req.mode = 0600;
	if (droid_lkm_devtmpfs_is_blockdev(dev))
		req.mode |= S_IFBLK;
	else
		req.mode |= S_IFCHR;

	req.dev = dev;
	return droid_lkm_devtmpfs_submit(&req, tmp);
}

static __nocfi noinline int droid_lkm_devtmpfs_delete_node(struct device *dev)
{
	const char *tmp = NULL;
	struct droid_lkm_devtmpfs_req req;

	if (!droid_lkm_devtmpfs_thread)
		return 0;

	req.name = droid_lkm_devtmpfs_ks.device_get_devnode(dev, NULL, NULL,
							    NULL, &tmp);
	if (!req.name)
		return -ENOMEM;

	req.mode = 0;
	req.dev = dev;
	return droid_lkm_devtmpfs_submit(&req, tmp);
}

static void droid_lkm_devtmpfs_drain(void)
{
	struct droid_lkm_devtmpfs_req *req, *next;

	spin_lock(&droid_lkm_devtmpfs_req_lock);
	req = droid_lkm_devtmpfs_requests;
	droid_lkm_devtmpfs_requests = NULL;
	spin_unlock(&droid_lkm_devtmpfs_req_lock);

	while (req) {
		next = req->next;
		req->err = -ENODEV;
		complete(&req->done);
		req = next;
	}
}

static __nocfi noinline int
droid_lkm_devtmpfs_parent(const char *name, struct dentry **parent_out,
			  const char **leaf_out)
{
	struct dentry *parent = dget(droid_lkm_devtmpfs_mnt->mnt_root);
	const char *s = name;
	int err = 0;

	for (;;) {
		const char *slash;
		struct dentry *next;
		int len;

		if (!parent || !d_inode(parent)) {
			err = -ENOTDIR;
			break;
		}

		slash = strchr(s, '/');
		len = slash ? (int)(slash - s) : (int)strlen(s);

		if (!len) {
			err = -EINVAL;
			break;
		}

		if (!slash) {
			*parent_out = parent;
			*leaf_out = s;
			return len;
		}

		inode_lock_nested(d_inode(parent), I_MUTEX_PARENT);
		next = droid_lkm_devtmpfs_lookup(s, parent, len);
		if (IS_ERR(next)) {
			inode_unlock(d_inode(parent));
			err = PTR_ERR(next);
			break;
		}

		if (d_really_is_negative(next)) {
			err = droid_lkm_devtmpfs_mkdir(d_inode(parent), &next,
						       0755);
			if (!err)
				d_inode(next)->i_private = &droid_lkm_devtmpfs_thread;
		}
		inode_unlock(d_inode(parent));

		if (err) {
			dput(next);
			break;
		}
		dput(parent);

		parent = next;
		s = slash + 1;
	}

	dput(parent);
	return err;
}

static __nocfi noinline int
droid_lkm_devtmpfs_handle_create(const char *nodename, umode_t mode,
				 kuid_t uid, kgid_t gid, struct device *dev)
{
	struct dentry *parent, *dentry;
	const char *leaf;
	int len, err;

	len = droid_lkm_devtmpfs_parent(nodename, &parent, &leaf);
	if (len < 0)
		return len;

	inode_lock_nested(d_inode(parent), I_MUTEX_PARENT);
	dentry = droid_lkm_devtmpfs_lookup(leaf, parent, len);
	if (IS_ERR(dentry)) {
		err = PTR_ERR(dentry);
		goto out_unlock;
	}

	err = droid_lkm_devtmpfs_mknod(d_inode(parent), dentry, mode, dev->devt);
	if (!err) {
		struct iattr newattrs;

		newattrs.ia_mode = mode;
		newattrs.ia_uid = uid;
		newattrs.ia_gid = gid;
		newattrs.ia_valid = ATTR_MODE | ATTR_UID | ATTR_GID;
		inode_lock(d_inode(dentry));
		droid_lkm_devtmpfs_notify_change(dentry, &newattrs);
		inode_unlock(d_inode(dentry));

		d_inode(dentry)->i_private = &droid_lkm_devtmpfs_thread;
		atomic_long_inc(&droid_lkm_devtmpfs_nodes);
	}

	dput(dentry);
out_unlock:
	inode_unlock(d_inode(parent));
	dput(parent);
	return err;
}

static __nocfi noinline void droid_lkm_devtmpfs_prune(struct dentry *dir)
{
	struct dentry *root = droid_lkm_devtmpfs_mnt->mnt_root;

	while (dir && dir != root) {
		struct dentry *up;
		int err;

		if (!d_really_is_positive(dir) ||
		    d_inode(dir)->i_private != &droid_lkm_devtmpfs_thread)
			break;

		up = droid_lkm_devtmpfs_ks.dget_parent(dir);
		inode_lock_nested(d_inode(up), I_MUTEX_PARENT);
		err = droid_lkm_devtmpfs_rmdir(d_inode(up), dir);
		inode_unlock(d_inode(up));

		dput(dir);
		dir = up;
		if (err)
			break;
	}

	dput(dir);
}

static int droid_lkm_devtmpfs_mynode(struct device *dev, struct inode *inode,
				     struct kstat *stat)
{
	if (inode->i_private != &droid_lkm_devtmpfs_thread)
		return 0;

	if (droid_lkm_devtmpfs_is_blockdev(dev)) {
		if (!S_ISBLK(stat->mode))
			return 0;
	} else {
		if (!S_ISCHR(stat->mode))
			return 0;
	}

	if (stat->rdev != dev->devt)
		return 0;

	return 1;
}

static __nocfi noinline int
droid_lkm_devtmpfs_handle_remove(const char *nodename, struct device *dev)
{
	struct dentry *parent, *dentry;
	const char *leaf;
	int len, err, deleted = 0;

	len = droid_lkm_devtmpfs_parent(nodename, &parent, &leaf);
	if (len < 0)
		return len;

	inode_lock_nested(d_inode(parent), I_MUTEX_PARENT);
	dentry = droid_lkm_devtmpfs_lookup(leaf, parent, len);
	if (IS_ERR(dentry)) {
		err = PTR_ERR(dentry);
		goto out_unlock;
	}

	if (d_really_is_positive(dentry)) {
		struct kstat stat;
		struct path p = { .mnt = droid_lkm_devtmpfs_mnt, .dentry = dentry };

		err = droid_lkm_devtmpfs_ks.vfs_getattr(&p, &stat,
							STATX_TYPE | STATX_MODE,
							AT_STATX_SYNC_AS_STAT);
		if (!err && droid_lkm_devtmpfs_mynode(dev, d_inode(dentry), &stat)) {
			struct iattr newattrs;

			newattrs.ia_uid = GLOBAL_ROOT_UID;
			newattrs.ia_gid = GLOBAL_ROOT_GID;
			newattrs.ia_mode = stat.mode & ~0777;
			newattrs.ia_valid = ATTR_UID | ATTR_GID | ATTR_MODE;
			inode_lock(d_inode(dentry));
			droid_lkm_devtmpfs_notify_change(dentry, &newattrs);
			inode_unlock(d_inode(dentry));

			err = droid_lkm_devtmpfs_unlink(d_inode(parent), dentry);
			if (!err || err == -ENOENT) {
				deleted = 1;
				atomic_long_dec(&droid_lkm_devtmpfs_nodes);
			}
		}
	} else {
		err = -ENOENT;
	}

	dput(dentry);
out_unlock:
	inode_unlock(d_inode(parent));

	if (deleted && strchr(nodename, '/'))
		droid_lkm_devtmpfs_prune(parent);
	else
		dput(parent);

	return err;
}

static int droid_lkm_devtmpfs_handle(const char *name, umode_t mode, kuid_t uid,
				     kgid_t gid, struct device *dev)
{
	if (mode)
		return droid_lkm_devtmpfs_handle_create(name, mode, uid, gid, dev);

	return droid_lkm_devtmpfs_handle_remove(name, dev);
}

static __nocfi noinline int droid_lkm_devtmpfs_thread_fn(void *data)
{
	const struct cred *old_cred = NULL;

	if (droid_lkm_devtmpfs_node_cred)
		old_cred = droid_lkm_devtmpfs_override_creds(
			droid_lkm_devtmpfs_node_cred);

	while (!kthread_should_stop()) {
		spin_lock(&droid_lkm_devtmpfs_req_lock);
		while (droid_lkm_devtmpfs_requests) {
			struct droid_lkm_devtmpfs_req *req =
				droid_lkm_devtmpfs_requests;

			droid_lkm_devtmpfs_requests = NULL;
			spin_unlock(&droid_lkm_devtmpfs_req_lock);
			while (req) {
				struct droid_lkm_devtmpfs_req *next = req->next;

				req->err = droid_lkm_devtmpfs_handle(req->name,
								     req->mode,
								     req->uid,
								     req->gid,
								     req->dev);
				complete(&req->done);
				req = next;
			}
			spin_lock(&droid_lkm_devtmpfs_req_lock);
		}
		__set_current_state(TASK_INTERRUPTIBLE);
		spin_unlock(&droid_lkm_devtmpfs_req_lock);
		schedule();
	}
	__set_current_state(TASK_RUNNING);

	if (old_cred)
		droid_lkm_devtmpfs_revert_creds(old_cred);

	return 0;
}

static void droid_lkm_devtmpfs_populate(void)
{
	struct kobject *kobj;
	unsigned int count = 0, i = 0;
	struct device **devs;

	if (!droid_lkm_devtmpfs_ks.devices_kset)
		return;

	spin_lock(&droid_lkm_devtmpfs_ks.devices_kset->list_lock);
	list_for_each_entry(kobj, &droid_lkm_devtmpfs_ks.devices_kset->list, entry)
		count++;
	spin_unlock(&droid_lkm_devtmpfs_ks.devices_kset->list_lock);

	if (!count)
		return;

	devs = kcalloc(count, sizeof(*devs), GFP_KERNEL);
	if (!devs)
		return;

	spin_lock(&droid_lkm_devtmpfs_ks.devices_kset->list_lock);
	list_for_each_entry(kobj, &droid_lkm_devtmpfs_ks.devices_kset->list, entry) {
		if (i == count)
			break;
		devs[i] = get_device(kobj_to_dev(kobj));
		if (devs[i])
			i++;
	}
	spin_unlock(&droid_lkm_devtmpfs_ks.devices_kset->list_lock);

	while (i--) {
		if (MAJOR(devs[i]->devt))
			droid_lkm_devtmpfs_create_node(devs[i]);
		put_device(devs[i]);
	}

	kfree(devs);
}

DROID_LKM_ENTRY __nocfi noinline int
droid_lkm_devtmpfs_device_add(struct device *dev)
{
	typeof(droid_lkm_devtmpfs_add_orig) orig;
	int ret;

	atomic_inc(&droid_lkm_devtmpfs_inflight);
	orig = ds_client_hook_call_orig(&droid_lkm_devtmpfs_add_hook,
					droid_lkm_devtmpfs_add_orig);
	if (!orig) {
		ds_client_hook_leave(&droid_lkm_devtmpfs_add_hook);
		ret = -ENODEV;
		goto out;
	}

	ret = orig(dev);
	ds_client_hook_leave(&droid_lkm_devtmpfs_add_hook);
	if (!ret && dev && MAJOR(dev->devt))
		droid_lkm_devtmpfs_create_node(dev);

out:
	if (atomic_dec_and_test(&droid_lkm_devtmpfs_inflight))
		wake_up_all(&droid_lkm_devtmpfs_inflight_wq);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline void
droid_lkm_devtmpfs_device_del(struct device *dev)
{
	typeof(droid_lkm_devtmpfs_del_orig) orig;

	atomic_inc(&droid_lkm_devtmpfs_inflight);
	orig = ds_client_hook_call_orig(&droid_lkm_devtmpfs_del_hook,
					droid_lkm_devtmpfs_del_orig);
	if (!orig) {
		ds_client_hook_leave(&droid_lkm_devtmpfs_del_hook);
		goto out;
	}

	orig(dev);
	ds_client_hook_leave(&droid_lkm_devtmpfs_del_hook);
	if (dev && MAJOR(dev->devt))
		droid_lkm_devtmpfs_delete_node(dev);

out:
	if (atomic_dec_and_test(&droid_lkm_devtmpfs_inflight))
		wake_up_all(&droid_lkm_devtmpfs_inflight_wq);
}

static int droid_lkm_devtmpfs_resolve(void)
{
	struct {
		const char *name;
		void **slot;
	} syms[] = {
		{ "vfs_kern_mount",	(void **)&droid_lkm_devtmpfs_ks.vfs_kern_mount },
		{ "register_filesystem", (void **)&droid_lkm_devtmpfs_ks.register_filesystem },
		{ "unregister_filesystem", (void **)&droid_lkm_devtmpfs_ks.unregister_filesystem },
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
		{ "fs_context_for_reconfigure", (void **)&droid_lkm_devtmpfs_ks.fs_context_for_reconfigure },
		{ "parse_monolithic_mount_data", (void **)&droid_lkm_devtmpfs_ks.parse_monolithic_mount_data },
		{ "reconfigure_super",	(void **)&droid_lkm_devtmpfs_ks.reconfigure_super },
		{ "put_fs_context",	(void **)&droid_lkm_devtmpfs_ks.put_fs_context },
#else
		{ "reconfigure_single",	(void **)&droid_lkm_devtmpfs_ks.reconfigure_single },
#endif
		{ "deactivate_locked_super", (void **)&droid_lkm_devtmpfs_ks.deactivate_locked_super },
		{ "kern_unmount",	(void **)&droid_lkm_devtmpfs_ks.kern_unmount },
		{ "shmem_init_fs_context", (void **)&droid_lkm_devtmpfs_ks.shmem_init_fs_context },
		{ "kill_litter_super",	(void **)&droid_lkm_devtmpfs_ks.kill_litter_super },
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
		{ "lookup_noperm",	(void **)&droid_lkm_devtmpfs_ks.lookup_noperm },
#else
		{ "lookup_one_len",	(void **)&droid_lkm_devtmpfs_ks.lookup_one_len },
#endif
		{ "dget_parent",	(void **)&droid_lkm_devtmpfs_ks.dget_parent },
		{ "vfs_mknod",		(void **)&droid_lkm_devtmpfs_ks.vfs_mknod },
		{ "vfs_mkdir",		(void **)&droid_lkm_devtmpfs_ks.vfs_mkdir },
		{ "notify_change",	(void **)&droid_lkm_devtmpfs_ks.notify_change },
		{ "vfs_unlink",		(void **)&droid_lkm_devtmpfs_ks.vfs_unlink },
		{ "vfs_rmdir",		(void **)&droid_lkm_devtmpfs_ks.vfs_rmdir },
		{ "vfs_getattr",	(void **)&droid_lkm_devtmpfs_ks.vfs_getattr },
		{ "device_get_devnode",	(void **)&droid_lkm_devtmpfs_ks.device_get_devnode },
		{ "get_task_cred",	(void **)&droid_lkm_devtmpfs_ks.get_task_cred },
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 13, 0)
		{ "override_creds",	(void **)&droid_lkm_devtmpfs_ks.override_creds },
		{ "revert_creds",	(void **)&droid_lkm_devtmpfs_ks.revert_creds },
#endif
		{ "block_class",	(void **)&droid_lkm_devtmpfs_ks.block_class },
	};
	unsigned long devices_kset;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = (void *)ds_client_sym(syms[i].name);
		if (!*syms[i].slot) {
			devtmpfs_warn("%s not found\n", syms[i].name);
			return -ENOENT;
		}
	}

	droid_lkm_devtmpfs_ks.down_write_killable =
		(typeof(droid_lkm_devtmpfs_ks.down_write_killable))
		ds_client_sym("down_write_killable");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	droid_lkm_devtmpfs_ks.nop_mnt_idmap =
		(typeof(droid_lkm_devtmpfs_ks.nop_mnt_idmap))
		ds_client_sym("nop_mnt_idmap");
	if (!droid_lkm_devtmpfs_ks.nop_mnt_idmap) {
		devtmpfs_warn("nop_mnt_idmap not found\n");
		return -ENOENT;
	}
#endif

	devices_kset = ds_client_sym("devices_kset");
	if (!devices_kset ||
	    safe_read(&droid_lkm_devtmpfs_ks.devices_kset, (void *)devices_kset,
		      sizeof(droid_lkm_devtmpfs_ks.devices_kset)) ||
	    !droid_lkm_devtmpfs_ks.devices_kset) {
		devtmpfs_warn("devices_kset unusable\n");
		return -ENOENT;
	}

	return 0;
}

__nocfi noinline int droid_lkm_devtmpfs_init(void)
{
	char opts[] = "mode=0755";
	int err;

	err = droid_lkm_devtmpfs_resolve();
	if (err)
		return err;

	droid_lkm_devtmpfs_mnt = droid_lkm_devtmpfs_ks.vfs_kern_mount(
		&droid_lkm_devtmpfs_internal_type, 0, "devtmpfs", opts);
	if (IS_ERR(droid_lkm_devtmpfs_mnt)) {
		err = PTR_ERR(droid_lkm_devtmpfs_mnt);
		droid_lkm_devtmpfs_mnt = NULL;
		devtmpfs_err("internal mount failed: %d\n", err);
		return err;
	}

	if (droid_lkm_devtmpfs_ks.get_task_cred) {
		droid_lkm_devtmpfs_node_cred =
			droid_lkm_devtmpfs_ks.get_task_cred(current);
		if (!droid_lkm_devtmpfs_node_cred) {
			err = -ENOMEM;
			devtmpfs_err("cannot take loader credentials\n");
			goto out_unmount;
		}
	}

	droid_lkm_devtmpfs_thread = kthread_run(droid_lkm_devtmpfs_thread_fn,
						NULL, "ddevtmpfs");
	if (IS_ERR(droid_lkm_devtmpfs_thread)) {
		err = PTR_ERR(droid_lkm_devtmpfs_thread);
		droid_lkm_devtmpfs_thread = NULL;
		devtmpfs_err("no thread: %d\n", err);
		goto out_creds;
	}

	err = ds_client_hook_install_guard(&droid_lkm_devtmpfs_add_hook,
					   "device_add",
					   "droid_lkm_devtmpfs_device_add",
					   DS_HOOK_GUARD_CALLER,
					   (void **)&droid_lkm_devtmpfs_add_orig);
	if (err) {
		devtmpfs_warn("hook device_add failed: %d\n", err);
		goto out_stop;
	}

	err = ds_client_hook_install_guard(&droid_lkm_devtmpfs_del_hook,
					   "device_del",
					   "droid_lkm_devtmpfs_device_del",
					   DS_HOOK_GUARD_CALLER,
					   (void **)&droid_lkm_devtmpfs_del_orig);
	if (err) {
		devtmpfs_warn("hook device_del failed: %d\n", err);
		goto out_unhook_add;
	}

	err = droid_lkm_devtmpfs_ks.register_filesystem(&droid_lkm_devtmpfs_type);
	if (err) {
		devtmpfs_err("register failed: %d\n", err);
		goto out_unhook;
	}
	droid_lkm_devtmpfs_registered = true;

	droid_lkm_devtmpfs_populate();
	devtmpfs_info("ready: %ld nodes\n",
		      atomic_long_read(&droid_lkm_devtmpfs_nodes));
	return 0;

out_unhook:
	if (!ds_client_hook_remove(&droid_lkm_devtmpfs_del_hook))
		WRITE_ONCE(droid_lkm_devtmpfs_del_orig, NULL);
out_unhook_add:
	if (!ds_client_hook_remove(&droid_lkm_devtmpfs_add_hook))
		WRITE_ONCE(droid_lkm_devtmpfs_add_orig, NULL);
	wait_event(droid_lkm_devtmpfs_inflight_wq,
		   atomic_read(&droid_lkm_devtmpfs_inflight) == 0);
out_stop:
	kthread_stop(droid_lkm_devtmpfs_thread);
	droid_lkm_devtmpfs_thread = NULL;
out_creds:
	if (droid_lkm_devtmpfs_node_cred) {
		put_cred(droid_lkm_devtmpfs_node_cred);
		droid_lkm_devtmpfs_node_cred = NULL;
	}
out_unmount:
	droid_lkm_devtmpfs_ks.kern_unmount(droid_lkm_devtmpfs_mnt);
	droid_lkm_devtmpfs_mnt = NULL;
	return err;
}

static __nocfi noinline int droid_lkm_devtmpfs_teardown(bool allow_fail)
{
	int err;

	if (droid_lkm_devtmpfs_del_hook.live) {
		err = ds_client_hook_remove(&droid_lkm_devtmpfs_del_hook);
		if (err) {
			devtmpfs_warn("failed to remove device_del hook: %d\n",
				      err);
			if (allow_fail)
				return -EBUSY;
		} else {
			WRITE_ONCE(droid_lkm_devtmpfs_del_orig, NULL);
		}
	}
	if (droid_lkm_devtmpfs_add_hook.live) {
		err = ds_client_hook_remove(&droid_lkm_devtmpfs_add_hook);
		if (err) {
			devtmpfs_warn("failed to remove device_add hook: %d\n",
				      err);
			if (allow_fail)
				return -EBUSY;
		} else {
			WRITE_ONCE(droid_lkm_devtmpfs_add_orig, NULL);
		}
	}

	if (allow_fail) {
		err = wait_event_killable(droid_lkm_devtmpfs_inflight_wq,
					  atomic_read(&droid_lkm_devtmpfs_inflight) == 0);
		if (err)
			return err;
	} else {
		wait_event(droid_lkm_devtmpfs_inflight_wq,
			   atomic_read(&droid_lkm_devtmpfs_inflight) == 0);
	}

	mutex_lock(&droid_lkm_devtmpfs_lock);

	if (droid_lkm_devtmpfs_thread) {
		struct task_struct *thread = droid_lkm_devtmpfs_thread;

		droid_lkm_devtmpfs_thread = NULL;
		kthread_stop(thread);
		droid_lkm_devtmpfs_drain();
	}

	if (droid_lkm_devtmpfs_node_cred) {
		put_cred(droid_lkm_devtmpfs_node_cred);
		droid_lkm_devtmpfs_node_cred = NULL;
	}

	if (droid_lkm_devtmpfs_registered) {
		err = droid_lkm_devtmpfs_ks.unregister_filesystem(&droid_lkm_devtmpfs_type);
		if (err)
			devtmpfs_warn("unregister: %d\n", err);
		droid_lkm_devtmpfs_registered = false;
	}

	if (droid_lkm_devtmpfs_mnt) {
		droid_lkm_devtmpfs_ks.kern_unmount(droid_lkm_devtmpfs_mnt);
		droid_lkm_devtmpfs_mnt = NULL;
	}

	mutex_unlock(&droid_lkm_devtmpfs_lock);
	return 0;
}

int droid_lkm_devtmpfs_release(void)
{
	int err;

	if (!droid_lkm_devtmpfs_mnt && !droid_lkm_devtmpfs_registered)
		return 0;

	err = droid_lkm_devtmpfs_teardown(true);
	if (err)
		return err;

	devtmpfs_info("released\n");
	return 0;
}

void droid_lkm_devtmpfs_exit(void)
{
	(void)droid_lkm_devtmpfs_teardown(false);
}
