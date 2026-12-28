// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/anon_inodes.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/limits.h>
#include <linux/printk.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <uapi/linux/nsfs.h>
#include <asm/ptrace.h>
#include <asm/unistd.h>

#include "misc.h"
#include "subuns_abi.h"
#include "subuns_compat.h"
#include "subuns_hook.h"
#include "subuns_mem.h"
#include "subuns_proc.h"
#include "subuns_syms.h"

#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif
#ifndef X_OK
#define X_OK 1
#endif
#ifndef W_OK
#define W_OK 2
#endif
#define SUBUNS_INIT_USER_INO		0xEFFFFFFDU
#define SUBUNS_INIT_MAP_LINE		"         0          0 4294967295\n"
#define SUBUNS_HOST_UCOUNT_VAL		"4096\n"

struct subuns_sysctl_entry {
	const char *path;
	const char *val;
};

static const struct subuns_sysctl_entry g_proc_sysctls[] = {
	{ "/proc/sys/user/max_user_namespaces", "128\n" },
	{ "/proc/sys/user/max_mnt_namespaces", "1024\n" },
	{ "/proc/sys/user/max_net_namespaces", "1024\n" },
	{ "/proc/sys/user/max_pid_namespaces", "1024\n" },
	{ "/proc/sys/user/max_uts_namespaces", "1024\n" },
	{ "/proc/sys/user/max_ipc_namespaces", "1024\n" },
	{ "/proc/sys/user/max_cgroup_namespaces", "1024\n" },
};

struct subuns_proc_priv {
	u64 target_id;
	u32 kind;
	u32 userns_id;
	u32 inum;
	u32 sysctl_idx;
	u64 opener_task_id;
	u32 opener_uid;
	u32 opener_gid;
	u32 opener_userns_id;
	u64 opener_cap_eff;
	bool opener_is_root;
	bool is_host;
};

enum subuns_proc_kind {
	SUBUNS_PROC_UID_MAP = 1,
	SUBUNS_PROC_GID_MAP = 2,
	SUBUNS_PROC_SETGROUPS = 3,
	SUBUNS_PROC_USERNS = 4,
	SUBUNS_PROC_SYSCTL = 5,
	SUBUNS_PROC_PROJID_MAP = 6,
};

static struct proc_dir_entry *g_topo_pde;

static const char *subuns_mem_state_name(enum subuns_mem_state st)
{
	switch (st) {
	case SUBUNS_MEM_ACTIVE:
		return "active";
	case SUBUNS_MEM_SLEEPING:
		return "sleeping";
	default:
		return "cold";
	}
}

static ssize_t subuns_topo_read(struct file *filp, char __user *ubuf,
				size_t count, loff_t *ppos)
{
	struct subuns_mem_stats ms;
	struct su_ctl_req req;
	size_t buf_sz = PAGE_SIZE * 4;
	char *buf;
	int len = 0;
	u32 cursor = 0;
	ssize_t ret;

	(void)filp;
	buf = kmalloc(buf_sz, GFP_KERNEL);
	if (!buf) {
		return -ENOMEM;
	}

	subuns_mem_get_stats(&ms);
	len += scnprintf(buf + len, buf_sz - len,
			 "subuns state=%s mem_pages=%u mem_kb=%u peak_pages=%u code_pages=%u stack_pages=%u stack_cpus=%u/%u uns_chunks=%u tasks_chunks=%u ns_chunks=%u grows=%llu shrinks=%llu wakes=%llu sleeps=%llu\n",
			 subuns_mem_state_name(ms.state),
			 ms.mem_pages, ms.mem_pages * 4U, ms.peak_pages,
			 ms.code_pages, ms.stack_pages,
			 ms.stack_cpus, ms.max_cpus,
			 ms.uns_chunks, ms.tasks_chunks, ms.ns_chunks,
			 (unsigned long long)ms.grows,
			 (unsigned long long)ms.shrinks,
			 (unsigned long long)ms.wakes,
			 (unsigned long long)ms.sleeps);

	if (ms.state == SUBUNS_MEM_ACTIVE) {
		memset(&req, 0, sizeof(req));
		req.op = SU_CTL_STATS;
		if (subuns_ctl_call(&req) == 0) {
			len += scnprintf(buf + len, buf_sz - len,
					 "stats active_uns=%llu active_tasks=%llu active_ns=%u handled=%llu bridged=%llu forks=%llu exits=%llu\n",
					 (unsigned long long)req.stats[1],
					 (unsigned long long)req.stats[0],
					 (unsigned int)req.out_u32[6],
					 (unsigned long long)req.stats[2],
					 (unsigned long long)req.stats[3],
					 (unsigned long long)req.stats[4],
					 (unsigned long long)req.stats[5]);
		}

		while (len < (int)buf_sz - 640 && cursor < 8192U) {
			su_s64 rc;
			u32 next_cur;

			memset(&req, 0, sizeof(req));
			req.op = SU_CTL_DUMP_USERNS;
			req.extra = cursor;
			rc = subuns_ctl_call(&req);
			if (rc != 1) {
				break;
			}
			len += scnprintf(buf + len, buf_sz - len,
					 "uns id=%u inum=%u parent=%u level=%u owner=%u:%u tasks=%llu refs=%u ns=%llu setgroups=%s %s\n",
					 (unsigned int)req.out_u32[0],
					 (unsigned int)req.out_u32[1],
					 (unsigned int)req.out_u32[5],
					 (unsigned int)req.out_u32[4],
					 (unsigned int)req.out_u32[2],
					 (unsigned int)req.out_u32[3],
					 (unsigned long long)req.stats[1],
					 (unsigned int)req.out_u32[6],
					 (unsigned long long)req.stats[2],
					 req.out_u32[7] ? "deny" : "allow",
					 req.buf);
			next_cur = (u32)req.stats[0];
			if (next_cur <= cursor) {
				break;
			}
			cursor = next_cur;
		}
	}

	ret = simple_read_from_buffer(ubuf, count, ppos, buf, (size_t)len);
	kfree(buf);
	return ret;
}

static const struct proc_ops g_topo_ops = {
	.proc_read = subuns_topo_read,
	.proc_lseek = default_llseek,
};

int __nocfi subuns_proc_init(void)
{
	if (!subuns_ks.anon_inode_getfd || !subuns_ks.fget ||
	    !subuns_ks.fput || !subuns_ks.find_task_by_vpid) {
		droid_lkm_misc_err("missing proc syms\n");
		return -ENOENT;
	}
	if (subuns_ks.proc_create && subuns_ks.remove_proc_entry) {
		g_topo_pde = subuns_ks.proc_create("droid_lkm_userns", 0444,
						   NULL, &g_topo_ops);
		if (!g_topo_pde) {
			droid_lkm_misc_warn("create /proc/droid_lkm_userns failed\n");
		}
	}
	return 0;
}

void __nocfi subuns_proc_exit(void)
{
	if (g_topo_pde && subuns_ks.remove_proc_entry) {
		subuns_ks.remove_proc_entry("droid_lkm_userns", NULL);
		g_topo_pde = NULL;
	}
}

static int subuns_proc_release(struct inode *inode, struct file *filp)
{
	(void)inode;
	kfree(filp->private_data);
	return 0;
}

static ssize_t subuns_proc_map_read(struct file *filp, char __user *ubuf,
				    size_t count, loff_t *ppos)
{
	struct subuns_proc_priv *p = filp->private_data;
	struct su_ctl_req req;
	su_s64 rc;

	if (!p) {
		return -EINVAL;
	}
	if (p->is_host) {
		const char *text = (p->kind == SUBUNS_PROC_SETGROUPS) ?
				   "allow\n" : SUBUNS_INIT_MAP_LINE;

		return simple_read_from_buffer(ubuf, count, ppos,
					       text, strlen(text));
	}
	memset(&req, 0, sizeof(req));
	req.task_id = p->target_id;
	req.buf_cap = SU_MAP_BUF_SIZE;
	if (p->kind == SUBUNS_PROC_SETGROUPS) {
		req.op = SU_CTL_SETGROUPS_READ;
	} else {
		req.op = SU_CTL_MAP_READ;
		if (p->kind == SUBUNS_PROC_GID_MAP) {
			req.flags |= SU_CTL_F_IS_GID;
		} else if (p->kind == SUBUNS_PROC_PROJID_MAP) {
			req.flags |= SU_CTL_F_IS_PROJID;
		}
	}
	rc = subuns_ctl_call(&req);
	if (rc < 0) {
		return (ssize_t)rc;
	}
	return simple_read_from_buffer(ubuf, count, ppos, req.buf, req.buf_len);
}

static ssize_t subuns_proc_map_write(struct file *filp, const char __user *ubuf,
				     size_t count, loff_t *ppos)
{
	struct subuns_proc_priv *p = filp->private_data;
	struct su_ctl_req req;
	su_s64 rc;

	(void)ppos;
	if (!p || count == 0 || count >= SU_MAP_BUF_SIZE) {
		return -EINVAL;
	}
	if (p->is_host) {
		char kbuf[16];

		if (p->kind != SUBUNS_PROC_SETGROUPS ||
		    count >= sizeof(kbuf)) {
			return -EPERM;
		}
		if (copy_from_user(kbuf, ubuf, count)) {
			return -EFAULT;
		}
		kbuf[count] = '\0';
		if (strcmp(kbuf, "allow") == 0 ||
		    strcmp(kbuf, "allow\n") == 0) {
			return (ssize_t)count;
		}
		return -EPERM;
	}
	memset(&req, 0, sizeof(req));
	req.task_id = p->target_id;
	req.parent_id = subuns_is_guest_task(current) ?
			(u64)(unsigned long)current : 0;
	req.host_uid = from_kuid(&init_user_ns, current_uid());
	req.host_gid = from_kgid(&init_user_ns, current_gid());
	req.args[0] = p->opener_task_id;
	req.args[1] = p->opener_uid;
	req.args[2] = p->opener_gid;
	req.args[3] = p->opener_userns_id;
	req.args[4] = p->opener_cap_eff;
	if (p->opener_is_root) {
		req.flags |= SU_CTL_F_OPENER_ROOT;
	}
	if (req.host_uid == 0) {
		req.flags |= SU_CTL_F_WRITER_ROOT;
	}
	if (copy_from_user(req.buf, ubuf, count)) {
		return -EFAULT;
	}
	req.buf[count] = '\0';
	req.buf_len = (su_u32)count;
	if (p->kind == SUBUNS_PROC_SETGROUPS) {
		req.op = SU_CTL_SETGROUPS_WRITE;
	} else {
		req.op = SU_CTL_MAP_WRITE;
		if (p->kind == SUBUNS_PROC_GID_MAP) {
			req.flags |= SU_CTL_F_IS_GID;
		} else if (p->kind == SUBUNS_PROC_PROJID_MAP) {
			req.flags |= SU_CTL_F_IS_PROJID;
		}
	}
	rc = subuns_ctl_call(&req);
	return (ssize_t)rc;
}

static const struct file_operations g_proc_map_fops = {
	.owner = THIS_MODULE,
	.read = subuns_proc_map_read,
	.write = subuns_proc_map_write,
	.llseek = default_llseek,
	.release = subuns_proc_release,
};

static ssize_t subuns_proc_sysctl_read(struct file *filp, char __user *ubuf,
				       size_t count, loff_t *ppos)
{
	struct subuns_proc_priv *p = filp->private_data;
	struct su_ctl_req req;
	su_s64 rc;

	if (!p || p->kind != SUBUNS_PROC_SYSCTL ||
	    p->sysctl_idx >= SU_UCOUNT_MAX) {
		return -EINVAL;
	}
	if (p->is_host) {
		return simple_read_from_buffer(ubuf, count, ppos,
					       SUBUNS_HOST_UCOUNT_VAL,
					       strlen(SUBUNS_HOST_UCOUNT_VAL));
	}
	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_UCOUNT_READ;
	req.task_id = p->target_id;
	req.extra = p->sysctl_idx;
	req.buf_cap = SU_MAP_BUF_SIZE;
	rc = subuns_ctl_call(&req);
	if (rc < 0) {
		const char *val = g_proc_sysctls[p->sysctl_idx].val;

		return simple_read_from_buffer(ubuf, count, ppos,
					       val, strlen(val));
	}
	return simple_read_from_buffer(ubuf, count, ppos, req.buf, req.buf_len);
}

static ssize_t subuns_proc_sysctl_write(struct file *filp,
					const char __user *ubuf,
					size_t count, loff_t *ppos)
{
	struct subuns_proc_priv *p = filp->private_data;
	struct su_ctl_req req;
	su_s64 rc;

	(void)ppos;
	if (!p || p->kind != SUBUNS_PROC_SYSCTL ||
	    p->sysctl_idx >= SU_UCOUNT_MAX ||
	    count == 0 || count >= 32) {
		return -EINVAL;
	}
	if (p->is_host) {
		return -EACCES;
	}
	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_UCOUNT_WRITE;
	req.task_id = (u64)(unsigned long)current;
	req.extra = p->sysctl_idx;
	if (copy_from_user(req.buf, ubuf, count)) {
		return -EFAULT;
	}
	req.buf[count] = '\0';
	req.buf_len = (su_u32)count;
	rc = subuns_ctl_call(&req);
	return (ssize_t)rc;
}

static const struct file_operations g_proc_sysctl_fops = {
	.owner = THIS_MODULE,
	.read = subuns_proc_sysctl_read,
	.write = subuns_proc_sysctl_write,
	.llseek = default_llseek,
	.release = subuns_proc_release,
};

static long subuns_proc_userns_ioctl(struct file *filp, unsigned int cmd,
				     unsigned long arg)
{
	struct subuns_proc_priv *p = filp->private_data;
	struct su_ctl_req req;

	if (!p || p->kind != SUBUNS_PROC_USERNS) {
		return -EINVAL;
	}
	if (p->is_host) {
		uid_t owner_uid = 0;

		switch (cmd) {
		case NS_GET_NSTYPE:
			return CLONE_NEWUSER;
		case NS_GET_USERNS:
		case NS_GET_PARENT:
			return -EPERM;
		case NS_GET_OWNER_UID:
			if (subuns_is_guest_task(current)) {
				memset(&req, 0, sizeof(req));
				req.op = SU_CTL_TRANSLATE_UID;
				req.task_id = (u64)(unsigned long)current;
				req.out_u32[0] = 0;
				req.out_u32[1] = 0;
				if (subuns_ctl_call(&req) == 0) {
					owner_uid = (uid_t)req.out_u32[0];
				}
			}
			if (put_user(owner_uid, (uid_t __user *)arg)) {
				return -EFAULT;
			}
			return 0;
		default:
			return -ENOTTY;
		}
	}

	switch (cmd) {
	case NS_GET_USERNS:
		return subuns_proc_open_userns_fd(p->userns_id, O_CLOEXEC);
	case NS_GET_PARENT:
		memset(&req, 0, sizeof(req));
		req.op = SU_CTL_GET_USERNS_BY_ID;
		req.extra = p->userns_id;
		if (subuns_ctl_call(&req) < 0) {
			return -ENOENT;
		}
		if (req.out_u32[5] == 0) {
			return -EPERM;
		}
		return subuns_proc_open_userns_fd(req.out_u32[5], O_CLOEXEC);
	case NS_GET_NSTYPE:
		return CLONE_NEWUSER;
	case NS_GET_OWNER_UID: {
		uid_t owner_uid;

		memset(&req, 0, sizeof(req));
		req.op = SU_CTL_GET_USERNS_BY_ID;
		req.extra = p->userns_id;
		if (subuns_ctl_call(&req) < 0) {
			return -ENOENT;
		}
		owner_uid = (uid_t)req.out_u32[2];
		if (subuns_is_guest_task(current)) {
			memset(&req, 0, sizeof(req));
			req.op = SU_CTL_TRANSLATE_UID;
			req.task_id = (u64)(unsigned long)current;
			req.out_u32[0] = owner_uid;
			req.out_u32[1] = 0;
			if (subuns_ctl_call(&req) == 0) {
				owner_uid = (uid_t)req.out_u32[0];
			}
		}
		if (put_user(owner_uid, (uid_t __user *)arg)) {
			return -EFAULT;
		}
		return 0;
	}
	default:
		return -ENOTTY;
	}
}

static const struct file_operations g_proc_userns_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = subuns_proc_userns_ioctl,
	.llseek = noop_llseek,
	.release = subuns_proc_release,
};

long __nocfi subuns_proc_open_userns_fd(u32 userns_id, int flags)
{
	struct subuns_proc_priv *priv;
	struct su_ctl_req req;
	int fd;

	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_GET_USERNS_BY_ID;
	req.extra = userns_id;
	if (subuns_ctl_call(&req) < 0) {
		return -ENOENT;
	}

	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv) {
		return -ENOMEM;
	}
	priv->kind = SUBUNS_PROC_USERNS;
	priv->userns_id = req.out_u32[0];
	priv->inum = req.out_u32[1];

	fd = subuns_ks.anon_inode_getfd("user", &g_proc_userns_fops, priv,
					(flags & O_CLOEXEC) | O_RDONLY);
	if (fd < 0) {
		kfree(priv);
		return fd;
	}
	return fd;
}

bool __nocfi subuns_proc_get_userns_id(int fd, u32 *id_out)
{
	struct file *filp;
	struct subuns_proc_priv *p;
	bool ok = false;

	if (!subuns_ks.fget || !subuns_ks.fput || fd < 0) {
		return false;
	}
	filp = subuns_ks.fget((unsigned int)fd);
	if (!filp) {
		return false;
	}
	if (filp->f_op == &g_proc_userns_fops && filp->private_data) {
		p = filp->private_data;
		if (!p->is_host && p->userns_id > 0U) {
			if (id_out) {
				*id_out = p->userns_id;
			}
			ok = true;
		}
	}
	subuns_ks.fput(filp);
	return ok;
}

bool __nocfi subuns_proc_is_host_userns_fd(int fd)
{
	struct file *filp;
	struct subuns_proc_priv *p;
	bool ok = false;

	if (!subuns_ks.fget || !subuns_ks.fput || fd < 0) {
		return false;
	}
	filp = subuns_ks.fget((unsigned int)fd);
	if (!filp) {
		return false;
	}
	if (filp->f_op == &g_proc_userns_fops && filp->private_data) {
		p = filp->private_data;
		ok = p->is_host;
	}
	subuns_ks.fput(filp);
	return ok;
}

static bool subuns_proc_open_allowed(u64 target_id, u32 target_host_uid,
				     u32 kind)
{
	u32 caller_uid;

	if (kind == SUBUNS_PROC_USERNS) {
		return true;
	}
	if ((u64)(unsigned long)current == target_id) {
		return true;
	}
	caller_uid = from_kuid(&init_user_ns, current_uid());
	if (caller_uid == 0 || caller_uid == target_host_uid) {
		return true;
	}
	if (subuns_is_guest_task(current)) {
		return true;
	}
	return false;
}

static bool __nocfi subuns_proc_resolve_rel_path(int dfd, char *path,
						   size_t cap)
{
	struct file *f;
	char dbuf[128];
	char *dir;
	size_t dlen;
	size_t plen;

	if (dfd < 0 || !subuns_ks.fget || !subuns_ks.fput) {
		return false;
	}
	if (strcmp(path, "user") != 0 && strcmp(path, "uid_map") != 0 &&
	    strcmp(path, "gid_map") != 0 && strcmp(path, "projid_map") != 0 &&
	    strcmp(path, "setgroups") != 0) {
		return false;
	}
	f = subuns_ks.fget((unsigned int)dfd);
	if (!f) {
		return false;
	}
	dir = d_path(&f->f_path, dbuf, sizeof(dbuf));
	if (IS_ERR(dir) || strncmp(dir, "/proc/", 6) != 0) {
		subuns_ks.fput(f);
		return false;
	}
	dlen = strlen(dir);
	plen = strlen(path);
	if (dlen + 1 + plen >= cap) {
		subuns_ks.fput(f);
		return false;
	}
	memmove(path + dlen + 1, path, plen + 1);
	memcpy(path, dir, dlen);
	path[dlen] = '/';
	subuns_ks.fput(f);
	return true;
}

static bool __nocfi subuns_proc_parse_path(const char *path, u64 *target_id_out,
					   u32 *target_uid_out, u32 *kind_out,
					   u32 *sysctl_idx_out,
					   bool *target_is_host_out)
{
	const char *p;
	const char *slash;
	struct task_struct *task = NULL;
	u32 kind = 0;

	if (strncmp(path, "/proc/sys/user/", 15) == 0) {
		size_t i;

		for (i = 0; i < ARRAY_SIZE(g_proc_sysctls); i++) {
			if (strcmp(path, g_proc_sysctls[i].path) == 0) {
				*target_id_out = (u64)(unsigned long)current;
				*target_uid_out = 0;
				*kind_out = SUBUNS_PROC_SYSCTL;
				*sysctl_idx_out = (u32)i;
				*target_is_host_out =
					!subuns_is_guest_task(current);
				return true;
			}
		}
		return false;
	}

	if (strncmp(path, "/proc/", 6) != 0) {
		return false;
	}
	p = path + 6;
	slash = strchr(p, '/');
	if (!slash) {
		return false;
	}

	if (strcmp(slash + 1, "uid_map") == 0) {
		kind = SUBUNS_PROC_UID_MAP;
	} else if (strcmp(slash + 1, "gid_map") == 0) {
		kind = SUBUNS_PROC_GID_MAP;
	} else if (strcmp(slash + 1, "projid_map") == 0) {
		kind = SUBUNS_PROC_PROJID_MAP;
	} else if (strcmp(slash + 1, "setgroups") == 0) {
		kind = SUBUNS_PROC_SETGROUPS;
	} else if (strcmp(slash + 1, "ns/user") == 0) {
		kind = SUBUNS_PROC_USERNS;
	} else {
		return false;
	}

	rcu_read_lock();
	if ((slash - p == 4 && strncmp(p, "self", 4) == 0) ||
	    (slash - p == 11 && strncmp(p, "thread-self", 11) == 0)) {
		task = current;
	} else {
		pid_t pid = 0;
		const char *c;

		for (c = p; c < slash; c++) {
			if (*c < '0' || *c > '9') {
				rcu_read_unlock();
				return false;
			}
			if (pid > (INT_MAX / 10)) {
				rcu_read_unlock();
				return false;
			}
			pid = pid * 10 + (*c - '0');
		}
		if (pid <= 0) {
			rcu_read_unlock();
			return false;
		}
		task = subuns_ks.find_task_by_vpid(pid);
	}

	if (!task) {
		rcu_read_unlock();
		return false;
	}
	*target_id_out = (u64)(unsigned long)task;
	*target_uid_out = from_kuid(&init_user_ns, task_uid(task));
	*kind_out = kind;
	*target_is_host_out = !subuns_is_guest_task(task);
	rcu_read_unlock();
	return true;
}

static long __nocfi subuns_proc_open_virtual(u64 target_id, u32 target_host_uid,
					     u32 kind, u32 sysctl_idx,
					     int flags, bool target_is_host)
{
	struct subuns_proc_priv *priv;
	struct su_ctl_req req;
	const struct file_operations *fops;
	const char *name;
	int acc;
	int open_flags;
	int fd;

	acc = flags & O_ACCMODE;
	if (kind == SUBUNS_PROC_SYSCTL) {
		if (acc == 3) {
			return -EINVAL;
		}
		if (acc != O_RDONLY && target_is_host &&
		    from_kuid(&init_user_ns, current_euid()) != 0U) {
			return -EACCES;
		}
	} else if (kind != SUBUNS_PROC_USERNS) {
		if (acc == 3) {
			return -EINVAL;
		}
		if (acc != O_RDONLY &&
		    !subuns_proc_open_allowed(target_id, target_host_uid,
					      kind)) {
			return -EACCES;
		}
	}

	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv) {
		return -ENOMEM;
	}
	priv->target_id = target_id;
	priv->kind = kind;
	priv->sysctl_idx = sysctl_idx;
	priv->is_host = target_is_host;

	if (kind == SUBUNS_PROC_SYSCTL) {
		if (sysctl_idx >= ARRAY_SIZE(g_proc_sysctls)) {
			kfree(priv);
			return -ENOENT;
		}
		fops = &g_proc_sysctl_fops;
		name = g_proc_sysctls[sysctl_idx].path + 15;
		open_flags = (flags & O_CLOEXEC) | acc;
	} else if (kind == SUBUNS_PROC_USERNS) {
		if (target_is_host) {
			priv->userns_id = 0;
			priv->inum = SUBUNS_INIT_USER_INO;
		} else {
			memset(&req, 0, sizeof(req));
			req.op = SU_CTL_GET_USERNS_INFO;
			req.task_id = target_id;
			req.parent_id = subuns_is_guest_task(current) ?
					(u64)(unsigned long)current : 0;
			if (subuns_ctl_call(&req) < 0) {
				kfree(priv);
				return -ENOENT;
			}
			priv->userns_id = req.out_u32[0];
			priv->inum = req.out_u32[1];
		}
		fops = &g_proc_userns_fops;
		name = "user";
		open_flags = (flags & O_CLOEXEC) | O_RDONLY;
	} else {
		if (!target_is_host) {
			priv->opener_uid = from_kuid(&init_user_ns,
						     current_uid());
			priv->opener_gid = from_kgid(&init_user_ns,
						     current_gid());
			priv->opener_is_root = (priv->opener_uid == 0);
			if (subuns_is_guest_task(current)) {
				priv->opener_task_id =
					(u64)(unsigned long)current;
				memset(&req, 0, sizeof(req));
				req.op = SU_CTL_GET_USERNS_INFO;
				req.task_id = priv->opener_task_id;
				if (subuns_ctl_call(&req) >= 0) {
					priv->opener_userns_id = req.out_u32[0];
				}
				memset(&req, 0, sizeof(req));
				req.op = SU_CTL_SYSCALL;
				req.scno = __NR_capget;
				req.task_id = priv->opener_task_id;
				req.host_uid = priv->opener_uid;
				req.host_gid = priv->opener_gid;
				if (subuns_ctl_call(&req) >= 0 &&
				    req.ret == 0) {
					priv->opener_cap_eff =
						((u64)req.out_u32[3] << 32) |
						(u64)req.out_u32[0];
				}
			}
		}
		fops = &g_proc_map_fops;
		name = kind == SUBUNS_PROC_UID_MAP ? "uid_map" :
		       kind == SUBUNS_PROC_GID_MAP ? "gid_map" :
		       kind == SUBUNS_PROC_PROJID_MAP ? "projid_map" :
		       "setgroups";
		open_flags = (flags & O_CLOEXEC) | acc;
	}

	fd = subuns_ks.anon_inode_getfd(name, fops, priv, open_flags);
	if (fd < 0) {
		kfree(priv);
		return fd;
	}
	return fd;
}

static void subuns_proc_translate_pair(u64 reader_id, u32 *uid, u32 *gid)
{
	struct su_ctl_req req;

	if (!reader_id) {
		return;
	}
	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_TRANSLATE_UID;
	req.task_id = reader_id;
	req.out_u32[0] = *uid;
	req.out_u32[1] = *gid;
	if (subuns_ctl_call(&req) == 0) {
		*uid = req.out_u32[0];
		*gid = req.out_u32[1];
	} else {
		*uid = 65534U;
		*gid = 65534U;
	}
}

static long subuns_proc_write_stat(struct pt_regs *regs, unsigned int scno,
				   u32 ino, u32 mode, u32 uid, u32 gid)
{
	if (scno == __NR_newfstatat) {
		struct stat st;

		memset(&st, 0, sizeof(st));
		st.st_ino = ino;
		st.st_mode = mode;
		st.st_nlink = 1;
		st.st_uid = uid;
		st.st_gid = gid;
		if (copy_to_user((void __user *)regs->regs[2],
				 &st, sizeof(st))) {
			return -EFAULT;
		}
		return 0;
	}
	if (scno == __NR_statx) {
		struct statx stx;

		memset(&stx, 0, sizeof(stx));
		stx.stx_mask = STATX_TYPE | STATX_MODE | STATX_INO |
			       STATX_UID | STATX_GID | STATX_NLINK;
		stx.stx_ino = ino;
		stx.stx_mode = mode;
		stx.stx_nlink = 1;
		stx.stx_uid = uid;
		stx.stx_gid = gid;
		if (copy_to_user((void __user *)regs->regs[4],
				 &stx, sizeof(stx))) {
			return -EFAULT;
		}
		return 0;
	}
	return -ENOSYS;
}

bool subuns_proc_try_intercept(struct pt_regs *regs, unsigned int scno)
{
	const char __user *upath;
	char path[128];
	u64 target_id = 0;
	u64 reader_id;
	u32 target_host_uid = 0;
	u32 kind = 0;
	u32 sysctl_idx = 0;
	bool target_is_host = false;
	bool no_follow = false;
	long len;

	if (scno != __NR_openat && scno != __NR_openat2 &&
	    scno != __NR_faccessat && scno != __NR_faccessat2 &&
	    scno != __NR_readlinkat && scno != __NR_newfstatat &&
	    scno != __NR_statx) {
		return false;
	}
	upath = (const char __user *)regs->regs[1];
	if (!upath) {
		return false;
	}
	len = strncpy_from_user(path, upath, sizeof(path));
	if (len <= 0 || len >= (long)sizeof(path)) {
		return false;
	}
	if (path[0] != '/') {
		if (!subuns_proc_resolve_rel_path((int)regs->regs[0], path,
						  sizeof(path))) {
			return false;
		}
	}
	if (!subuns_proc_parse_path(path, &target_id, &target_host_uid,
				    &kind, &sysctl_idx, &target_is_host)) {
		return false;
	}

	if (scno == __NR_openat) {
		regs->regs[0] = (u64)subuns_proc_open_virtual(target_id,
							      target_host_uid,
							      kind,
							      sysctl_idx,
							      (int)regs->regs[2],
							      target_is_host);
		return true;
	}
	if (scno == __NR_openat2) {
		u64 how_flags = 0;

		if (!regs->regs[2] || regs->regs[3] < sizeof(how_flags)) {
			regs->regs[0] = (u64)-EINVAL;
			return true;
		}
		if (copy_from_user(&how_flags,
				   (const void __user *)regs->regs[2],
				   sizeof(how_flags))) {
			regs->regs[0] = (u64)-EFAULT;
			return true;
		}
		regs->regs[0] = (u64)subuns_proc_open_virtual(target_id,
							      target_host_uid,
							      kind,
							      sysctl_idx,
							      (int)how_flags,
							      target_is_host);
		return true;
	}
	if (scno == __NR_faccessat || scno == __NR_faccessat2) {
		int mode = (int)regs->regs[2];

		if (mode & X_OK) {
			regs->regs[0] = (u64)-EACCES;
		} else if (kind == SUBUNS_PROC_USERNS && (mode & W_OK)) {
			regs->regs[0] = (u64)-EACCES;
		} else if (kind == SUBUNS_PROC_SYSCTL && (mode & W_OK)) {
			if (target_is_host &&
			    from_kuid(&init_user_ns, current_euid()) == 0U) {
				regs->regs[0] = 0;
			} else {
				regs->regs[0] = (u64)-EACCES;
			}
		} else if (kind != SUBUNS_PROC_USERNS &&
			   kind != SUBUNS_PROC_SYSCTL && (mode & W_OK) &&
			   !subuns_proc_open_allowed(target_id,
						     target_host_uid, kind)) {
			regs->regs[0] = (u64)-EACCES;
		} else {
			regs->regs[0] = 0;
		}
		return true;
	}

	reader_id = subuns_is_guest_task(current) ?
		    (u64)(unsigned long)current : 0;

	if (kind == SUBUNS_PROC_SYSCTL) {
		u32 uid = 0U;
		u32 gid = 0U;
		u32 ino = 0xf0ffff00U + sysctl_idx;

		if (!target_is_host) {
			subuns_proc_translate_pair(target_id, &uid, &gid);
		}
		if (scno == __NR_newfstatat || scno == __NR_statx) {
			regs->regs[0] = (u64)subuns_proc_write_stat(
				regs, scno, ino, S_IFREG | 0644, uid, gid);
			return true;
		}
		return false;
	}

	if (kind == SUBUNS_PROC_USERNS) {
		u32 inum = SUBUNS_INIT_USER_INO;
		u32 uid = 0U;
		u32 gid = 0U;

		if (target_is_host) {
			if (reader_id) {
				subuns_proc_translate_pair(reader_id, &uid,
							   &gid);
			}
		} else {
			struct su_ctl_req req;

			memset(&req, 0, sizeof(req));
			req.op = SU_CTL_GET_USERNS_INFO;
			req.task_id = target_id;
			req.parent_id = reader_id;
			if (subuns_ctl_call(&req) < 0) {
				regs->regs[0] = (u64)-ENOENT;
				return true;
			}
			inum = req.out_u32[1];
			uid = req.out_u32[2];
			gid = req.out_u32[3];
		}

		if (scno == __NR_readlinkat) {
			char linkbuf[64];
			int l = snprintf(linkbuf, sizeof(linkbuf),
					 "user:[%u]", inum);
			size_t ulen = (size_t)regs->regs[3];

			if (ulen > (size_t)l) {
				ulen = (size_t)l;
			}
			if (copy_to_user((void __user *)regs->regs[2],
					 linkbuf, ulen)) {
				regs->regs[0] = (u64)-EFAULT;
			} else {
				regs->regs[0] = (u64)ulen;
			}
			return true;
		}
		if (scno == __NR_newfstatat || scno == __NR_statx) {
			if (scno == __NR_newfstatat) {
				no_follow = ((int)regs->regs[3] &
					     AT_SYMLINK_NOFOLLOW) != 0;
			} else {
				no_follow = ((int)regs->regs[2] &
					     AT_SYMLINK_NOFOLLOW) != 0;
			}
			regs->regs[0] = (u64)subuns_proc_write_stat(
				regs, scno, inum,
				no_follow ? (S_IFLNK | 0777) : (S_IFREG | 0444),
				uid, gid);
			return true;
		}
		return false;
	}

	if (scno == __NR_newfstatat || scno == __NR_statx) {
		u32 uid = target_host_uid;
		u32 gid = target_host_uid;

		if (reader_id) {
			subuns_proc_translate_pair(reader_id, &uid, &gid);
		}
		regs->regs[0] = (u64)subuns_proc_write_stat(
			regs, scno, 0xf0fffe00U + kind,
			S_IFREG | 0644, uid, gid);
		return true;
	}

	return false;
}
