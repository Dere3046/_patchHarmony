// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/statfs.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/dcache.h>
#include <linux/sched/signal.h>
#include <linux/kprobes.h>
#include <linux/sysctl.h>
#include <linux/rwsem.h>
#include <linux/radix-tree.h>
#include <linux/pid.h>
#include <linux/ipc_namespace.h>

#include "ds.h"
#include "ds_ksym.h"
#include "ipc_util.h"
#include "ipc_mqueue_compat.h"

/*
 * kernel helpers that a stock GKI image may not export. defining the kernel
 * name here satisfies every reference in the module, including an inline in a
 * kernel header and an address taken for a sysctl handler, and the thunk inside
 * refuses the feature instead of leaving the load with an unresolved symbol.
 */
__nocfi noinline struct file *dentry_open(const struct path *path, int flags,
			 const struct cred *cred)
{
	if (!droid_lkm_ks.dentry_open)
		return ERR_PTR(-ENOSYS);
	return droid_lkm_ks.dentry_open(path, flags, cred);
}

__nocfi noinline int do_send_sig_info(int sig, struct kernel_siginfo *info, struct task_struct *p,
		     enum pid_type type)
{
	if (!droid_lkm_ks.do_send_sig_info)
		return -ENOSYS;
	return droid_lkm_ks.do_send_sig_info(sig, info, p, type);
}

__nocfi noinline struct vfsmount *fc_mount(struct fs_context *fc)
{
	if (!droid_lkm_ks.fc_mount)
		return ERR_PTR(-ENOSYS);
	return droid_lkm_ks.fc_mount(fc);
}

__nocfi noinline struct vfsmount *mntget(struct vfsmount *mnt)
{
	/*
	 * without the symbol no reference can be taken. the mqueue shim refuses
	 * to enable mqueue in that case, so this only keeps the load working
	 */
	if (!droid_lkm_ks.mntget)
		return mnt;
	return droid_lkm_ks.mntget(mnt);
}

__nocfi noinline void put_fs_context(struct fs_context *fc)
{
	if (droid_lkm_ks.put_fs_context)
		droid_lkm_ks.put_fs_context(fc);
}

__nocfi noinline void free_ipcs(struct ipc_namespace *ns, struct ipc_ids *ids,
	       void (*free)(struct ipc_namespace *ns, struct kern_ipc_perm *ipcp))
{
	if (droid_lkm_ks.free_ipcs)
		droid_lkm_ks.free_ipcs(ns, ids, free);
}

#ifdef CONFIG_IPC_NS
/* only a kernel with ipc namespaces declares this out of line */
__nocfi noinline void put_ipc_ns(struct ipc_namespace *ns)
{
	if (droid_lkm_ks.put_ipc_ns)
		droid_lkm_ks.put_ipc_ns(ns);
}
#endif

__nocfi noinline pid_t pid_nr_ns(struct pid *pid, struct pid_namespace *ns)
{
	if (!droid_lkm_ks.pid_nr_ns)
		return 0;
	return droid_lkm_ks.pid_nr_ns(pid, ns);
}

__nocfi noinline pid_t pid_vnr(struct pid *pid)
{
	if (!droid_lkm_ks.pid_vnr)
		return 0;
	return droid_lkm_ks.pid_vnr(pid);
}

__nocfi noinline int proc_dointvec_minmax(DROID_LKM_CTL_TABLE *table, int write, void *buffer,
			 size_t *lenp, loff_t *ppos)
{
	if (!droid_lkm_ks.proc_dointvec_minmax)
		return -ENOSYS;
	return droid_lkm_ks.proc_dointvec_minmax(table, write, buffer, lenp,
						 ppos);
}

__nocfi noinline int register_kprobe(struct kprobe *p)
{
	if (!droid_lkm_ks.register_kprobe)
		return -ENOSYS;
	return droid_lkm_ks.register_kprobe(p);
}

__nocfi noinline void unregister_kprobe(struct kprobe *p)
{
	if (droid_lkm_ks.unregister_kprobe)
		droid_lkm_ks.unregister_kprobe(p);
}

__nocfi noinline int kern_path(const char *name, unsigned int flags, struct path *path)
{
	if (!droid_lkm_ks.kern_path)
		return -ENOSYS;
	return droid_lkm_ks.kern_path(name, flags, path);
}

__nocfi noinline void path_put(const struct path *path)
{
	if (droid_lkm_ks.path_put)
		droid_lkm_ks.path_put(path);
}

/*
 * 6.18 made this helper static, and the address kallsyms answers for a static
 * is not an API to call: it crashed the namespace instantiate path. the field
 * and the flag bits it sets are the whole of it, so the module writes them
 * itself on every version
 */
static unsigned int droid_lkm_d_op_flags(const struct dentry_operations *op)
{
	unsigned int flags = 0;

	if (!op)
		return 0;
	if (op->d_revalidate)
		flags |= DCACHE_OP_REVALIDATE;
	if (op->d_weak_revalidate)
		flags |= DCACHE_OP_WEAK_REVALIDATE;
	if (op->d_delete)
		flags |= DCACHE_OP_DELETE;
	if (op->d_prune)
		flags |= DCACHE_OP_PRUNE;
#ifdef DCACHE_OP_REAL
	if (op->d_real)
		flags |= DCACHE_OP_REAL;
#endif
	return flags;
}

__nocfi noinline void d_set_d_op(struct dentry *dentry, const struct dentry_operations *op)
{
	unsigned int flags = droid_lkm_d_op_flags(op);

	dentry->d_op = op;
	if (flags)
		dentry->d_flags |= flags;
}

__nocfi noinline int down_write_killable(struct rw_semaphore *sem)
{
	/*
	 * the callers of the mmap_write_lock_killable() inline accept an
	 * uninterruptible acquire, which is what every kernel did before the
	 * killable variant existed
	 */
	if (!droid_lkm_ks.down_write_killable) {
		down_write(sem);
		return 0;
	}
	return droid_lkm_ks.down_write_killable(sem);
}

__nocfi noinline int radix_tree_tagged(const struct radix_tree_root *root, unsigned int tag)
{
	/* an idr that cannot be probed reads as not empty, which only keeps state */
	if (!droid_lkm_ks.radix_tree_tagged)
		return 0;
	return droid_lkm_ks.radix_tree_tagged(root, tag);
}

__nocfi noinline int vfs_unlink(DROID_LKM_IDMAP_PARAM struct inode *dir, struct dentry *dentry,
	       struct inode **deleted)
{
	if (!droid_lkm_ks.vfs_unlink)
		return -ENOSYS;
	return droid_lkm_ks.vfs_unlink(DROID_LKM_IDMAP_PASS dir, dentry,
				       deleted);
}

typeof(&getname) droid_lkm_p_getname;
/* 6.18 replaced getname(name) with getname_uflags(name, uflags) */
struct filename *(*droid_lkm_p_getname_uflags)(const char __user *filename,
					       int uflags);
typeof(&putname) droid_lkm_p_putname;
typeof(&get_next_ino) droid_lkm_p_get_next_ino;
typeof(&vfs_mkobj) droid_lkm_p_vfs_mkobj;
typeof(&fs_context_for_mount) droid_lkm_p_fs_context_for_mount;
typeof(&get_tree_keyed) droid_lkm_p_get_tree_keyed;
struct sock *(*droid_lkm_p_netlink_getsockbyfilp)(struct file *filp);
struct sock *(*droid_lkm_p_netlink_getsockbyfd)(int fd);
typeof(&netlink_attachskb) droid_lkm_p_netlink_attachskb;
typeof(&netlink_sendskb) droid_lkm_p_netlink_sendskb;
typeof(&netlink_detachskb) droid_lkm_p_netlink_detachskb;
typeof(&schedule_hrtimeout_range_clock) droid_lkm_p_schedule_hrtimeout_range_clock;
#ifdef CONFIG_COMPAT
typeof(&get_compat_sigevent) droid_lkm_p_get_compat_sigevent;
#endif

/*
 * the queues are charged against RLIMIT_MSGQUEUE through the ucounts of the
 * caller. 5.10 has neither UCOUNT_RLIMIT_MSGQUEUE nor current_ucounts(), so the
 * accounting cannot be written for it at all and is left out, which is what
 * that kernel did: the queue keeps working, it is just not counted against the
 * user. on the branches that have it, a symbol trimmed from the image by
 * TRIM_UNUSED_KSYMS degrades the same way instead of failing the load.
 */
__nocfi noinline struct ucounts *droid_lkm_mq_ucounts_get(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
	struct ucounts *ucounts = droid_lkm_current_cred()->ucounts;

	if (!ucounts) {
		return NULL;
	}
	if (droid_lkm_ks.ucounts_get)
		return droid_lkm_ks.ucounts_get(ucounts);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	/* 6.18 keeps it as an inline over rcuref_get, compile the same body in */
	return get_ucounts(ucounts);
#else
	return NULL;
#endif
#else
	return NULL;
#endif
}

__nocfi noinline long droid_lkm_mq_ucounts_charge(struct ucounts *ucounts, unsigned long bytes)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
	if (droid_lkm_ks.ucounts_inc_rlimit)
		return droid_lkm_ks.ucounts_inc_rlimit(ucounts,
						       UCOUNT_RLIMIT_MSGQUEUE,
						       bytes);
#endif
	return 0;
}

__nocfi noinline void droid_lkm_mq_ucounts_uncharge(struct ucounts *ucounts, unsigned long bytes)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
	if (droid_lkm_ks.ucounts_dec_rlimit)
		droid_lkm_ks.ucounts_dec_rlimit(ucounts,
						UCOUNT_RLIMIT_MSGQUEUE,
						bytes);
#endif
}

__nocfi noinline void droid_lkm_mq_ucounts_put(struct ucounts *ucounts)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
	if (droid_lkm_ks.ucounts_put)
		droid_lkm_ks.ucounts_put(ucounts);
#endif
}

static void (*droid_lkm_p_kill_litter_super)(struct super_block *sb);
static void (*droid_lkm_p_d_genocide)(struct dentry *parent);

static bool droid_lkm_mqueue_shim_ok;

static bool droid_lkm_mqueue_enabled = true;
module_param_named(mqueue, droid_lkm_mqueue_enabled, bool, 0444);
MODULE_PARM_DESC(mqueue,
	"ported POSIX mqueue (mqueuefs plus the 6 syscall slots), default 1");

#define DROID_LKM_MQ_RESOLVE(_p, _name)                                        \
	do {                                                                   \
		(_p) = (typeof(_p))droid_lkm_sym(_name);                       \
		if (!(_p)) {                                                   \
			droid_lkm_warn("mqueue shim: %s not found\n", _name);  \
			missing++;                                             \
		}                                                              \
	} while (0)

__nocfi noinline struct filename *droid_lkm_getname(const char __user *name)
{
	if (droid_lkm_p_getname)
		return droid_lkm_p_getname(name);
	if (droid_lkm_p_getname_uflags)
		return droid_lkm_p_getname_uflags(name, 0);
	return ERR_PTR(-ENOSYS);
}

__nocfi noinline void droid_lkm_mq_inode_init_ts(struct inode *inode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	if (droid_lkm_ks.simple_inode_init_ts)
		droid_lkm_ks.simple_inode_init_ts(inode);
#else
	inode->i_mtime = inode->i_ctime = inode->i_atime = current_time(inode);
#endif
}

__nocfi noinline void droid_lkm_mq_putname(struct filename *name)
{
	if (droid_lkm_p_putname)
		droid_lkm_p_putname(name);
}

__nocfi noinline unsigned int droid_lkm_mq_get_next_ino(void)
{
	if (!droid_lkm_p_get_next_ino)
		return 0;
	return droid_lkm_p_get_next_ino();
}

__nocfi noinline int droid_lkm_mq_vfs_mkobj(struct dentry *dentry, umode_t mode,
			     int (*f)(struct dentry *, umode_t, void *), void *data)
{
	if (!droid_lkm_p_vfs_mkobj)
		return -ENOSYS;
	return droid_lkm_p_vfs_mkobj(dentry, mode, f, data);
}

__nocfi noinline struct fs_context *droid_lkm_mq_fs_context_for_mount(
				struct file_system_type *type, unsigned int sb_flags)
{
	if (!droid_lkm_p_fs_context_for_mount)
		return ERR_PTR(-ENOSYS);
	return droid_lkm_p_fs_context_for_mount(type, sb_flags);
}

__nocfi noinline int droid_lkm_mq_get_tree_keyed(struct fs_context *fc,
				int (*fill_super)(struct super_block *sb,
						  struct fs_context *fc),
				void *key)
{
	if (!droid_lkm_p_get_tree_keyed)
		return -ENOSYS;
	return droid_lkm_p_get_tree_keyed(fc, fill_super, key);
}

__nocfi noinline struct sock *droid_lkm_mq_netlink_getsockbyfilp(struct file *filp)
{
	if (!droid_lkm_p_netlink_getsockbyfilp)
		return ERR_PTR(-ENOSYS);
	return droid_lkm_p_netlink_getsockbyfilp(filp);
}

__nocfi noinline struct sock *droid_lkm_mq_netlink_getsockbyfd(int fd)
{
	if (!droid_lkm_p_netlink_getsockbyfd)
		return ERR_PTR(-ENOSYS);
	return droid_lkm_p_netlink_getsockbyfd(fd);
}

__nocfi noinline int droid_lkm_mq_netlink_attachskb(struct sock *sk,
				struct sk_buff *skb, long *timeo, struct sock *ssk)
{
	if (!droid_lkm_p_netlink_attachskb)
		return -ENOSYS;
	return droid_lkm_p_netlink_attachskb(sk, skb, timeo, ssk);
}

__nocfi noinline int droid_lkm_mq_netlink_sendskb(struct sock *sk,
						  struct sk_buff *skb)
{
	if (!droid_lkm_p_netlink_sendskb)
		return -ENOSYS;
	return droid_lkm_p_netlink_sendskb(sk, skb);
}

__nocfi noinline void droid_lkm_mq_netlink_detachskb(struct sock *sk,
						     struct sk_buff *skb)
{
	if (droid_lkm_p_netlink_detachskb)
		droid_lkm_p_netlink_detachskb(sk, skb);
}

__nocfi noinline int droid_lkm_mq_schedule_hrtimeout_range_clock(ktime_t *expires,
				u64 delta, const enum hrtimer_mode mode,
				clockid_t clock_id)
{
	if (!droid_lkm_p_schedule_hrtimeout_range_clock)
		return -ENOSYS;
	return droid_lkm_p_schedule_hrtimeout_range_clock(expires, delta, mode,
							  clock_id);
}

#ifdef CONFIG_COMPAT
__nocfi noinline int droid_lkm_mq_get_compat_sigevent(struct sigevent *event,
				const struct compat_sigevent __user *u)
{
	if (!droid_lkm_p_get_compat_sigevent)
		return -ENOSYS;
	return droid_lkm_p_get_compat_sigevent(event, u);
}
#endif

int droid_lkm_mqueue_shim_init(void)
{
	int missing = 0;

	if (!droid_lkm_mqueue_enabled) {
		droid_lkm_info("POSIX mqueue disabled by param\n");
		return -ENODATA;
	}

	/*
	 * whether the kernel serves POSIX mqueue is asked of the running kernel,
	 * never of the config this module was built with: the DDK
	 * android14-6.1 kdir carries CONFIG_POSIX_MQUEUE=y while the 6.1 device
	 * kernel has it off, so a compile time branch leaves that device with
	 * neither the kernel's mqueue nor ours. a kernel that serves mq_open owns
	 * mqueuefs, the fs/mqueue sysctls and the six syscall slots, and
	 * registering our table next to its own fails on a duplicate entry
	 */
	if (droid_lkm_caps.posix_mqueue.owner == DROID_LKM_KERNEL) {
		droid_lkm_info("POSIX mqueue is the running kernel's (%s), module mqueue stays off\n",
			       droid_lkm_caps.posix_mqueue.reason);
		return -ENODATA;
	}
	if (droid_lkm_caps.posix_mqueue.owner != DROID_LKM_MODULE) {
		droid_lkm_info("mqueue stays off: %s\n",
			       droid_lkm_caps.posix_mqueue.reason);
		return -ENODATA;
	}
	droid_lkm_info("POSIX mqueue: %s, installing the module port\n",
		       droid_lkm_caps.posix_mqueue.reason);

	droid_lkm_p_getname_uflags =
		(typeof(droid_lkm_p_getname_uflags))
		droid_lkm_sym("getname_uflags");
	if (!droid_lkm_p_getname_uflags)
		droid_lkm_p_getname =
			(typeof(droid_lkm_p_getname))droid_lkm_sym("getname");
	droid_lkm_info("mqueue shim: getname_uflags=%px getname=%px\n",
		       (void *)droid_lkm_p_getname_uflags,
		       (void *)droid_lkm_p_getname);
	if (!droid_lkm_p_getname_uflags && !droid_lkm_p_getname) {
		droid_lkm_warn("mqueue shim: %s not found\n", "getname");
		missing++;
	}
	DROID_LKM_MQ_RESOLVE(droid_lkm_p_putname, "putname");
	DROID_LKM_MQ_RESOLVE(droid_lkm_p_get_next_ino, "get_next_ino");
	DROID_LKM_MQ_RESOLVE(droid_lkm_p_vfs_mkobj, "vfs_mkobj");
	DROID_LKM_MQ_RESOLVE(droid_lkm_p_fs_context_for_mount,
			     "fs_context_for_mount");
	DROID_LKM_MQ_RESOLVE(droid_lkm_p_get_tree_keyed, "get_tree_keyed");
	droid_lkm_p_kill_litter_super =
		(typeof(droid_lkm_p_kill_litter_super))
		droid_lkm_sym("kill_litter_super");
	droid_lkm_p_d_genocide =
		(typeof(droid_lkm_p_d_genocide))droid_lkm_sym("d_genocide");
	if (!droid_lkm_p_kill_litter_super && !droid_lkm_p_d_genocide) {
		droid_lkm_warn("mqueue shim: kill_litter_super/d_genocide not found\n");
		missing++;
	}
	/*
	 * 6.18 renamed netlink_getsockbyfilp to netlink_getsockbyfd with the
	 * same signature, so the newer name is asked first and the old one
	 * keeps every kernel before it working
	 */
	droid_lkm_p_netlink_getsockbyfd =
		(typeof(droid_lkm_p_netlink_getsockbyfd))
		droid_lkm_sym("netlink_getsockbyfd");
	droid_lkm_p_netlink_getsockbyfilp =
		(typeof(droid_lkm_p_netlink_getsockbyfilp))
		droid_lkm_sym("netlink_getsockbyfilp");
	if (!droid_lkm_p_netlink_getsockbyfd && !droid_lkm_p_netlink_getsockbyfilp) {
		droid_lkm_warn("mqueue shim: %s not found\n",
			      "netlink_getsockbyfd/filp");
		missing++;
	}
	DROID_LKM_MQ_RESOLVE(droid_lkm_p_netlink_attachskb,
			     "netlink_attachskb");
	DROID_LKM_MQ_RESOLVE(droid_lkm_p_netlink_sendskb, "netlink_sendskb");
	DROID_LKM_MQ_RESOLVE(droid_lkm_p_netlink_detachskb,
			     "netlink_detachskb");
	DROID_LKM_MQ_RESOLVE(droid_lkm_p_schedule_hrtimeout_range_clock,
			     "schedule_hrtimeout_range_clock");
#ifdef CONFIG_COMPAT
	DROID_LKM_MQ_RESOLVE(droid_lkm_p_get_compat_sigevent,
			     "get_compat_sigevent");
#endif

	if (missing) {
		droid_lkm_warn("mqueue shim: %d symbol(s) missing, POSIX mqueue disabled\n",
			       missing);
		return -ENODATA;
	}

	/*
	 * mqueue cannot mount or open a queue without these, so they join the
	 * readiness gate instead of degrading one operation at a time
	 */
	if (!droid_lkm_ks.fc_mount || !droid_lkm_ks.put_fs_context ||
	    !droid_lkm_ks.dentry_open || !droid_lkm_ks.mntget) {
		droid_lkm_warn("mqueue shim: mount/open helpers missing (fc_mount=%p put_fs_context=%p dentry_open=%p mntget=%p), POSIX mqueue disabled\n",
			       droid_lkm_ks.fc_mount, droid_lkm_ks.put_fs_context,
			       droid_lkm_ks.dentry_open, droid_lkm_ks.mntget);
		return -ENODATA;
	}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	/* get_ucounts is an inline here, the symbol test would drop the charge */
	if (!droid_lkm_ks.ucounts_put ||
	    !droid_lkm_ks.ucounts_inc_rlimit || !droid_lkm_ks.ucounts_dec_rlimit)
		droid_lkm_warn("mqueue: RLIMIT_MSGQUEUE accounting unavailable, queues not charged\n");
#endif

	droid_lkm_mqueue_shim_ok = true;
	droid_lkm_dbg("mqueue shim: 12 unexported VFS/netlink/timer helpers resolved\n");
	return 0;
}

bool droid_lkm_mqueue_ready(void)
{
	return droid_lkm_mqueue_shim_ok;
}

/*
 * the filesystem registration is the ownership test, and it runs after this
 * shim has already claimed readiness: a kernel whose own mqueuefs holds the
 * name serves POSIX mqueue itself, so the claim is retracted before the syscall
 * slots are wired
 */
void droid_lkm_mqueue_shim_retract(void)
{
	droid_lkm_mqueue_shim_ok = false;
}

/*
 * mq_put_mnt lives in ipc/namespace.c upstream, not mqueue.c
 */
void droid_lkm_mq_put_mnt(struct ipc_namespace *ns)
{
	if (droid_lkm_ipcns_mq_mnt(ns))
		kern_unmount(droid_lkm_ipcns_mq_mnt(ns));
}

static int droid_lkm_mq_d_delete(const struct dentry *dentry)
{
	return 1;	
}

static const struct dentry_operations droid_lkm_mq_dops = {
	.d_delete = droid_lkm_mq_d_delete,
};

int droid_lkm_mq_simple_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	buf->f_type = dentry->d_sb->s_magic;
	buf->f_bsize = PAGE_SIZE;
	buf->f_namelen = NAME_MAX;
	return 0;
}

struct dentry *droid_lkm_mq_simple_lookup(struct inode *dir,
					  struct dentry *dentry,
					  unsigned int flags)
{
	if (dentry->d_name.len > NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);
	#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	if (!dentry->d_sb->__s_d_op)
#else
	if (!dentry->d_sb->s_d_op)
#endif
		d_set_d_op(dentry, &droid_lkm_mq_dops);
	d_add(dentry, NULL);
	return NULL;
}

static __nocfi noinline void droid_lkm_mq_kill_sb_call(struct super_block *sb)
{
	if (droid_lkm_p_kill_litter_super) {
		droid_lkm_p_kill_litter_super(sb);
		return;
	}
	if (droid_lkm_p_d_genocide && sb->s_root)
		droid_lkm_p_d_genocide(sb->s_root);
	kill_anon_super(sb);
}

DROID_LKM_ENTRY void droid_lkm_mq_kill_sb(struct super_block *sb)
{
	droid_lkm_mq_kill_sb_call(sb);
}
