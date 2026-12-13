// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/wake_q.h>
#include <linux/hrtimer.h>
#include <linux/time64.h>
#include <linux/time32.h>
#include <linux/percpu_counter.h>
#include <linux/shmem_fs.h>
#include <linux/file.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/dcache.h>
#include <linux/stringhash.h>
#include <linux/lockref.h>
#include <linux/namei.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/sysctl.h>
#include <linux/workqueue.h>
#include <linux/rbtree.h>
#include <linux/ktime.h>
#include <linux/timekeeping.h>
#include <linux/rcupdate.h>
#include <linux/tracepoint-defs.h>
#include <linux/jump_label.h>
#include <linux/highuid.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/ipc.h>
#include <linux/msg.h>
#include <linux/sem.h>
#include <uapi/linux/mman.h>

#include "ds.h"
#include "ds_shapes.h"
#include "ds_ksym.h"

/* 6.18 builds with -Wmissing-prototypes */
__nocfi noinline void __audit_file(const struct file *file);
__nocfi noinline void __audit_inode(struct filename *name, const struct dentry *dentry, unsigned int aflags);
__nocfi noinline void __audit_ipc_obj(struct kern_ipc_perm *ipcp);
__nocfi noinline void __audit_ipc_set_perm(unsigned long qbytes, uid_t uid, gid_t gid, umode_t mode);
__nocfi noinline void __audit_mq_getsetattr(mqd_t mqdes, struct mq_attr *mqstat);
__nocfi noinline void __audit_mq_notify(mqd_t mqdes, const struct sigevent *notification);
__nocfi noinline void __audit_mq_open(int oflag, umode_t mode, struct mq_attr *attr);
__nocfi noinline void __audit_mq_sendrecv(mqd_t mqdes, size_t msg_len, unsigned int msg_prio, const struct timespec64 *abs_timeout);

__nocfi noinline void wake_q_add(struct wake_q_head *head, struct task_struct *task)
{
	if (droid_lkm_ks.wake_q_add)
		droid_lkm_ks.wake_q_add(head, task);
}

__nocfi noinline void wake_q_add_safe(struct wake_q_head *head, struct task_struct *task)
{
	if (droid_lkm_ks.wake_q_add_safe)
		droid_lkm_ks.wake_q_add_safe(head, task);
}

__nocfi noinline void wake_up_q(struct wake_q_head *head)
{
	if (droid_lkm_ks.wake_up_q)
		droid_lkm_ks.wake_up_q(head);
}

__nocfi noinline int schedule_hrtimeout_range(ktime_t *expires, u64 delta,
			     const enum hrtimer_mode mode)
{
	if (!droid_lkm_ks.schedule_hrtimeout_range)
		return -ENOSYS;
	return droid_lkm_ks.schedule_hrtimeout_range(expires, delta, mode);
}

__nocfi noinline int get_timespec64(struct timespec64 *ts, const struct __kernel_timespec __user *uts)
{
	if (!droid_lkm_ks.get_timespec64)
		return -ENOSYS;
	return droid_lkm_ks.get_timespec64(ts, uts);
}

__nocfi noinline int get_old_timespec32(struct timespec64 *ts, const void __user *uts)
{
	if (!droid_lkm_ks.get_old_timespec32)
		return -ENOSYS;
	return droid_lkm_ks.get_old_timespec32(ts, uts);
}

__nocfi noinline s64 __percpu_counter_sum(struct percpu_counter *fbc)
{
	if (!droid_lkm_ks.__percpu_counter_sum)
		return 0;
	return droid_lkm_ks.__percpu_counter_sum(fbc);
}

__nocfi noinline int shmem_lock(struct file *file, int lock, DROID_LKM_SHMEM_LOCK_PARAM)
{
	if (!droid_lkm_ks.shmem_lock)
		return -ENOSYS;
	return droid_lkm_ks.shmem_lock(file, lock, DROID_LKM_SHMEM_LOCK_PASS);
}

__nocfi noinline struct file *shmem_kernel_file_setup(const char *name, loff_t size,
				     unsigned long flags)
{
	if (!droid_lkm_ks.shmem_kernel_file_setup)
		return ERR_PTR(-ENOSYS);
	return droid_lkm_ks.shmem_kernel_file_setup(name, size, flags);
}

__nocfi noinline void shmem_unlock_mapping(struct address_space *mapping)
{
	if (droid_lkm_ks.shmem_unlock_mapping)
		droid_lkm_ks.shmem_unlock_mapping(mapping);
}

__nocfi noinline struct file *alloc_file_clone(struct file *base, int flags,
			      const struct file_operations *fops)
{
	if (!droid_lkm_ks.alloc_file_clone)
		return ERR_PTR(-ENOSYS);
	return droid_lkm_ks.alloc_file_clone(base, flags, fops);
}

__nocfi noinline int __mm_populate(unsigned long addr, unsigned long len, int ignore_errors)
{
	if (!droid_lkm_ks.__mm_populate)
		return 0;
	return droid_lkm_ks.__mm_populate(addr, len, ignore_errors);
}

__nocfi noinline int inode_permission(DROID_LKM_IDMAP_PARAM struct inode *inode, int mask)
{
	if (!droid_lkm_ks.inode_permission)
		return -ENOSYS;
	return droid_lkm_ks.inode_permission(DROID_LKM_IDMAP_PASS inode, mask);
}

__nocfi noinline int mnt_want_write(struct vfsmount *mnt)
{
	if (!droid_lkm_ks.mnt_want_write)
		return -ENOSYS;
	return droid_lkm_ks.mnt_want_write(mnt);
}

__nocfi noinline void mnt_drop_write(struct vfsmount *mnt)
{
	if (droid_lkm_ks.mnt_drop_write)
		droid_lkm_ks.mnt_drop_write(mnt);
}

__nocfi noinline struct dentry *lookup_one_len(const char *name, struct dentry *base, int len)
{
	if (droid_lkm_ks.lookup_one_len)
		return droid_lkm_ks.lookup_one_len(name, base, len);
	if (droid_lkm_ks.lookup_one_len)
		return droid_lkm_ks.lookup_one_len(name, base, len);

	{
		static struct dentry *(*fn)(const struct qstr *, struct dentry *,
					     unsigned int);

		if (!fn)
			fn = (void *)droid_lkm_sym("lookup_one_qstr_excl");
		if (fn && base && base->d_inode) {
			struct qstr q = {
				.name = name,
				.hash_len = hashlen_create(
					full_name_hash(NULL, name, len), len),
			};

			return fn(&q, base, 0);
		}
	}
	return ERR_PTR(-ENOSYS);
}

__nocfi noinline int get_tree_nodev(struct fs_context *fc,
		   int (*fill_super)(struct super_block *sb,
				     struct fs_context *fc))
{
	if (!droid_lkm_ks.get_tree_nodev)
		return -ENOSYS;
	return droid_lkm_ks.get_tree_nodev(fc, fill_super);
}

#ifdef CONFIG_SLAB_BUCKETS
kmem_buckets *kmem_buckets_create(const char *name, slab_flags_t flags,
				  unsigned int useroffset,
				  unsigned int usersize,
				  void (*ctor)(void *))
{
	return NULL;
}
#endif

// missing int hooks fall back to 0 as the kernel does without CONFIG_SECURITY
__nocfi noinline int security_ipc_permission(struct kern_ipc_perm *ipcp, short flag)
{
	if (!droid_lkm_ks.security_ipc_permission)
		return 0;
	return droid_lkm_ks.security_ipc_permission(ipcp, flag);
}

__nocfi noinline int security_mmap_file(struct file *file, unsigned long prot, unsigned long flags)
{
	if (!droid_lkm_ks.security_mmap_file)
		return 0;
	return droid_lkm_ks.security_mmap_file(file, prot, flags);
}

__nocfi noinline int security_msg_msg_alloc(struct msg_msg *msg)
{
	if (!droid_lkm_ks.security_msg_msg_alloc)
		return 0;
	return droid_lkm_ks.security_msg_msg_alloc(msg);
}

__nocfi noinline void security_msg_msg_free(struct msg_msg *msg)
{
	if (droid_lkm_ks.security_msg_msg_free)
		droid_lkm_ks.security_msg_msg_free(msg);
}

__nocfi noinline int security_msg_queue_alloc(struct kern_ipc_perm *msq)
{
	if (!droid_lkm_ks.security_msg_queue_alloc)
		return 0;
	return droid_lkm_ks.security_msg_queue_alloc(msq);
}

__nocfi noinline void security_msg_queue_free(struct kern_ipc_perm *msq)
{
	if (droid_lkm_ks.security_msg_queue_free)
		droid_lkm_ks.security_msg_queue_free(msq);
}

__nocfi noinline int security_msg_queue_associate(struct kern_ipc_perm *msq, int msqflg)
{
	if (!droid_lkm_ks.security_msg_queue_associate)
		return 0;
	return droid_lkm_ks.security_msg_queue_associate(msq, msqflg);
}

__nocfi noinline int security_msg_queue_msgctl(struct kern_ipc_perm *msq, int cmd)
{
	if (!droid_lkm_ks.security_msg_queue_msgctl)
		return 0;
	return droid_lkm_ks.security_msg_queue_msgctl(msq, cmd);
}

__nocfi noinline int security_msg_queue_msgsnd(struct kern_ipc_perm *msq, struct msg_msg *msg,
			      int msqflg)
{
	if (!droid_lkm_ks.security_msg_queue_msgsnd)
		return 0;
	return droid_lkm_ks.security_msg_queue_msgsnd(msq, msg, msqflg);
}

__nocfi noinline int security_msg_queue_msgrcv(struct kern_ipc_perm *msq, struct msg_msg *msg,
			      struct task_struct *target, long type, int mode)
{
	if (!droid_lkm_ks.security_msg_queue_msgrcv)
		return 0;
	return droid_lkm_ks.security_msg_queue_msgrcv(msq, msg, target, type, mode);
}

__nocfi noinline int security_shm_alloc(struct kern_ipc_perm *shp)
{
	if (!droid_lkm_ks.security_shm_alloc)
		return 0;
	return droid_lkm_ks.security_shm_alloc(shp);
}

__nocfi noinline void security_shm_free(struct kern_ipc_perm *shp)
{
	if (droid_lkm_ks.security_shm_free)
		droid_lkm_ks.security_shm_free(shp);
}

__nocfi noinline int security_shm_associate(struct kern_ipc_perm *shp, int shmflg)
{
	if (!droid_lkm_ks.security_shm_associate)
		return 0;
	return droid_lkm_ks.security_shm_associate(shp, shmflg);
}

__nocfi noinline int security_shm_shmctl(struct kern_ipc_perm *shp, int cmd)
{
	if (!droid_lkm_ks.security_shm_shmctl)
		return 0;
	return droid_lkm_ks.security_shm_shmctl(shp, cmd);
}

__nocfi noinline int security_shm_shmat(struct kern_ipc_perm *shp, char __user *shmaddr, int shmflg)
{
	if (!droid_lkm_ks.security_shm_shmat)
		return 0;
	return droid_lkm_ks.security_shm_shmat(shp, shmaddr, shmflg);
}

__nocfi noinline int security_sem_alloc(struct kern_ipc_perm *sma)
{
	if (!droid_lkm_ks.security_sem_alloc)
		return 0;
	return droid_lkm_ks.security_sem_alloc(sma);
}

__nocfi noinline void security_sem_free(struct kern_ipc_perm *sma)
{
	if (droid_lkm_ks.security_sem_free)
		droid_lkm_ks.security_sem_free(sma);
}

__nocfi noinline int security_sem_associate(struct kern_ipc_perm *sma, int semflg)
{
	if (!droid_lkm_ks.security_sem_associate)
		return 0;
	return droid_lkm_ks.security_sem_associate(sma, semflg);
}

__nocfi noinline int security_sem_semctl(struct kern_ipc_perm *sma, int cmd)
{
	if (!droid_lkm_ks.security_sem_semctl)
		return 0;
	return droid_lkm_ks.security_sem_semctl(sma, cmd);
}

__nocfi noinline int security_sem_semop(struct kern_ipc_perm *sma, struct sembuf *sops, unsigned nsops,
		       int alter)
{
	if (!droid_lkm_ks.security_sem_semop)
		return 0;
	return droid_lkm_ks.security_sem_semop(sma, sops, nsops, alter);
}

__nocfi noinline void __audit_ipc_obj(struct kern_ipc_perm *ipcp)
{
	if (droid_lkm_ks.__audit_ipc_obj)
		droid_lkm_ks.__audit_ipc_obj(ipcp);
}

__nocfi noinline void __audit_ipc_set_perm(unsigned long qbytes, uid_t uid, gid_t gid,
			  umode_t mode)
{
	if (droid_lkm_ks.__audit_ipc_set_perm)
		droid_lkm_ks.__audit_ipc_set_perm(qbytes, uid, gid, mode);
}

__nocfi noinline void __audit_inode(struct filename *name, const struct dentry *dentry,
		   unsigned int aflags)
{
	if (droid_lkm_ks.__audit_inode)
		droid_lkm_ks.__audit_inode(name, dentry, aflags);
}

__nocfi noinline void __audit_file(const struct file *file)
{
	if (droid_lkm_ks.__audit_file)
		droid_lkm_ks.__audit_file(file);
}

__nocfi noinline void __audit_mq_open(int oflag, umode_t mode, struct mq_attr *attr)
{
	if (droid_lkm_ks.__audit_mq_open)
		droid_lkm_ks.__audit_mq_open(oflag, mode, attr);
}

__nocfi noinline void __audit_mq_sendrecv(mqd_t mqdes, size_t msg_len, unsigned int msg_prio,
			 const struct timespec64 *abs_timeout)
{
	if (droid_lkm_ks.__audit_mq_sendrecv)
		droid_lkm_ks.__audit_mq_sendrecv(mqdes, msg_len, msg_prio,
						 abs_timeout);
}

__nocfi noinline void __audit_mq_notify(mqd_t mqdes, const struct sigevent *notification)
{
	if (droid_lkm_ks.__audit_mq_notify)
		droid_lkm_ks.__audit_mq_notify(mqdes, notification);
}

__nocfi noinline void __audit_mq_getsetattr(mqd_t mqdes, struct mq_attr *mqstat)
{
	if (droid_lkm_ks.__audit_mq_getsetattr)
		droid_lkm_ks.__audit_mq_getsetattr(mqdes, mqstat);
}

int droid_lkm_overcommit_memory(void)
{
	return droid_lkm_ks_sysctl_overcommit_memory ?
		       READ_ONCE(*droid_lkm_ks_sysctl_overcommit_memory) :
		       OVERCOMMIT_GUESS;
}

/*
 * helpers the kernel carries but 6.18 keeps in a namespace, trims out of the
 * export table or marks protected. defining the kernel name in this module
 * keeps the link away from the loader, so no namespace import decides whether
 * the module loads, and the call goes through the resolved table. a NULL
 * entry leaves only the feature that needs it degraded
 */
__nocfi noinline struct dentry *d_splice_alias(struct inode *inode,
					       struct dentry *dentry)
{
	if (droid_lkm_ks.d_splice_alias)
		return droid_lkm_ks.d_splice_alias(inode, dentry);
	/* a lookup dentry is unhashed, d_add is the no-alias instantiation */
	d_add(dentry, inode);
	return NULL;
}

#ifdef CONFIG_MULTIUSER
__nocfi noinline int in_group_p(kgid_t grp)
{
	if (droid_lkm_ks.in_group_p)
		return droid_lkm_ks.in_group_p(grp);
	return 0;
}
#endif

__nocfi noinline void ihold(struct inode *inode)
{
	if (droid_lkm_ks.ihold)
		droid_lkm_ks.ihold(inode);
}

__nocfi noinline void inc_nlink(struct inode *inode)
{
	if (droid_lkm_ks.inc_nlink)
		droid_lkm_ks.inc_nlink(inode);
}

__nocfi noinline void drop_nlink(struct inode *inode)
{
	if (droid_lkm_ks.drop_nlink)
		droid_lkm_ks.drop_nlink(inode);
}

__nocfi noinline void clear_inode(struct inode *inode)
{
	if (droid_lkm_ks.clear_inode)
		droid_lkm_ks.clear_inode(inode);
}

__nocfi noinline void d_instantiate(struct dentry *dentry, struct inode *inode)
{
	if (droid_lkm_ks.d_instantiate)
		droid_lkm_ks.d_instantiate(dentry, inode);
}

__nocfi noinline void inode_init_once(struct inode *inode)
{
	if (droid_lkm_ks.inode_init_once)
		droid_lkm_ks.inode_init_once(inode);
}

/*
 * data, not a function: from_kgid_munged() reads it through an inline the
 * module cannot intercept, so the local copy is filled from the kernel address
 * in droid_lkm_ksym_init() before any module code runs
 */
/*
 * data, not a function: from_kgid_munged() / from_kuid_munged() read these
 * through inlines the module cannot intercept, so local copies are filled from
 * the kernel addresses in droid_lkm_ksym_init() before any module code runs
 */
typeof(overflowgid) overflowgid;
typeof(overflowuid) overflowuid;

#ifdef CONFIG_SYSCTL
__nocfi noinline void unregister_sysctl_table(struct ctl_table_header *header)
{
	if (droid_lkm_ks.unregister_sysctl_table) {
		droid_lkm_ks.unregister_sysctl_table(header);
	}
}
#endif

__nocfi noinline int register_filesystem(struct file_system_type *fs)
{
	if (!droid_lkm_ks.register_filesystem) {
		return -ENOSYS;
	}
	return droid_lkm_ks.register_filesystem(fs);
}

__nocfi noinline int unregister_filesystem(struct file_system_type *fs)
{
	if (!droid_lkm_ks.unregister_filesystem) {
		return -ENOSYS;
	}
	return droid_lkm_ks.unregister_filesystem(fs);
}

__nocfi noinline void kern_unmount(struct vfsmount *mnt)
{
	if (droid_lkm_ks.kern_unmount) {
		droid_lkm_ks.kern_unmount(mnt);
	}
}

__nocfi noinline struct inode *new_inode(struct super_block *sb)
{
	if (!droid_lkm_ks.new_inode) {
		return NULL;
	}
	return droid_lkm_ks.new_inode(sb);
}

__nocfi noinline void iput(struct inode *inode)
{
	if (droid_lkm_ks.iput) {
		droid_lkm_ks.iput(inode);
	}
}

__nocfi noinline struct dentry *d_make_root(struct inode *root_inode)
{
	if (!droid_lkm_ks.d_make_root) {
		return NULL;
	}
	return droid_lkm_ks.d_make_root(root_inode);
}

__nocfi noinline void d_add(struct dentry *entry, struct inode *inode)
{
	if (droid_lkm_ks.d_add) {
		droid_lkm_ks.d_add(entry, inode);
	}
}

__nocfi noinline void dput(struct dentry *dentry)
{
	if (droid_lkm_ks.dput) {
		droid_lkm_ks.dput(dentry);
	}
}

__nocfi noinline void kill_anon_super(struct super_block *sb)
{
	if (droid_lkm_ks.kill_anon_super) {
		droid_lkm_ks.kill_anon_super(sb);
	}
}

__nocfi noinline void lockref_get(struct lockref *lockref)
{
	if (droid_lkm_ks.lockref_get) {
		droid_lkm_ks.lockref_get(lockref);
	}
}

__nocfi noinline unsigned int full_name_hash(const void *salt, const char *name,
					     unsigned int len)
{
	if (!droid_lkm_ks.full_name_hash) {
		return 0;
	}
	return droid_lkm_ks.full_name_hash(salt, name, len);
}

__nocfi noinline int current_umask(void)
{
	if (!droid_lkm_ks.current_umask) {
		return 0;
	}
	return droid_lkm_ks.current_umask();
}

__nocfi noinline struct timespec64 current_time(struct inode *inode)
{
	if (!droid_lkm_ks.current_time) {
		return (struct timespec64){ 0 };
	}
	return droid_lkm_ks.current_time(inode);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
__nocfi noinline struct timespec64 inode_set_ctime_current(struct inode *inode)
{
	if (!droid_lkm_ks.inode_set_ctime_current) {
		return (struct timespec64){ 0 };
	}
	return droid_lkm_ks.inode_set_ctime_current(inode);
}
#endif

__nocfi noinline loff_t default_llseek(struct file *file, loff_t offset,
				       int whence)
{
	if (!droid_lkm_ks.default_llseek) {
		return -ESPIPE;
	}
	return droid_lkm_ks.default_llseek(file, offset, whence);
}

__nocfi noinline loff_t noop_llseek(struct file *file, loff_t offset,
				    int whence)
{
	if (!droid_lkm_ks.noop_llseek) {
		return file->f_pos;
	}
	return droid_lkm_ks.noop_llseek(file, offset, whence);
}

__nocfi noinline ssize_t simple_read_from_buffer(void __user *to, size_t count,
						 loff_t *ppos, const void *from,
						 size_t available)
{
	if (!droid_lkm_ks.simple_read_from_buffer) {
		return -ENOSYS;
	}
	return droid_lkm_ks.simple_read_from_buffer(to, count, ppos, from,
						    available);
}

__nocfi noinline int send_sig(int sig, struct task_struct *p, int priv)
{
	if (!droid_lkm_ks.send_sig) {
		return -ENOSYS;
	}
	return droid_lkm_ks.send_sig(sig, p, priv);
}

__nocfi noinline struct task_struct *get_pid_task(struct pid *pid,
						  enum pid_type type)
{
	if (!droid_lkm_ks.get_pid_task) {
		return NULL;
	}
	return droid_lkm_ks.get_pid_task(pid, type);
}

__nocfi noinline struct task_struct *pid_task(struct pid *pid,
					      enum pid_type type)
{
	if (!droid_lkm_ks.pid_task) {
		return NULL;
	}
	return droid_lkm_ks.pid_task(pid, type);
}

__nocfi noinline void put_pid(struct pid *pid)
{
	if (droid_lkm_ks.put_pid) {
		droid_lkm_ks.put_pid(pid);
	}
}

__nocfi noinline void __put_task_struct(struct task_struct *t)
{
	if (droid_lkm_ks.__put_task_struct) {
		droid_lkm_ks.__put_task_struct(t);
	}
}

__nocfi noinline void __put_task_struct_rcu_cb(struct rcu_head *rhp)
{
	if (droid_lkm_ks.__put_task_struct_rcu_cb) {
		droid_lkm_ks.__put_task_struct_rcu_cb(rhp);
	}
}

__nocfi noinline struct pid_namespace *
task_active_pid_ns(struct task_struct *tsk)
{
	if (!droid_lkm_ks.task_active_pid_ns) {
		return NULL;
	}
	return droid_lkm_ks.task_active_pid_ns(tsk);
}

__nocfi noinline pid_t __task_pid_nr_ns(struct task_struct *task,
					enum pid_type type,
					struct pid_namespace *ns)
{
	if (!droid_lkm_ks.__task_pid_nr_ns) {
		return 0;
	}
	return droid_lkm_ks.__task_pid_nr_ns(task, type, ns);
}

#ifdef CONFIG_PROC_FS
__nocfi noinline struct proc_dir_entry *
proc_create(const char *name, umode_t mode, struct proc_dir_entry *parent,
	    const struct proc_ops *proc_ops)
{
	if (!droid_lkm_ks.proc_create) {
		return NULL;
	}
	return droid_lkm_ks.proc_create(name, mode, parent, proc_ops);
}

__nocfi noinline struct proc_dir_entry *
proc_create_data(const char *name, umode_t mode, struct proc_dir_entry *parent,
		 const struct proc_ops *proc_ops, void *data)
{
	if (!droid_lkm_ks.proc_create_data) {
		return NULL;
	}
	return droid_lkm_ks.proc_create_data(name, mode, parent, proc_ops,
					     data);
}

__nocfi noinline struct proc_dir_entry *
proc_mkdir(const char *name, struct proc_dir_entry *parent)
{
	if (!droid_lkm_ks.proc_mkdir) {
		return NULL;
	}
	return droid_lkm_ks.proc_mkdir(name, parent);
}

__nocfi noinline void proc_remove(struct proc_dir_entry *de)
{
	if (droid_lkm_ks.proc_remove) {
		droid_lkm_ks.proc_remove(de);
	}
}

__nocfi noinline void remove_proc_entry(const char *name,
					struct proc_dir_entry *parent)
{
	if (droid_lkm_ks.remove_proc_entry) {
		droid_lkm_ks.remove_proc_entry(name, parent);
	}
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 17, 0)
__nocfi noinline void *PDE_DATA(const struct inode *inode)
{
	if (!droid_lkm_ks.PDE_DATA) {
		return NULL;
	}
	return droid_lkm_ks.PDE_DATA(inode);
}
#endif
#endif

__nocfi noinline int proc_dointvec(DROID_LKM_CTL_TABLE *table, int write,
				   void *buffer, size_t *lenp, loff_t *ppos)
{
	if (!droid_lkm_ks.proc_dointvec) {
		return -ENOSYS;
	}
	return droid_lkm_ks.proc_dointvec(table, write, buffer, lenp, ppos);
}

__nocfi noinline int single_open(struct file *file,
				 int (*show)(struct seq_file *, void *),
				 void *data)
{
	if (!droid_lkm_ks.single_open) {
		return -ENOSYS;
	}
	return droid_lkm_ks.single_open(file, show, data);
}

__nocfi noinline int single_release(struct inode *inode, struct file *file)
{
	if (!droid_lkm_ks.single_release) {
		return -ENOSYS;
	}
	return droid_lkm_ks.single_release(inode, file);
}

__nocfi noinline void *__seq_open_private(struct file *file,
					  const struct seq_operations *op,
					  int psize)
{
	if (!droid_lkm_ks.__seq_open_private) {
		return NULL;
	}
	return droid_lkm_ks.__seq_open_private(file, op, psize);
}

__nocfi noinline int seq_release_private(struct inode *inode, struct file *file)
{
	if (!droid_lkm_ks.seq_release_private) {
		return -ENOSYS;
	}
	return droid_lkm_ks.seq_release_private(inode, file);
}

__nocfi noinline ssize_t seq_read(struct file *file, char __user *buf,
				  size_t size, loff_t *ppos)
{
	if (!droid_lkm_ks.seq_read) {
		return -ENOSYS;
	}
	return droid_lkm_ks.seq_read(file, buf, size, ppos);
}

__nocfi noinline loff_t seq_lseek(struct file *file, loff_t offset, int whence)
{
	if (!droid_lkm_ks.seq_lseek) {
		return -ESPIPE;
	}
	return droid_lkm_ks.seq_lseek(file, offset, whence);
}

__nocfi noinline void seq_printf(struct seq_file *m, const char *f, ...)
{
	va_list args;

	if (!droid_lkm_ks.seq_vprintf) {
		return;
	}
	va_start(args, f);
	droid_lkm_ks.seq_vprintf(m, f, args);
	va_end(args);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
__nocfi noinline void __seq_puts(struct seq_file *m, const char *s)
#else
__nocfi noinline void seq_puts(struct seq_file *m, const char *s)
#endif
{
	if (droid_lkm_ks.seq_puts_fn) {
		droid_lkm_ks.seq_puts_fn(m, s);
	}
}

__nocfi noinline int seq_write(struct seq_file *seq, const void *data,
			       size_t len)
{
	if (!droid_lkm_ks.seq_write) {
		return -1;
	}
	return droid_lkm_ks.seq_write(seq, data, len);
}

__nocfi noinline struct vm_area_struct *
droid_lkm_find_vma(struct mm_struct *mm, unsigned long addr)
{
	if (!droid_lkm_ks.find_vma) {
		return NULL;
	}
	return droid_lkm_ks.find_vma(mm, addr);
}

__nocfi noinline struct vm_area_struct *
droid_lkm_find_vma_intersection(struct mm_struct *mm, unsigned long start,
				unsigned long end)
{
	struct vm_area_struct *vma;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	if (droid_lkm_ks.find_vma_intersection) {
		return droid_lkm_ks.find_vma_intersection(mm, start, end);
	}
#endif
	vma = droid_lkm_find_vma(mm, start);
	if (vma && end <= vma->vm_start) {
		vma = NULL;
	}
	return vma;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
__nocfi noinline int compat_vma_mmap_prepare(struct file *file,
					     struct vm_area_struct *vma)
{
	if (!droid_lkm_ks.compat_vma_mmap_prepare) {
		return -ENOSYS;
	}
	return droid_lkm_ks.compat_vma_mmap_prepare(file, vma);
}
#endif

__nocfi noinline int get_unused_fd_flags(unsigned int flags)
{
	if (!droid_lkm_ks.get_unused_fd_flags) {
		return -ENOSYS;
	}
	return droid_lkm_ks.get_unused_fd_flags(flags);
}

__nocfi noinline void put_unused_fd(unsigned int fd)
{
	if (droid_lkm_ks.put_unused_fd) {
		droid_lkm_ks.put_unused_fd(fd);
	}
}

__nocfi noinline void fd_install(unsigned int fd, struct file *file)
{
	if (droid_lkm_ks.fd_install) {
		droid_lkm_ks.fd_install(fd, file);
	}
}

__nocfi noinline struct file *fget(unsigned int fd)
{
	if (!droid_lkm_ks.fget) {
		return NULL;
	}
	return droid_lkm_ks.fget(fd);
}

__nocfi noinline void fput(struct file *file)
{
	if (droid_lkm_ks.fput) {
		droid_lkm_ks.fput(file);
	}
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
__nocfi noinline struct fd fdget(unsigned int fd)
{
	if (!droid_lkm_ks.fdget_fn) {
		return (struct fd){ 0 };
	}
	return droid_lkm_ks.fdget_fn(fd);
}
#else
__nocfi noinline unsigned long __fdget(unsigned int fd)
{
	if (!droid_lkm_ks.__fdget_fn) {
		return 0;
	}
	return droid_lkm_ks.__fdget_fn(fd);
}
#endif

__nocfi noinline struct rb_node *rb_prev(const struct rb_node *node)
{
	if (!droid_lkm_ks.rb_prev) {
		return NULL;
	}
	return droid_lkm_ks.rb_prev(node);
}

__nocfi noinline ktime_t ktime_add_safe(const ktime_t lhs, const ktime_t rhs)
{
	if (!droid_lkm_ks.ktime_add_safe) {
		return lhs + rhs;
	}
	return droid_lkm_ks.ktime_add_safe(lhs, rhs);
}

__nocfi noinline time64_t ktime_get_real_seconds(void)
{
	if (!droid_lkm_ks.ktime_get_real_seconds) {
		return 0;
	}
	return droid_lkm_ks.ktime_get_real_seconds();
}

__nocfi noinline void rcu_barrier(void)
{
	if (droid_lkm_ks.rcu_barrier) {
		droid_lkm_ks.rcu_barrier();
	}
}

__nocfi noinline void call_rcu(struct rcu_head *head, rcu_callback_t func)
{
	if (droid_lkm_ks.call_rcu) {
		droid_lkm_ks.call_rcu(head, func);
	}
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
__nocfi noinline void kvfree_call_rcu(struct rcu_head *head, void *ptr)
{
	if (droid_lkm_ks.kvfree_call_rcu) {
		droid_lkm_ks.kvfree_call_rcu(head, ptr);
	}
}
#else
__nocfi noinline void kvfree_call_rcu(struct rcu_head *head,
				      rcu_callback_t func)
{
	if (droid_lkm_ks.kvfree_call_rcu) {
		droid_lkm_ks.kvfree_call_rcu(head, func);
	}
}
#endif

__nocfi noinline struct workqueue_struct *
droid_lkm_alloc_workqueue(const char *name, unsigned int flags, int max_active)
{
	if (!droid_lkm_ks.alloc_wq) {
		return NULL;
	}
	return droid_lkm_ks.alloc_wq("%s", flags, max_active, name);
}

__nocfi noinline void droid_lkm_flush_workqueue(struct workqueue_struct *wq)
{
	if (droid_lkm_ks.flush_wq) {
		droid_lkm_ks.flush_wq(wq);
	}
}

__nocfi noinline void destroy_workqueue(struct workqueue_struct *wq)
{
	if (droid_lkm_ks.destroy_workqueue) {
		droid_lkm_ks.destroy_workqueue(wq);
	}
}

__nocfi noinline bool queue_work_on(int cpu, struct workqueue_struct *wq,
				    struct work_struct *work)
{
	if (!droid_lkm_ks.queue_work_on) {
		return false;
	}
	return droid_lkm_ks.queue_work_on(cpu, wq, work);
}

static inline bool droid_lkm_tp_active(const struct tracepoint *tp)
{
	const struct static_key *key;

	if (!tp) {
		return false;
	}
	/* 6.18 wraps tp->key in static_key_false whose first member is static_key */
	BUILD_BUG_ON(offsetof(struct static_key_false, key) != 0);
	key = (const struct static_key *)&tp->key;
	return atomic_read(&key->enabled) > 0;
}

__nocfi noinline int droid_lkm_mmap_write_lock_killable(struct mm_struct *mm)
{
	int ret;

	if (droid_lkm_ks.mmap_lock_do_trace_start &&
	    droid_lkm_tp_active(droid_lkm_ks.tp_mmap_lock_start)) {
		droid_lkm_ks.mmap_lock_do_trace_start(mm, true);
	}
	ret = down_write_killable(&mm->mmap_lock);
	if (droid_lkm_ks.mmap_lock_do_trace_ret &&
	    droid_lkm_tp_active(droid_lkm_ks.tp_mmap_lock_ret)) {
		droid_lkm_ks.mmap_lock_do_trace_ret(mm, true, ret == 0);
	}
	return ret;
}

__nocfi noinline void droid_lkm_mmap_write_unlock(struct mm_struct *mm)
{
	if (droid_lkm_ks.mmap_lock_do_trace_rel &&
	    droid_lkm_tp_active(droid_lkm_ks.tp_mmap_lock_rel)) {
		droid_lkm_ks.mmap_lock_do_trace_rel(mm, true);
	}
	up_write(&mm->mmap_lock);
}
