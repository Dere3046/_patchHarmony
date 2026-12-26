// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DROID_LKM_KSYM_H
#define DROID_LKM_KSYM_H

#include <linux/types.h>

/* the thunk shapes that differ per branch are spelled in ds_shapes.h */
#include "ds_shapes.h"

struct ma_state;
struct vma_iterator;
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/sched/signal.h>
#include <linux/sched/wake_q.h>
#include <linux/hrtimer.h>
#include <linux/time64.h>
#include <linux/percpu_counter.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/uidgid.h>
#include <linux/highuid.h>
#include <linux/ktime.h>
#include <linux/rcupdate.h>
#include <linux/seq_file.h>
#include <linux/lockref.h>

struct nsproxy;
struct task_struct;
struct mnt_namespace;
struct kern_ipc_perm;
struct msg_msg;
struct sembuf;
struct filename;
struct mq_attr;
struct sigevent;
struct vfsmount;
struct fs_context;
struct mnt_idmap;
struct user_namespace;
struct user_struct;
struct path;
struct cred;
struct ctl_table;
struct ctl_table_header;
struct ipc_namespace;
struct ipc_ids;
struct inode;
struct dentry;
struct dentry_operations;
struct list_lru;
struct kmem_cache;
struct rw_semaphore;
struct kprobe;
struct proc_ns_operations;
struct ucounts;
struct proc_dir_entry;
struct proc_ops;
struct file_system_type;
struct workqueue_struct;
struct work_struct;
struct rb_node;
struct tracepoint;
struct srcu_struct;
struct vm_area_struct;
struct inode_operations;
struct qstr;
struct ctl_table_set;
struct ctl_table_root;
struct sock;
struct sk_buff;
struct compat_sigevent;

struct droid_lkm_ksym {

	int (*proc_alloc_inum)(unsigned int *inum);
	void (*proc_free_inum)(unsigned int inum);

	void (*disable_pid_allocation)(struct pid_namespace *ns);

	int (*group_send_sig_info)(int sig, struct kernel_siginfo *info,
				   struct task_struct *p, enum pid_type type);

	long (*kernel_wait4)(pid_t upid, int __user *stat_addr, int options,
			     struct rusage __user *ru);

	unsigned long (*do_mmap_legacy)(struct file *file, unsigned long addr,
					unsigned long len, unsigned long prot,
					unsigned long flags, unsigned long pgoff,
					unsigned long *populate, struct list_head *uf);
	unsigned long (*do_mmap)(struct file *file, unsigned long addr,
				 unsigned long len, unsigned long prot,
				 unsigned long flags, unsigned long vm_flags,
				 unsigned long pgoff, unsigned long *populate,
				 struct list_head *uf);

	void (*wake_q_add)(struct wake_q_head *head, struct task_struct *task);
	void (*wake_q_add_safe)(struct wake_q_head *head, struct task_struct *task);
	void (*wake_up_q)(struct wake_q_head *head);

	int (*schedule_hrtimeout_range)(ktime_t *expires, u64 delta,
					const enum hrtimer_mode mode);
	int (*get_timespec64)(struct timespec64 *ts,
			      const struct __kernel_timespec __user *uts);
	int (*get_old_timespec32)(struct timespec64 *ts, const void __user *uts);

	s64 (*__percpu_counter_sum)(struct percpu_counter *fbc);

	int (*shmem_lock)(struct file *file, int lock,
			  DROID_LKM_SHMEM_LOCK_PARAM);
	struct file *(*shmem_kernel_file_setup)(const char *name, loff_t size,
						unsigned long flags);
	void (*shmem_unlock_mapping)(struct address_space *mapping);
	struct file *(*alloc_file_clone)(struct file *base, int flags,
					 const struct file_operations *fops);
	int (*__mm_populate)(unsigned long addr, unsigned long len,
			     int ignore_errors);
	int (*__do_munmap)(struct mm_struct *mm, unsigned long start,
			   size_t len, struct list_head *uf, bool downgrade);
	int (*do_mas_munmap)(struct ma_state *mas, struct mm_struct *mm,
			     unsigned long start, size_t len,
			     struct list_head *uf, bool unlock);
	int (*do_vmi_munmap)(struct vma_iterator *vmi, struct mm_struct *mm,
			     unsigned long start, size_t len,
			     struct list_head *uf, bool unlock);

	/*
	 * mqueue vfs helpers. exported by the kernel the module links against,
	 * trimmed from some GKI kernels by TRIM_UNUSED_KSYMS, so they resolve at
	 * load time like the rest of the table.
	 */
	int (*inode_permission)(DROID_LKM_IDMAP_PARAM struct inode *inode,
				int mask);
	int (*mnt_want_write)(struct vfsmount *mnt);
	void (*mnt_drop_write)(struct vfsmount *mnt);
	struct dentry *(*lookup_one_len)(const char *name, struct dentry *base,
					 int len);
	int (*get_tree_nodev)(struct fs_context *fc,
			      int (*fill_super)(struct super_block *sb,
						struct fs_context *fc));

	int (*security_ipc_permission)(struct kern_ipc_perm *ipcp, short flag);
	int (*security_mmap_file)(struct file *file, unsigned long prot,
				 unsigned long flags);

	int (*security_msg_msg_alloc)(struct msg_msg *msg);
	void (*security_msg_msg_free)(struct msg_msg *msg);

	int (*security_msg_queue_alloc)(struct kern_ipc_perm *msq);
	void (*security_msg_queue_free)(struct kern_ipc_perm *msq);
	int (*security_msg_queue_associate)(struct kern_ipc_perm *msq, int msqflg);
	int (*security_msg_queue_msgctl)(struct kern_ipc_perm *msq, int cmd);
	int (*security_msg_queue_msgsnd)(struct kern_ipc_perm *msq,
					 struct msg_msg *msg, int msqflg);
	int (*security_msg_queue_msgrcv)(struct kern_ipc_perm *msq,
					 struct msg_msg *msg,
					 struct task_struct *target, long type,
					 int mode);

	int (*security_shm_alloc)(struct kern_ipc_perm *shp);
	void (*security_shm_free)(struct kern_ipc_perm *shp);
	int (*security_shm_associate)(struct kern_ipc_perm *shp, int shmflg);
	int (*security_shm_shmctl)(struct kern_ipc_perm *shp, int cmd);
	int (*security_shm_shmat)(struct kern_ipc_perm *shp,
				  char __user *shmaddr, int shmflg);

	int (*security_sem_alloc)(struct kern_ipc_perm *sma);
	void (*security_sem_free)(struct kern_ipc_perm *sma);
	int (*security_sem_associate)(struct kern_ipc_perm *sma, int semflg);
	int (*security_sem_semctl)(struct kern_ipc_perm *sma, int cmd);
	int (*security_sem_semop)(struct kern_ipc_perm *sma, struct sembuf *sops,
				  unsigned nsops, int alter);

	void (*__audit_ipc_obj)(struct kern_ipc_perm *ipcp);
	void (*__audit_ipc_set_perm)(unsigned long qbytes, uid_t uid, gid_t gid,
				     umode_t mode);
	void (*__audit_inode)(struct filename *name,
			      const struct dentry *dentry, unsigned int aflags);
	void (*__audit_file)(const struct file *file);
	void (*__audit_mq_open)(int oflag, umode_t mode, struct mq_attr *attr);
	void (*__audit_mq_sendrecv)(mqd_t mqdes, size_t msg_len,
				    unsigned int msg_prio,
				    const struct timespec64 *abs_timeout);
	void (*__audit_mq_notify)(mqd_t mqdes,
				  const struct sigevent *notification);
	void (*__audit_mq_getsetattr)(mqd_t mqdes, struct mq_attr *mqstat);

	/*
	 * mqueue rlimit accounting. 5.10 has no rlimit ucounts at all, so a
	 * missing symbol turns the accounting off and leaves the queues fully
	 * usable. the type argument is an int because the enum behind it is
	 * named differently on each branch, and every one of them is int sized.
	 * the fields carry a ucounts_ prefix because the kernel names collide
	 * with the call site macros in ipc_mqueue_compat.h.
	 */
	struct ucounts *(*ucounts_get)(struct ucounts *ucounts);
	void (*ucounts_put)(struct ucounts *ucounts);
	long (*ucounts_inc_rlimit)(struct ucounts *ucounts, droid_lkm_rlimit_type type, long v);
	bool (*ucounts_dec_rlimit)(struct ucounts *ucounts, droid_lkm_rlimit_type type, long v);

	/*
	 * kernel helpers that a stock GKI image may not export. linking them
	 * makes the module fail to load on such an image with -ENOENT, so each
	 * one is resolved here and ipc_mqueue_shim.c defines the kernel name and
	 * refuses cleanly when it is missing. the shapes are identical on every
	 * branch we build for, except the two that already have a compat macro.
	 */
	struct file *(*dentry_open)(const struct path *path, int flags,
				    const struct cred *cred);
	int (*do_send_sig_info)(int sig, struct kernel_siginfo *info,
				struct task_struct *p, enum pid_type type);
	struct vfsmount *(*fc_mount)(struct fs_context *fc);
	struct vfsmount *(*mntget)(struct vfsmount *mnt);
	void (*put_fs_context)(struct fs_context *fc);
	void (*free_ipcs)(struct ipc_namespace *ns, struct ipc_ids *ids,
			  void (*free)(struct ipc_namespace *ns,
				       struct kern_ipc_perm *ipcp));
	void (*put_ipc_ns)(struct ipc_namespace *ns);
	pid_t (*pid_nr_ns)(struct pid *pid, struct pid_namespace *ns);
	pid_t (*pid_vnr)(struct pid *pid);
	int (*proc_dointvec_minmax)(DROID_LKM_CTL_TABLE *table, int write,
				    void *buffer, size_t *lenp, loff_t *ppos);
	int (*proc_doulongvec_minmax)(DROID_LKM_CTL_TABLE *table, int write,
				      void *buffer, size_t *lenp,
				      loff_t *ppos);
	int (*register_kprobe)(struct kprobe *p);
	void (*unregister_kprobe)(struct kprobe *p);
	int (*kern_path)(const char *name, unsigned int flags,
			 struct path *path);
	void (*path_put)(const struct path *path);
	void (*d_set_d_op)(struct dentry *dentry,
			   const struct dentry_operations *op);
	int (*down_write_killable)(struct rw_semaphore *sem);
	int (*radix_tree_tagged)(const struct radix_tree_root *root,
				 unsigned int tag);
	int (*vfs_unlink)(DROID_LKM_IDMAP_PARAM struct inode *dir,
			  struct dentry *dentry, struct inode **deleted);
	struct ctl_table_header *(*register_sysctl)(const char *path,
						    struct ctl_table *table);
	void (*unregister_sysctl_table)(struct ctl_table_header *header);
	struct ipc_namespace *(*copy_ipcs)(unsigned long flags,
					   struct user_namespace *user_ns,
					   struct ipc_namespace *ns);

	/*
	 * VFS and ipc helpers 6.18 keeps in a namespace and trims out of the
	 * plain export table. the module defines each kernel name itself, so the
	 * link never asks the loader for one, and the call goes through this
	 * table: a NULL entry degrades the one feature that needs it
	 */
	/* helpers 6.18 keeps in a namespace and trims or protects */
	struct dentry *(*d_splice_alias)(struct inode *inode,
					 struct dentry *dentry);
	int (*in_group_p)(kgid_t grp);
	void (*ihold)(struct inode *inode);
	void (*inc_nlink)(struct inode *inode);
	void (*drop_nlink)(struct inode *inode);
	void (*clear_inode)(struct inode *inode);
	void (*d_instantiate)(struct dentry *dentry, struct inode *inode);
	void (*inode_init_once)(struct inode *inode);
	/* protected on 6.18 instead of trimmed, and it answers the stamp it set */
	struct timespec64 (*simple_inode_init_ts)(struct inode *inode);
	int *overflowgid_addr;
	int *overflowuid_addr;
	const struct file_operations *simple_dir_operations;

	/* VFS, procfs, seq_file, pid, mm, fd, time, rcu and workqueue helpers */
	int (*register_filesystem)(struct file_system_type *fs);
	int (*unregister_filesystem)(struct file_system_type *fs);
	void (*kern_unmount)(struct vfsmount *mnt);
	struct inode *(*new_inode)(struct super_block *sb);
	void (*iput)(struct inode *inode);
	struct dentry *(*d_make_root)(struct inode *root_inode);
	void (*d_add)(struct dentry *entry, struct inode *inode);
	void (*dput)(struct dentry *dentry);
	void (*kill_anon_super)(struct super_block *sb);
	void (*lockref_get)(struct lockref *lockref);
	unsigned int (*full_name_hash)(const void *salt, const char *name,
				       unsigned int len);
	int (*current_umask)(void);
	struct timespec64 (*current_time)(struct inode *inode);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	struct timespec64 (*inode_set_ctime_current)(struct inode *inode);
#endif
	loff_t (*default_llseek)(struct file *file, loff_t offset, int whence);
	loff_t (*noop_llseek)(struct file *file, loff_t offset, int whence);
	ssize_t (*simple_read_from_buffer)(void __user *to, size_t count,
					   loff_t *ppos, const void *from,
					   size_t available);

	int (*send_sig)(int sig, struct task_struct *p, int priv);
	struct task_struct *(*get_pid_task)(struct pid *pid, enum pid_type type);
	struct task_struct *(*pid_task)(struct pid *pid, enum pid_type type);
	void (*put_pid)(struct pid *pid);
	void (*__put_task_struct)(struct task_struct *t);
	void (*__put_task_struct_rcu_cb)(struct rcu_head *rhp);
	struct pid_namespace *(*task_active_pid_ns)(struct task_struct *tsk);
	pid_t (*__task_pid_nr_ns)(struct task_struct *task, enum pid_type type,
				  struct pid_namespace *ns);

	struct proc_dir_entry *(*proc_create)(const char *name, umode_t mode,
					      struct proc_dir_entry *parent,
					      const struct proc_ops *proc_ops);
	struct proc_dir_entry *(*proc_create_data)(const char *name,
						   umode_t mode,
						   struct proc_dir_entry *parent,
						   const struct proc_ops *proc_ops,
						   void *data);
	struct proc_dir_entry *(*proc_mkdir)(const char *name,
					     struct proc_dir_entry *parent);
	void (*proc_remove)(struct proc_dir_entry *de);
	void (*remove_proc_entry)(const char *name,
				  struct proc_dir_entry *parent);
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 17, 0)
	void *(*PDE_DATA)(const struct inode *inode);
#endif
	int (*proc_dointvec)(DROID_LKM_CTL_TABLE *table, int write,
			     void *buffer, size_t *lenp, loff_t *ppos);

	int (*single_open)(struct file *file,
			   int (*show)(struct seq_file *, void *), void *data);
	int (*single_release)(struct inode *inode, struct file *file);
	void *(*__seq_open_private)(struct file *file,
				    const struct seq_operations *op, int psize);
	int (*seq_release_private)(struct inode *inode, struct file *file);
	ssize_t (*seq_read)(struct file *file, char __user *buf, size_t size,
			    loff_t *ppos);
	loff_t (*seq_lseek)(struct file *file, loff_t offset, int whence);
	void (*seq_vprintf)(struct seq_file *m, const char *f, va_list args);
	void (*seq_puts_fn)(struct seq_file *m, const char *s);
	int (*seq_write)(struct seq_file *seq, const void *data, size_t len);

	struct vm_area_struct *(*find_vma)(struct mm_struct *mm,
					   unsigned long addr);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	struct vm_area_struct *(*find_vma_intersection)(struct mm_struct *mm,
							unsigned long start,
							unsigned long end);
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	int (*compat_vma_mmap_prepare)(struct file *file,
				       struct vm_area_struct *vma);
#endif
	int (*get_unused_fd_flags)(unsigned int flags);
	void (*put_unused_fd)(unsigned int fd);
	void (*fd_install)(unsigned int fd, struct file *file);
	struct file *(*fget)(unsigned int fd);
	void (*fput)(struct file *file);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	struct fd (*fdget_fn)(unsigned int fd);
#else
	unsigned long (*__fdget_fn)(unsigned int fd);
#endif

	struct rb_node *(*rb_prev)(const struct rb_node *node);
	ktime_t (*ktime_add_safe)(const ktime_t lhs, const ktime_t rhs);
	time64_t (*ktime_get_real_seconds)(void);
	void (*rcu_barrier)(void);
	void (*call_rcu)(struct rcu_head *head, rcu_callback_t func);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	void (*kvfree_call_rcu)(struct rcu_head *head, void *ptr);
#else
	void (*kvfree_call_rcu)(struct rcu_head *head, rcu_callback_t func);
#endif
	struct workqueue_struct *(*alloc_wq)(const char *fmt, unsigned int flags,
					     int max_active, ...);
	void (*flush_wq)(struct workqueue_struct *wq);
	void (*destroy_workqueue)(struct workqueue_struct *wq);
	bool (*queue_work_on)(int cpu, struct workqueue_struct *wq,
			      struct work_struct *work);

	/* mmap_lock tracepoints and trace helpers */
	struct tracepoint *tp_mmap_lock_start;
	struct tracepoint *tp_mmap_lock_ret;
	struct tracepoint *tp_mmap_lock_rel;
	void (*mmap_lock_do_trace_start)(struct mm_struct *mm, bool write);
	void (*mmap_lock_do_trace_ret)(struct mm_struct *mm, bool write,
				       bool success);
	void (*mmap_lock_do_trace_rel)(struct mm_struct *mm, bool write);

	/* exit tracepoint and srcu helpers */
	struct tracepoint *tp_sched_process_exit;
	int (*tracepoint_probe_register)(struct tracepoint *tp, void *probe,
					 void *data);
	int (*tracepoint_probe_unregister)(struct tracepoint *tp, void *probe,
					   void *data);
	void (*synchronize_srcu)(struct srcu_struct *ssp);
	struct srcu_struct *tracepoint_srcu;

	/* syscall tables and runtime probe metadata */
	unsigned long *sys_call_table;
	unsigned long *compat_sys_call_table;
	const char *linux_banner;
	void *nop_mnt_idmap;

	/* proc and status helpers */
	struct inode_operations *proc_ns_dir_inode_operations;
	const struct dentry_operations *pid_dentry_operations;
	struct inode *(*proc_pid_make_inode)(struct super_block *sb,
					     struct task_struct *task,
					     umode_t mode);
	void (*__seq_puts)(struct seq_file *m, const char *s);
	void (*seq_putc)(struct seq_file *m, char c);
	void (*seq_put_decimal_ull)(struct seq_file *m, const char *delimiter,
				    unsigned long long num);

	/* pidns and ipcns data symbols */
	int *pid_max;
	struct nsproxy *init_nsproxy;

	/* dentry and ipc sysctl helpers */
	struct dentry *(*lookup_one_qstr_excl)(const struct qstr *name,
					       struct dentry *base,
					       unsigned int flags);
	struct dentry *(*d_alloc)(struct dentry *parent,
				  const struct qstr *name);
	struct dentry *(*d_lookup)(const struct dentry *parent,
				   const struct qstr *name);
	void (*setup_sysctl_set)(struct ctl_table_set *set,
				 struct ctl_table_root *root,
				 int (*is_seen)(struct ctl_table_set *));
	void (*retire_sysctl_set)(struct ctl_table_set *set);
	struct ctl_table_header *(*__register_sysctl_table)(
		struct ctl_table_set *set, const char *path,
		struct ctl_table *table DROID_LKM_REG_SYSCTL_PARAM);
	int (*in_egroup_p)(kgid_t grp);

	/* mqueue shim helpers */
	struct filename *(*getname_uflags)(const char __user *filename,
					   int uflags);
	struct filename *(*getname)(const char __user *filename);
	void (*putname)(struct filename *name);
	unsigned int (*get_next_ino)(void);
	int (*vfs_mkobj)(struct dentry *dentry, umode_t mode,
			 int (*f)(struct dentry *, umode_t, void *),
			 void *data);
	struct fs_context *(*fs_context_for_mount)(struct file_system_type *type,
						   unsigned int sb_flags);
	int (*get_tree_keyed)(struct fs_context *fc,
			      int (*fill_super)(struct super_block *sb,
						struct fs_context *fc),
			      void *key);
	void (*kill_litter_super)(struct super_block *sb);
	void (*d_genocide)(struct dentry *parent);
	struct sock *(*netlink_getsockbyfd)(int fd);
	struct sock *(*netlink_getsockbyfilp)(struct file *filp);
	int (*netlink_attachskb)(struct sock *sk, struct sk_buff *skb,
				 long *timeo, struct sock *ssk);
	int (*netlink_sendskb)(struct sock *sk, struct sk_buff *skb);
	void (*netlink_detachskb)(struct sock *sk, struct sk_buff *skb);
	int (*schedule_hrtimeout_range_clock)(ktime_t *expires, u64 delta,
					      const enum hrtimer_mode mode,
					      clockid_t clock_id);
#ifdef CONFIG_COMPAT
	int (*get_compat_sigevent)(struct sigevent *event,
				   const struct compat_sigevent __user *u);
#endif

	/*
	 * the hook engine patches text through the fixmap and resolves these
	 * itself, silently falling back when one is missing. resolving them here
	 * too puts them in the load time report and lets the inline hooks refuse
	 * instead of writing through a physical address that was never
	 * translated. plain addresses on purpose: the engine owns the calls.
	 */
	unsigned long text_start;	/* _text */
	unsigned long text_end;		/* _end */
	unsigned long kimage_voffset;	/* kimage_voffset */
	unsigned long vmalloc_to_pfn;	/* vmalloc_to_pfn */
	unsigned long set_fixmap;	/* __set_fixmap */

	/* the USER_NS=n stubs hard-code these, resolve them once */
	struct user_namespace *init_user_ns;	/* init_user_ns */
	struct task_struct *init_task;		/* init_task */
	struct pid_namespace *init_pid_ns;	/* init_pid_ns */
};

struct workqueue_struct *droid_lkm_alloc_workqueue(const char *name,
						   unsigned int flags,
						   int max_active);
void droid_lkm_flush_workqueue(struct workqueue_struct *wq);
struct vm_area_struct *droid_lkm_find_vma(struct mm_struct *mm,
					  unsigned long addr);
struct vm_area_struct *droid_lkm_find_vma_intersection(struct mm_struct *mm,
						       unsigned long start,
						       unsigned long end);
int droid_lkm_mmap_write_lock_killable(struct mm_struct *mm);
void droid_lkm_mmap_write_unlock(struct mm_struct *mm);

/* false when the text patch path cannot run, one warning names what is missing */
bool droid_lkm_text_patch_ready(void);

/* with USER_NS off current_user_ns() is &init_user_ns, resolve it */
struct user_namespace *droid_lkm_current_user_ns(void);

/* get_user_ns() returns &init_user_ns when USER_NS is off */
struct user_namespace *droid_lkm_get_user_ns(struct user_namespace *ns);

/*
 * one line per symbol, ds_ksym.c expands its binding table from this list. the
 * order follows the table's groups: core helpers, security and audit, the 5.10
 * ucounts pair, then the helpers a stock image may omit
 */
#define DROID_LKM_SYM_LIST(X) \
	X(proc_alloc_inum, "proc_alloc_inum") \
	X(proc_free_inum, "proc_free_inum") \
	X(disable_pid_allocation, "disable_pid_allocation") \
	X(group_send_sig_info, "group_send_sig_info") \
	X(kernel_wait4, "kernel_wait4") \
	X(do_mmap, "do_mmap") \
	X(do_mmap_legacy, "do_mmap") \
	X(__do_munmap, "__do_munmap") \
	X(do_mas_munmap, "do_mas_munmap") \
	X(do_vmi_munmap, "do_vmi_munmap") \
	X(wake_q_add, "wake_q_add") \
	X(wake_q_add_safe, "wake_q_add_safe") \
	X(wake_up_q, "wake_up_q") \
	X(schedule_hrtimeout_range, "schedule_hrtimeout_range") \
	X(get_timespec64, "get_timespec64") \
	X(get_old_timespec32, "get_old_timespec32") \
	X(__percpu_counter_sum, "__percpu_counter_sum") \
	X(shmem_lock, "shmem_lock") \
	X(shmem_kernel_file_setup, "shmem_kernel_file_setup") \
	X(shmem_unlock_mapping, "shmem_unlock_mapping") \
	X(alloc_file_clone, "alloc_file_clone") \
	X(__mm_populate, "__mm_populate") \
	X(inode_permission, "inode_permission") \
	X(mnt_want_write, "mnt_want_write") \
	X(mnt_drop_write, "mnt_drop_write") \
	X(lookup_one_len, "lookup_one_len") \
	X(get_tree_nodev, "get_tree_nodev") \
	X(security_ipc_permission, "security_ipc_permission") \
	X(security_mmap_file, "security_mmap_file") \
	X(security_msg_msg_alloc, "security_msg_msg_alloc") \
	X(security_msg_msg_free, "security_msg_msg_free") \
	X(security_msg_queue_alloc, "security_msg_queue_alloc") \
	X(security_msg_queue_free, "security_msg_queue_free") \
	X(security_msg_queue_associate, "security_msg_queue_associate") \
	X(security_msg_queue_msgctl, "security_msg_queue_msgctl") \
	X(security_msg_queue_msgsnd, "security_msg_queue_msgsnd") \
	X(security_msg_queue_msgrcv, "security_msg_queue_msgrcv") \
	X(security_shm_alloc, "security_shm_alloc") \
	X(security_shm_free, "security_shm_free") \
	X(security_shm_associate, "security_shm_associate") \
	X(security_shm_shmctl, "security_shm_shmctl") \
	X(security_shm_shmat, "security_shm_shmat") \
	X(security_sem_alloc, "security_sem_alloc") \
	X(security_sem_free, "security_sem_free") \
	X(security_sem_associate, "security_sem_associate") \
	X(security_sem_semctl, "security_sem_semctl") \
	X(security_sem_semop, "security_sem_semop") \
	X(__audit_ipc_obj, "__audit_ipc_obj") \
	X(__audit_ipc_set_perm, "__audit_ipc_set_perm") \
	X(__audit_inode, "__audit_inode") \
	X(__audit_file, "__audit_file") \
	X(__audit_mq_open, "__audit_mq_open") \
	X(__audit_mq_sendrecv, "__audit_mq_sendrecv") \
	X(__audit_mq_notify, "__audit_mq_notify") \
	X(__audit_mq_getsetattr, "__audit_mq_getsetattr") \
	X(ucounts_get, "get_ucounts") \
	X(ucounts_put, "put_ucounts") \
	X(ucounts_inc_rlimit, "inc_rlimit_ucounts") \
	X(ucounts_dec_rlimit, "dec_rlimit_ucounts") \
	X(dentry_open, "dentry_open") \
	X(do_send_sig_info, "do_send_sig_info") \
	X(fc_mount, "fc_mount") \
	X(mntget, "mntget") \
	X(put_fs_context, "put_fs_context") \
	X(free_ipcs, "free_ipcs") \
	X(put_ipc_ns, "put_ipc_ns") \
	X(pid_nr_ns, "pid_nr_ns") \
	X(pid_vnr, "pid_vnr") \
	X(proc_dointvec_minmax, "proc_dointvec_minmax") \
	X(proc_doulongvec_minmax, "proc_doulongvec_minmax") \
	X(register_kprobe, "register_kprobe") \
	X(unregister_kprobe, "unregister_kprobe") \
	X(kern_path, "kern_path") \
	X(path_put, "path_put") \
	X(d_set_d_op, "d_set_d_op") \
	X(down_write_killable, "down_write_killable") \
	X(radix_tree_tagged, "radix_tree_tagged") \
	X(vfs_unlink, "vfs_unlink") \
	X(unregister_sysctl_table, "unregister_sysctl_table") \
	X(copy_ipcs, "copy_ipcs") \
	X(d_splice_alias, "d_splice_alias") \
	X(in_group_p, "in_group_p") \
	X(ihold, "ihold") \
	X(inc_nlink, "inc_nlink") \
	X(drop_nlink, "drop_nlink") \
	X(clear_inode, "clear_inode") \
	X(d_instantiate, "d_instantiate") \
	X(inode_init_once, "inode_init_once") \
	X(simple_inode_init_ts, "simple_inode_init_ts") \
	X(overflowgid_addr, "overflowgid") \
	X(overflowuid_addr, "overflowuid") \
	X(simple_dir_operations, "simple_dir_operations") \
	X(register_filesystem, "register_filesystem") \
	X(unregister_filesystem, "unregister_filesystem") \
	X(kern_unmount, "kern_unmount") \
	X(new_inode, "new_inode") \
	X(iput, "iput") \
	X(d_make_root, "d_make_root") \
	X(d_add, "d_add") \
	X(dput, "dput") \
	X(kill_anon_super, "kill_anon_super") \
	X(lockref_get, "lockref_get") \
	X(full_name_hash, "full_name_hash") \
	X(current_umask, "current_umask") \
	X(current_time, "current_time") \
	X(default_llseek, "default_llseek") \
	X(noop_llseek, "noop_llseek") \
	X(simple_read_from_buffer, "simple_read_from_buffer") \
	X(send_sig, "send_sig") \
	X(get_pid_task, "get_pid_task") \
	X(pid_task, "pid_task") \
	X(put_pid, "put_pid") \
	X(__put_task_struct, "__put_task_struct") \
	X(__put_task_struct_rcu_cb, "__put_task_struct_rcu_cb") \
	X(task_active_pid_ns, "task_active_pid_ns") \
	X(__task_pid_nr_ns, "__task_pid_nr_ns") \
	X(proc_create, "proc_create") \
	X(proc_create_data, "proc_create_data") \
	X(proc_mkdir, "proc_mkdir") \
	X(proc_remove, "proc_remove") \
	X(remove_proc_entry, "remove_proc_entry") \
	X(proc_dointvec, "proc_dointvec") \
	X(single_open, "single_open") \
	X(single_release, "single_release") \
	X(__seq_open_private, "__seq_open_private") \
	X(seq_release_private, "seq_release_private") \
	X(seq_read, "seq_read") \
	X(seq_lseek, "seq_lseek") \
	X(seq_vprintf, "seq_vprintf") \
	X(seq_write, "seq_write") \
	X(get_unused_fd_flags, "get_unused_fd_flags") \
	X(put_unused_fd, "put_unused_fd") \
	X(fd_install, "fd_install") \
	X(fget, "fget") \
	X(fput, "fput") \
	X(rb_prev, "rb_prev") \
	X(ktime_add_safe, "ktime_add_safe") \
	X(ktime_get_real_seconds, "ktime_get_real_seconds") \
	X(rcu_barrier, "rcu_barrier") \
	X(call_rcu, "call_rcu") \
	X(kvfree_call_rcu, "kvfree_call_rcu") \
	X(destroy_workqueue, "destroy_workqueue") \
	X(queue_work_on, "queue_work_on") \
	X(register_sysctl, "register_sysctl") \
	X(tp_sched_process_exit, "__tracepoint_sched_process_exit") \
	X(tracepoint_probe_register, "tracepoint_probe_register") \
	X(tracepoint_probe_unregister, "tracepoint_probe_unregister") \
	X(synchronize_srcu, "synchronize_srcu") \
	X(tracepoint_srcu, "tracepoint_srcu") \
	X(sys_call_table, "sys_call_table") \
	X(compat_sys_call_table, "compat_sys_call_table") \
	X(linux_banner, "linux_banner") \
	X(nop_mnt_idmap, "nop_mnt_idmap") \
	X(proc_ns_dir_inode_operations, "proc_ns_dir_inode_operations") \
	X(pid_dentry_operations, "pid_dentry_operations") \
	X(proc_pid_make_inode, "proc_pid_make_inode") \
	X(__seq_puts, "__seq_puts") \
	X(seq_putc, "seq_putc") \
	X(seq_put_decimal_ull, "seq_put_decimal_ull") \
	X(pid_max, "pid_max") \
	X(init_nsproxy, "init_nsproxy") \
	X(lookup_one_qstr_excl, "lookup_one_qstr_excl") \
	X(d_alloc, "d_alloc") \
	X(d_lookup, "d_lookup") \
	X(setup_sysctl_set, "setup_sysctl_set") \
	X(retire_sysctl_set, "retire_sysctl_set") \
	X(__register_sysctl_table, "__register_sysctl_table") \
	X(in_egroup_p, "in_egroup_p") \
	X(getname_uflags, "getname_uflags") \
	X(getname, "getname") \
	X(putname, "putname") \
	X(get_next_ino, "get_next_ino") \
	X(vfs_mkobj, "vfs_mkobj") \
	X(fs_context_for_mount, "fs_context_for_mount") \
	X(get_tree_keyed, "get_tree_keyed") \
	X(kill_litter_super, "kill_litter_super") \
	X(d_genocide, "d_genocide") \
	X(netlink_getsockbyfd, "netlink_getsockbyfd") \
	X(netlink_getsockbyfilp, "netlink_getsockbyfilp") \
	X(netlink_attachskb, "netlink_attachskb") \
	X(netlink_sendskb, "netlink_sendskb") \
	X(netlink_detachskb, "netlink_detachskb") \
	X(schedule_hrtimeout_range_clock, "schedule_hrtimeout_range_clock") \
	X(text_start, "_text") \
	X(text_end, "_end") \
	X(kimage_voffset, "kimage_voffset") \
	X(vmalloc_to_pfn, "vmalloc_to_pfn") \
	X(set_fixmap, "__set_fixmap") \
	X(init_user_ns, "init_user_ns") \
	X(init_task, "init_task") \
	X(init_pid_ns, "init_pid_ns")

extern struct droid_lkm_ksym droid_lkm_ks;

extern int *droid_lkm_ks_sysctl_overcommit_memory;

/* data symbols of the same class, dereferenced through these pointers */
extern rwlock_t *droid_lkm_ks_tasklist_lock;
extern const struct proc_ns_operations *droid_lkm_ks_ipcns_operations;

unsigned long droid_lkm_ksym_lookup(const char *name);
int droid_lkm_ksym_init(void);

#endif
