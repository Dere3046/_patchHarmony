// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SUBUNS_SYMS_H
#define SUBUNS_SYMS_H

#include <linux/types.h>
#include <asm/pgtable.h>

struct cred;
struct dentry;
struct file;
struct file_operations;
struct inode;
struct kernel_clone_args;
struct kstat;
struct path;
struct proc_dir_entry;
struct proc_ops;
struct task_struct;

struct subuns_syms {
	unsigned long swapper_pg_dir;
	u64 *kimage_voffset;
	void (*set_swapper_pgd)(pgd_t *pgdp, pgd_t pgd);

	struct task_struct *init_task;
	void *init_user_ns;
	pid_t (*kernel_clone)(struct kernel_clone_args *args);
	struct cred *(*prepare_creds)(void);
	const struct cred *(*override_creds)(const struct cred *new);
	void (*revert_creds)(const struct cred *old);
	void (*__put_cred)(struct cred *cred);

	int (*anon_inode_getfd)(const char *name,
				const struct file_operations *fops,
				void *priv, int flags);
	struct file *(*fget)(unsigned int fd);
	struct file *(*fget_raw)(unsigned int fd);
	void (*fput)(struct file *file);
	struct task_struct *(*find_task_by_vpid)(pid_t vnr);
	int (*vfs_fstatat)(int dfd, const char __user *filename,
			   struct kstat *stat, int flags);
	int (*vfs_fstat)(int fd, struct kstat *stat);
	int (*kern_path)(const char *name, unsigned int flags,
			 struct path *path);
	void (*path_put)(const struct path *path);
	int (*user_path_at)(int dfd, const char __user *name,
			    unsigned int flags, struct path *path);
	int (*user_path_at_empty)(int dfd, const char __user *name,
				  unsigned int flags, struct path *path,
				  int *empty);
	ssize_t (*__vfs_getxattr)(struct dentry *dentry, struct inode *inode,
				  const char *name, void *value, size_t size);
	int (*vfs_setxattr)(void *idmap_or_userns, struct dentry *dentry,
			    const char *name, const void *value,
			    size_t size, int flags);
	void *nop_mnt_idmap;
	struct proc_dir_entry *(*proc_create)(const char *name, umode_t mode,
					      struct proc_dir_entry *parent,
					      const struct proc_ops *proc_ops);
	void (*remove_proc_entry)(const char *name,
				  struct proc_dir_entry *parent);

	unsigned long invoke_syscall;
	unsigned long wake_up_new_task;
	unsigned long release_task;
};

extern struct subuns_syms subuns_ks;

int subuns_syms_init(void);
int subuns_user_path_at(int dfd, const char __user *name, unsigned int flags,
			struct path *path);
const struct cred *subuns_override_creds(const struct cred *new);
void subuns_revert_creds(const struct cred *old);

static inline bool subuns_has_user_path_at(void)
{
	return (subuns_ks.user_path_at || subuns_ks.user_path_at_empty) &&
	       subuns_ks.path_put;
}

#endif
