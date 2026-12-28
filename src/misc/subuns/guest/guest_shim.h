// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SUBUNS_GUEST_SHIM_H
#define SUBUNS_GUEST_SHIM_H

#include "subuns_abi.h"
#include "su_mem.h"

#define SU_CAP_CHOWN		0U
#define SU_CAP_DAC_OVERRIDE	1U
#define SU_CAP_DAC_READ_SEARCH	2U
#define SU_CAP_FOWNER		3U
#define SU_CAP_FSETID		4U
#define SU_CAP_KILL		5U
#define SU_CAP_SETGID		6U
#define SU_CAP_SETUID		7U
#define SU_CAP_SETPCAP		8U
#define SU_CAP_LINUX_IMMUTABLE	9U
#define SU_CAP_NET_ADMIN	12U
#define SU_CAP_SYS_CHROOT	18U
#define SU_CAP_SYS_PTRACE	19U
#define SU_CAP_SYS_ADMIN	21U
#define SU_CAP_SYS_RESOURCE	24U
#define SU_CAP_MKNOD		27U
#define SU_CAP_SETFCAP		31U
#define SU_CAP_MAC_OVERRIDE	32U
#define SU_CAP_LAST_CAP		40U

#define SU_CAP_BIT(c)		(1ULL << (c))

#define SU_CAP_FS_MASK		(SU_CAP_BIT(SU_CAP_CHOWN) |		\
				 SU_CAP_BIT(SU_CAP_MKNOD) |		\
				 SU_CAP_BIT(SU_CAP_DAC_OVERRIDE) |	\
				 SU_CAP_BIT(SU_CAP_DAC_READ_SEARCH) |	\
				 SU_CAP_BIT(SU_CAP_FOWNER) |		\
				 SU_CAP_BIT(SU_CAP_FSETID) |		\
				 SU_CAP_BIT(SU_CAP_MAC_OVERRIDE))

#define SU_CAP_FS_SET		(SU_CAP_FS_MASK |			\
				 SU_CAP_BIT(SU_CAP_LINUX_IMMUTABLE))

#define SU_NR_SETXATTR		5U
#define SU_NR_LSETXATTR		6U
#define SU_NR_FSETXATTR		7U
#define SU_NR_REMOVEXATTR	14U
#define SU_NR_LREMOVEXATTR	15U
#define SU_NR_FREMOVEXATTR	16U
#define SU_NR_MKNODAT		33U
#define SU_NR_MKDIRAT		34U
#define SU_NR_UNLINKAT		35U
#define SU_NR_SYMLINKAT		36U
#define SU_NR_LINKAT		37U
#define SU_NR_RENAMEAT		38U
#define SU_NR_UMOUNT2		39U
#define SU_NR_MOUNT		40U
#define SU_NR_PIVOT_ROOT	41U
#define SU_NR_FACCESSAT		48U
#define SU_NR_CHDIR		49U
#define SU_NR_CHROOT		51U
#define SU_NR_FCHMOD		52U
#define SU_NR_FCHMODAT		53U
#define SU_NR_FCHOWNAT		54U
#define SU_NR_FCHOWN		55U
#define SU_NR_OPENAT		56U
#define SU_NR_GETDENTS64	61U
#define SU_NR_WRITE		64U
#define SU_NR_PWRITE64		68U
#define SU_NR_READLINKAT	78U
#define SU_NR_NEWFSTATAT	79U
#define SU_NR_CAPGET		90U
#define SU_NR_CAPSET		91U
#define SU_NR_UNSHARE		97U
#define SU_NR_SETREGID		143U
#define SU_NR_SETGID		144U
#define SU_NR_SETREUID		145U
#define SU_NR_SETUID		146U
#define SU_NR_SETRESUID		147U
#define SU_NR_GETRESUID		148U
#define SU_NR_SETRESGID		149U
#define SU_NR_GETRESGID		150U
#define SU_NR_SETFSUID		151U
#define SU_NR_SETFSGID		152U
#define SU_NR_GETGROUPS		158U
#define SU_NR_SETGROUPS		159U
#define SU_NR_SETHOSTNAME	161U
#define SU_NR_SETDOMAINNAME	162U
#define SU_NR_SETRLIMIT		164U
#define SU_NR_PRCTL		167U
#define SU_NR_GETUID		174U
#define SU_NR_GETEUID		175U
#define SU_NR_GETGID		176U
#define SU_NR_GETEGID		177U
#define SU_NR_SOCKET		198U
#define SU_NR_BIND		200U
#define SU_NR_CONNECT		203U
#define SU_NR_SENDTO		206U
#define SU_NR_SENDMSG		211U
#define SU_NR_CLONE		220U
#define SU_NR_PRLIMIT64		261U
#define SU_NR_SETNS		268U
#define SU_NR_RENAMEAT2		276U
#define SU_NR_SECCOMP		277U
#define SU_NR_STATX		291U
#define SU_NR_OPEN_TREE		428U
#define SU_NR_MOVE_MOUNT	429U
#define SU_NR_FSOPEN		430U
#define SU_NR_FSCONFIG		431U
#define SU_NR_FSMOUNT		432U
#define SU_NR_FSPICK		433U
#define SU_NR_CLONE3		435U
#define SU_NR_OPENAT2		437U
#define SU_NR_FACCESSAT2	439U
#define SU_NR_MOUNT_SETATTR	442U
#define SU_NR_FCHMODAT2		452U

#define SU_AF_NETLINK		16ULL

#define SU_PR_GET_KEEPCAPS	7U
#define SU_PR_SET_KEEPCAPS	8U
#define SU_PR_SET_SECCOMP	22U
#define SU_PR_CAPBSET_READ	23U
#define SU_PR_CAPBSET_DROP	24U
#define SU_PR_GET_SECUREBITS	27U
#define SU_PR_SET_SECUREBITS	28U
#define SU_PR_SET_NO_NEW_PRIVS	38U
#define SU_PR_GET_NO_NEW_PRIVS	39U
#define SU_PR_CAP_AMBIENT	47U

#define SU_PR_CAP_AMBIENT_IS_SET	1U
#define SU_PR_CAP_AMBIENT_RAISE		2U
#define SU_PR_CAP_AMBIENT_LOWER		3U
#define SU_PR_CAP_AMBIENT_CLEAR_ALL	4U

#define SU_SECURE_NOROOT		0U
#define SU_SECURE_NOROOT_LOCKED		1U
#define SU_SECURE_NO_SETUID_FIXUP	2U
#define SU_SECURE_NO_SETUID_FIXUP_LOCK	3U
#define SU_SECURE_KEEP_CAPS		4U
#define SU_SECURE_KEEP_CAPS_LOCKED	5U
#define SU_SECURE_NO_CAP_AMBIENT_RAISE	6U
#define SU_SECURE_NO_CAP_AMBIENT_LOCK	7U

#define SU_SECBIT_NOROOT		(1U << SU_SECURE_NOROOT)
#define SU_SECBIT_NO_SETUID_FIXUP	(1U << SU_SECURE_NO_SETUID_FIXUP)
#define SU_SECBIT_KEEP_CAPS		(1U << SU_SECURE_KEEP_CAPS)
#define SU_SECBIT_KEEP_CAPS_LOCKED	(1U << SU_SECURE_KEEP_CAPS_LOCKED)
#define SU_SECBIT_NO_CAP_AMBIENT_RAISE	(1U << SU_SECURE_NO_CAP_AMBIENT_RAISE)

#define SU_SECURE_ALL_BITS		(SU_SECBIT_NOROOT |		\
					 SU_SECBIT_NO_SETUID_FIXUP |	\
					 SU_SECBIT_KEEP_CAPS |		\
					 SU_SECBIT_NO_CAP_AMBIENT_RAISE)
#define SU_SECURE_ALL_LOCKS		(SU_SECURE_ALL_BITS << 1)

#define SU_ERR_EPERM		(-1)
#define SU_ERR_ENOENT		(-2)
#define SU_ERR_ENOMEM		(-12)
#define SU_ERR_EACCES		(-13)
#define SU_ERR_EINVAL		(-22)
#define SU_ERR_ENOSPC		(-28)
#define SU_ERR_ENOSYS		(-38)

static inline void su_lock(volatile su_u32 *l)
{
	su_u32 cur;
	su_u32 st;
	su_u32 one = 1U;

	__asm__ volatile(
		"1:	ldaxr	%w0, [%3]\n"
		"	cbnz	%w0, 2f\n"
		"	stlxr	%w1, %w2, [%3]\n"
		"	cbnz	%w1, 1b\n"
		"	b	3f\n"
		"2:	yield\n"
		"	b	1b\n"
		"3:\n"
		: "=&r"(cur), "=&r"(st)
		: "r"(one), "r"(l)
		: "memory");
}

static inline void su_unlock(volatile su_u32 *l)
{
	__asm__ volatile("stlr wzr, [%0]" :: "r"(l) : "memory");
}

static inline void su_zero(void *p, su_u64 n)
{
	volatile unsigned char *b = (volatile unsigned char *)p;
	su_u64 i;

	for (i = 0; i < n; i++) {
		b[i] = 0;
	}
}

static inline void su_copy(void *dst, const void *src, su_u64 n)
{
	volatile unsigned char *d = (volatile unsigned char *)dst;
	const volatile unsigned char *s = (const volatile unsigned char *)src;
	su_u64 i;

	for (i = 0; i < n; i++) {
		d[i] = s[i];
	}
}

static inline int su_cap_valid(su_u32 cap)
{
	return cap <= SU_CAP_LAST_CAP;
}

static inline int su_has_eff_cap(const struct su_task_obj *t, su_u32 cap)
{
	if (!su_cap_valid(cap)) {
		return 0;
	}
	return (t->cap_eff & SU_CAP_BIT(cap)) != 0;
}

su_s32 su_create_user_ns(struct su_state_arena *a, su_u32 parent_idx,
			 su_u32 owner_uid, su_u32 owner_gid,
			 su_u32 parent_could_setfcap, su_u32 *idx_out);
su_u32 su_map_id_range_down(const struct su_id_extent *map, su_u32 cnt,
			    su_u32 id, su_u32 len);
su_u32 su_map_id_down(const struct su_id_extent *map, su_u32 cnt, su_u32 id);
su_u32 su_map_id_up(const struct su_id_extent *map, su_u32 cnt, su_u32 id);
int su_kuid_has_mapping(const struct su_userns_obj *u, su_u32 kuid);
int su_kgid_has_mapping(const struct su_userns_obj *u, su_u32 kgid);
int su_id_mapped_inside(const struct su_id_extent *map, su_u32 cnt,
			su_u32 inside);
int su_in_userns(const struct su_state_arena *a, su_u32 ancestor_idx,
		 su_u32 child_idx);
void su_apply_map_to_tasks(struct su_state_arena *a, su_u32 uidx, int is_gid);
su_s64 su_map_write(struct su_state_arena *a, struct su_ctl_req *req);
su_s64 su_map_read(struct su_state_arena *a, struct su_ctl_req *req);
su_s64 su_proc_setgroups_write(struct su_state_arena *a,
			       struct su_ctl_req *req);
su_s64 su_proc_setgroups_read(struct su_state_arena *a,
			      struct su_ctl_req *req);

su_u32 su_task_ekuid(const struct su_userns_obj *u,
		     const struct su_task_obj *t);
su_u32 su_task_egkid(const struct su_userns_obj *u,
		     const struct su_task_obj *t);
int su_ns_capable(const struct su_state_arena *a,
		  const struct su_task_obj *t,
		  su_u32 targ_uns_idx, su_u32 cap);
su_s32 su_cap_capset(struct su_task_obj *t, su_u64 eff, su_u64 prm,
		     su_u64 inh);
void su_cap_bprm_exec(const struct su_state_arena *a, struct su_task_obj *t,
		      const struct su_ctl_req *req);
void su_cap_fix_setuid(struct su_task_obj *t, su_u32 old_uid, su_u32 old_euid,
		       su_u32 old_suid, su_u32 old_fsuid, int is_fs);
su_s64 su_cap_prctl(const struct su_state_arena *a, struct su_task_obj *t,
		    su_u32 opt, su_u64 a2, su_u64 a3, su_u64 a4, su_u64 a5,
		    int *handled);

su_s32 su_ns_register(struct su_state_arena *a, su_u64 host_ns_ptr,
		      su_u32 kind, su_u32 owner_uns_idx);
su_s32 su_ns_lookup_owner(const struct su_state_arena *a, su_u64 host_ns_ptr,
			  su_u32 kind, su_u32 *owner_uns_idx_out);
int su_ns_owned_capable(const struct su_state_arena *a,
			const struct su_task_obj *t,
			su_u64 host_ns_ptr, su_u32 kind, su_u32 cap);

void su_ucount_init(const struct su_state_arena *a, struct su_userns_obj *u);
su_s32 su_ucount_inc_chain(struct su_state_arena *a, su_u32 uidx, su_u32 type);
void su_ucount_dec_chain(struct su_state_arena *a, su_u32 uidx, su_u32 type);
su_s32 su_ucount_inc_ns_kind(struct su_state_arena *a, su_u32 uidx,
			     su_u32 kind);
void su_ucount_dec_ns_kind(struct su_state_arena *a, su_u32 uidx, su_u32 kind);
su_s64 su_op_ucount_read(const struct su_state_arena *a,
			 struct su_ctl_req *req);
su_s64 su_op_ucount_write(struct su_state_arena *a, struct su_ctl_req *req);

su_s64 su_idmap_set(struct su_state_arena *a, struct su_ctl_req *req);
int su_idmap_apply(const struct su_state_arena *a, su_u64 host_mnt_ptr,
		   su_u32 raw_uid, su_u32 raw_gid,
		   su_u32 *kuid_out, su_u32 *kgid_out);
su_s64 su_sb_register(struct su_state_arena *a, struct su_ctl_req *req);
void su_idmap_purge_userns(struct su_state_arena *a, su_u32 uidx);

su_s64 su_key_register(struct su_state_arena *a, struct su_ctl_req *req);
su_s64 su_key_check(const struct su_state_arena *a,
		    const struct su_ctl_req *req);
void su_key_purge_userns(struct su_state_arena *a, su_u32 uidx);

#endif
