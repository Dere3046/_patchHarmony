// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SUBUNS_ABI_H
#define SUBUNS_ABI_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef u32 su_u32;
typedef s32 su_s32;
typedef u64 su_u64;
typedef s64 su_s64;
#else
typedef unsigned int su_u32;
typedef int su_s32;
typedef unsigned long long su_u64;
typedef long long su_s64;
#endif

#define SU_MEM_MAX_CPUS		512U
#define SU_CTL_STACK_SIZE	(8UL * 1024UL)
#define SU_MAX_GROUPS		64U
#define SU_CTL_ENTRY_OFF	0x400UL
#define SU_MAP_BUF_SIZE		512U
#define SU_MAX_NESTING		32U

#define SU_VA_CODE_OFF		0x00000000UL
#define SU_VA_CODE_MAX		(1UL * 1024UL * 1024UL)
#define SU_VA_HDR_OFF		0x00100000UL
#define SU_VA_STACKS_OFF	0x00200000UL
#define SU_VA_UNS_OFF		0x00800000UL
#define SU_VA_UNS_MAX		(8UL * 1024UL * 1024UL)
#define SU_VA_TASKS_OFF		0x01000000UL
#define SU_VA_TASKS_MAX		(16UL * 1024UL * 1024UL)
#define SU_VA_NS_OFF		0x02000000UL
#define SU_VA_NS_MAX		(8UL * 1024UL * 1024UL)
#define SU_VA_AUX_OFF		0x02800000UL
#define SU_AUX_BYTES		65536UL

#define SU_CHUNK_UNS_BYTES	65536UL
#define SU_CHUNK_TASKS_BYTES	65536UL
#define SU_CHUNK_NS_BYTES	16384UL
#define SU_MAX_UNS_CHUNKS	(SU_VA_UNS_MAX / SU_CHUNK_UNS_BYTES)
#define SU_MAX_TASKS_CHUNKS	(SU_VA_TASKS_MAX / SU_CHUNK_TASKS_BYTES)
#define SU_MAX_NS_CHUNKS	(SU_VA_NS_MAX / SU_CHUNK_NS_BYTES)

#define SU_MEM_REG_UNS		1U
#define SU_MEM_REG_TASKS	2U
#define SU_MEM_REG_NS		3U
#define SU_MEM_REG_AUX		4U

#define SU_ERR_GROW_UNS		(-1001)
#define SU_ERR_GROW_TASKS	(-1002)
#define SU_ERR_GROW_NS		(-1003)
#define SU_ERR_GROW_AUX		(-1004)

#define SU_UCOUNT_USER		0U
#define SU_UCOUNT_MNT		1U
#define SU_UCOUNT_NET		2U
#define SU_UCOUNT_PID		3U
#define SU_UCOUNT_UTS		4U
#define SU_UCOUNT_IPC		5U
#define SU_UCOUNT_CGROUP	6U
#define SU_UCOUNT_MAX		7U

#define SU_CTL_F_NEW_USERNS	(1U << 0)
#define SU_CTL_F_IS_GID		(1U << 1)
#define SU_CTL_F_CLONE_NEWNS	(1U << 2)
#define SU_CTL_F_NO_NEW_PRIVS	(1U << 3)
#define SU_CTL_F_SECCOMP_SET	(1U << 4)
#define SU_CTL_F_OPENER_ROOT	(1U << 5)
#define SU_CTL_F_WRITER_ROOT	(1U << 6)
#define SU_CTL_F_HOST_CAP_SYS_ADMIN (1U << 7)
#define SU_CTL_F_IS_PROJID	(1U << 8)
#define SU_CTL_F_OVERRIDE_FSID	(1U << 9)
#define SU_CTL_F_EXEC_HAS_FILE	(1U << 10)
#define SU_CTL_F_EXEC_NOSUID	(1U << 11)

#define SU_CAP_ALL		((1ULL << 41) - 1ULL)

enum su_ctl_op {
	SU_CTL_INIT = 1,
	SU_CTL_UNSHARE_USERNS = 2,
	SU_CTL_FORK = 3,
	SU_CTL_EXIT = 4,
	SU_CTL_EXEC = 5,
	SU_CTL_SYSCALL = 6,
	SU_CTL_MAP_WRITE = 7,
	SU_CTL_MAP_READ = 8,
	SU_CTL_SETGROUPS_WRITE = 9,
	SU_CTL_SETGROUPS_READ = 10,
	SU_CTL_GET_USERNS_INFO = 11,
	SU_CTL_SETNS = 12,
	SU_CTL_TRANSLATE_UID = 13,
	SU_CTL_MAP_DOWN = 14,
	SU_CTL_REGISTER_NS = 15,
	SU_CTL_CHECK_INODE = 16,
	SU_CTL_CHECK_NET_OWNER = 17,
	SU_CTL_STATS = 18,
	SU_CTL_GET_OWNER_USERNS = 19,
	SU_CTL_GET_USERNS_BY_ID = 20,
	SU_CTL_GET_STATUS_INFO = 21,
	SU_CTL_CHECK_TASK_ACCESS = 22,
	SU_CTL_DUMP_USERNS = 23,
	SU_CTL_MEM_UPDATE_CAPS = 24,
	SU_CTL_MEM_SHRINK_PREP = 25,
	SU_CTL_UCOUNT_READ = 26,
	SU_CTL_UCOUNT_WRITE = 27,
	SU_CTL_IDMAP_SET = 28,
	SU_CTL_SB_REGISTER = 29,
	SU_CTL_KEY_REGISTER = 30,
	SU_CTL_KEY_CHECK = 31,
};

enum su_ns_kind {
	SU_NS_MNT = 1,
	SU_NS_NET = 2,
	SU_NS_UTS = 3,
	SU_NS_IPC = 4,
	SU_NS_PID = 5,
	SU_NS_CGROUP = 6,
	SU_NS_COUNT = 6,
};

enum su_decision {
	SU_DECIDE_PASS_HOST = 0,
	SU_DECIDE_HANDLED = 1,
	SU_DECIDE_BRIDGE_CAP = 2,
	SU_DECIDE_BRIDGE_CLONE = 3,
	SU_DECIDE_XLATE_CHOWN = 4,
	SU_DECIDE_CHECK_INODE_CAP = 5,
	SU_DECIDE_MOUNT_CHECK = 6,
	SU_DECIDE_OPEN_RETRY = 7,
};

struct su_ctl_req {
	su_u64 state_va;
	su_u32 op;
	su_u32 flags;
	su_u32 scno;
	su_u32 extra;
	su_u64 task_id;
	su_u64 parent_id;
	su_u32 host_uid;
	su_u32 host_gid;
	su_u64 args[6];
	su_u64 ns_ptrs[SU_NS_COUNT];
	su_u64 cap_mask;
	su_u32 decision;
	su_u32 buf_len;
	su_s64 ret;
	su_u32 out_u32[8];
	su_u64 stats[6];
	su_u32 buf_cap;
	su_u32 pad;
	char buf[SU_MAP_BUF_SIZE];
};

typedef su_s64 (*su_ctl_entry_t)(struct su_ctl_req *req);

#endif
