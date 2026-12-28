// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SUBUNS_GUEST_SU_MEM_H
#define SUBUNS_GUEST_SU_MEM_H

#include "subuns_abi.h"

#define SU_INVALID_IDX		0xffffffffU
#define SU_MAX_EXTENTS		64U
#define SU_NO_PARENT		0xffffffffU
#define SU_OVERFLOW_ID		65534U
#define SU_INVALID_ID		0xffffffffU

struct su_id_extent {
	su_u32 inside;
	su_u32 outside;
	su_u32 len;
};

struct su_userns_obj {
	su_u32 used;
	su_u32 id;
	su_u32 refcnt;
	su_u32 inum;
	su_u32 parent_idx;
	su_u32 level;
	su_u32 owner_uid;
	su_u32 owner_gid;
	su_u32 setgroups_denied;
	su_u32 parent_could_setfcap;
	su_u32 uid_map_cnt;
	su_u32 gid_map_cnt;
	su_u32 projid_map_cnt;
	su_u32 ucount_max[SU_UCOUNT_MAX];
	su_u32 ucount_cur[SU_UCOUNT_MAX];
	struct su_id_extent uid_map[SU_MAX_EXTENTS];
	struct su_id_extent gid_map[SU_MAX_EXTENTS];
	struct su_id_extent projid_map[SU_MAX_EXTENTS];
};

struct su_task_obj {
	su_u32 used;
	su_u32 userns_idx;
	su_u64 task_id;
	su_u32 uid;
	su_u32 euid;
	su_u32 suid;
	su_u32 fsuid;
	su_u32 gid;
	su_u32 egid;
	su_u32 sgid;
	su_u32 fsgid;
	su_u32 host_uid;
	su_u32 host_gid;
	su_u32 securebits;
	su_u32 keepcaps;
	su_u32 no_new_privs;
	su_u32 ngroups;
	su_u64 cap_eff;
	su_u64 cap_prm;
	su_u64 cap_inh;
	su_u64 cap_bset;
	su_u64 cap_amb;
	su_u32 groups[SU_MAX_GROUPS];
};

struct su_ns_owner_slot {
	su_u64 host_ns_ptr;
	su_u32 kind;
	su_u32 owner_uns_idx;
	su_u32 used;
	su_u32 pad;
};

struct su_idmap_slot {
	su_u64 host_mnt_ptr;
	su_u32 target_uns_idx;
	su_u32 used;
};

struct su_sb_slot {
	su_u64 host_sb_ptr;
	su_u32 owner_uns_idx;
	su_u32 used;
};

struct su_key_slot {
	su_s32 serial;
	su_u32 owner_uns_idx;
	su_u32 used;
	su_u32 pad;
};

#define SU_MAX_IDMAPS		512U
#define SU_MAX_SBS		512U
#define SU_MAX_KEYS		1024U

struct su_aux_table {
	su_u32 idmap_hi;
	su_u32 sb_hi;
	su_u32 key_hi;
	su_u32 pad;
	struct su_idmap_slot idmaps[SU_MAX_IDMAPS];
	struct su_sb_slot sb_owners[SU_MAX_SBS];
	struct su_key_slot keys[SU_MAX_KEYS];
};

_Static_assert(sizeof(struct su_aux_table) <= SU_AUX_BYTES,
	       "su_aux_table must fit in SU_AUX_BYTES");

struct su_state_arena {
	volatile su_u32 lock;
	su_u32 initialized;
	su_u32 next_inum;
	su_u32 next_id;
	su_u32 active_tasks;
	su_u32 active_userns;
	su_u32 active_ns_owners;
	su_u32 pad;
	su_u64 stat_handled;
	su_u64 stat_bridged;
	su_u64 stat_forks;
	su_u64 stat_exits;
	su_u64 uns_va;
	su_u32 uns_cap;
	su_u32 uns_hi;
	su_u32 uns_per_chunk;
	su_u32 uns_chunks;
	su_u64 tasks_va;
	su_u32 tasks_cap;
	su_u32 tasks_hi;
	su_u32 tasks_per_chunk;
	su_u32 tasks_chunks;
	su_u64 ns_va;
	su_u32 ns_cap;
	su_u32 ns_hi;
	su_u32 ns_per_chunk;
	su_u32 ns_chunks;
	su_u64 aux_va;
	su_u32 aux_ready;
	su_u32 aux_pad;
};

_Static_assert(sizeof(struct su_state_arena) <= 4096U,
	       "su_state_arena header must fit in 4K page");

static inline struct su_userns_obj *su_uns(const struct su_state_arena *a,
					   su_u32 idx)
{
	return ((struct su_userns_obj *)a->uns_va) + idx;
}

static inline struct su_task_obj *su_task(const struct su_state_arena *a,
					  su_u32 idx)
{
	return ((struct su_task_obj *)a->tasks_va) + idx;
}

static inline struct su_ns_owner_slot *su_ns_slot(const struct su_state_arena *a,
						  su_u32 idx)
{
	return ((struct su_ns_owner_slot *)a->ns_va) + idx;
}

static inline struct su_aux_table *su_aux(const struct su_state_arena *a)
{
	return (struct su_aux_table *)a->aux_va;
}

void su_mem_init_arena(struct su_state_arena *a, const struct su_ctl_req *req);
su_s64 su_mem_update_caps(struct su_state_arena *a,
			  const struct su_ctl_req *req);
su_s64 su_mem_shrink_prep(struct su_state_arena *a, struct su_ctl_req *req);

struct su_task_obj *su_find_task(const struct su_state_arena *a,
				 su_u64 task_id);
struct su_task_obj *su_alloc_task(struct su_state_arena *a, su_u64 task_id,
				  su_u32 *idx_out, su_s32 *err_out);
void su_free_task(struct su_state_arena *a, su_u32 idx);

su_u32 su_find_userns_by_id(const struct su_state_arena *a, su_u32 id);
su_s32 su_alloc_userns(struct su_state_arena *a, su_u32 *idx_out);
void su_uns_trim_hi(struct su_state_arena *a);
void su_ns_trim_hi(struct su_state_arena *a);

void su_ns_purge_userns(struct su_state_arena *a, su_u32 uidx);
void su_put_userns(struct su_state_arena *a, su_u32 idx);

#endif
