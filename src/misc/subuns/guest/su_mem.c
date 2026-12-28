// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include "guest_shim.h"

void su_mem_init_arena(struct su_state_arena *a, const struct su_ctl_req *req)
{
	su_zero(a, sizeof(*a));
	a->next_inum = 0xf0000001U;
	a->next_id = 1U;
	a->uns_va = req->args[0];
	a->tasks_va = req->args[1];
	a->ns_va = req->args[2];
	a->uns_per_chunk = (su_u32)(SU_CHUNK_UNS_BYTES /
				    sizeof(struct su_userns_obj));
	a->tasks_per_chunk = (su_u32)(SU_CHUNK_TASKS_BYTES /
				      sizeof(struct su_task_obj));
	a->ns_per_chunk = (su_u32)(SU_CHUNK_NS_BYTES /
				   sizeof(struct su_ns_owner_slot));
	a->uns_chunks = req->out_u32[0];
	a->tasks_chunks = req->out_u32[1];
	a->ns_chunks = req->out_u32[2];
	a->uns_cap = a->uns_chunks * a->uns_per_chunk;
	a->tasks_cap = a->tasks_chunks * a->tasks_per_chunk;
	a->ns_cap = a->ns_chunks * a->ns_per_chunk;
	a->initialized = 1U;
}

su_s64 su_mem_update_caps(struct su_state_arena *a,
			  const struct su_ctl_req *req)
{
	if (req->out_u32[0] > a->uns_chunks) {
		a->uns_chunks = req->out_u32[0];
		a->uns_cap = a->uns_chunks * a->uns_per_chunk;
	}
	if (req->out_u32[1] > a->tasks_chunks) {
		a->tasks_chunks = req->out_u32[1];
		a->tasks_cap = a->tasks_chunks * a->tasks_per_chunk;
	}
	if (req->out_u32[2] > a->ns_chunks) {
		a->ns_chunks = req->out_u32[2];
		a->ns_cap = a->ns_chunks * a->ns_per_chunk;
	}
	if (req->args[0] != 0 && !a->aux_ready) {
		a->aux_va = req->args[0];
		a->aux_ready = 1U;
	}
	return 0;
}

void su_uns_trim_hi(struct su_state_arena *a)
{
	while (a->uns_hi > 0 && !su_uns(a, a->uns_hi - 1U)->used) {
		a->uns_hi--;
	}
}

static void su_tasks_trim_hi(struct su_state_arena *a)
{
	while (a->tasks_hi > 0 && !su_task(a, a->tasks_hi - 1U)->used) {
		a->tasks_hi--;
	}
}

void su_ns_trim_hi(struct su_state_arena *a)
{
	while (a->ns_hi > 0 && !su_ns_slot(a, a->ns_hi - 1U)->used) {
		a->ns_hi--;
	}
}

su_s64 su_mem_shrink_prep(struct su_state_arena *a, struct su_ctl_req *req)
{
	su_u32 chunks;
	su_u32 per_chunk;
	su_u32 hi;
	su_u32 used_cnt;
	su_u32 target_cap;

	switch (req->extra) {
	case SU_MEM_REG_UNS:
		su_uns_trim_hi(a);
		chunks = a->uns_chunks;
		per_chunk = a->uns_per_chunk;
		hi = a->uns_hi;
		used_cnt = a->active_userns;
		break;
	case SU_MEM_REG_TASKS:
		su_tasks_trim_hi(a);
		chunks = a->tasks_chunks;
		per_chunk = a->tasks_per_chunk;
		hi = a->tasks_hi;
		used_cnt = a->active_tasks;
		break;
	case SU_MEM_REG_NS:
		su_ns_trim_hi(a);
		chunks = a->ns_chunks;
		per_chunk = a->ns_per_chunk;
		hi = a->ns_hi;
		used_cnt = a->active_ns_owners;
		break;
	default:
		return SU_ERR_EINVAL;
	}

	if (chunks <= 1U) {
		return 0;
	}
	target_cap = (chunks - 1U) * per_chunk;
	if (hi > target_cap) {
		return 0;
	}
	if (a->active_tasks > 0 && (target_cap - used_cnt) < 16U) {
		return 0;
	}

	chunks--;
	switch (req->extra) {
	case SU_MEM_REG_UNS:
		a->uns_chunks = chunks;
		a->uns_cap = target_cap;
		break;
	case SU_MEM_REG_TASKS:
		a->tasks_chunks = chunks;
		a->tasks_cap = target_cap;
		break;
	case SU_MEM_REG_NS:
		a->ns_chunks = chunks;
		a->ns_cap = target_cap;
		break;
	}
	req->out_u32[0] = chunks;
	req->out_u32[1] = target_cap;
	return 1;
}

struct su_task_obj *su_find_task(const struct su_state_arena *a,
				 su_u64 task_id)
{
	su_u32 i;

	if (!task_id) {
		return 0;
	}
	for (i = 0; i < a->tasks_hi; i++) {
		struct su_task_obj *t = su_task(a, i);

		if (t->used && t->task_id == task_id) {
			return t;
		}
	}
	return 0;
}

struct su_task_obj *su_alloc_task(struct su_state_arena *a, su_u64 task_id,
				  su_u32 *idx_out, su_s32 *err_out)
{
	su_u32 i;

	for (i = 0; i < a->tasks_cap; i++) {
		struct su_task_obj *t = su_task(a, i);

		if (!t->used) {
			su_zero(t, sizeof(*t));
			t->used = 1U;
			t->task_id = task_id;
			if (i + 1U > a->tasks_hi) {
				a->tasks_hi = i + 1U;
			}
			a->active_tasks++;
			if (idx_out) {
				*idx_out = i;
			}
			if (err_out) {
				*err_out = 0;
			}
			return t;
		}
	}
	if (err_out) {
		*err_out = SU_ERR_GROW_TASKS;
	}
	return 0;
}

void su_free_task(struct su_state_arena *a, su_u32 idx)
{
	struct su_task_obj *t;

	if (idx >= a->tasks_cap) {
		return;
	}
	t = su_task(a, idx);
	if (!t->used) {
		return;
	}
	t->used = 0;
	t->task_id = 0;
	if (a->active_tasks > 0) {
		a->active_tasks--;
	}
	if (idx + 1U == a->tasks_hi) {
		su_tasks_trim_hi(a);
	}
}

su_u32 su_find_userns_by_id(const struct su_state_arena *a, su_u32 id)
{
	su_u32 i;

	for (i = 0; i < a->uns_hi; i++) {
		const struct su_userns_obj *u = su_uns(a, i);

		if (u->used && u->id == id) {
			return i;
		}
	}
	return SU_INVALID_IDX;
}

su_s32 su_alloc_userns(struct su_state_arena *a, su_u32 *idx_out)
{
	su_u32 i;

	for (i = 0; i < a->uns_cap; i++) {
		struct su_userns_obj *u = su_uns(a, i);

		if (!u->used) {
			su_zero(u, sizeof(*u));
			u->used = 1U;
			if (i + 1U > a->uns_hi) {
				a->uns_hi = i + 1U;
			}
			a->active_userns++;
			if (idx_out) {
				*idx_out = i;
			}
			return 0;
		}
	}
	return SU_ERR_GROW_UNS;
}

void su_put_userns(struct su_state_arena *a, su_u32 idx)
{
	su_u32 depth;

	for (depth = 0; depth <= SU_MAX_NESTING; depth++) {
		struct su_userns_obj *u;
		su_u32 parent_idx;

		if (idx >= a->uns_cap) {
			return;
		}
		u = su_uns(a, idx);
		if (!u->used) {
			return;
		}
		if (u->refcnt > 0) {
			u->refcnt--;
		}
		if (u->refcnt > 0) {
			return;
		}
		parent_idx = u->parent_idx;
		su_ns_purge_userns(a, idx);
		su_idmap_purge_userns(a, idx);
		su_key_purge_userns(a, idx);
		if (parent_idx != SU_NO_PARENT) {
			su_ucount_dec_chain(a, parent_idx, SU_UCOUNT_USER);
		}
		u->used = 0;
		if (a->active_userns > 0) {
			a->active_userns--;
		}
		if (idx + 1U == a->uns_hi) {
			su_uns_trim_hi(a);
		}
		if (parent_idx == SU_NO_PARENT) {
			return;
		}
		idx = parent_idx;
	}
}
