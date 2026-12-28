// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include "guest_shim.h"

static void su_idmap_trim_hi(struct su_aux_table *aux)
{
	while (aux->idmap_hi > 0 && !aux->idmaps[aux->idmap_hi - 1U].used) {
		aux->idmap_hi--;
	}
}

static void su_sb_trim_hi(struct su_aux_table *aux)
{
	while (aux->sb_hi > 0 && !aux->sb_owners[aux->sb_hi - 1U].used) {
		aux->sb_hi--;
	}
}

su_s64 su_idmap_set(struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_aux_table *aux;
	struct su_task_obj *t;
	su_u64 mnt_ptr = req->args[0];
	su_u32 target_idx;
	su_u32 free_idx = SU_INVALID_IDX;
	su_u32 i;

	if (!mnt_ptr || req->extra == 0) {
		return SU_ERR_EINVAL;
	}
	target_idx = su_find_userns_by_id(a, req->extra);
	if (target_idx == SU_INVALID_IDX) {
		return SU_ERR_ENOENT;
	}
	t = req->task_id ? su_find_task(a, req->task_id) : 0;
	if (t) {
		if (!su_ns_capable(a, t, t->userns_idx, SU_CAP_SYS_ADMIN)) {
			return SU_ERR_EPERM;
		}
	} else {
		if (!(req->flags & SU_CTL_F_HOST_CAP_SYS_ADMIN)) {
			return SU_ERR_EPERM;
		}
	}
	if (!a->aux_ready) {
		return SU_ERR_GROW_AUX;
	}

	aux = su_aux(a);
	for (i = 0; i < aux->idmap_hi; i++) {
		struct su_idmap_slot *s = &aux->idmaps[i];

		if (s->used) {
			if (s->host_mnt_ptr == mnt_ptr) {
				return SU_ERR_EINVAL;
			}
		} else if (free_idx == SU_INVALID_IDX) {
			free_idx = i;
		}
	}
	if (free_idx == SU_INVALID_IDX) {
		if (aux->idmap_hi >= SU_MAX_IDMAPS) {
			return SU_ERR_ENOSPC;
		}
		free_idx = aux->idmap_hi++;
	}
	aux->idmaps[free_idx].host_mnt_ptr = mnt_ptr;
	aux->idmaps[free_idx].target_uns_idx = target_idx;
	aux->idmaps[free_idx].used = 1U;
	return 0;
}

int su_idmap_apply(const struct su_state_arena *a, su_u64 host_mnt_ptr,
		   su_u32 raw_uid, su_u32 raw_gid,
		   su_u32 *kuid_out, su_u32 *kgid_out)
{
	const struct su_aux_table *aux;
	su_u32 i;

	*kuid_out = raw_uid;
	*kgid_out = raw_gid;
	if (!a->aux_ready || !host_mnt_ptr) {
		return 0;
	}
	aux = su_aux(a);
	for (i = 0; i < aux->idmap_hi; i++) {
		const struct su_idmap_slot *s = &aux->idmaps[i];

		if (s->used && s->host_mnt_ptr == host_mnt_ptr) {
			const struct su_userns_obj *u;
			su_u32 mu;
			su_u32 mg;

			if (s->target_uns_idx >= a->uns_cap ||
			    !su_uns(a, s->target_uns_idx)->used) {
				return 0;
			}
			u = su_uns(a, s->target_uns_idx);
			mu = su_map_id_down(u->uid_map, u->uid_map_cnt,
					    raw_uid);
			mg = su_map_id_down(u->gid_map, u->gid_map_cnt,
					    raw_gid);
			*kuid_out = (mu == SU_INVALID_ID) ? SU_OVERFLOW_ID : mu;
			*kgid_out = (mg == SU_INVALID_ID) ? SU_OVERFLOW_ID : mg;
			return 1;
		}
	}
	return 0;
}

su_s64 su_sb_register(struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	struct su_aux_table *aux;
	su_u64 sb_ptr = req->args[0];
	su_u32 free_idx = SU_INVALID_IDX;
	su_u32 i;

	if (!t || !sb_ptr) {
		return SU_ERR_EINVAL;
	}
	if (!a->aux_ready) {
		return SU_ERR_GROW_AUX;
	}
	aux = su_aux(a);
	for (i = 0; i < aux->sb_hi; i++) {
		struct su_sb_slot *s = &aux->sb_owners[i];

		if (s->used) {
			if (s->host_sb_ptr == sb_ptr) {
				return 0;
			}
		} else if (free_idx == SU_INVALID_IDX) {
			free_idx = i;
		}
	}
	if (free_idx == SU_INVALID_IDX) {
		if (aux->sb_hi >= SU_MAX_SBS) {
			return SU_ERR_ENOSPC;
		}
		free_idx = aux->sb_hi++;
	}
	aux->sb_owners[free_idx].host_sb_ptr = sb_ptr;
	aux->sb_owners[free_idx].owner_uns_idx = t->userns_idx;
	aux->sb_owners[free_idx].used = 1U;
	return 0;
}

void su_idmap_purge_userns(struct su_state_arena *a, su_u32 uidx)
{
	struct su_aux_table *aux;
	su_u32 i;

	if (!a->aux_ready) {
		return;
	}
	aux = su_aux(a);
	for (i = 0; i < aux->idmap_hi; i++) {
		if (aux->idmaps[i].used &&
		    aux->idmaps[i].target_uns_idx == uidx) {
			aux->idmaps[i].host_mnt_ptr = 0;
			aux->idmaps[i].target_uns_idx = 0;
			aux->idmaps[i].used = 0;
		}
	}
	su_idmap_trim_hi(aux);
	for (i = 0; i < aux->sb_hi; i++) {
		if (aux->sb_owners[i].used &&
		    aux->sb_owners[i].owner_uns_idx == uidx) {
			aux->sb_owners[i].host_sb_ptr = 0;
			aux->sb_owners[i].owner_uns_idx = 0;
			aux->sb_owners[i].used = 0;
		}
	}
	su_sb_trim_hi(aux);
}
