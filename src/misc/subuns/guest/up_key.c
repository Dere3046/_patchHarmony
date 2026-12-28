// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include "guest_shim.h"

static void su_key_trim_hi(struct su_aux_table *aux)
{
	while (aux->key_hi > 0 && !aux->keys[aux->key_hi - 1U].used) {
		aux->key_hi--;
	}
}

su_s64 su_key_register(struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	struct su_aux_table *aux;
	su_s32 serial = (su_s32)req->extra;
	su_u32 free_idx = SU_INVALID_IDX;
	su_u32 i;

	if (!t || serial <= 0) {
		return SU_ERR_EINVAL;
	}
	if (!a->aux_ready) {
		return SU_ERR_GROW_AUX;
	}
	aux = su_aux(a);
	for (i = 0; i < aux->key_hi; i++) {
		struct su_key_slot *s = &aux->keys[i];

		if (s->used) {
			if (s->serial == serial) {
				s->owner_uns_idx = t->userns_idx;
				return 0;
			}
		} else if (free_idx == SU_INVALID_IDX) {
			free_idx = i;
		}
	}
	if (free_idx == SU_INVALID_IDX) {
		if (aux->key_hi >= SU_MAX_KEYS) {
			return SU_ERR_ENOSPC;
		}
		free_idx = aux->key_hi++;
	}
	aux->keys[free_idx].serial = serial;
	aux->keys[free_idx].owner_uns_idx = t->userns_idx;
	aux->keys[free_idx].used = 1U;
	aux->keys[free_idx].pad = 0;
	return 0;
}

su_s64 su_key_check(const struct su_state_arena *a,
		    const struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	const struct su_aux_table *aux;
	su_s32 serial = (su_s32)req->extra;
	su_u32 i;

	if (!t || !a->aux_ready || serial <= 0) {
		return 0;
	}
	aux = su_aux(a);
	for (i = 0; i < aux->key_hi; i++) {
		const struct su_key_slot *s = &aux->keys[i];

		if (s->used && s->serial == serial) {
			if (s->owner_uns_idx >= a->uns_cap ||
			    !su_uns(a, s->owner_uns_idx)->used) {
				return 0;
			}
			if (su_in_userns(a, t->userns_idx, s->owner_uns_idx) ||
			    su_in_userns(a, s->owner_uns_idx, t->userns_idx)) {
				return 0;
			}
			return SU_ERR_EACCES;
		}
	}
	return 0;
}

void su_key_purge_userns(struct su_state_arena *a, su_u32 uidx)
{
	struct su_aux_table *aux;
	su_u32 i;

	if (!a->aux_ready) {
		return;
	}
	aux = su_aux(a);
	for (i = 0; i < aux->key_hi; i++) {
		if (aux->keys[i].used && aux->keys[i].owner_uns_idx == uidx) {
			aux->keys[i].serial = 0;
			aux->keys[i].owner_uns_idx = 0;
			aux->keys[i].used = 0;
		}
	}
	su_key_trim_hi(aux);
}
