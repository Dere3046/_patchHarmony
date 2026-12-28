// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include "guest_shim.h"

void su_ns_purge_userns(struct su_state_arena *a, su_u32 uidx)
{
	su_u32 i;

	if (uidx >= a->uns_cap) {
		return;
	}
	for (i = 0; i < a->ns_hi; i++) {
		struct su_ns_owner_slot *s = su_ns_slot(a, i);

		if (s->used && s->owner_uns_idx == uidx) {
			su_ucount_dec_ns_kind(a, uidx, s->kind);
			s->host_ns_ptr = 0;
			s->kind = 0;
			s->owner_uns_idx = 0;
			s->used = 0;
			s->pad = 0;
			if (a->active_ns_owners > 0) {
				a->active_ns_owners--;
			}
		}
	}
	su_ns_trim_hi(a);
}

su_s32 su_ns_register(struct su_state_arena *a, su_u64 host_ns_ptr,
		      su_u32 kind, su_u32 owner_uns_idx)
{
	su_u32 i;
	su_u32 free_slot = SU_INVALID_IDX;

	if (!host_ns_ptr || kind == 0 || kind > SU_NS_COUNT) {
		return SU_ERR_EINVAL;
	}
	if (owner_uns_idx >= a->uns_cap || !su_uns(a, owner_uns_idx)->used) {
		return SU_ERR_EINVAL;
	}

	for (i = 0; i < a->ns_hi; i++) {
		struct su_ns_owner_slot *s = su_ns_slot(a, i);

		if (s->used) {
			if (s->host_ns_ptr == host_ns_ptr && s->kind == kind) {
				if (s->owner_uns_idx >= a->uns_cap ||
				    !su_uns(a, s->owner_uns_idx)->used ||
				    s->owner_uns_idx == owner_uns_idx) {
					s->owner_uns_idx = owner_uns_idx;
					return 0;
				}
				return SU_ERR_EPERM;
			}
		} else if (free_slot == SU_INVALID_IDX) {
			free_slot = i;
		}
	}

	if (free_slot == SU_INVALID_IDX) {
		if (a->ns_hi >= a->ns_cap) {
			return SU_ERR_GROW_NS;
		}
		free_slot = a->ns_hi++;
	}
	{
		struct su_ns_owner_slot *s = su_ns_slot(a, free_slot);
		su_s32 uerr;

		uerr = su_ucount_inc_ns_kind(a, owner_uns_idx, kind);
		if (uerr) {
			return uerr;
		}
		s->host_ns_ptr = host_ns_ptr;
		s->kind = kind;
		s->owner_uns_idx = owner_uns_idx;
		s->used = 1U;
		s->pad = 0;
	}
	a->active_ns_owners++;
	return 0;
}

su_s32 su_ns_lookup_owner(const struct su_state_arena *a, su_u64 host_ns_ptr,
			  su_u32 kind, su_u32 *owner_uns_idx_out)
{
	su_u32 i;

	if (!host_ns_ptr || kind == 0 || kind > SU_NS_COUNT) {
		return SU_ERR_ENOENT;
	}

	for (i = 0; i < a->ns_hi; i++) {
		const struct su_ns_owner_slot *s = su_ns_slot(a, i);

		if (s->used && s->host_ns_ptr == host_ns_ptr &&
		    s->kind == kind) {
			if (s->owner_uns_idx >= a->uns_cap ||
			    !su_uns(a, s->owner_uns_idx)->used) {
				return SU_ERR_ENOENT;
			}
			if (owner_uns_idx_out) {
				*owner_uns_idx_out = s->owner_uns_idx;
			}
			return 0;
		}
	}
	return SU_ERR_ENOENT;
}

int su_ns_owned_capable(const struct su_state_arena *a,
			const struct su_task_obj *t,
			su_u64 host_ns_ptr, su_u32 kind, su_u32 cap)
{
	su_u32 i;

	if (!t || !host_ns_ptr || kind == 0 || kind > SU_NS_COUNT) {
		return 0;
	}

	for (i = 0; i < a->ns_hi; i++) {
		const struct su_ns_owner_slot *s = su_ns_slot(a, i);

		if (s->used && s->host_ns_ptr == host_ns_ptr &&
		    s->kind == kind) {
			return su_ns_capable(a, t, s->owner_uns_idx, cap);
		}
	}
	return 0;
}
