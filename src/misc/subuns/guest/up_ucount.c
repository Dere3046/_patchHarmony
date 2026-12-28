// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include "guest_shim.h"

#define SU_UCOUNT_DEFAULT	4096U
#define SU_UCOUNT_MAX_VAL	0x7fffffffU

static su_u32 su_ucount_from_ns_kind(su_u32 kind)
{
	switch (kind) {
	case SU_NS_MNT:
		return SU_UCOUNT_MNT;
	case SU_NS_NET:
		return SU_UCOUNT_NET;
	case SU_NS_PID:
		return SU_UCOUNT_PID;
	case SU_NS_UTS:
		return SU_UCOUNT_UTS;
	case SU_NS_IPC:
		return SU_UCOUNT_IPC;
	case SU_NS_CGROUP:
		return SU_UCOUNT_CGROUP;
	default:
		return SU_UCOUNT_MAX;
	}
}

void su_ucount_init(const struct su_state_arena *a, struct su_userns_obj *u)
{
	su_u32 k;
	const struct su_userns_obj *p = 0;

	if (u->parent_idx != SU_NO_PARENT && u->parent_idx < a->uns_cap &&
	    su_uns(a, u->parent_idx)->used) {
		p = su_uns(a, u->parent_idx);
	}
	for (k = 0; k < SU_UCOUNT_MAX; k++) {
		u->ucount_max[k] = p ? p->ucount_max[k] : SU_UCOUNT_DEFAULT;
		u->ucount_cur[k] = 0;
	}
}

su_s32 su_ucount_inc_chain(struct su_state_arena *a, su_u32 uidx, su_u32 type)
{
	su_u32 touched[SU_MAX_NESTING + 1];
	su_u32 n = 0;
	su_u32 cur = uidx;
	su_u32 depth;
	su_u32 i;

	if (type >= SU_UCOUNT_MAX) {
		return SU_ERR_EINVAL;
	}
	for (depth = 0; depth <= SU_MAX_NESTING; depth++) {
		struct su_userns_obj *u;

		if (cur == SU_NO_PARENT || cur >= a->uns_cap) {
			break;
		}
		u = su_uns(a, cur);
		if (!u->used) {
			break;
		}
		if (u->ucount_cur[type] >= u->ucount_max[type]) {
			for (i = 0; i < n; i++) {
				struct su_userns_obj *ru =
					su_uns(a, touched[i]);

				if (ru->ucount_cur[type] > 0) {
					ru->ucount_cur[type]--;
				}
			}
			return SU_ERR_ENOSPC;
		}
		u->ucount_cur[type]++;
		touched[n++] = cur;
		if (u->parent_idx == SU_NO_PARENT) {
			break;
		}
		cur = u->parent_idx;
	}
	return 0;
}

void su_ucount_dec_chain(struct su_state_arena *a, su_u32 uidx, su_u32 type)
{
	su_u32 cur = uidx;
	su_u32 depth;

	if (type >= SU_UCOUNT_MAX) {
		return;
	}
	for (depth = 0; depth <= SU_MAX_NESTING; depth++) {
		struct su_userns_obj *u;

		if (cur == SU_NO_PARENT || cur >= a->uns_cap) {
			break;
		}
		u = su_uns(a, cur);
		if (!u->used) {
			break;
		}
		if (u->ucount_cur[type] > 0) {
			u->ucount_cur[type]--;
		}
		if (u->parent_idx == SU_NO_PARENT) {
			break;
		}
		cur = u->parent_idx;
	}
}

su_s32 su_ucount_inc_ns_kind(struct su_state_arena *a, su_u32 uidx, su_u32 kind)
{
	su_u32 type = su_ucount_from_ns_kind(kind);

	if (type >= SU_UCOUNT_MAX) {
		return 0;
	}
	return su_ucount_inc_chain(a, uidx, type);
}

void su_ucount_dec_ns_kind(struct su_state_arena *a, su_u32 uidx, su_u32 kind)
{
	su_u32 type = su_ucount_from_ns_kind(kind);

	if (type >= SU_UCOUNT_MAX) {
		return;
	}
	su_ucount_dec_chain(a, uidx, type);
}

static su_u32 su_uc_fmt_u32(char *out, su_u32 cap, su_u32 val)
{
	char tmp[16];
	su_u32 n = 0;
	su_u32 pos = 0;

	if (cap < 2U) {
		return 0;
	}
	if (val == 0) {
		tmp[n++] = '0';
	} else {
		while (val > 0 && n < sizeof(tmp)) {
			tmp[n++] = (char)('0' + (val % 10U));
			val /= 10U;
		}
	}
	while (n > 0 && pos + 2U < cap) {
		out[pos++] = tmp[--n];
	}
	out[pos++] = '\n';
	out[pos] = '\0';
	return pos;
}

static int su_uc_parse_u32(const char *buf, su_u32 len, su_u32 *val_out)
{
	su_u64 v = 0;
	su_u32 i = 0;
	int digits = 0;

	while (i < len && (buf[i] == ' ' || buf[i] == '\t')) {
		i++;
	}
	while (i < len && buf[i] >= '0' && buf[i] <= '9') {
		digits = 1;
		v = v * 10ULL + (su_u64)(buf[i] - '0');
		if (v > (su_u64)SU_UCOUNT_MAX_VAL) {
			return SU_ERR_EINVAL;
		}
		i++;
	}
	while (i < len && (buf[i] == ' ' || buf[i] == '\t' ||
			   buf[i] == '\n' || buf[i] == '\r')) {
		i++;
	}
	if (!digits || i != len) {
		return SU_ERR_EINVAL;
	}
	*val_out = (su_u32)v;
	return 0;
}

su_s64 su_op_ucount_read(const struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	const struct su_userns_obj *u;
	su_u32 cap = req->buf_cap > SU_MAP_BUF_SIZE ?
		     SU_MAP_BUF_SIZE : req->buf_cap;

	if (!t || req->extra >= SU_UCOUNT_MAX) {
		return SU_ERR_EINVAL;
	}
	u = su_uns(a, t->userns_idx);
	req->buf_len = su_uc_fmt_u32(req->buf, cap, u->ucount_max[req->extra]);
	return (su_s64)req->buf_len;
}

su_s64 su_op_ucount_write(struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	struct su_userns_obj *u;
	su_u32 val = 0;

	if (!t || req->extra >= SU_UCOUNT_MAX) {
		return SU_ERR_EINVAL;
	}
	if (!su_ns_capable(a, t, t->userns_idx, SU_CAP_SYS_RESOURCE)) {
		return SU_ERR_EACCES;
	}
	if (su_uc_parse_u32(req->buf, req->buf_len, &val) != 0) {
		return SU_ERR_EINVAL;
	}
	u = su_uns(a, t->userns_idx);
	u->ucount_max[req->extra] = val;
	return (su_s64)req->buf_len;
}
