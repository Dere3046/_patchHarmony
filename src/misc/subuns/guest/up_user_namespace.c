// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include "guest_shim.h"

su_s32 su_create_user_ns(struct su_state_arena *a, su_u32 parent_idx,
			 su_u32 owner_uid, su_u32 owner_gid,
			 su_u32 parent_could_setfcap, su_u32 *idx_out)
{
	su_u32 i;
	su_u32 level = 0;
	su_u32 setgroups_denied = 0;

	if (parent_idx != SU_NO_PARENT) {
		const struct su_userns_obj *p;

		if (parent_idx >= a->uns_cap || !su_uns(a, parent_idx)->used) {
			return SU_ERR_EINVAL;
		}
		p = su_uns(a, parent_idx);
		if (p->level + 1U >= SU_MAX_NESTING) {
			return SU_ERR_ENOSPC;
		}
		level = p->level + 1U;
		setgroups_denied = p->setgroups_denied;
		{
			su_s32 err = su_ucount_inc_chain(a, parent_idx,
							 SU_UCOUNT_USER);

			if (err) {
				return err;
			}
		}
	}

	{
		struct su_userns_obj *u;
		su_s32 err;

		err = su_alloc_userns(a, &i);
		if (err) {
			if (parent_idx != SU_NO_PARENT) {
				su_ucount_dec_chain(a, parent_idx,
						    SU_UCOUNT_USER);
			}
			return err;
		}
		u = su_uns(a, i);
		u->id = a->next_id++;
		u->inum = a->next_inum++;
		u->refcnt = 1U;
		u->parent_idx = parent_idx;
		u->level = level;
		u->owner_uid = owner_uid;
		u->owner_gid = owner_gid;
		u->setgroups_denied = setgroups_denied;
		u->parent_could_setfcap = parent_could_setfcap ? 1U : 0U;
		su_ucount_init(a, u);
		if (parent_idx != SU_NO_PARENT) {
			su_uns(a, parent_idx)->refcnt++;
		}
		if (idx_out) {
			*idx_out = i;
		}
		return 0;
	}
}

su_u32 su_map_id_range_down(const struct su_id_extent *map, su_u32 cnt,
			    su_u32 id, su_u32 len)
{
	su_u32 i;
	su_u32 id2;

	if (len == 0 || id == SU_INVALID_ID) {
		return SU_INVALID_ID;
	}
	if (id + len <= id) {
		return SU_INVALID_ID;
	}
	id2 = id + len - 1U;

	for (i = 0; i < cnt; i++) {
		su_u32 first = map[i].inside;
		su_u32 last = first + map[i].len - 1U;

		if (id >= first && id <= last && id2 >= first && id2 <= last) {
			return (id - first) + map[i].outside;
		}
	}
	return SU_INVALID_ID;
}

su_u32 su_map_id_down(const struct su_id_extent *map, su_u32 cnt, su_u32 id)
{
	return su_map_id_range_down(map, cnt, id, 1U);
}

su_u32 su_map_id_up(const struct su_id_extent *map, su_u32 cnt, su_u32 id)
{
	su_u32 i;

	for (i = 0; i < cnt; i++) {
		su_u32 first = map[i].outside;
		su_u32 last = first + map[i].len - 1U;

		if (id >= first && id <= last) {
			return (id - first) + map[i].inside;
		}
	}
	return SU_INVALID_ID;
}

int su_kuid_has_mapping(const struct su_userns_obj *u, su_u32 kuid)
{
	return su_map_id_up(u->uid_map, u->uid_map_cnt, kuid) != SU_INVALID_ID;
}

int su_kgid_has_mapping(const struct su_userns_obj *u, su_u32 kgid)
{
	return su_map_id_up(u->gid_map, u->gid_map_cnt, kgid) != SU_INVALID_ID;
}

int su_id_mapped_inside(const struct su_id_extent *map, su_u32 cnt,
			su_u32 inside)
{
	su_u32 i;

	if (cnt == 0) {
		return 0;
	}
	for (i = 0; i < cnt; i++) {
		su_u32 first = map[i].inside;
		su_u32 last = first + map[i].len - 1U;

		if (inside >= first && inside <= last) {
			return 1;
		}
	}
	return 0;
}

int su_in_userns(const struct su_state_arena *a, su_u32 ancestor_idx,
		 su_u32 child_idx)
{
	const struct su_userns_obj *anc;
	const struct su_userns_obj *ns;
	su_u32 cur = child_idx;
	su_u32 depth;

	if (ancestor_idx >= a->uns_cap || !su_uns(a, ancestor_idx)->used) {
		return 0;
	}
	anc = su_uns(a, ancestor_idx);
	for (depth = 0; depth <= SU_MAX_NESTING; depth++) {
		if (cur >= a->uns_cap || !su_uns(a, cur)->used) {
			return 0;
		}
		ns = su_uns(a, cur);
		if (cur == ancestor_idx) {
			return 1;
		}
		if (ns->level <= anc->level || ns->parent_idx == SU_NO_PARENT) {
			return 0;
		}
		cur = ns->parent_idx;
	}
	return 0;
}

void su_apply_map_to_tasks(struct su_state_arena *a, su_u32 uidx, int is_gid)
{
	struct su_userns_obj *u = su_uns(a, uidx);
	su_u32 i;

	for (i = 0; i < a->tasks_hi; i++) {
		struct su_task_obj *t = su_task(a, i);

		if (!t->used || t->userns_idx != uidx) {
			continue;
		}
		if (is_gid) {
			su_u32 mg = su_map_id_up(u->gid_map, u->gid_map_cnt,
						 t->host_gid);

			if (mg == SU_INVALID_ID) {
				mg = SU_OVERFLOW_ID;
			}
			t->gid = mg;
			t->egid = mg;
			t->sgid = mg;
			t->fsgid = mg;
		} else {
			su_u32 mu = su_map_id_up(u->uid_map, u->uid_map_cnt,
						 t->host_uid);

			if (mu == SU_INVALID_ID) {
				mu = SU_OVERFLOW_ID;
			}
			t->uid = mu;
			t->euid = mu;
			t->suid = mu;
			t->fsuid = mu;
		}
	}
}

static int su_mappings_overlap(const struct su_id_extent *map, su_u32 cnt,
			       const struct su_id_extent *ext)
{
	su_u32 upper_first = ext->inside;
	su_u32 lower_first = ext->outside;
	su_u32 upper_last = upper_first + ext->len - 1U;
	su_u32 lower_last = lower_first + ext->len - 1U;
	su_u32 i;

	for (i = 0; i < cnt; i++) {
		su_u32 prev_upper_first = map[i].inside;
		su_u32 prev_lower_first = map[i].outside;
		su_u32 prev_upper_last = prev_upper_first + map[i].len - 1U;
		su_u32 prev_lower_last = prev_lower_first + map[i].len - 1U;

		if (prev_upper_first <= upper_last &&
		    prev_upper_last >= upper_first) {
			return 1;
		}
		if (prev_lower_first <= lower_last &&
		    prev_lower_last >= lower_first) {
			return 1;
		}
	}
	return 0;
}

static void su_sort_idmaps(struct su_id_extent *map, su_u32 cnt)
{
	su_u32 i;

	for (i = 1; i < cnt; i++) {
		struct su_id_extent key = map[i];
		su_u32 j = i;

		while (j > 0 && map[j - 1U].inside > key.inside) {
			map[j] = map[j - 1U];
			j--;
		}
		map[j] = key;
	}
}

struct su_map_actor {
	su_u64 task_id;
	const struct su_task_obj *task;
	su_u32 host_uid;
	su_u32 host_gid;
	su_u32 userns_idx;
	su_u64 cap_eff;
	int is_root;
};

static void su_init_writer_actor(struct su_state_arena *a,
				 const struct su_ctl_req *req,
				 struct su_map_actor *w)
{
	w->task_id = req->parent_id;
	w->task = req->parent_id ? su_find_task(a, req->parent_id) : 0;
	w->host_uid = req->host_uid;
	w->host_gid = req->host_gid;
	w->is_root = (req->flags & SU_CTL_F_WRITER_ROOT) != 0;
	if (w->task) {
		w->userns_idx = w->task->userns_idx;
		w->cap_eff = w->task->cap_eff;
	} else {
		w->userns_idx = SU_NO_PARENT;
		w->cap_eff = 0;
	}
}

static void su_init_opener_actor(struct su_state_arena *a,
				 const struct su_ctl_req *req,
				 struct su_map_actor *o)
{
	su_u32 uns_id = (su_u32)req->args[3];

	o->task_id = req->args[0];
	o->task = req->args[0] ? su_find_task(a, req->args[0]) : 0;
	o->host_uid = (su_u32)req->args[1];
	o->host_gid = (su_u32)req->args[2];
	o->is_root = (req->flags & SU_CTL_F_OPENER_ROOT) != 0;
	o->cap_eff = req->args[4];
	if (uns_id != 0) {
		su_u32 idx = su_find_userns_by_id(a, uns_id);

		o->userns_idx = (idx < a->uns_cap) ? idx : SU_NO_PARENT;
	} else {
		o->userns_idx = SU_NO_PARENT;
	}
}

static int su_actor_ns_capable(const struct su_state_arena *a,
			       const struct su_map_actor *actor,
			       su_u32 targ_uns_idx, su_u32 cap)
{
	const struct su_userns_obj *a_ns;
	su_u32 ns_idx = targ_uns_idx;
	su_u32 ekuid;
	su_u32 depth;

	if (actor->is_root) {
		return 1;
	}
	if (targ_uns_idx == SU_NO_PARENT || !su_cap_valid(cap)) {
		return 0;
	}
	if (actor->userns_idx >= a->uns_cap ||
	    !su_uns(a, actor->userns_idx)->used) {
		return 0;
	}
	a_ns = su_uns(a, actor->userns_idx);
	if (actor->task && actor->task->userns_idx == actor->userns_idx) {
		ekuid = su_task_ekuid(a_ns, actor->task);
	} else if (a_ns->uid_map_cnt == 0 ||
		   su_kuid_has_mapping(a_ns, actor->host_uid)) {
		ekuid = actor->host_uid;
	} else {
		ekuid = SU_INVALID_ID;
	}

	for (depth = 0; depth <= SU_MAX_NESTING; depth++) {
		const struct su_userns_obj *ns;

		if (ns_idx == actor->userns_idx) {
			return (actor->cap_eff & SU_CAP_BIT(cap)) != 0;
		}
		if (ns_idx >= a->uns_cap || !su_uns(a, ns_idx)->used) {
			return 0;
		}
		ns = su_uns(a, ns_idx);
		if (ns->level <= a_ns->level) {
			return 0;
		}
		if (ns->parent_idx == actor->userns_idx &&
		    ns->owner_uid == ekuid &&
		    ekuid != SU_INVALID_ID) {
			return 1;
		}
		if (ns->parent_idx == SU_NO_PARENT) {
			return 0;
		}
		ns_idx = ns->parent_idx;
	}
	return 0;
}

static int su_actor_verify_root_map(const struct su_state_arena *a,
				    const struct su_map_actor *actor,
				    const struct su_userns_obj *u,
				    su_u32 uidx,
				    const struct su_id_extent *map, su_u32 cnt)
{
	su_u32 i;
	int maps_zero = 0;

	for (i = 0; i < cnt; i++) {
		if (map[i].outside == 0) {
			maps_zero = 1;
			break;
		}
	}
	if (!maps_zero) {
		return 1;
	}
	if (actor->is_root) {
		return 1;
	}
	if (u->parent_idx == SU_NO_PARENT) {
		return 0;
	}
	if (actor->userns_idx == uidx) {
		return u->parent_could_setfcap != 0;
	}
	return su_actor_ns_capable(a, actor, u->parent_idx, SU_CAP_SETFCAP);
}

static int su_actor_map_permitted(const struct su_state_arena *a,
				  const struct su_map_actor *actor,
				  const struct su_task_obj *t,
				  const struct su_userns_obj *u,
				  su_u32 uidx,
				  int is_gid,
				  const struct su_id_extent *map, su_u32 cnt)
{
	su_u32 cap_setid = is_gid ? SU_CAP_SETGID : SU_CAP_SETUID;

	if (!is_gid &&
	    !su_actor_verify_root_map(a, actor, u, uidx, map, cnt)) {
		return 0;
	}
	if (actor->is_root) {
		return 1;
	}

	if (cnt == 1U && map[0].len == 1U) {
		su_u32 lower = map[0].outside;
		su_u32 mapped_lower = lower;
		int self_match = (actor->task_id != 0 &&
				  actor->task_id == t->task_id);
		int parent_owner = (u->parent_idx != SU_NO_PARENT &&
				    actor->task != 0 &&
				    actor->userns_idx == u->parent_idx);

		if (u->parent_idx != SU_NO_PARENT) {
			const struct su_userns_obj *p = su_uns(a, u->parent_idx);

			mapped_lower = is_gid ?
				su_map_id_down(p->gid_map, p->gid_map_cnt, lower) :
				su_map_id_down(p->uid_map, p->uid_map_cnt, lower);
		}
		if (mapped_lower != SU_INVALID_ID &&
		    (self_match || parent_owner)) {
			if (!is_gid &&
			    u->owner_uid == actor->host_uid &&
			    mapped_lower == actor->host_uid) {
				return 1;
			}
			if (is_gid &&
			    u->setgroups_denied &&
			    u->owner_uid == actor->host_uid &&
			    mapped_lower == actor->host_gid) {
				return 1;
			}
		}
	}

	if (u->parent_idx == SU_NO_PARENT) {
		return 0;
	}
	return su_actor_ns_capable(a, actor, u->parent_idx, cap_setid);
}

static int su_actor_setgroups_permitted(const struct su_state_arena *a,
					const struct su_map_actor *actor,
					const struct su_task_obj *t,
					const struct su_userns_obj *u,
					int is_allow)
{
	if (actor->is_root) {
		return 1;
	}
	if (is_allow) {
		if (u->parent_idx == SU_NO_PARENT) {
			return 0;
		}
		return su_actor_ns_capable(a, actor, u->parent_idx,
					   SU_CAP_SETGID);
	}
	if (actor->task_id != 0 && actor->task_id == t->task_id &&
	    actor->host_uid == u->owner_uid) {
		return 1;
	}
	if (u->parent_idx != SU_NO_PARENT) {
		if (actor->task != 0 && actor->userns_idx == u->parent_idx &&
		    actor->host_uid == u->owner_uid) {
			return 1;
		}
		return su_actor_ns_capable(a, actor, u->parent_idx,
					   SU_CAP_SETGID);
	}
	return 0;
}

static su_s32 su_parse_u32(const char *s, su_u32 len, su_u32 *pos, su_u32 *out)
{
	su_u32 p = *pos;
	su_u64 v = 0;
	int any = 0;

	while (p < len && (s[p] == ' ' || s[p] == '\t')) {
		p++;
	}
	while (p < len && s[p] >= '0' && s[p] <= '9') {
		v = v * 10ULL + (su_u64)(s[p] - '0');
		if (v > 0xffffffffULL) {
			return SU_ERR_EINVAL;
		}
		any = 1;
		p++;
	}
	if (!any) {
		return SU_ERR_EINVAL;
	}
	*pos = p;
	*out = (su_u32)v;
	return 0;
}

static su_u32 su_append_str(char *dst, su_u32 cap, su_u32 pos, const char *s)
{
	while (*s && pos + 1U < cap) {
		dst[pos++] = *s++;
	}
	return pos;
}

static su_u32 su_append_u32_pad10(char *dst, su_u32 cap, su_u32 pos, su_u32 v)
{
	char tmp[16];
	su_u32 n = 0;
	su_u32 pad;

	if (v == 0) {
		tmp[n++] = '0';
	} else {
		while (v > 0 && n < sizeof(tmp)) {
			tmp[n++] = (char)('0' + (v % 10U));
			v /= 10U;
		}
	}
	if (n < 10U) {
		pad = 10U - n;
		while (pad > 0 && pos + 1U < cap) {
			dst[pos++] = ' ';
			pad--;
		}
	}
	while (n > 0 && pos + 1U < cap) {
		dst[pos++] = tmp[--n];
	}
	return pos;
}

static int su_str_eq_line(const char *buf, su_u32 len, const char *lit)
{
	su_u32 i = 0;

	while (lit[i]) {
		if (i >= len || buf[i] != lit[i]) {
			return 0;
		}
		i++;
	}
	while (i < len) {
		if (buf[i] != '\n' && buf[i] != '\r' && buf[i] != ' ' &&
		    buf[i] != '\t' && buf[i] != '\0') {
			return 0;
		}
		i++;
	}
	return 1;
}

su_s64 su_map_write(struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	struct su_userns_obj *u;
	struct su_id_extent tmp[SU_MAX_EXTENTS];
	su_u32 cnt = 0;
	su_u32 pos = 0;
	su_u32 uidx;
	su_u32 i;
	int is_gid = (req->flags & SU_CTL_F_IS_GID) != 0;
	int is_projid = (req->flags & SU_CTL_F_IS_PROJID) != 0;
	struct su_map_actor writer;
	struct su_map_actor opener;

	if (!t) {
		return SU_ERR_ENOENT;
	}
	if (req->buf_len >= SU_MAP_BUF_SIZE) {
		return SU_ERR_EINVAL;
	}
	uidx = t->userns_idx;
	u = su_uns(a, uidx);

	if ((is_projid && u->projid_map_cnt != 0) ||
	    (!is_projid && is_gid && u->gid_map_cnt != 0) ||
	    (!is_projid && !is_gid && u->uid_map_cnt != 0)) {
		return SU_ERR_EPERM;
	}

	while (pos < req->buf_len) {
		struct su_id_extent ext;

		while (pos < req->buf_len &&
		       (req->buf[pos] == ' ' || req->buf[pos] == '\t' ||
			req->buf[pos] == '\n' || req->buf[pos] == '\r')) {
			pos++;
		}
		if (pos >= req->buf_len) {
			break;
		}
		if (cnt >= SU_MAX_EXTENTS) {
			return SU_ERR_EINVAL;
		}
		if (su_parse_u32(req->buf, req->buf_len, &pos, &ext.inside) ||
		    su_parse_u32(req->buf, req->buf_len, &pos, &ext.outside) ||
		    su_parse_u32(req->buf, req->buf_len, &pos, &ext.len)) {
			return SU_ERR_EINVAL;
		}
		while (pos < req->buf_len && req->buf[pos] != '\n') {
			if (req->buf[pos] != ' ' && req->buf[pos] != '\t' &&
			    req->buf[pos] != '\r') {
				return SU_ERR_EINVAL;
			}
			pos++;
		}
		if (ext.inside == SU_INVALID_ID ||
		    ext.outside == SU_INVALID_ID ||
		    ext.len == 0) {
			return SU_ERR_EINVAL;
		}
		if (ext.inside + ext.len <= ext.inside ||
		    ext.outside + ext.len <= ext.outside) {
			return SU_ERR_EINVAL;
		}
		if (su_mappings_overlap(tmp, cnt, &ext)) {
			return SU_ERR_EINVAL;
		}
		tmp[cnt++] = ext;
	}

	if (cnt == 0) {
		return SU_ERR_EINVAL;
	}
	su_init_writer_actor(a, req, &writer);
	su_init_opener_actor(a, req, &opener);
	if (is_projid) {
		if (!(writer.is_root ||
		      su_actor_ns_capable(a, &writer, uidx,
					  SU_CAP_SYS_ADMIN)) ||
		    !(opener.is_root ||
		      su_actor_ns_capable(a, &opener, uidx,
					  SU_CAP_SYS_ADMIN))) {
			return SU_ERR_EPERM;
		}
	} else if (!su_actor_map_permitted(a, &writer, t, u, uidx, is_gid, tmp,
					   cnt) ||
		   !su_actor_map_permitted(a, &opener, t, u, uidx, is_gid, tmp,
					   cnt)) {
		return SU_ERR_EPERM;
	}

	if (u->parent_idx != SU_NO_PARENT) {
		const struct su_userns_obj *p = su_uns(a, u->parent_idx);

		for (i = 0; i < cnt; i++) {
			su_u32 lower_first;

			if (is_projid) {
				lower_first = p->projid_map_cnt ?
					su_map_id_range_down(p->projid_map,
							     p->projid_map_cnt,
							     tmp[i].outside,
							     tmp[i].len) :
					tmp[i].outside;
			} else {
				lower_first = is_gid ?
					su_map_id_range_down(p->gid_map,
							     p->gid_map_cnt,
							     tmp[i].outside,
							     tmp[i].len) :
					su_map_id_range_down(p->uid_map,
							     p->uid_map_cnt,
							     tmp[i].outside,
							     tmp[i].len);
			}
			if (lower_first == SU_INVALID_ID) {
				return SU_ERR_EPERM;
			}
			tmp[i].outside = lower_first;
		}
	}

	su_sort_idmaps(tmp, cnt);
	if (is_projid) {
		su_copy(u->projid_map, tmp, cnt * sizeof(tmp[0]));
		u->projid_map_cnt = cnt;
		return (su_s64)req->buf_len;
	}
	if (is_gid) {
		su_copy(u->gid_map, tmp, cnt * sizeof(tmp[0]));
		u->gid_map_cnt = cnt;
	} else {
		su_copy(u->uid_map, tmp, cnt * sizeof(tmp[0]));
		u->uid_map_cnt = cnt;
	}
	su_apply_map_to_tasks(a, uidx, is_gid);
	return (su_s64)req->buf_len;
}

su_s64 su_map_read(struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	const struct su_userns_obj *u;
	const struct su_id_extent *map;
	su_u32 cnt;
	su_u32 pos = 0;
	su_u32 i;
	su_u32 cap = req->buf_cap;

	if (!t) {
		return SU_ERR_ENOENT;
	}
	if (cap == 0) {
		return 0;
	}
	if (cap > SU_MAP_BUF_SIZE) {
		cap = SU_MAP_BUF_SIZE;
	}
	u = su_uns(a, t->userns_idx);
	if (req->flags & SU_CTL_F_IS_PROJID) {
		map = u->projid_map;
		cnt = u->projid_map_cnt;
	} else if (req->flags & SU_CTL_F_IS_GID) {
		map = u->gid_map;
		cnt = u->gid_map_cnt;
	} else {
		map = u->uid_map;
		cnt = u->uid_map_cnt;
	}
	for (i = 0; i < cnt; i++) {
		if (pos + 33U >= cap) {
			break;
		}
		pos = su_append_u32_pad10(req->buf, cap, pos, map[i].inside);
		pos = su_append_str(req->buf, cap, pos, " ");
		pos = su_append_u32_pad10(req->buf, cap, pos, map[i].outside);
		pos = su_append_str(req->buf, cap, pos, " ");
		pos = su_append_u32_pad10(req->buf, cap, pos, map[i].len);
		pos = su_append_str(req->buf, cap, pos, "\n");
	}
	req->buf[pos] = '\0';
	req->buf_len = pos;
	return (su_s64)pos;
}

su_s64 su_proc_setgroups_write(struct su_state_arena *a,
			       struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	struct su_userns_obj *u;
	struct su_map_actor writer;
	struct su_map_actor opener;

	if (!t) {
		return SU_ERR_ENOENT;
	}
	if (req->buf_len == 0 || req->buf_len >= 8U) {
		return SU_ERR_EINVAL;
	}
	u = su_uns(a, t->userns_idx);
	su_init_writer_actor(a, req, &writer);
	su_init_opener_actor(a, req, &opener);
	if (su_str_eq_line(req->buf, req->buf_len, "deny")) {
		if (!su_actor_setgroups_permitted(a, &writer, t, u, 0) ||
		    !su_actor_setgroups_permitted(a, &opener, t, u, 0)) {
			return SU_ERR_EPERM;
		}
		if (u->gid_map_cnt != 0) {
			return SU_ERR_EPERM;
		}
		u->setgroups_denied = 1U;
		return (su_s64)req->buf_len;
	}
	if (su_str_eq_line(req->buf, req->buf_len, "allow")) {
		if (!su_actor_setgroups_permitted(a, &writer, t, u, 1) ||
		    !su_actor_setgroups_permitted(a, &opener, t, u, 1)) {
			return SU_ERR_EPERM;
		}
		if (u->setgroups_denied != 0) {
			return SU_ERR_EPERM;
		}
		return (su_s64)req->buf_len;
	}
	return SU_ERR_EINVAL;
}

su_s64 su_proc_setgroups_read(struct su_state_arena *a,
			      struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	const struct su_userns_obj *u;
	su_u32 cap = req->buf_cap > SU_MAP_BUF_SIZE ?
		     SU_MAP_BUF_SIZE : req->buf_cap;
	su_u32 pos;

	if (!t) {
		return SU_ERR_ENOENT;
	}
	if (cap == 0) {
		return 0;
	}
	u = su_uns(a, t->userns_idx);
	pos = su_append_str(req->buf, cap, 0,
			    u->setgroups_denied ? "deny\n" : "allow\n");
	req->buf[pos] = '\0';
	req->buf_len = pos;
	return (su_s64)pos;
}
