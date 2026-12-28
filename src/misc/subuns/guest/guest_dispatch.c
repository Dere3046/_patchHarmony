// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include "guest_shim.h"

static void su_reset_task_new_userns(struct su_task_obj *t, su_u32 new_uidx)
{
	t->userns_idx = new_uidx;
	t->uid = SU_OVERFLOW_ID;
	t->euid = SU_OVERFLOW_ID;
	t->suid = SU_OVERFLOW_ID;
	t->fsuid = SU_OVERFLOW_ID;
	t->gid = SU_OVERFLOW_ID;
	t->egid = SU_OVERFLOW_ID;
	t->sgid = SU_OVERFLOW_ID;
	t->fsgid = SU_OVERFLOW_ID;
	t->cap_eff = SU_CAP_ALL;
	t->cap_prm = SU_CAP_ALL;
	t->cap_inh = 0;
	t->cap_bset = SU_CAP_ALL;
	t->cap_amb = 0;
	t->keepcaps = 0;
	t->securebits &= ~SU_SECBIT_KEEP_CAPS;
}

static su_s64 su_op_unshare(struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	struct su_userns_obj *u;
	su_u32 parent_idx = SU_NO_PARENT;
	su_u32 old_uidx = SU_INVALID_IDX;
	su_u32 owner_uid = req->host_uid;
	su_u32 owner_gid = req->host_gid;
	su_u32 parent_setfcap = 0;
	su_u32 new_uidx = 0;
	su_s32 err;

	if (t) {
		const struct su_userns_obj *p = su_uns(a, t->userns_idx);

		parent_idx = t->userns_idx;
		old_uidx = t->userns_idx;
		owner_uid = su_task_ekuid(p, t);
		owner_gid = su_task_egkid(p, t);
		if (owner_uid == SU_INVALID_ID || owner_gid == SU_INVALID_ID) {
			return SU_ERR_EPERM;
		}
		parent_setfcap = su_has_eff_cap(t, SU_CAP_SETFCAP) ? 1U : 0U;
	}

	err = su_create_user_ns(a, parent_idx, owner_uid, owner_gid,
				parent_setfcap, &new_uidx);
	if (err) {
		return err;
	}
	u = su_uns(a, new_uidx);

	if (!t) {
		t = su_alloc_task(a, req->task_id, 0, &err);
		if (!t) {
			su_put_userns(a, new_uidx);
			return err ? err : SU_ERR_ENOMEM;
		}
		t->host_uid = req->host_uid;
		t->host_gid = req->host_gid;
	}
	su_reset_task_new_userns(t, new_uidx);
	if (old_uidx < a->uns_cap) {
		su_put_userns(a, old_uidx);
	}
	req->out_u32[0] = u->id;
	req->out_u32[1] = u->inum;
	return 0;
}

static su_s64 su_op_fork(struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_task_obj *parent = su_find_task(a, req->parent_id);
	struct su_task_obj *child = su_find_task(a, req->task_id);
	su_u32 child_idx = SU_INVALID_IDX;
	su_s32 alloc_err = 0;

	if (child) {
		return 0;
	}
	child = su_alloc_task(a, req->task_id, &child_idx, &alloc_err);
	if (!child) {
		return alloc_err ? alloc_err : SU_ERR_ENOMEM;
	}
	a->stat_forks++;

	if (req->flags & SU_CTL_F_NEW_USERNS) {
		su_u32 parent_idx = SU_NO_PARENT;
		su_u32 owner_uid = req->host_uid;
		su_u32 owner_gid = req->host_gid;
		su_u32 parent_setfcap = 0;
		su_u32 new_uidx = 0;
		su_s32 err;

		if (parent) {
			const struct su_userns_obj *p =
				su_uns(a, parent->userns_idx);

			parent_idx = parent->userns_idx;
			owner_uid = su_task_ekuid(p, parent);
			owner_gid = su_task_egkid(p, parent);
			if (owner_uid == SU_INVALID_ID ||
			    owner_gid == SU_INVALID_ID) {
				su_free_task(a, child_idx);
				a->stat_forks--;
				return SU_ERR_EPERM;
			}
			parent_setfcap =
				su_has_eff_cap(parent, SU_CAP_SETFCAP) ? 1U : 0U;
		}
		err = su_create_user_ns(a, parent_idx, owner_uid, owner_gid,
					parent_setfcap, &new_uidx);
		if (err) {
			su_free_task(a, child_idx);
			a->stat_forks--;
			return err;
		}
		child->host_uid = parent ? parent->host_uid : req->host_uid;
		child->host_gid = parent ? parent->host_gid : req->host_gid;
		child->no_new_privs = parent ? parent->no_new_privs : 0;
		child->securebits = parent ? parent->securebits : 0;
		su_reset_task_new_userns(child, new_uidx);
		req->out_u32[0] = su_uns(a, new_uidx)->id;
		req->out_u32[1] = su_uns(a, new_uidx)->inum;
		return 0;
	}

	if (!parent) {
		su_free_task(a, child_idx);
		a->stat_forks--;
		return SU_ERR_ENOENT;
	}
	su_copy(child, parent, sizeof(*child));
	child->used = 1U;
	child->task_id = req->task_id;
	su_uns(a, child->userns_idx)->refcnt++;
	return 0;
}

static su_s64 su_op_exit(struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	su_u32 idx;

	if (!t) {
		return 0;
	}
	su_put_userns(a, t->userns_idx);
	idx = (su_u32)(t - (struct su_task_obj *)a->tasks_va);
	su_free_task(a, idx);
	a->stat_exits++;
	return 0;
}

static su_s64 su_op_exec(struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);

	if (!t) {
		return SU_ERR_ENOENT;
	}
	su_cap_bprm_exec(a, t, req);
	return 0;
}

static su_u32 su_translate_id_for_reader(const struct su_userns_obj *target_u,
					 const struct su_userns_obj *reader_u,
					 su_u32 target_vid,
					 su_u32 target_host_id,
					 int is_gid)
{
	su_u32 kid;
	su_u32 rid;

	if (target_vid == SU_OVERFLOW_ID) {
		kid = target_host_id;
	} else {
		kid = su_map_id_down(is_gid ? target_u->gid_map :
					      target_u->uid_map,
				     is_gid ? target_u->gid_map_cnt :
					      target_u->uid_map_cnt,
				     target_vid);
		if (kid == SU_INVALID_ID) {
			kid = target_host_id;
		}
	}
	if (!reader_u) {
		return kid;
	}
	rid = su_map_id_up(is_gid ? reader_u->gid_map : reader_u->uid_map,
			   is_gid ? reader_u->gid_map_cnt :
				    reader_u->uid_map_cnt,
			   kid);
	return (rid == SU_INVALID_ID) ? SU_OVERFLOW_ID : rid;
}

static void su_buf_putc(char *buf, su_u32 cap, su_u32 *pos, char c)
{
	if (*pos < cap) {
		buf[*pos] = c;
		(*pos)++;
	}
}

static void su_buf_puts(char *buf, su_u32 cap, su_u32 *pos, const char *s)
{
	while (*s && *pos < cap) {
		buf[*pos] = *s;
		(*pos)++;
		s++;
	}
}

static void su_buf_putu32(char *buf, su_u32 cap, su_u32 *pos, su_u32 v)
{
	char tmp[16];
	su_u32 n = 0;

	if (v == 0) {
		su_buf_putc(buf, cap, pos, '0');
		return;
	}
	while (v > 0 && n < sizeof(tmp)) {
		tmp[n++] = (char)('0' + (v % 10U));
		v /= 10U;
	}
	while (n > 0) {
		su_buf_putc(buf, cap, pos, tmp[--n]);
	}
}

static void su_buf_put_map(char *buf, su_u32 cap, su_u32 *pos,
			   const char *label, const struct su_id_extent *map,
			   su_u32 cnt)
{
	su_u32 i;

	su_buf_puts(buf, cap, pos, label);
	if (cnt == 0) {
		su_buf_puts(buf, cap, pos, "none");
		return;
	}
	for (i = 0; i < cnt; i++) {
		if (i > 0) {
			su_buf_putc(buf, cap, pos, ',');
		}
		su_buf_putu32(buf, cap, pos, map[i].inside);
		su_buf_putc(buf, cap, pos, ':');
		su_buf_putu32(buf, cap, pos, map[i].outside);
		su_buf_putc(buf, cap, pos, ':');
		su_buf_putu32(buf, cap, pos, map[i].len);
	}
}

static su_s64 su_op_userns_info(struct su_state_arena *a,
				struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	struct su_task_obj *reader;
	const struct su_userns_obj *reader_u;
	const struct su_userns_obj *u;

	if (!t) {
		return SU_ERR_ENOENT;
	}
	reader = req->parent_id ? su_find_task(a, req->parent_id) : 0;
	reader_u = reader ? su_uns(a, reader->userns_idx) : 0;
	u = su_uns(a, t->userns_idx);
	req->out_u32[0] = u->id;
	req->out_u32[1] = u->inum;
	req->out_u32[2] = su_translate_id_for_reader(u, reader_u, t->uid,
						     t->host_uid, 0);
	req->out_u32[3] = su_translate_id_for_reader(u, reader_u, t->gid,
						     t->host_gid, 1);
	req->out_u32[4] = u->level;
	req->out_u32[5] = u->parent_idx == SU_NO_PARENT ?
			  0U : su_uns(a, u->parent_idx)->id;
	return 0;
}

static su_s64 su_op_setns(struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_task_obj *t;
	struct su_userns_obj *target;
	su_u32 tidx;
	su_u32 mu;
	su_u32 mg;

	tidx = su_find_userns_by_id(a, req->extra);
	if (tidx >= a->uns_cap) {
		return SU_ERR_ENOENT;
	}
	target = su_uns(a, tidx);
	t = su_find_task(a, req->task_id);
	if (t) {
		su_u32 old = t->userns_idx;

		if (old == tidx || su_in_userns(a, tidx, old)) {
			return SU_ERR_EINVAL;
		}
		if (!su_ns_capable(a, t, tidx, SU_CAP_SYS_ADMIN)) {
			return SU_ERR_EPERM;
		}
		target->refcnt++;
		t->userns_idx = tidx;
		su_put_userns(a, old);
		t->cap_eff = SU_CAP_ALL;
		t->cap_prm = SU_CAP_ALL;
		t->cap_inh = 0;
		t->cap_bset = SU_CAP_ALL;
		t->cap_amb = 0;
	} else {
		int allowed = (req->flags & SU_CTL_F_HOST_CAP_SYS_ADMIN) != 0;

		if (!allowed) {
			su_u32 cur = tidx;
			su_u32 depth;

			for (depth = 0; depth <= SU_MAX_NESTING; depth++) {
				const struct su_userns_obj *cu;

				if (cur >= a->uns_cap || !su_uns(a, cur)->used) {
					break;
				}
				cu = su_uns(a, cur);
				if (req->host_uid == cu->owner_uid) {
					allowed = 1;
					break;
				}
				if (cu->parent_idx == SU_NO_PARENT) {
					break;
				}
				cur = cu->parent_idx;
			}
		}
		if (!allowed) {
			return SU_ERR_EPERM;
		}
		{
			su_s32 alloc_err = 0;

			t = su_alloc_task(a, req->task_id, 0, &alloc_err);
			if (!t) {
				return alloc_err ? alloc_err : SU_ERR_ENOMEM;
			}
		}
		t->userns_idx = tidx;
		t->host_uid = req->host_uid;
		t->host_gid = req->host_gid;
		target->refcnt++;
		t->cap_eff = SU_CAP_ALL;
		t->cap_prm = SU_CAP_ALL;
		t->cap_inh = 0;
		t->cap_bset = SU_CAP_ALL;
		t->cap_amb = 0;
		t->keepcaps = 0;
		t->securebits &= ~SU_SECBIT_KEEP_CAPS;
	}
	mu = su_map_id_up(target->uid_map, target->uid_map_cnt, t->host_uid);
	mg = su_map_id_up(target->gid_map, target->gid_map_cnt, t->host_gid);
	t->uid = (mu == SU_INVALID_ID) ? SU_OVERFLOW_ID : mu;
	t->euid = t->uid;
	t->suid = t->uid;
	t->fsuid = t->uid;
	t->gid = (mg == SU_INVALID_ID) ? SU_OVERFLOW_ID : mg;
	t->egid = t->gid;
	t->sgid = t->gid;
	t->fsgid = t->gid;
	return 0;
}

static su_s64 su_op_translate_uid(struct su_state_arena *a,
				  struct su_ctl_req *req)
{
	struct su_task_obj *t = req->task_id ? su_find_task(a, req->task_id) : 0;
	const struct su_userns_obj *u;
	su_u32 kuid = req->out_u32[0];
	su_u32 kgid = req->out_u32[1];
	su_u32 mu;
	su_u32 mg;

	if (req->args[0] != 0) {
		(void)su_idmap_apply(a, req->args[0], kuid, kgid, &kuid, &kgid);
	}
	if (!t) {
		if (req->task_id != 0) {
			return SU_ERR_ENOENT;
		}
		req->out_u32[0] = kuid;
		req->out_u32[1] = kgid;
		return 0;
	}
	u = su_uns(a, t->userns_idx);
	mu = su_map_id_up(u->uid_map, u->uid_map_cnt, kuid);
	mg = su_map_id_up(u->gid_map, u->gid_map_cnt, kgid);
	req->out_u32[0] = (mu == SU_INVALID_ID) ? SU_OVERFLOW_ID : mu;
	req->out_u32[1] = (mg == SU_INVALID_ID) ? SU_OVERFLOW_ID : mg;
	return 0;
}

static su_s64 su_op_map_down(struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	const struct su_userns_obj *u;

	if (!t) {
		return SU_ERR_ENOENT;
	}
	u = su_uns(a, t->userns_idx);
	if (req->out_u32[0] != SU_INVALID_ID) {
		req->out_u32[0] = su_map_id_down(u->uid_map, u->uid_map_cnt,
						 req->out_u32[0]);
	}
	if (req->out_u32[1] != SU_INVALID_ID) {
		req->out_u32[1] = su_map_id_down(u->gid_map, u->gid_map_cnt,
						 req->out_u32[1]);
	}
	return 0;
}

static su_s64 su_op_register_ns(struct su_state_arena *a,
				struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	su_u32 kind;

	if (!t) {
		return SU_ERR_ENOENT;
	}
	if (req->extra >= 1U && req->extra <= SU_NS_COUNT) {
		su_u64 ptr = req->args[0] ?
			     req->args[0] : req->ns_ptrs[req->extra - 1U];
		return su_ns_register(a, ptr, req->extra, t->userns_idx);
	}
	for (kind = 1U; kind <= SU_NS_COUNT; kind++) {
		su_u64 ptr = req->ns_ptrs[kind - 1U];

		if (ptr) {
			su_s32 err = su_ns_register(a, ptr, kind,
						    t->userns_idx);
			if (err && err != SU_ERR_EPERM) {
				return err;
			}
		}
	}
	return 0;
}

static su_s64 su_op_check_inode(struct su_state_arena *a,
				struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	const struct su_userns_obj *u;

	if (!t) {
		return 0;
	}
	u = su_uns(a, t->userns_idx);
	if (su_kuid_has_mapping(u, req->host_uid) &&
	    su_kgid_has_mapping(u, req->host_gid)) {
		return 1;
	}
	return 0;
}

static su_s64 su_op_check_net_owner(struct su_state_arena *a,
				    struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);

	if (!t) {
		return 0;
	}
	return su_ns_owned_capable(a, t, req->ns_ptrs[SU_NS_NET - 1U],
				   SU_NS_NET, SU_CAP_NET_ADMIN) ? 1 : 0;
}

static su_s64 su_op_get_owner_userns(struct su_state_arena *a,
				     struct su_ctl_req *req)
{
	su_u32 uidx = SU_INVALID_IDX;
	const struct su_userns_obj *u;

	if (su_ns_lookup_owner(a, req->args[0], req->extra, &uidx) != 0) {
		return SU_ERR_ENOENT;
	}
	if (uidx >= a->uns_cap || !su_uns(a, uidx)->used) {
		return SU_ERR_ENOENT;
	}
	u = su_uns(a, uidx);
	req->out_u32[0] = u->id;
	req->out_u32[1] = u->inum;
	req->out_u32[2] = u->owner_uid;
	return 0;
}

static su_s64 su_op_get_userns_by_id(struct su_state_arena *a,
				     struct su_ctl_req *req)
{
	su_u32 uidx = su_find_userns_by_id(a, req->extra);
	const struct su_userns_obj *u;

	if (uidx >= a->uns_cap || !su_uns(a, uidx)->used) {
		return SU_ERR_ENOENT;
	}
	u = su_uns(a, uidx);
	req->out_u32[0] = u->id;
	req->out_u32[1] = u->inum;
	req->out_u32[2] = u->owner_uid;
	req->out_u32[3] = u->owner_gid;
	req->out_u32[4] = u->level;
	req->out_u32[5] = u->parent_idx == SU_NO_PARENT ?
			  0U : su_uns(a, u->parent_idx)->id;
	return 0;
}

static su_s64 su_op_get_status_info(struct su_state_arena *a,
				    struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	struct su_task_obj *reader;
	const struct su_userns_obj *target_u;
	const struct su_userns_obj *reader_u;
	su_u32 gbuf[SU_MAX_GROUPS];
	su_u32 ng;
	su_u32 i;

	if (!t) {
		return SU_ERR_ENOENT;
	}
	reader = req->parent_id ? su_find_task(a, req->parent_id) : 0;
	reader_u = reader ? su_uns(a, reader->userns_idx) : 0;
	target_u = su_uns(a, t->userns_idx);
	req->out_u32[0] = su_translate_id_for_reader(target_u, reader_u,
						     t->uid, t->host_uid, 0);
	req->out_u32[1] = su_translate_id_for_reader(target_u, reader_u,
						     t->euid, t->host_uid, 0);
	req->out_u32[2] = su_translate_id_for_reader(target_u, reader_u,
						     t->suid, t->host_uid, 0);
	req->out_u32[3] = su_translate_id_for_reader(target_u, reader_u,
						     t->fsuid, t->host_uid, 0);
	req->out_u32[4] = su_translate_id_for_reader(target_u, reader_u,
						     t->gid, t->host_gid, 1);
	req->out_u32[5] = su_translate_id_for_reader(target_u, reader_u,
						     t->egid, t->host_gid, 1);
	req->out_u32[6] = su_translate_id_for_reader(target_u, reader_u,
						     t->sgid, t->host_gid, 1);
	req->out_u32[7] = su_translate_id_for_reader(target_u, reader_u,
						     t->fsgid, t->host_gid, 1);
	req->stats[0] = t->cap_inh;
	req->stats[1] = t->cap_prm;
	req->stats[2] = t->cap_eff;
	req->stats[3] = t->cap_bset;
	req->stats[4] = t->cap_amb;
	req->stats[5] = ((su_u64)t->no_new_privs << 32) | (su_u64)t->ngroups;
	ng = t->ngroups < SU_MAX_GROUPS ? t->ngroups : SU_MAX_GROUPS;
	for (i = 0; i < ng; i++) {
		gbuf[i] = su_translate_id_for_reader(target_u, reader_u,
						     t->groups[i],
						     t->host_gid, 1);
	}
	su_copy(req->buf, gbuf, ng * sizeof(su_u32));
	req->buf_len = ng;
	return 0;
}

static su_s64 su_op_dump_userns(struct su_state_arena *a,
				struct su_ctl_req *req)
{
	const struct su_userns_obj *u;
	su_u64 task_cnt = 0;
	su_u64 ns_cnt = 0;
	su_u32 pos = 0;
	su_u32 i;
	su_u32 j;

	for (i = req->extra; i < a->uns_hi; i++) {
		if (su_uns(a, i)->used) {
			break;
		}
	}
	if (i >= a->uns_hi) {
		return 0;
	}
	u = su_uns(a, i);
	for (j = 0; j < a->tasks_hi; j++) {
		const struct su_task_obj *tk = su_task(a, j);

		if (tk->used && tk->userns_idx == i) {
			task_cnt++;
		}
	}
	for (j = 0; j < a->ns_hi; j++) {
		const struct su_ns_owner_slot *ns = su_ns_slot(a, j);

		if (ns->used && ns->owner_uns_idx == i) {
			ns_cnt++;
		}
	}
	req->out_u32[0] = u->id;
	req->out_u32[1] = u->inum;
	req->out_u32[2] = u->owner_uid;
	req->out_u32[3] = u->owner_gid;
	req->out_u32[4] = u->level;
	req->out_u32[5] = u->parent_idx == SU_NO_PARENT ?
			  0U : su_uns(a, u->parent_idx)->id;
	req->out_u32[6] = u->refcnt;
	req->out_u32[7] = u->setgroups_denied;
	req->stats[0] = (su_u64)(i + 1U);
	req->stats[1] = task_cnt;
	req->stats[2] = ns_cnt;
	req->stats[3] = u->uid_map_cnt;
	req->stats[4] = u->gid_map_cnt;
	su_buf_put_map(req->buf, SU_MAP_BUF_SIZE - 1U, &pos, "uid=",
		       u->uid_map, u->uid_map_cnt);
	su_buf_putc(req->buf, SU_MAP_BUF_SIZE - 1U, &pos, ' ');
	su_buf_put_map(req->buf, SU_MAP_BUF_SIZE - 1U, &pos, "gid=",
		       u->gid_map, u->gid_map_cnt);
	req->buf[pos] = '\0';
	req->buf_len = pos;
	return 1;
}

static su_s64 su_op_check_task_access(struct su_state_arena *a,
				      struct su_ctl_req *req)
{
	struct su_task_obj *caller = su_find_task(a, req->task_id);
	struct su_task_obj *target = su_find_task(a, req->parent_id);

	if (!caller || !target) {
		return 0;
	}
	if (caller == target) {
		return 0;
	}
	if (!su_in_userns(a, caller->userns_idx, target->userns_idx)) {
		return SU_ERR_EPERM;
	}
	if (req->extra == 0U) {
		if (su_ns_capable(a, caller, target->userns_idx,
				  SU_CAP_KILL)) {
			return 0;
		}
		if (caller->uid == target->suid ||
		    caller->uid == target->uid ||
		    caller->euid == target->suid ||
		    caller->euid == target->uid) {
			return 0;
		}
		return SU_ERR_EPERM;
	}
	if (su_ns_capable(a, caller, target->userns_idx, SU_CAP_SYS_PTRACE)) {
		return 0;
	}
	if (caller->uid == target->euid &&
	    caller->uid == target->suid &&
	    caller->uid == target->uid &&
	    caller->gid == target->egid &&
	    caller->gid == target->sgid &&
	    caller->gid == target->gid &&
	    (target->cap_prm & ~caller->cap_prm) == 0) {
		return 0;
	}
	return SU_ERR_EPERM;
}

static int su_valid_uid_set(const struct su_task_obj *t,
			    const struct su_userns_obj *u, su_u32 v)
{
	if (v == SU_INVALID_ID) {
		return 1;
	}
	if (su_has_eff_cap(t, SU_CAP_SETUID)) {
		return u->uid_map_cnt == 0 ||
		       su_id_mapped_inside(u->uid_map, u->uid_map_cnt, v);
	}
	return v == t->uid || v == t->euid || v == t->suid;
}

static int su_valid_gid_set(const struct su_task_obj *t,
			    const struct su_userns_obj *u, su_u32 v)
{
	if (v == SU_INVALID_ID) {
		return 1;
	}
	if (su_has_eff_cap(t, SU_CAP_SETGID)) {
		return u->gid_map_cnt == 0 ||
		       su_id_mapped_inside(u->gid_map, u->gid_map_cnt, v);
	}
	return v == t->gid || v == t->egid || v == t->sgid;
}

static void su_fill_fsid_override(const struct su_userns_obj *u,
				  const struct su_task_obj *t,
				  struct su_ctl_req *req)
{
	su_u32 h_uid;
	su_u32 h_gid;

	if (u->uid_map_cnt == 0 || u->gid_map_cnt == 0) {
		return;
	}
	h_uid = su_map_id_down(u->uid_map, u->uid_map_cnt, t->fsuid);
	h_gid = su_map_id_down(u->gid_map, u->gid_map_cnt, t->fsgid);
	if (h_uid == SU_INVALID_ID || h_gid == SU_INVALID_ID) {
		return;
	}
	if (h_uid != t->host_uid || h_gid != t->host_gid) {
		req->flags |= SU_CTL_F_OVERRIDE_FSID;
		req->out_u32[6] = h_uid;
		req->out_u32[7] = h_gid;
	}
}

static su_s64 su_op_syscall(struct su_state_arena *a, struct su_ctl_req *req)
{
	struct su_task_obj *t = su_find_task(a, req->task_id);
	struct su_userns_obj *u;
	su_u32 sc = req->scno;

	req->decision = SU_DECIDE_PASS_HOST;
	req->cap_mask = 0;
	req->ret = 0;
	if (!t) {
		return 0;
	}
	u = su_uns(a, t->userns_idx);

	switch (sc) {
	case SU_NR_GETUID:
		req->decision = SU_DECIDE_HANDLED;
		req->ret = t->uid;
		a->stat_handled++;
		return 0;
	case SU_NR_GETEUID:
		req->decision = SU_DECIDE_HANDLED;
		req->ret = t->euid;
		a->stat_handled++;
		return 0;
	case SU_NR_GETGID:
		req->decision = SU_DECIDE_HANDLED;
		req->ret = t->gid;
		a->stat_handled++;
		return 0;
	case SU_NR_GETEGID:
		req->decision = SU_DECIDE_HANDLED;
		req->ret = t->egid;
		a->stat_handled++;
		return 0;
	case SU_NR_GETRESUID:
		req->decision = SU_DECIDE_HANDLED;
		req->out_u32[0] = t->uid;
		req->out_u32[1] = t->euid;
		req->out_u32[2] = t->suid;
		a->stat_handled++;
		return 0;
	case SU_NR_GETRESGID:
		req->decision = SU_DECIDE_HANDLED;
		req->out_u32[0] = t->gid;
		req->out_u32[1] = t->egid;
		req->out_u32[2] = t->sgid;
		a->stat_handled++;
		return 0;
	case SU_NR_SETUID: {
		su_u32 v = (su_u32)req->args[0];
		su_u32 old_u = t->uid;
		su_u32 old_e = t->euid;
		su_u32 old_s = t->suid;

		req->decision = SU_DECIDE_HANDLED;
		a->stat_handled++;
		if (!su_valid_uid_set(t, u, v)) {
			req->ret = SU_ERR_EPERM;
			return 0;
		}
		if (su_has_eff_cap(t, SU_CAP_SETUID)) {
			t->uid = v;
			t->euid = v;
			t->suid = v;
			t->fsuid = v;
		} else {
			t->euid = v;
			t->fsuid = v;
		}
		su_cap_fix_setuid(t, old_u, old_e, old_s, old_e, 0);
		return 0;
	}
	case SU_NR_SETGID: {
		su_u32 v = (su_u32)req->args[0];

		req->decision = SU_DECIDE_HANDLED;
		a->stat_handled++;
		if (!su_valid_gid_set(t, u, v)) {
			req->ret = SU_ERR_EPERM;
			return 0;
		}
		if (su_has_eff_cap(t, SU_CAP_SETGID)) {
			t->gid = v;
			t->egid = v;
			t->sgid = v;
			t->fsgid = v;
		} else {
			t->egid = v;
			t->fsgid = v;
		}
		return 0;
	}
	case SU_NR_SETREUID: {
		su_u32 r = (su_u32)req->args[0];
		su_u32 e = (su_u32)req->args[1];
		su_u32 old_u = t->uid;
		su_u32 old_e = t->euid;
		su_u32 old_s = t->suid;

		req->decision = SU_DECIDE_HANDLED;
		a->stat_handled++;
		if (!su_valid_uid_set(t, u, r) || !su_valid_uid_set(t, u, e)) {
			req->ret = SU_ERR_EPERM;
			return 0;
		}
		if (r != SU_INVALID_ID) {
			t->uid = r;
		}
		if (e != SU_INVALID_ID) {
			t->euid = e;
			t->fsuid = e;
		}
		if (r != SU_INVALID_ID || (e != SU_INVALID_ID && e != old_u)) {
			t->suid = t->euid;
		}
		su_cap_fix_setuid(t, old_u, old_e, old_s, old_e, 0);
		return 0;
	}
	case SU_NR_SETREGID: {
		su_u32 r = (su_u32)req->args[0];
		su_u32 e = (su_u32)req->args[1];
		su_u32 old_g = t->gid;

		req->decision = SU_DECIDE_HANDLED;
		a->stat_handled++;
		if (!su_valid_gid_set(t, u, r) || !su_valid_gid_set(t, u, e)) {
			req->ret = SU_ERR_EPERM;
			return 0;
		}
		if (r != SU_INVALID_ID) {
			t->gid = r;
		}
		if (e != SU_INVALID_ID) {
			t->egid = e;
			t->fsgid = e;
		}
		if (r != SU_INVALID_ID || (e != SU_INVALID_ID && e != old_g)) {
			t->sgid = t->egid;
		}
		return 0;
	}
	case SU_NR_SETRESUID: {
		su_u32 r = (su_u32)req->args[0];
		su_u32 e = (su_u32)req->args[1];
		su_u32 s = (su_u32)req->args[2];
		su_u32 old_u = t->uid;
		su_u32 old_e = t->euid;
		su_u32 old_s = t->suid;

		req->decision = SU_DECIDE_HANDLED;
		a->stat_handled++;
		if (!su_valid_uid_set(t, u, r) || !su_valid_uid_set(t, u, e) ||
		    !su_valid_uid_set(t, u, s)) {
			req->ret = SU_ERR_EPERM;
			return 0;
		}
		if (r != SU_INVALID_ID) {
			t->uid = r;
		}
		if (e != SU_INVALID_ID) {
			t->euid = e;
			t->fsuid = e;
		}
		if (s != SU_INVALID_ID) {
			t->suid = s;
		}
		su_cap_fix_setuid(t, old_u, old_e, old_s, old_e, 0);
		return 0;
	}
	case SU_NR_SETRESGID: {
		su_u32 r = (su_u32)req->args[0];
		su_u32 e = (su_u32)req->args[1];
		su_u32 s = (su_u32)req->args[2];

		req->decision = SU_DECIDE_HANDLED;
		a->stat_handled++;
		if (!su_valid_gid_set(t, u, r) || !su_valid_gid_set(t, u, e) ||
		    !su_valid_gid_set(t, u, s)) {
			req->ret = SU_ERR_EPERM;
			return 0;
		}
		if (r != SU_INVALID_ID) {
			t->gid = r;
		}
		if (e != SU_INVALID_ID) {
			t->egid = e;
			t->fsgid = e;
		}
		if (s != SU_INVALID_ID) {
			t->sgid = s;
		}
		return 0;
	}
	case SU_NR_SETFSUID: {
		su_u32 v = (su_u32)req->args[0];
		su_u32 old_f = t->fsuid;

		req->decision = SU_DECIDE_HANDLED;
		req->ret = old_f;
		a->stat_handled++;
		if (su_valid_uid_set(t, u, v) || v == old_f) {
			if (v != SU_INVALID_ID) {
				t->fsuid = v;
				su_cap_fix_setuid(t, t->uid, t->euid, t->suid,
						  old_f, 1);
			}
		}
		return 0;
	}
	case SU_NR_SETFSGID: {
		su_u32 v = (su_u32)req->args[0];
		su_u32 old_f = t->fsgid;

		req->decision = SU_DECIDE_HANDLED;
		req->ret = old_f;
		a->stat_handled++;
		if (su_valid_gid_set(t, u, v) || v == old_f) {
			if (v != SU_INVALID_ID) {
				t->fsgid = v;
			}
		}
		return 0;
	}
	case SU_NR_GETGROUPS: {
		su_u32 sz = (su_u32)req->args[0];
		su_u32 ng = t->ngroups < SU_MAX_GROUPS ?
			    t->ngroups : SU_MAX_GROUPS;

		req->decision = SU_DECIDE_HANDLED;
		a->stat_handled++;
		if (sz == 0) {
			req->ret = t->ngroups;
			return 0;
		}
		if (sz < t->ngroups) {
			req->ret = SU_ERR_EINVAL;
			return 0;
		}
		if (ng > 0U) {
			su_copy(req->buf, t->groups, ng * sizeof(su_u32));
		}
		req->buf_len = ng;
		req->ret = t->ngroups;
		return 0;
	}
	case SU_NR_SETGROUPS: {
		su_u32 sz = (su_u32)req->args[0];
		su_u32 g0 = 0;

		req->decision = SU_DECIDE_HANDLED;
		a->stat_handled++;
		if (sz > 0U && req->buf_len >= 1U) {
			su_copy(&g0, req->buf, sizeof(su_u32));
		}
		if (u->setgroups_denied) {
			// allow empty or self gid noop for rootless runc init
			if (sz == 0 && t->ngroups == 0) {
				return 0;
			}
			if (sz == 1U && t->ngroups <= 1U &&
			    (g0 == t->gid || g0 == t->egid)) {
				t->ngroups = 1U;
				t->groups[0] = g0;
				return 0;
			}
			req->ret = SU_ERR_EPERM;
			return 0;
		}
		if (!su_has_eff_cap(t, SU_CAP_SETGID)) {
			req->ret = SU_ERR_EPERM;
			return 0;
		}
		if (sz > SU_MAX_GROUPS) {
			req->ret = SU_ERR_EINVAL;
			return 0;
		}
		t->ngroups = sz;
		if (sz > 0U) {
			su_u32 n = req->buf_len < sz ? req->buf_len : sz;

			su_copy(t->groups, req->buf, n * sizeof(su_u32));
		}
		return 0;
	}
	case SU_NR_CAPGET:
		req->decision = SU_DECIDE_HANDLED;
		a->stat_handled++;
		req->out_u32[0] = (su_u32)(t->cap_eff & 0xffffffffULL);
		req->out_u32[1] = (su_u32)(t->cap_prm & 0xffffffffULL);
		req->out_u32[2] = (su_u32)(t->cap_inh & 0xffffffffULL);
		req->out_u32[3] = (su_u32)(t->cap_eff >> 32);
		req->out_u32[4] = (su_u32)(t->cap_prm >> 32);
		req->out_u32[5] = (su_u32)(t->cap_inh >> 32);
		return 0;
	case SU_NR_CAPSET: {
		su_u64 eff = ((su_u64)req->out_u32[3] << 32) | req->out_u32[0];
		su_u64 prm = ((su_u64)req->out_u32[4] << 32) | req->out_u32[1];
		su_u64 inh = ((su_u64)req->out_u32[5] << 32) | req->out_u32[2];

		req->decision = SU_DECIDE_HANDLED;
		a->stat_handled++;
		req->ret = su_cap_capset(t, eff, prm, inh);
		return 0;
	}
	case SU_NR_PRCTL: {
		su_u32 opt = (su_u32)req->args[0];
		int handled = 0;

		if (opt == SU_PR_SET_NO_NEW_PRIVS) {
			t->no_new_privs = 1U;
			req->decision = SU_DECIDE_PASS_HOST;
			return 0;
		}
		if (opt == SU_PR_SET_SECCOMP) {
			if (t->no_new_privs ||
			    su_ns_capable(a, t, t->userns_idx,
					  SU_CAP_SYS_ADMIN)) {
				req->decision = SU_DECIDE_BRIDGE_CAP;
				req->cap_mask = SU_CAP_BIT(SU_CAP_SYS_ADMIN);
				a->stat_bridged++;
			}
			return 0;
		}
		req->ret = su_cap_prctl(a, t, opt, req->args[1], req->args[2],
					req->args[3], req->args[4], &handled);
		if (handled) {
			req->decision = SU_DECIDE_HANDLED;
			a->stat_handled++;
		}
		return 0;
	}
	case SU_NR_SECCOMP:
		if (t->no_new_privs ||
		    su_ns_capable(a, t, t->userns_idx, SU_CAP_SYS_ADMIN)) {
			req->decision = SU_DECIDE_BRIDGE_CAP;
			req->cap_mask = SU_CAP_BIT(SU_CAP_SYS_ADMIN);
			a->stat_bridged++;
		}
		return 0;

	// mknodat falls through to host kernel checks
	case SU_NR_MKNODAT:
	case SU_NR_SYMLINKAT:
	case SU_NR_LINKAT:
		su_fill_fsid_override(u, t, req);
		return 0;

	case SU_NR_MOUNT:
	case SU_NR_UMOUNT2:
	case SU_NR_PIVOT_ROOT:
	case SU_NR_MOUNT_SETATTR:
	case SU_NR_OPEN_TREE:
	case SU_NR_MOVE_MOUNT:
	case SU_NR_FSOPEN:
	case SU_NR_FSCONFIG:
	case SU_NR_FSMOUNT:
	case SU_NR_FSPICK:
		if (su_ns_owned_capable(a, t, req->ns_ptrs[SU_NS_MNT - 1U],
					SU_NS_MNT, SU_CAP_SYS_ADMIN)) {
			req->decision = SU_DECIDE_MOUNT_CHECK;
			req->cap_mask = SU_CAP_BIT(SU_CAP_SYS_ADMIN);
			a->stat_bridged++;
		}
		return 0;

	case SU_NR_SETHOSTNAME:
	case SU_NR_SETDOMAINNAME:
		if (su_ns_owned_capable(a, t, req->ns_ptrs[SU_NS_UTS - 1U],
					SU_NS_UTS, SU_CAP_SYS_ADMIN)) {
			req->decision = SU_DECIDE_BRIDGE_CAP;
			req->cap_mask = SU_CAP_BIT(SU_CAP_SYS_ADMIN);
			a->stat_bridged++;
		}
		return 0;

	case SU_NR_SOCKET:
		if (req->args[0] == SU_AF_NETLINK &&
		    su_ns_owned_capable(a, t, req->ns_ptrs[SU_NS_NET - 1U],
					SU_NS_NET, SU_CAP_NET_ADMIN)) {
			req->decision = SU_DECIDE_BRIDGE_CAP;
			req->cap_mask = SU_CAP_BIT(SU_CAP_NET_ADMIN);
			a->stat_bridged++;
		}
		return 0;

	case SU_NR_SENDTO:
	case SU_NR_SENDMSG:
		if (su_ns_owned_capable(a, t, req->ns_ptrs[SU_NS_NET - 1U],
					SU_NS_NET, SU_CAP_NET_ADMIN)) {
			req->decision = SU_DECIDE_BRIDGE_CAP;
			req->cap_mask = SU_CAP_BIT(SU_CAP_NET_ADMIN);
			a->stat_bridged++;
		}
		return 0;

	case SU_NR_UNSHARE:
		if (su_ns_capable(a, t, t->userns_idx, SU_CAP_SYS_ADMIN)) {
			req->decision = SU_DECIDE_BRIDGE_CAP;
			req->cap_mask = SU_CAP_BIT(SU_CAP_SYS_ADMIN);
			a->stat_bridged++;
		}
		return 0;

	case SU_NR_CLONE:
	case SU_NR_CLONE3:
		if ((req->flags & SU_CTL_F_CLONE_NEWNS) &&
		    su_ns_capable(a, t, t->userns_idx, SU_CAP_SYS_ADMIN)) {
			req->decision = SU_DECIDE_BRIDGE_CLONE;
			req->cap_mask = SU_CAP_BIT(SU_CAP_SYS_ADMIN);
			a->stat_bridged++;
		}
		return 0;

	case SU_NR_CHROOT:
		if (su_ns_owned_capable(a, t, req->ns_ptrs[SU_NS_MNT - 1U],
					SU_NS_MNT, SU_CAP_SYS_CHROOT)) {
			req->decision = SU_DECIDE_BRIDGE_CAP;
			req->cap_mask = SU_CAP_BIT(SU_CAP_SYS_CHROOT);
			a->stat_bridged++;
		}
		return 0;

	case SU_NR_FCHOWNAT:
	case SU_NR_FCHOWN: {
		su_u32 in_uid = (sc == SU_NR_FCHOWNAT) ?
				(su_u32)req->args[2] : (su_u32)req->args[1];
		su_u32 in_gid = (sc == SU_NR_FCHOWNAT) ?
				(su_u32)req->args[3] : (su_u32)req->args[2];
		su_u32 out_uid = SU_INVALID_ID;
		su_u32 out_gid = SU_INVALID_ID;

		if (in_uid != SU_INVALID_ID) {
			out_uid = su_map_id_down(u->uid_map, u->uid_map_cnt,
						 in_uid);
			if (out_uid == SU_INVALID_ID) {
				req->decision = SU_DECIDE_HANDLED;
				req->ret = SU_ERR_EINVAL;
				a->stat_handled++;
				return 0;
			}
		}
		if (in_gid != SU_INVALID_ID) {
			out_gid = su_map_id_down(u->gid_map, u->gid_map_cnt,
						 in_gid);
			if (out_gid == SU_INVALID_ID) {
				req->decision = SU_DECIDE_HANDLED;
				req->ret = SU_ERR_EINVAL;
				a->stat_handled++;
				return 0;
			}
		}
		if (su_has_eff_cap(t, SU_CAP_CHOWN)) {
			req->decision = SU_DECIDE_XLATE_CHOWN;
			req->out_u32[0] = out_uid;
			req->out_u32[1] = out_gid;
			req->cap_mask = SU_CAP_BIT(SU_CAP_CHOWN) |
				(t->cap_eff & (SU_CAP_BIT(SU_CAP_DAC_OVERRIDE) |
					       SU_CAP_BIT(SU_CAP_DAC_READ_SEARCH)));
			a->stat_bridged++;
		}
		return 0;
	}

	case SU_NR_FCHMODAT:
	case SU_NR_FCHMODAT2:
	case SU_NR_FCHMOD:
	case SU_NR_SETXATTR:
	case SU_NR_LSETXATTR:
	case SU_NR_FSETXATTR:
	case SU_NR_REMOVEXATTR:
	case SU_NR_LREMOVEXATTR:
	case SU_NR_FREMOVEXATTR:
		su_fill_fsid_override(u, t, req);
		if (su_has_eff_cap(t, SU_CAP_FOWNER)) {
			req->decision = SU_DECIDE_CHECK_INODE_CAP;
			req->cap_mask = SU_CAP_BIT(SU_CAP_FOWNER) |
				(t->cap_eff & (SU_CAP_BIT(SU_CAP_DAC_OVERRIDE) |
					       SU_CAP_BIT(SU_CAP_DAC_READ_SEARCH)));
			a->stat_bridged++;
		}
		return 0;

	case SU_NR_OPENAT:
	case SU_NR_OPENAT2:
	case SU_NR_WRITE:
	case SU_NR_PWRITE64:
	case SU_NR_BIND:
	case SU_NR_CONNECT:
	case SU_NR_MKDIRAT:
	case SU_NR_UNLINKAT:
	case SU_NR_RENAMEAT:
	case SU_NR_RENAMEAT2:
	case SU_NR_NEWFSTATAT:
	case SU_NR_STATX:
	case SU_NR_FACCESSAT:
	case SU_NR_FACCESSAT2:
	case SU_NR_GETDENTS64:
	case SU_NR_READLINKAT:
	case SU_NR_CHDIR: {
		su_u64 mask = t->cap_eff &
			      (SU_CAP_BIT(SU_CAP_DAC_OVERRIDE) |
			       SU_CAP_BIT(SU_CAP_DAC_READ_SEARCH));

		su_fill_fsid_override(u, t, req);
		if (mask) {
			req->decision = SU_DECIDE_OPEN_RETRY;
			req->cap_mask = mask;
		}
		return 0;
	}

	case SU_NR_SETNS:
		if (req->args[3] != 0 &&
		    req->args[4] >= 1U &&
		    req->args[4] <= SU_NS_COUNT &&
		    su_ns_owned_capable(a, t, req->args[3],
					(su_u32)req->args[4],
					SU_CAP_SYS_ADMIN)) {
			req->decision = SU_DECIDE_BRIDGE_CAP;
			req->cap_mask = SU_CAP_BIT(SU_CAP_SYS_ADMIN) |
				(t->cap_eff & SU_CAP_BIT(SU_CAP_SYS_CHROOT));
			a->stat_bridged++;
			return 0;
		}
		req->decision = SU_DECIDE_HANDLED;
		req->ret = SU_ERR_EPERM;
		a->stat_handled++;
		return 0;

	default:
		return 0;
	}
}

su_s64 guest_ctl_main(struct su_ctl_req *req)
{
	struct su_state_arena *a;
	su_s64 ret = 0;

	if (!req || !req->state_va) {
		return SU_ERR_EINVAL;
	}
	a = (struct su_state_arena *)req->state_va;
	if (req->op == SU_CTL_INIT) {
		su_mem_init_arena(a, req);
		return 0;
	}

	su_lock(&a->lock);
	if (!a->initialized) {
		su_unlock(&a->lock);
		return SU_ERR_EINVAL;
	}

	switch (req->op) {
	case SU_CTL_UNSHARE_USERNS:
		ret = su_op_unshare(a, req);
		break;
	case SU_CTL_FORK:
		ret = su_op_fork(a, req);
		break;
	case SU_CTL_EXIT:
		ret = su_op_exit(a, req);
		break;
	case SU_CTL_EXEC:
		ret = su_op_exec(a, req);
		break;
	case SU_CTL_SYSCALL:
		ret = su_op_syscall(a, req);
		break;
	case SU_CTL_MAP_WRITE:
		ret = su_map_write(a, req);
		break;
	case SU_CTL_MAP_READ:
		ret = su_map_read(a, req);
		break;
	case SU_CTL_SETGROUPS_WRITE:
		ret = su_proc_setgroups_write(a, req);
		break;
	case SU_CTL_SETGROUPS_READ:
		ret = su_proc_setgroups_read(a, req);
		break;
	case SU_CTL_GET_USERNS_INFO:
		ret = su_op_userns_info(a, req);
		break;
	case SU_CTL_SETNS:
		ret = su_op_setns(a, req);
		break;
	case SU_CTL_TRANSLATE_UID:
		ret = su_op_translate_uid(a, req);
		break;
	case SU_CTL_MAP_DOWN:
		ret = su_op_map_down(a, req);
		break;
	case SU_CTL_REGISTER_NS:
		ret = su_op_register_ns(a, req);
		break;
	case SU_CTL_CHECK_INODE:
		ret = su_op_check_inode(a, req);
		break;
	case SU_CTL_CHECK_NET_OWNER:
		ret = su_op_check_net_owner(a, req);
		break;
	case SU_CTL_STATS:
		req->stats[0] = a->active_tasks;
		req->stats[1] = a->active_userns;
		req->stats[2] = a->stat_handled;
		req->stats[3] = a->stat_bridged;
		req->stats[4] = a->stat_forks;
		req->stats[5] = a->stat_exits;
		req->out_u32[0] = a->uns_cap;
		req->out_u32[1] = a->uns_hi;
		req->out_u32[2] = a->tasks_cap;
		req->out_u32[3] = a->tasks_hi;
		req->out_u32[4] = a->ns_cap;
		req->out_u32[5] = a->ns_hi;
		req->out_u32[6] = a->active_ns_owners;
		break;
	case SU_CTL_GET_OWNER_USERNS:
		ret = su_op_get_owner_userns(a, req);
		break;
	case SU_CTL_GET_USERNS_BY_ID:
		ret = su_op_get_userns_by_id(a, req);
		break;
	case SU_CTL_GET_STATUS_INFO:
		ret = su_op_get_status_info(a, req);
		break;
	case SU_CTL_CHECK_TASK_ACCESS:
		ret = su_op_check_task_access(a, req);
		break;
	case SU_CTL_DUMP_USERNS:
		ret = su_op_dump_userns(a, req);
		break;
	case SU_CTL_MEM_UPDATE_CAPS:
		ret = su_mem_update_caps(a, req);
		break;
	case SU_CTL_MEM_SHRINK_PREP:
		ret = su_mem_shrink_prep(a, req);
		break;
	case SU_CTL_UCOUNT_READ:
		ret = su_op_ucount_read(a, req);
		break;
	case SU_CTL_UCOUNT_WRITE:
		ret = su_op_ucount_write(a, req);
		break;
	case SU_CTL_IDMAP_SET:
		ret = su_idmap_set(a, req);
		break;
	case SU_CTL_SB_REGISTER:
		ret = su_sb_register(a, req);
		break;
	case SU_CTL_KEY_REGISTER:
		ret = su_key_register(a, req);
		break;
	case SU_CTL_KEY_CHECK:
		ret = su_key_check(a, req);
		break;
	default:
		ret = SU_ERR_EINVAL;
		break;
	}

	su_unlock(&a->lock);
	return ret;
}
