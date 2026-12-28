// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include "guest_shim.h"

su_u32 su_task_ekuid(const struct su_userns_obj *u,
		     const struct su_task_obj *t)
{
	if (u->uid_map_cnt == 0) {
		return t->host_uid;
	}
	return su_map_id_down(u->uid_map, u->uid_map_cnt, t->euid);
}

su_u32 su_task_egkid(const struct su_userns_obj *u,
		     const struct su_task_obj *t)
{
	if (u->gid_map_cnt == 0) {
		return t->host_gid;
	}
	return su_map_id_down(u->gid_map, u->gid_map_cnt, t->egid);
}

int su_ns_capable(const struct su_state_arena *a,
		  const struct su_task_obj *t,
		  su_u32 targ_uns_idx, su_u32 cap)
{
	const struct su_userns_obj *t_ns;
	su_u32 ns_idx = targ_uns_idx;
	su_u32 ekuid;
	su_u32 depth;

	if (!t || !su_cap_valid(cap)) {
		return 0;
	}
	if (t->userns_idx >= a->uns_cap || !su_uns(a, t->userns_idx)->used) {
		return 0;
	}
	t_ns = su_uns(a, t->userns_idx);
	ekuid = su_task_ekuid(t_ns, t);

	for (depth = 0; depth <= SU_MAX_NESTING; depth++) {
		const struct su_userns_obj *ns;

		if (ns_idx == t->userns_idx) {
			return (t->cap_eff & SU_CAP_BIT(cap)) != 0;
		}
		if (ns_idx >= a->uns_cap || !su_uns(a, ns_idx)->used) {
			return 0;
		}
		ns = su_uns(a, ns_idx);
		if (ns->level <= t_ns->level) {
			return 0;
		}
		if (ns->parent_idx == t->userns_idx &&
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

su_s32 su_cap_capset(struct su_task_obj *t, su_u64 eff, su_u64 prm,
		     su_u64 inh)
{
	if (!su_has_eff_cap(t, SU_CAP_SETPCAP) &&
	    (inh & ~(t->cap_inh | t->cap_prm)) != 0) {
		return SU_ERR_EPERM;
	}
	if ((inh & ~(t->cap_inh | t->cap_bset)) != 0) {
		return SU_ERR_EPERM;
	}
	if ((prm & ~t->cap_prm) != 0) {
		return SU_ERR_EPERM;
	}
	if ((eff & ~prm) != 0) {
		return SU_ERR_EPERM;
	}

	t->cap_eff = eff & SU_CAP_ALL;
	t->cap_prm = prm & SU_CAP_ALL;
	t->cap_inh = inh & SU_CAP_ALL;
	t->cap_amb &= (t->cap_prm & t->cap_inh);
	return 0;
}

static su_u32 su_le32(const unsigned char *p)
{
	return (su_u32)p[0] | ((su_u32)p[1] << 8) |
	       ((su_u32)p[2] << 16) | ((su_u32)p[3] << 24);
}

static int su_fcap_rootid_valid(const struct su_state_arena *a,
				su_u32 uidx, su_u32 rootid)
{
	su_u32 cur = uidx;
	su_u32 depth;

	for (depth = 0; depth <= SU_MAX_NESTING; depth++) {
		const struct su_userns_obj *u;

		if (cur == SU_NO_PARENT || cur >= a->uns_cap) {
			return 0;
		}
		u = su_uns(a, cur);
		if (!u->used) {
			return 0;
		}
		if (su_map_id_up(u->uid_map, u->uid_map_cnt, rootid) == 0U) {
			return 1;
		}
		if (u->parent_idx == SU_NO_PARENT) {
			return 0;
		}
		cur = u->parent_idx;
	}
	return 0;
}

void su_cap_bprm_exec(const struct su_state_arena *a, struct su_task_obj *t,
		      const struct su_ctl_req *req)
{
	const struct su_userns_obj *u = su_uns(a, t->userns_idx);
	su_u64 old_prm = t->cap_prm;
	su_u64 new_prm = 0;
	su_u64 f_prm = 0;
	su_u64 f_inh = 0;
	int f_eff = 0;
	int has_fcap = 0;
	int effective = 0;
	int nosuid = t->no_new_privs != 0;
	int is_setid;

	if (req && (req->flags & SU_CTL_F_EXEC_HAS_FILE)) {
		su_u32 mode = req->extra;

		if (req->flags & SU_CTL_F_EXEC_NOSUID) {
			nosuid = 1;
		}
		if (!nosuid) {
			if (mode & 04000U) {
				su_u32 mu = su_map_id_up(u->uid_map,
							 u->uid_map_cnt,
							 req->host_uid);

				if (mu != SU_INVALID_ID) {
					t->euid = mu;
				}
			}
			if ((mode & 02010U) == 02010U) {
				su_u32 mg = su_map_id_up(u->gid_map,
							 u->gid_map_cnt,
							 req->host_gid);

				if (mg != SU_INVALID_ID) {
					t->egid = mg;
				}
			}
			if (req->buf_len >= 20U) {
				const unsigned char *b =
					(const unsigned char *)req->buf;
				su_u32 magic = su_le32(b);
				su_u32 rev = magic & 0xff000000U;
				int valid = 0;

				f_prm = (su_u64)su_le32(b + 4) |
					((su_u64)su_le32(b + 12) << 32);
				f_inh = (su_u64)su_le32(b + 8) |
					((su_u64)su_le32(b + 16) << 32);
				f_eff = (magic & 1U) != 0;
				if (rev == 0x02000000U && req->buf_len >= 20U) {
					valid = (su_map_id_down(u->uid_map,
								u->uid_map_cnt,
								0U) == 0U);
				} else if (rev == 0x03000000U &&
					   req->buf_len >= 24U) {
					su_u32 rootid = su_le32(b + 20);

					valid = su_fcap_rootid_valid(
						a, t->userns_idx, rootid);
				}
				if (valid) {
					has_fcap = 1;
				}
			}
		}
	}

	is_setid = (t->euid != t->uid) || (t->egid != t->gid);

	if (has_fcap) {
		new_prm = ((t->cap_inh & f_inh) | (f_prm & t->cap_bset)) &
			  SU_CAP_ALL;
		t->suid = t->euid;
		t->fsuid = t->euid;
		t->sgid = t->egid;
		t->fsgid = t->egid;
		t->cap_amb = 0;
		t->cap_prm = new_prm;
		t->cap_eff = f_eff ? new_prm : 0;
		t->securebits &= ~SU_SECBIT_KEEP_CAPS;
		t->keepcaps = 0;
		return;
	}

	if (!(t->securebits & SU_SECBIT_NOROOT)) {
		if (t->euid == 0 || t->uid == 0) {
			new_prm = (t->cap_bset | t->cap_inh) & SU_CAP_ALL;
		}
		if (t->euid == 0) {
			effective = 1;
		}
	}

	if ((is_setid || (new_prm & ~old_prm) != 0) && t->no_new_privs) {
		t->euid = t->uid;
		t->egid = t->gid;
		new_prm &= old_prm;
	}

	t->suid = t->euid;
	t->fsuid = t->euid;
	t->sgid = t->egid;
	t->fsgid = t->egid;

	if (is_setid) {
		t->cap_amb = 0;
	}

	new_prm = (new_prm | t->cap_amb) & SU_CAP_ALL;
	t->cap_prm = new_prm;
	t->cap_eff = effective ? new_prm : t->cap_amb;
	t->securebits &= ~SU_SECBIT_KEEP_CAPS;
	t->keepcaps = 0;
}

void su_cap_fix_setuid(struct su_task_obj *t, su_u32 old_uid, su_u32 old_euid,
		       su_u32 old_suid, su_u32 old_fsuid, int is_fs)
{
	if (t->securebits & SU_SECBIT_NO_SETUID_FIXUP) {
		return;
	}

	if (is_fs) {
		if (old_fsuid == 0 && t->fsuid != 0) {
			t->cap_eff &= ~SU_CAP_FS_SET;
		}
		if (old_fsuid != 0 && t->fsuid == 0) {
			t->cap_eff |= (t->cap_prm & SU_CAP_FS_SET);
		}
		return;
	}

	if ((old_uid == 0 || old_euid == 0 || old_suid == 0) &&
	    (t->uid != 0 && t->euid != 0 && t->suid != 0)) {
		if (!(t->securebits & SU_SECBIT_KEEP_CAPS) && !t->keepcaps) {
			t->cap_prm = 0;
			t->cap_eff = 0;
		}
		t->cap_amb = 0;
	}
	if (old_euid == 0 && t->euid != 0) {
		t->cap_eff = 0;
	}
	if (old_euid != 0 && t->euid == 0) {
		t->cap_eff = t->cap_prm;
	}
}

su_s64 su_cap_prctl(const struct su_state_arena *a, struct su_task_obj *t,
		    su_u32 opt, su_u64 a2, su_u64 a3, su_u64 a4, su_u64 a5,
		    int *handled)
{
	*handled = 1;

	switch (opt) {
	case SU_PR_CAPBSET_READ:
		if (a2 > SU_CAP_LAST_CAP) {
			return SU_ERR_EINVAL;
		}
		return ((t->cap_bset >> a2) & 1ULL) ? 1 : 0;

	case SU_PR_CAPBSET_DROP:
		if (!su_ns_capable(a, t, t->userns_idx, SU_CAP_SETPCAP)) {
			return SU_ERR_EPERM;
		}
		if (a2 > SU_CAP_LAST_CAP) {
			return SU_ERR_EINVAL;
		}
		t->cap_bset &= ~SU_CAP_BIT(a2);
		return 0;

	case SU_PR_SET_SECUREBITS: {
		su_u32 req_bits = (su_u32)a2;
		su_u32 old_bits = t->securebits;

		if ((a2 > 0xffffffffULL) ||
		    (((old_bits & SU_SECURE_ALL_LOCKS) >> 1) &
		     (old_bits ^ req_bits)) ||
		    (old_bits & SU_SECURE_ALL_LOCKS & ~req_bits) ||
		    (req_bits & ~(SU_SECURE_ALL_LOCKS | SU_SECURE_ALL_BITS)) ||
		    !su_ns_capable(a, t, t->userns_idx, SU_CAP_SETPCAP)) {
			return SU_ERR_EPERM;
		}
		t->securebits = req_bits;
		t->keepcaps = (req_bits & SU_SECBIT_KEEP_CAPS) ? 1U : 0U;
		return 0;
	}

	case SU_PR_GET_SECUREBITS:
		return (su_s64)t->securebits;

	case SU_PR_GET_KEEPCAPS:
		return (t->securebits & SU_SECBIT_KEEP_CAPS) ? 1 : 0;

	case SU_PR_SET_KEEPCAPS:
		if (a2 > 1ULL) {
			return SU_ERR_EINVAL;
		}
		if (t->securebits & SU_SECBIT_KEEP_CAPS_LOCKED) {
			return SU_ERR_EPERM;
		}
		if (a2) {
			t->securebits |= SU_SECBIT_KEEP_CAPS;
			t->keepcaps = 1U;
		} else {
			t->securebits &= ~SU_SECBIT_KEEP_CAPS;
			t->keepcaps = 0U;
		}
		return 0;

	case SU_PR_GET_NO_NEW_PRIVS:
		return (su_s64)t->no_new_privs;

	case SU_PR_CAP_AMBIENT: {
		su_u32 sub = (su_u32)a2;

		if (sub == SU_PR_CAP_AMBIENT_CLEAR_ALL) {
			if (a3 | a4 | a5) {
				return SU_ERR_EINVAL;
			}
			t->cap_amb = 0;
			return 0;
		}
		if ((a3 > SU_CAP_LAST_CAP) || (a4 | a5)) {
			return SU_ERR_EINVAL;
		}
		if (sub == SU_PR_CAP_AMBIENT_IS_SET) {
			return ((t->cap_amb >> a3) & 1ULL) ? 1 : 0;
		}
		if (sub == SU_PR_CAP_AMBIENT_RAISE) {
			su_u64 bit = SU_CAP_BIT(a3);

			if (!(t->cap_prm & bit) ||
			    !(t->cap_inh & bit) ||
			    (t->securebits & SU_SECBIT_NO_CAP_AMBIENT_RAISE)) {
				return SU_ERR_EPERM;
			}
			t->cap_amb |= bit;
			return 0;
		}
		if (sub == SU_PR_CAP_AMBIENT_LOWER) {
			t->cap_amb &= ~SU_CAP_BIT(a3);
			return 0;
		}
		return SU_ERR_EINVAL;
	}

	default:
		*handled = 0;
		return SU_ERR_ENOSYS;
	}
}
