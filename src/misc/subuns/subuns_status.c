// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>

#include "misc.h"
#include "misc_svc.h"
#include "subuns_abi.h"
#include "subuns_compat.h"
#include "subuns_hook.h"
#include "subuns_mem.h"
#include "subuns_status.h"

#define SUBUNS_STATUS_GROUPS_MAX	SU_MAX_GROUPS
#define SUBUNS_STATUS_TMP_SIZE		256U

static void subuns_replace_line(char *buf, unsigned long *count,
				unsigned long size, const char *key,
				size_t key_len, const char *val, size_t val_len)
{
	unsigned long cur = *count;
	unsigned long pos = 0;

	while (pos + key_len <= cur) {
		char *line_start = buf + pos;
		char *nl;
		unsigned long val_off;
		unsigned long old_len;
		unsigned long tail_len;
		unsigned long new_count;

		nl = memchr(line_start, '\n', cur - pos);
		if (!nl) {
			break;
		}
		if ((unsigned long)(nl - line_start) >= key_len &&
		    memcmp(line_start, key, key_len) == 0) {
			val_off = pos + key_len;
			old_len = (unsigned long)(nl - (buf + val_off));
			if (val_len == old_len) {
				memcpy(buf + val_off, val, val_len);
				return;
			}
			if (val_len > old_len) {
				unsigned long grow = val_len - old_len;

				if (grow > size - cur) {
					return;
				}
				new_count = cur + grow;
			} else {
				new_count = cur - (old_len - val_len);
			}
			tail_len = cur - (val_off + old_len);
			memmove(buf + val_off + val_len,
				buf + val_off + old_len, tail_len);
			memcpy(buf + val_off, val, val_len);
			*count = new_count;
			return;
		}
		pos = (unsigned long)(nl - buf) + 1;
	}
}

static int subuns_format_groups(char *out, size_t out_sz, const su_u32 *groups,
				u32 ngroups)
{
	int len = 0;
	u32 i;

	for (i = 0; i < ngroups; i++) {
		int n = scnprintf(out + len, out_sz - len,
				  i ? " %u" : "%u", (unsigned int)groups[i]);

		if (n <= 0 || (size_t)len + (size_t)n >= out_sz) {
			return -ENOSPC;
		}
		len += n;
	}
	if ((size_t)len + 1 >= out_sz) {
		return -ENOSPC;
	}
	// upstream array appends a trailing space on Groups
	out[len++] = ' ';
	out[len] = '\0';
	return len;
}

static void subuns_replace_cap(char *buf, unsigned long *count,
			       unsigned long size, const char *key,
			       size_t key_len, u64 cap)
{
	char tmp[24];
	int len;

	len = scnprintf(tmp, sizeof(tmp), "%016llx", (unsigned long long)cap);
	if (len > 0) {
		subuns_replace_line(buf, count, size, key, key_len, tmp,
				    (size_t)len);
	}
}

static bool subuns_parse_line_u32s(const char *buf, unsigned long count,
				   const char *key, size_t key_len,
				   u32 *vals, u32 max_vals, u32 *cnt_out)
{
	unsigned long pos = 0;

	while (pos + key_len <= count) {
		const char *line_start = buf + pos;
		const char *nl;
		const char *p;
		const char *end;
		u32 cnt = 0;

		nl = memchr(line_start, '\n', count - pos);
		if (!nl) {
			break;
		}
		if ((unsigned long)(nl - line_start) >= key_len &&
		    memcmp(line_start, key, key_len) == 0) {
			p = line_start + key_len;
			end = nl;
			while (p < end && cnt < max_vals) {
				u64 v = 0;
				bool has_digit = false;

				while (p < end && (*p == ' ' || *p == '\t')) {
					p++;
				}
				if (p >= end) {
					break;
				}
				while (p < end && *p >= '0' && *p <= '9') {
					has_digit = true;
					v = v * 10ULL + (u64)(*p - '0');
					if (v > (u64)U32_MAX) {
						return false;
					}
					p++;
				}
				if (!has_digit) {
					break;
				}
				vals[cnt++] = (u32)v;
			}
			*cnt_out = cnt;
			return true;
		}
		pos = (unsigned long)(nl - buf) + 1;
	}
	return false;
}

static noinline void subuns_translate_host_status(char *buf,
						  unsigned long *count,
						  unsigned long size)
{
	struct su_ctl_req *req;
	u32 uids[4];
	u32 gids[4];
	su_u32 groups[SUBUNS_STATUS_GROUPS_MAX];
	u32 ucnt = 0;
	u32 gcnt = 0;
	u32 grpcnt = 0;
	bool has_uid;
	bool has_gid;
	char tmp[SUBUNS_STATUS_TMP_SIZE];
	u32 i;
	int len;

	req = kzalloc(sizeof(*req), GFP_ATOMIC);
	if (!req) {
		return;
	}

	has_uid = subuns_parse_line_u32s(buf, *count, "Uid:\t", 5,
					 uids, 4U, &ucnt) && ucnt == 4U;
	has_gid = subuns_parse_line_u32s(buf, *count, "Gid:\t", 5,
					 gids, 4U, &gcnt) && gcnt == 4U;
	if (has_uid || has_gid) {
		for (i = 0; i < 4U; i++) {
			memset(req, 0, sizeof(*req));
			req->op = SU_CTL_TRANSLATE_UID;
			req->task_id = (u64)(unsigned long)current;
			req->out_u32[0] = has_uid ? uids[i] : 0U;
			req->out_u32[1] = has_gid ? gids[i] : 0U;
			if (subuns_ctl_call(req) == 0) {
				if (has_uid) {
					uids[i] = req->out_u32[0];
				}
				if (has_gid) {
					gids[i] = req->out_u32[1];
				}
			}
		}
		if (has_uid) {
			len = scnprintf(tmp, sizeof(tmp), "%u\t%u\t%u\t%u",
					(unsigned int)uids[0],
					(unsigned int)uids[1],
					(unsigned int)uids[2],
					(unsigned int)uids[3]);
			if (len > 0) {
				subuns_replace_line(buf, count, size,
						    "Uid:\t", 5,
						    tmp, (size_t)len);
			}
		}
		if (has_gid) {
			len = scnprintf(tmp, sizeof(tmp), "%u\t%u\t%u\t%u",
					(unsigned int)gids[0],
					(unsigned int)gids[1],
					(unsigned int)gids[2],
					(unsigned int)gids[3]);
			if (len > 0) {
				subuns_replace_line(buf, count, size,
						    "Gid:\t", 5,
						    tmp, (size_t)len);
			}
		}
	}

	if (subuns_parse_line_u32s(buf, *count, "Groups:\t", 8,
				   groups, SUBUNS_STATUS_GROUPS_MAX,
				   &grpcnt) && grpcnt > 0U) {
		char *gbuf = tmp;
		size_t gcap = sizeof(tmp);

		if (grpcnt > 16U) {
			gbuf = kmalloc(1024, GFP_ATOMIC);
			if (!gbuf) {
				kfree(req);
				return;
			}
			gcap = 1024;
		}
		for (i = 0; i < grpcnt; i++) {
			memset(req, 0, sizeof(*req));
			req->op = SU_CTL_TRANSLATE_UID;
			req->task_id = (u64)(unsigned long)current;
			req->out_u32[0] = 0U;
			req->out_u32[1] = groups[i];
			if (subuns_ctl_call(req) == 0) {
				groups[i] = req->out_u32[1];
			}
		}
		len = subuns_format_groups(gbuf, gcap, groups, grpcnt);
		if (len > 0) {
			subuns_replace_line(buf, count, size, "Groups:\t", 8,
					    gbuf, (size_t)len);
		}
		if (gbuf != tmp) {
			kfree(gbuf);
		}
	}
	kfree(req);
}

static DROID_LKM_ENTRY __nocfi noinline void
subuns_status_cb(struct task_struct *task, char *buf, unsigned long *count,
		 unsigned long size)
{
	struct su_ctl_req *req;
	su_u32 groups[SUBUNS_STATUS_GROUPS_MAX];
	char tmp[SUBUNS_STATUS_TMP_SIZE];
	bool target_guest;
	bool reader_guest;
	u32 ngroups;
	u32 no_new_privs;
	int len;

	if (!task || !buf || !count || *count == 0 || *count >= size) {
		return;
	}
	target_guest = subuns_is_guest_task(task);
	reader_guest = subuns_is_guest_task(current);
	if (!target_guest && !reader_guest) {
		return;
	}
	if (!target_guest) {
		subuns_translate_host_status(buf, count, size);
		return;
	}

	req = kzalloc(sizeof(*req), GFP_ATOMIC);
	if (!req) {
		return;
	}
	req->op = SU_CTL_GET_STATUS_INFO;
	req->task_id = (u64)(unsigned long)task;
	req->parent_id = reader_guest ? (u64)(unsigned long)current : 0;
	if (subuns_ctl_call(req) < 0) {
		kfree(req);
		return;
	}

	no_new_privs = (u32)(req->stats[5] >> 32);
	ngroups = req->buf_len;
	if (ngroups > SUBUNS_STATUS_GROUPS_MAX) {
		ngroups = SUBUNS_STATUS_GROUPS_MAX;
	}
	if (ngroups > 0U) {
		memcpy(groups, req->buf, ngroups * sizeof(su_u32));
	}

	len = scnprintf(tmp, sizeof(tmp), "%u\t%u\t%u\t%u",
			(unsigned int)req->out_u32[0],
			(unsigned int)req->out_u32[1],
			(unsigned int)req->out_u32[2],
			(unsigned int)req->out_u32[3]);
	if (len > 0) {
		subuns_replace_line(buf, count, size, "Uid:\t", 5, tmp,
				    (size_t)len);
	}

	len = scnprintf(tmp, sizeof(tmp), "%u\t%u\t%u\t%u",
			(unsigned int)req->out_u32[4],
			(unsigned int)req->out_u32[5],
			(unsigned int)req->out_u32[6],
			(unsigned int)req->out_u32[7]);
	if (len > 0) {
		subuns_replace_line(buf, count, size, "Gid:\t", 5, tmp,
				    (size_t)len);
	}

	if (reader_guest || ngroups > 0U) {
		char *gbuf = tmp;
		size_t gcap = sizeof(tmp);

		if (ngroups > 16U) {
			gbuf = kmalloc(1024, GFP_ATOMIC);
			if (gbuf) {
				gcap = 1024;
			}
		}
		if (gbuf) {
			len = subuns_format_groups(gbuf, gcap, groups, ngroups);
			if (len > 0) {
				subuns_replace_line(buf, count, size,
						    "Groups:\t", 8,
						    gbuf, (size_t)len);
			}
			if (gbuf != tmp) {
				kfree(gbuf);
			}
		}
	}

	subuns_replace_cap(buf, count, size, "CapInh:\t", 8, req->stats[0]);
	subuns_replace_cap(buf, count, size, "CapPrm:\t", 8, req->stats[1]);
	subuns_replace_cap(buf, count, size, "CapEff:\t", 8, req->stats[2]);
	subuns_replace_cap(buf, count, size, "CapBnd:\t", 8, req->stats[3]);
	subuns_replace_cap(buf, count, size, "CapAmb:\t", 8, req->stats[4]);

	len = scnprintf(tmp, sizeof(tmp), "%u", no_new_privs ? 1U : 0U);
	if (len > 0) {
		subuns_replace_line(buf, count, size, "NoNewPrivs:\t", 12, tmp,
				    (size_t)len);
	}
	kfree(req);
}

int subuns_status_init(void)
{
	int ret;

	ret = dlm_status_cb_register(subuns_status_cb);
	if (ret) {
		droid_lkm_misc_warn("status cb register failed: %d\n", ret);
		return ret;
	}
	return 0;
}

void subuns_status_exit(void)
{
	dlm_status_cb_unregister(subuns_status_cb);
}
