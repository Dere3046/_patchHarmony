// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SUBUNS_EXEC_H
#define SUBUNS_EXEC_H

#include <linux/types.h>

struct pt_regs;

struct subuns_exec_info {
	bool has_file;
	bool nosuid;
	u32 mode;
	u32 uid;
	u32 gid;
	u32 xattr_len;
	u8 xattr[32];
};

void subuns_exec_inspect(unsigned int scno, const struct pt_regs *regs,
			 struct subuns_exec_info *info);
void subuns_exec_apply(const struct subuns_exec_info *info);
bool subuns_exec_try_setxattr_cap(unsigned int scno, struct pt_regs *regs,
				  u64 cap_mask, bool override_fsid,
				  u32 fsuid, u32 fsgid);

#endif
