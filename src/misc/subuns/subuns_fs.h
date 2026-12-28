// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SUBUNS_FS_H
#define SUBUNS_FS_H

#include <linux/types.h>

struct pt_regs;

bool subuns_fs_has_idmaps(void);
bool subuns_fs_handle_mount_setattr_idmap(struct pt_regs *regs, bool is_guest);
u64 subuns_fs_resolve_stat_mnt(unsigned int scno, const struct pt_regs *regs);
void subuns_fs_note_mount_sb(const struct pt_regs *regs);

bool subuns_fs_handle_key_pre(unsigned int scno, struct pt_regs *regs);
void subuns_fs_handle_key_post(unsigned int scno, const struct pt_regs *regs,
			       u64 orig_x0, u64 orig_x1, u64 orig_x2,
			       u64 orig_x3);

#endif
