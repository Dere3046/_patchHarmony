// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SUBUNS_PROC_H
#define SUBUNS_PROC_H

#include <linux/types.h>

struct pt_regs;

int subuns_proc_init(void);
void subuns_proc_exit(void);
bool subuns_proc_try_intercept(struct pt_regs *regs, unsigned int scno);
bool subuns_proc_get_userns_id(int fd, u32 *id_out);
bool subuns_proc_is_host_userns_fd(int fd);
long subuns_proc_open_userns_fd(u32 userns_id, int flags);

#endif
