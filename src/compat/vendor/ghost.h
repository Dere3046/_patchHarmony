// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DROID_LKM_GHOST_H
#define DROID_LKM_GHOST_H

struct kernel_param;
int dlc_ghost_stats_get(char *buf, const struct kernel_param *kp);
int dlc_ghost_init(void);
void dlc_ghost_exit(void);

#endif
