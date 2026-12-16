// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DLC_DDL_HIT_H
#define DLC_DDL_HIT_H

struct kernel_param;
int dlc_ddl_stats_get(char *buf, const struct kernel_param *kp);
int dlc_ddl_hit_init(void);
void dlc_ddl_hit_exit(void);

#endif
