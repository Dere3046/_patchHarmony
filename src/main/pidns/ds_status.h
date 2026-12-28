// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */


#ifndef DS_STATUS_H
#define DS_STATUS_H

#include <linux/types.h>

#ifndef DLM_STATUS_CB_T_DEFINED
#define DLM_STATUS_CB_T_DEFINED
struct task_struct;
typedef void (*dlm_status_cb_t)(struct task_struct *task, char *buf,
				unsigned long *count, unsigned long size);
#endif

int droid_lkm_status_init(void);
void droid_lkm_status_exit(void);
bool droid_lkm_status_ready(void);
bool droid_lkm_status_can_insert_pos(void);
int droid_lkm_status_cb_register(dlm_status_cb_t cb);
void droid_lkm_status_cb_unregister(dlm_status_cb_t cb);

#endif
