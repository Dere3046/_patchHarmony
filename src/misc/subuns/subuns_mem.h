// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef SUBUNS_MEM_H
#define SUBUNS_MEM_H

#include <linux/types.h>

#include "subuns_abi.h"

enum subuns_mem_state {
	SUBUNS_MEM_COLD = 0,
	SUBUNS_MEM_ACTIVE = 1,
	SUBUNS_MEM_SLEEPING = 2,
};

struct subuns_mem_stats {
	enum subuns_mem_state state;
	unsigned int mem_pages;
	unsigned int peak_pages;
	unsigned int code_pages;
	unsigned int stack_pages;
	unsigned int stack_cpus;
	unsigned int max_cpus;
	unsigned int uns_chunks;
	unsigned int tasks_chunks;
	unsigned int ns_chunks;
	u64 grows;
	u64 shrinks;
	u64 wakes;
	u64 sleeps;
	u64 last_handled;
	u64 last_bridged;
	u64 last_forks;
	u64 last_exits;
};

int subuns_mem_init(const void *blob, unsigned long len);
void subuns_mem_exit(void);

int subuns_mem_ensure_awake(void);
void subuns_mem_ensure_headroom(void);
void subuns_mem_note_exit(int remaining_guests);

bool subuns_mem_is_active(void);
void subuns_mem_get_stats(struct subuns_mem_stats *out);

su_s64 subuns_ctl_call(struct su_ctl_req *req);

#endif
