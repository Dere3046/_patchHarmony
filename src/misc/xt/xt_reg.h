// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DROID_LKM_MISC_XT_REG_H
#define DROID_LKM_MISC_XT_REG_H

#include <linux/types.h>

struct xt_match;
struct xt_target;

int droid_lkm_xt_register_matches(struct xt_match *match, unsigned int n);
void droid_lkm_xt_unregister_matches(struct xt_match *match, unsigned int n);
int droid_lkm_xt_register_match(struct xt_match *match);
void droid_lkm_xt_unregister_match(struct xt_match *match);

int droid_lkm_xt_register_targets(struct xt_target *target, unsigned int n);
void droid_lkm_xt_unregister_targets(struct xt_target *target, unsigned int n);
int droid_lkm_xt_register_target(struct xt_target *target);
void droid_lkm_xt_unregister_target(struct xt_target *target);

int droid_lkm_misc_xt_init(void);
void droid_lkm_misc_xt_exit(void);
unsigned int droid_lkm_misc_xt_count(void);

#endif
