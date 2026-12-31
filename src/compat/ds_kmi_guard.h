// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DS_KMI_GUARD_H
#define DS_KMI_GUARD_H

#include <linux/types.h>

#ifdef __has_attribute
#if __has_attribute(no_stack_protector)
#define DS_NO_STACK_PROTECTOR __attribute__((no_stack_protector))
#endif
#endif
#ifndef DS_NO_STACK_PROTECTOR
#define DS_NO_STACK_PROTECTOR
#endif

bool ds_kmi_current_ok(const char *mod);

#endif
