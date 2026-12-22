// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 *
 * Uniform service facade used by misc features (xt, devtmpfs, userns).
 * Implemented directly by misc_api.c when compiled into droid_lkm_misc.ko,
 * and via KallRecon-resolved indirect dispatch by misc_client.c when compiled
 * as a standalone consumer module.
 */

#ifndef DROID_LKM_MISC_SVC_H
#define DROID_LKM_MISC_SVC_H

#include <linux/compiler.h>
#include <linux/types.h>

#include "misc_api.h"

unsigned long dlm_sym(const char *name);

int dlm_hook_install_guard(struct dlm_hook *h, const char *sym,
			   const char *wrap, enum dlm_hook_guard guard,
			   void **orig);
int dlm_hook_install_slot_guard(struct dlm_hook *h, void **slot,
				const void *repl, const char *sym,
				const char *wrap, enum dlm_hook_guard guard,
				void **orig);
int dlm_hook_remove(struct dlm_hook *h);
unsigned long dlm_hook_orig_fallback(const struct dlm_hook *h);
void dlm_hook_leave_slow(struct dlm_hook *h);
const char *dlm_hook_route_name(enum dlm_hook_route route);

static inline void *dlm_hook_orig(const struct dlm_hook *h,
				  void *const *orig_slot)
{
	void *fn = READ_ONCE(*orig_slot);

	if (likely(fn))
		return fn;
	return (void *)dlm_hook_orig_fallback(h);
}

#define dlm_hook_call_orig(h, orig_ptr) \
	((typeof(orig_ptr))dlm_hook_orig((h), (void *const *)&(orig_ptr)))

static inline void dlm_hook_leave(struct dlm_hook *h)
{
	if (unlikely(h && READ_ONCE(h->needs_leave)))
		dlm_hook_leave_slow(h);
}

unsigned long dlm_va_to_pa(unsigned long va);
bool dlm_va_writable(unsigned long va);
int dlm_rodata_map(void *dst, size_t len, struct ds_compat_rodata_map *m);
void dlm_rodata_unmap(struct ds_compat_rodata_map *m);
int dlm_write_ptr(void *dst, unsigned long val);

bool dlm_ti_layout_init(struct ds_compat_layout *l);
void dlm_ti_layout_report(struct ds_compat_layout *l);
bool dlm_ti_layout_verified(u8 state);
bool dlm_ti_btf_available(void);
int dlm_ti_struct_size(const char *type_name, u32 *size_out);
int dlm_ti_member_offset(const char *type_name, const char *member_name,
			 u32 *off_out, u32 *size_out);

void dlm_report(const char *name, const char *state, const char *detail);
void dlm_report_live(const char *name, const char *state,
		     void (*live)(char *buf, size_t size));
unsigned int dlm_report_count(const char *state);
const char *dlm_userns_native_source(void);

/* Provider lifecycle (misc_api.c, used by misc_main.c). */
void dlm_api_init(u32 builtin_features);
void dlm_api_shutdown(void);

/* Standalone consumer lifecycle (misc_client.c, used by *_mod.c). */
int dlm_client_init(const char *mod_name, u32 feat_mask);
void dlm_client_exit(void);

#endif /* DROID_LKM_MISC_SVC_H */
