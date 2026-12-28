// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DS_CLIENT_H
#define DS_CLIENT_H

#include <linux/compiler.h>
#include <linux/types.h>

#include "ds_host.h"

int ds_client_init(const char *mod_name);
void ds_client_exit(void);

unsigned long ds_client_sym(const char *name);
int ds_client_bind_syms(const struct ds_compat_sym *tab, unsigned int count);

int ds_client_hook_install_guard_owner(struct ds_host_hook *h,
				       struct module *owner, const char *sym,
				       const char *wrap,
				       enum ds_hook_guard guard, u32 flags,
				       void **orig);
int ds_client_hook_install_slot_guard_owner(struct ds_host_hook *h,
					    struct module *owner, void **slot,
					    const void *repl, const char *sym,
					    const char *wrap,
					    enum ds_hook_guard guard,
					    void **orig);
int ds_client_hook_remove_owner(struct ds_host_hook *h, struct module *owner);
int ds_client_hook_install_guard(struct ds_host_hook *h, const char *sym,
				 const char *wrap, enum ds_hook_guard guard,
				 void **orig);
int ds_client_hook_install_guard_flags(struct ds_host_hook *h, const char *sym,
				       const char *wrap,
				       enum ds_hook_guard guard, u32 flags,
				       void **orig);
int ds_client_hook_install_kprobe_guard(struct ds_host_hook *h, const char *sym,
					const char *wrap,
					enum ds_hook_guard guard, void **orig);
int ds_client_hook_install_slot_guard(struct ds_host_hook *h, void **slot,
				      const void *repl, const char *sym,
				      const char *wrap,
				      enum ds_hook_guard guard, void **orig);
int ds_client_hook_remove(struct ds_host_hook *h);
unsigned long ds_client_hook_orig_fallback(const struct ds_host_hook *h);
void ds_client_hook_leave_slow(struct ds_host_hook *h);
const char *ds_client_hook_route_name(enum ds_hook_route route);
bool ds_client_hook_nosafe_enabled(void);

static inline void *ds_client_hook_orig(const struct ds_host_hook *h,
					void *const *orig_slot)
{
	void *fn = READ_ONCE(*orig_slot);

	if (likely(fn))
		return fn;
	return (void *)ds_client_hook_orig_fallback(h);
}

#define ds_client_hook_call_orig(h, orig_ptr) \
	((typeof(orig_ptr))ds_client_hook_orig((h), (void *const *)&(orig_ptr)))

static inline void ds_client_hook_leave(struct ds_host_hook *h)
{
	if (unlikely(h && READ_ONCE(h->needs_leave)))
		ds_client_hook_leave_slow(h);
}

int ds_client_hk_inspect(const char *sym, unsigned long addr, u32 flags,
			 struct hk_inspect_info *out);
void *ds_client_hk_exec_alloc_near(size_t size, unsigned long target);
void ds_client_hk_exec_free(void *mem, size_t size);
int ds_client_hk_write_kernel(void *dst, const void *src, size_t len);

int ds_client_rodata_map(void *dst, size_t len, struct ds_compat_rodata_map *m);
void ds_client_rodata_unmap(struct ds_compat_rodata_map *m);
int ds_client_write_ptr(void *dst, unsigned long val);
unsigned long ds_client_va_to_pa(unsigned long va);
bool ds_client_va_writable(unsigned long va);

bool ds_client_layout_init(struct ds_compat_layout *l);
void ds_client_layout_report(struct ds_compat_layout *l);
bool ds_client_layout_verified(u8 state);
const char *ds_client_state_name(u8 state);
bool ds_client_ti_btf_available(void);
int ds_client_ti_struct_size(const char *type_name, u32 *size_out);
int ds_client_ti_member_offset(const char *type_name, const char *member_name,
			       u32 *off_out, u32 *size_out);

const char *ds_client_userns_native_source(void);
int ds_client_ns_kind_register(const struct droid_lkm_ns_kind_reg *kind);
void ds_client_ns_kind_unregister(const struct droid_lkm_ns_kind_reg *kind);
void ds_client_pidns_detach_user_ns(struct user_namespace *uns);
int ds_client_status_cb_register(dlm_status_cb_t cb);
void ds_client_status_cb_unregister(dlm_status_cb_t cb);

#endif
