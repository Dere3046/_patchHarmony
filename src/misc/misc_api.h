// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 *
 * Service ABI exposed by droid_lkm_misc to standalone optional feature modules
 * (xt, devtmpfs, userns). Resolved once at consumer init via KallRecon without
 * EXPORT_SYMBOL so standalone modules only link KallRecon and indirectly call
 * droid_lkm_misc's HooKern (khook), Type_info (ti), rodata, and status layers.
 */

#ifndef DROID_LKM_MISC_API_H
#define DROID_LKM_MISC_API_H

#include <linux/types.h>

#include "ds_compat.h"

struct module;

#define DROID_LKM_MISC_API_MAGIC	0x444c4d41U /* "DLMA" */
#define DROID_LKM_MISC_API_VER		1U

#define DLM_FEAT_XT			(1U << 0)
#define DLM_FEAT_DEVTMPFS		(1U << 1)
#define DLM_FEAT_USERNS			(1U << 2)
#define DLM_FEAT_ALL			(DLM_FEAT_XT | DLM_FEAT_DEVTMPFS | DLM_FEAT_USERNS)

/* Must match enum ds_hook_route and enum ds_hook_guard in ds_hook.h. */
enum dlm_hook_route {
	DLM_HOOK_NONE = 0,
	DLM_HOOK_SLOT,
	DLM_HOOK_TEXT,
	DLM_HOOK_KPROBE,
};

enum dlm_hook_guard {
	DLM_HOOK_GUARD_TASK = 0,
	DLM_HOOK_GUARD_CALLER,
};

struct dlm_hook_impl;

struct dlm_hook {
	struct dlm_hook_impl *impl;
	unsigned long addr;
	unsigned long orig;
	u8 route;
	bool live;
	bool needs_leave;
};

struct droid_lkm_misc_api {
	u32 magic;
	u32 version;
	u32 size;
	u32 builtin_features;
	struct module *provider;

	/*
	 * Lifecycle: pairs with droid_lkm_misc_api_v1().
	 *   - bind(): claims feat_mask for owner (promotes the pin taken by
	 *     droid_lkm_misc_api_v1() into a consumer ref).
	 *   - unbind(): tears down owner's hooks & status slots; returns true
	 *     if safe to drop api->provider via module_put() after returning,
	 *     or false if unremovable hooks remain and provider must stay pinned.
	 */
	int (*bind)(struct module *owner, u32 feat_mask);
	bool (*unbind)(struct module *owner);

	/* Symbol lookup (backed by droid_lkm_misc's ds_compat_sym). */
	unsigned long (*sym)(const char *name);

	/* HooKern / ds_hook wrapper. */
	int (*hook_install_guard)(struct dlm_hook *h, struct module *owner,
				  const char *sym, const char *wrap,
				  enum dlm_hook_guard guard, void **orig);
	int (*hook_install_slot_guard)(struct dlm_hook *h, struct module *owner,
				       void **slot, const void *repl,
				       const char *sym, const char *wrap,
				       enum dlm_hook_guard guard, void **orig);
	int (*hook_remove)(struct dlm_hook *h);
	unsigned long (*hook_orig_fallback)(const struct dlm_hook *h);
	void (*hook_leave)(struct dlm_hook *h);
	const char *(*hook_route_name)(enum dlm_hook_route route);

	/* Page translation & rodata write wrapper (HooKern + ds_compat). */
	unsigned long (*va_to_pa)(unsigned long va);
	bool (*va_writable)(unsigned long va);
	int (*rodata_map)(void *dst, size_t len, struct ds_compat_rodata_map *m);
	void (*rodata_unmap)(struct ds_compat_rodata_map *m);
	int (*write_ptr)(void *dst, unsigned long val);

	/* Type_info (ti) & ds_compat layout wrapper. */
	bool (*ti_layout_init)(struct ds_compat_layout *l);
	void (*ti_layout_report)(struct ds_compat_layout *l);
	bool (*ti_layout_verified)(u8 state);
	bool (*ti_btf_available)(void);
	int (*ti_struct_size)(const char *type_name, u32 *size_out);
	int (*ti_member_offset)(const char *type_name, const char *member_name,
				u32 *off_out, u32 *size_out);

	/* Control plane (/proc/droid_lkm_misc/status) & misc queries. */
	void (*report)(struct module *owner, const char *name,
		       const char *state, const char *detail);
	void (*report_live)(struct module *owner, const char *name,
			    const char *state,
			    void (*live)(char *buf, size_t size));
	unsigned int (*report_count)(const char *state);
	const char *(*userns_native_source)(void);
	bool (*verbose)(void);
};

/*
 * Single non-exported versioned entry point in droid_lkm_misc.ko resolved by
 * standalone consumers via KallRecon ("droid_lkm_misc:droid_lkm_misc_api_v1")
 * inside rcu_read_lock(). Non-sleeping: pins droid_lkm_misc via
 * try_module_get(THIS_MODULE) and returns the service table (or NULL if not
 * ready/unloading). Caller validates the table before invoking api->bind(),
 * or drops api->provider with module_put() on bind/validation failure.
 */
const struct droid_lkm_misc_api *droid_lkm_misc_api_v1(void);

#endif /* DROID_LKM_MISC_API_H */
