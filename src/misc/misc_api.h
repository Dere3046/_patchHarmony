// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DROID_LKM_MISC_API_H
#define DROID_LKM_MISC_API_H

#include <linux/types.h>

#include "ds_compat.h"

struct module;
struct droid_lkm_ns_kind_reg;
struct user_namespace;

#ifndef DLM_STATUS_CB_T_DEFINED
#define DLM_STATUS_CB_T_DEFINED
struct task_struct;
typedef void (*dlm_status_cb_t)(struct task_struct *task, char *buf,
				unsigned long *count, unsigned long size);
#endif

#define DROID_LKM_MISC_API_MAGIC	0x444c4d41U
#define DROID_LKM_MISC_API_VER		1U

#define DLM_FEAT_XT			(1U << 0)
#define DLM_FEAT_USERNS			(1U << 2)
#define DLM_FEAT_ALL			(DLM_FEAT_XT | DLM_FEAT_USERNS)

/* Must match enum ds_hook_route and enum ds_hook_guard in ds_hook.h */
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
	u32 reserved;
	struct module *provider;

	/*
	 * bind claims feat_mask for owner and adopts the pin from api_v1
	 * unbind cleans owner hooks and slots, returns true if provider can be put
	 */
	int (*bind)(struct module *owner, u32 feat_mask);
	bool (*unbind)(struct module *owner);

	unsigned long (*sym)(const char *name);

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

	unsigned long (*va_to_pa)(unsigned long va);
	bool (*va_writable)(unsigned long va);
	int (*rodata_map)(void *dst, size_t len, struct ds_compat_rodata_map *m);
	void (*rodata_unmap)(struct ds_compat_rodata_map *m);
	int (*write_ptr)(void *dst, unsigned long val);

	bool (*ti_layout_init)(struct ds_compat_layout *l);
	void (*ti_layout_report)(struct ds_compat_layout *l);
	bool (*ti_layout_verified)(u8 state);
	bool (*ti_btf_available)(void);
	int (*ti_struct_size)(const char *type_name, u32 *size_out);
	int (*ti_member_offset)(const char *type_name, const char *member_name,
				u32 *off_out, u32 *size_out);

	void (*report)(struct module *owner, const char *name,
		       const char *state, const char *detail);
	void (*report_live)(struct module *owner, const char *name,
			    const char *state,
			    void (*live)(char *buf, size_t size));
	unsigned int (*report_count)(const char *state);
	const char *(*userns_native_source)(void);
	int (*ns_kind_register)(const struct droid_lkm_ns_kind_reg *kind);
	void (*ns_kind_unregister)(const struct droid_lkm_ns_kind_reg *kind);
	void (*pidns_detach_user_ns)(struct user_namespace *uns);
	bool (*verbose)(void);
	int (*status_cb_register)(struct module *owner, dlm_status_cb_t cb);
	void (*status_cb_unregister)(struct module *owner, dlm_status_cb_t cb);
};

/*
 * Single non-exported versioned entry point in droid_lkm_misc.ko resolved by
 * standalone consumers via KallRecon ("droid_lkm_misc:droid_lkm_misc_api_v1")
 * inside rcu_read_lock(). Non-sleeping: pins droid_lkm_misc via
 * try_module_get(THIS_MODULE) and returns the service table (or NULL if not
 * ready/unloading). Caller validates the table before invoking api->bind(),
 * or drops api->provider with module_put() on bind/validation failure
 */
const struct droid_lkm_misc_api *droid_lkm_misc_api_v1(void);

#endif
