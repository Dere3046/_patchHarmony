// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DS_HOST_H
#define DS_HOST_H

#include <linux/types.h>

#include "ds_compat.h"
#include "ds_hook.h"
#include "hk_inspect.h"

struct module;
struct ds_host_hook_impl;
struct droid_lkm_ns_kind_reg;
struct user_namespace;

#ifndef DLM_STATUS_CB_T_DEFINED
#define DLM_STATUS_CB_T_DEFINED
struct task_struct;
typedef void (*dlm_status_cb_t)(struct task_struct *task, char *buf,
				unsigned long *count, unsigned long size);
#endif

#define DS_HOST_API_MAGIC	0x444c4841U
#define DS_HOST_API_VER		1U

struct ds_host_hook {
	struct ds_host_hook_impl *impl;
	unsigned long addr;
	unsigned long orig;
	u8 route;
	bool live;
	bool needs_leave;
};

struct ds_host_api {
	u32 magic;
	u32 version;
	u32 size;
	u32 reserved;
	struct module *provider;

	int (*bind)(struct module *owner, const char *name);
	bool (*unbind)(struct module *owner);

	unsigned long (*sym)(const char *name);

	int (*hook_install_guard)(struct ds_host_hook *h, struct module *owner,
				  const char *sym, const char *wrap,
				  enum ds_hook_guard guard, u32 flags,
				  void **orig);
	int (*hook_install_kprobe_guard)(struct ds_host_hook *h,
					 struct module *owner,
					 const char *sym, const char *wrap,
					 enum ds_hook_guard guard, void **orig);
	int (*hook_install_slot_guard)(struct ds_host_hook *h,
				       struct module *owner, void **slot,
				       const void *repl, const char *sym,
				       const char *wrap,
				       enum ds_hook_guard guard, void **orig);
	int (*hook_remove)(struct ds_host_hook *h, struct module *owner);
	unsigned long (*hook_orig_fallback)(const struct ds_host_hook *h);
	void (*hook_leave)(struct ds_host_hook *h);
	const char *(*hook_route_name)(enum ds_hook_route route);
	bool (*hook_nosafe_enabled)(void);

	int (*hk_inspect)(const char *sym, unsigned long addr, u32 flags,
			  struct hk_inspect_info *out);
	void *(*hk_exec_alloc_near)(size_t size, unsigned long target);
	void (*hk_exec_free)(void *mem, size_t size);
	int (*hk_write_kernel)(void *dst, const void *src, size_t len);

	int (*rodata_map)(void *dst, size_t len, struct ds_compat_rodata_map *m);
	void (*rodata_unmap)(struct ds_compat_rodata_map *m);
	int (*write_ptr)(void *dst, unsigned long val);
	unsigned long (*va_to_pa)(unsigned long va);
	bool (*va_writable)(unsigned long va);

	bool (*layout_init)(struct ds_compat_layout *l);
	void (*layout_report)(struct ds_compat_layout *l);
	bool (*layout_verified)(u8 state);
	const char *(*state_name)(u8 state);
	bool (*ti_btf_available)(void);
	int (*ti_struct_size)(const char *type_name, u32 *size_out);
	int (*ti_member_offset)(const char *type_name, const char *member_name,
				u32 *off_out, u32 *size_out);

	const char *(*userns_native_source)(void);
	int (*ns_kind_register)(const struct droid_lkm_ns_kind_reg *kind);
	void (*ns_kind_unregister)(const struct droid_lkm_ns_kind_reg *kind);
	void (*pidns_detach_user_ns)(struct user_namespace *uns);
	int (*status_cb_register)(dlm_status_cb_t cb);
	void (*status_cb_unregister)(dlm_status_cb_t cb);
};

const struct ds_host_api *droid_lkm_host_api_v1(void);
void ds_host_init(void);
void ds_host_shutdown(void);

#endif
