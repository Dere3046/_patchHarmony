// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/err.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>

#include "core.h"
#include "hint.h"
#include "misc.h"
#include "misc_api.h"
#include "misc_svc.h"

#define DLM_CLIENT_NONGKI_SCAN_BACK	(8UL * 1024 * 1024)
#define DLM_CLIENT_NONGKI_SCAN_FWD	(8UL * 1024 * 1024)

bool droid_lkm_misc_verbose;
const char *droid_lkm_misc_log_tag = "droid_lkm_misc";

module_param_named(verbose, droid_lkm_misc_verbose, bool, 0444);
MODULE_PARM_DESC(verbose, "log symbol probes and every registered item");

static const struct droid_lkm_misc_api *dlm_api;

typedef const struct droid_lkm_misc_api *(*dlm_api_v1_fn)(void);

static __nocfi noinline unsigned long dlm_client_lookup_v1(void)
{
	if (!kallrecon_klp)
		return 0;

	/* Strictly scoped to droid_lkm_misc (no bare-name fallback) */
	return kallrecon_klp("droid_lkm_misc:droid_lkm_misc_api_v1");
}

static __nocfi noinline const struct droid_lkm_misc_api *
dlm_client_call_v1(dlm_api_v1_fn fn)
{
	return fn();
}

static __nocfi noinline int
dlm_client_call_bind(const struct droid_lkm_misc_api *api,
		     struct module *owner, u32 feat_mask)
{
	return api->bind(owner, feat_mask);
}

static __nocfi noinline void
dlm_client_call_unbind(const struct droid_lkm_misc_api *api,
		       struct module *owner)
{
	struct module *provider;
	bool put_ref = false;

	if (!api)
		return;
	provider = api->provider;
	if (api->unbind)
		put_ref = api->unbind(owner);
	/* Drop provider ref only after api->unbind() has returned from its .text */
	if (put_ref && provider)
		module_put(provider);
}

static __nocfi noinline bool
dlm_client_call_verbose(const struct droid_lkm_misc_api *api)
{
	return api && api->verbose ? api->verbose() : false;
}

static bool dlm_client_api_header_valid(const struct droid_lkm_misc_api *api,
					unsigned long entry_addr)
{
	return api->magic == DROID_LKM_MISC_API_MAGIC &&
	       api->version == DROID_LKM_MISC_API_VER &&
	       api->size >= sizeof(*api) &&
	       api->provider &&
	       within_module(entry_addr, api->provider) &&
	       within_module((unsigned long)api, api->provider);
}

static bool dlm_client_api_ops_valid(const struct droid_lkm_misc_api *api)
{
	return api->bind && api->unbind && api->sym &&
	       api->hook_install_guard && api->hook_install_slot_guard &&
	       api->hook_remove && api->hook_orig_fallback &&
	       api->hook_leave && api->hook_route_name &&
	       api->va_to_pa && api->va_writable &&
	       api->rodata_map && api->rodata_unmap && api->write_ptr &&
	       api->ti_layout_init && api->ti_layout_report &&
	       api->ti_layout_verified && api->ti_btf_available &&
	       api->ti_struct_size && api->ti_member_offset &&
	       api->report && api->report_live && api->report_count &&
	       api->userns_native_source && api->ns_kind_register &&
	       api->ns_kind_unregister && api->pidns_detach_user_ns &&
	       api->status_cb_register && api->status_cb_unregister;
}

int dlm_client_init(const char *mod_name, u32 feat_mask)
{
	const struct droid_lkm_misc_api *api = NULL;
	unsigned long v1_addr;
	int err;

	if (mod_name)
		droid_lkm_misc_log_tag = mod_name;

	find_kallsyms_base();
	if (!klnum_val || !kallrecon_klp) {
		enum kallrecon_fail reason = kallrecon_fail_reason();

		if (reason == KALLRECON_NO_OFFSETS ||
		    (reason == KALLRECON_OK && !kloffs_addr && kltable_addr)) {
			struct kallrecon_hint hint = {
				.scan_back = DLM_CLIENT_NONGKI_SCAN_BACK,
				.scan_fwd = DLM_CLIENT_NONGKI_SCAN_FWD,
			};

			droid_lkm_misc_warn("kallsyms default scan failed (reason=%d), widening scan window to 8MiB\n",
					    reason);
			kallrecon_supply(&hint);
			kallrecon_retry();
		}
	}
	if (!klnum_val || !kallrecon_klp) {
		droid_lkm_misc_err("kallsyms recovery failed\n");
		return -ENODATA;
	}

	/*
	 * Resolve and pin droid_lkm_misc.ko via a single versioned entry under
	 * rcu_read_lock() so free_module() cannot unmap its text between lookup
	 * and try_module_get()
	 */
	rcu_read_lock();
	v1_addr = dlm_client_lookup_v1();
	if (v1_addr)
		api = dlm_client_call_v1((dlm_api_v1_fn)v1_addr);
	rcu_read_unlock();

	if (!v1_addr) {
		droid_lkm_misc_err("droid_lkm_misc_api_v1 not found (load droid_lkm_misc.ko first)\n");
		return -ENOENT;
	}
	if (!api) {
		droid_lkm_misc_err("droid_lkm_misc service API not ready or unloading\n");
		return -EAGAIN;
	}

	/* Validate header & ownership before invoking any function pointer in api */
	if (!dlm_client_api_header_valid(api, v1_addr)) {
		droid_lkm_misc_err("incompatible droid_lkm_misc service API header (magic=0x%x ver=%u size=%u)\n",
				   api->magic, api->version, api->size);
		return -EINVAL;
	}
	if (!dlm_client_api_ops_valid(api)) {
		droid_lkm_misc_err("incomplete droid_lkm_misc service API table\n");
		module_put(api->provider);
		return -EINVAL;
	}

	err = dlm_client_call_bind(api, THIS_MODULE, feat_mask);
	if (err) {
		module_put(api->provider);
		if (err == -EBUSY)
			droid_lkm_misc_err("feature already claimed by another module\n");
		else
			droid_lkm_misc_err("failed to bind droid_lkm_misc service API: %d\n",
					   err);
		return err;
	}

	dlm_api = api;
	if (dlm_client_call_verbose(api))
		droid_lkm_misc_verbose = true;

	return 0;
}

void dlm_client_exit(void)
{
	const struct droid_lkm_misc_api *api = dlm_api;

	dlm_api = NULL;
	dlm_client_call_unbind(api, THIS_MODULE);
}

__nocfi noinline unsigned long dlm_sym(const char *name)
{
	if (!dlm_api)
		return 0;
	return dlm_api->sym(name);
}

__nocfi noinline int dlm_hook_install_guard(struct dlm_hook *h, const char *sym,
					    const char *wrap,
					    enum dlm_hook_guard guard,
					    void **orig)
{
	if (!dlm_api)
		return -ENODEV;
	return dlm_api->hook_install_guard(h, THIS_MODULE, sym, wrap, guard,
					   orig);
}

__nocfi noinline int dlm_hook_install_slot_guard(struct dlm_hook *h,
						 void **slot, const void *repl,
						 const char *sym,
						 const char *wrap,
						 enum dlm_hook_guard guard,
						 void **orig)
{
	if (!dlm_api)
		return -ENODEV;
	return dlm_api->hook_install_slot_guard(h, THIS_MODULE, slot, repl, sym,
						wrap, guard, orig);
}

__nocfi noinline int dlm_hook_remove(struct dlm_hook *h)
{
	if (!dlm_api)
		return -ENODEV;
	return dlm_api->hook_remove(h);
}

__nocfi noinline unsigned long dlm_hook_orig_fallback(const struct dlm_hook *h)
{
	if (!dlm_api)
		return 0;
	return dlm_api->hook_orig_fallback(h);
}

__nocfi noinline void dlm_hook_leave_slow(struct dlm_hook *h)
{
	if (dlm_api)
		dlm_api->hook_leave(h);
}

__nocfi noinline const char *dlm_hook_route_name(enum dlm_hook_route route)
{
	if (!dlm_api)
		return "?";
	return dlm_api->hook_route_name(route);
}

__nocfi noinline unsigned long dlm_va_to_pa(unsigned long va)
{
	if (!dlm_api)
		return 0;
	return dlm_api->va_to_pa(va);
}

__nocfi noinline bool dlm_va_writable(unsigned long va)
{
	if (!dlm_api)
		return false;
	return dlm_api->va_writable(va);
}

__nocfi noinline int dlm_rodata_map(void *dst, size_t len,
				    struct ds_compat_rodata_map *m)
{
	if (!dlm_api)
		return -ENODEV;
	return dlm_api->rodata_map(dst, len, m);
}

__nocfi noinline void dlm_rodata_unmap(struct ds_compat_rodata_map *m)
{
	if (dlm_api)
		dlm_api->rodata_unmap(m);
}

__nocfi noinline int dlm_write_ptr(void *dst, unsigned long val)
{
	if (!dlm_api)
		return -ENODEV;
	return dlm_api->write_ptr(dst, val);
}

__nocfi noinline bool dlm_ti_layout_init(struct ds_compat_layout *l)
{
	if (!dlm_api)
		return false;
	return dlm_api->ti_layout_init(l);
}

__nocfi noinline void dlm_ti_layout_report(struct ds_compat_layout *l)
{
	if (dlm_api)
		dlm_api->ti_layout_report(l);
}

__nocfi noinline bool dlm_ti_layout_verified(u8 state)
{
	if (!dlm_api)
		return false;
	return dlm_api->ti_layout_verified(state);
}

__nocfi noinline bool dlm_ti_btf_available(void)
{
	if (!dlm_api)
		return false;
	return dlm_api->ti_btf_available();
}

__nocfi noinline int dlm_ti_struct_size(const char *type_name, u32 *size_out)
{
	if (!dlm_api)
		return -ENODEV;
	return dlm_api->ti_struct_size(type_name, size_out);
}

__nocfi noinline int dlm_ti_member_offset(const char *type_name,
					  const char *member_name,
					  u32 *off_out, u32 *size_out)
{
	if (!dlm_api)
		return -ENODEV;
	return dlm_api->ti_member_offset(type_name, member_name, off_out,
					 size_out);
}

__nocfi noinline void dlm_report(const char *name, const char *state,
				 const char *detail)
{
	if (dlm_api)
		dlm_api->report(THIS_MODULE, name, state, detail);
}

__nocfi noinline void dlm_report_live(const char *name, const char *state,
				      void (*live)(char *buf, size_t size))
{
	if (dlm_api)
		dlm_api->report_live(THIS_MODULE, name, state, live);
}

__nocfi noinline unsigned int dlm_report_count(const char *state)
{
	if (!dlm_api)
		return 0;
	return dlm_api->report_count(state);
}

__nocfi noinline const char *dlm_userns_native_source(void)
{
	if (!dlm_api)
		return NULL;
	return dlm_api->userns_native_source();
}

__nocfi noinline int
dlm_ns_kind_register(const struct droid_lkm_ns_kind_reg *kind)
{
	if (!dlm_api)
		return -ENODEV;
	return dlm_api->ns_kind_register(kind);
}

__nocfi noinline void
dlm_ns_kind_unregister(const struct droid_lkm_ns_kind_reg *kind)
{
	if (dlm_api)
		dlm_api->ns_kind_unregister(kind);
}

__nocfi noinline void
dlm_pidns_detach_user_ns(struct user_namespace *uns)
{
	if (dlm_api)
		dlm_api->pidns_detach_user_ns(uns);
}

__nocfi noinline int dlm_status_cb_register(dlm_status_cb_t cb)
{
	if (!dlm_api) {
		return -ENODEV;
	}
	return dlm_api->status_cb_register(THIS_MODULE, cb);
}

__nocfi noinline void dlm_status_cb_unregister(dlm_status_cb_t cb)
{
	if (dlm_api) {
		dlm_api->status_cb_unregister(THIS_MODULE, cb);
	}
}
