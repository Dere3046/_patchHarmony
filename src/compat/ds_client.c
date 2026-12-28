// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <asm/barrier.h>

#include "core.h"
#include "hint.h"
#include "ds_client.h"

#define DS_CLIENT_NONGKI_SCAN_BACK	(8UL * 1024 * 1024)
#define DS_CLIENT_NONGKI_SCAN_FWD	(8UL * 1024 * 1024)

static const char *ds_client_mod_name = "droid_lkm_sub";
static const struct ds_host_api *ds_client_api;

typedef const struct ds_host_api *(*ds_host_api_v1_fn)(void);

static __nocfi noinline unsigned long ds_client_lookup_v1(void)
{
	if (!kallrecon_klp)
		return 0;
	return kallrecon_klp("droid_lkm:droid_lkm_host_api_v1");
}

static __nocfi noinline const struct ds_host_api *
ds_client_call_v1(ds_host_api_v1_fn fn)
{
	return fn();
}

static __nocfi noinline int ds_client_call_bind(const struct ds_host_api *api,
						struct module *owner,
						const char *name)
{
	return api->bind(owner, name);
}

static __nocfi noinline bool
ds_client_call_unbind(const struct ds_host_api *api, struct module *owner)
{
	return api->unbind(owner);
}

static bool ds_client_api_header_valid(const struct ds_host_api *api,
				       unsigned long entry_addr)
{
	if (!api)
		return false;
	if (api->magic != DS_HOST_API_MAGIC ||
	    api->version != DS_HOST_API_VER ||
	    api->size != sizeof(struct ds_host_api))
		return false;
	if (!api->provider || api->provider == THIS_MODULE)
		return false;
	return within_module(entry_addr, api->provider) &&
	       within_module((unsigned long)api, api->provider);
}

static bool ds_client_api_ops_valid(const struct ds_host_api *api)
{
	return api->bind && api->unbind && api->sym &&
	       api->hook_install_guard && api->hook_install_kprobe_guard &&
	       api->hook_install_slot_guard && api->hook_remove &&
	       api->hook_orig_fallback && api->hook_leave &&
	       api->hook_route_name && api->hook_nosafe_enabled &&
	       api->hk_inspect && api->hk_exec_alloc_near &&
	       api->hk_exec_free && api->hk_write_kernel &&
	       api->rodata_map && api->rodata_unmap && api->write_ptr &&
	       api->va_to_pa && api->va_writable &&
	       api->layout_init && api->layout_report &&
	       api->layout_verified && api->state_name &&
	       api->ti_btf_available && api->ti_struct_size &&
	       api->ti_member_offset && api->userns_native_source &&
	       api->ns_kind_register && api->ns_kind_unregister &&
	       api->pidns_detach_user_ns &&
	       api->status_cb_register && api->status_cb_unregister;
}

int ds_client_init(const char *mod_name)
{
	const struct ds_host_api *api = NULL;
	unsigned long v1_addr;
	int err;

	if (mod_name)
		ds_client_mod_name = mod_name;

	find_kallsyms_base();
	if (!klnum_val || !kallrecon_klp) {
		enum kallrecon_fail reason = kallrecon_fail_reason();

		if (reason == KALLRECON_NO_OFFSETS ||
		    (reason == KALLRECON_OK && !kloffs_addr && kltable_addr)) {
			struct kallrecon_hint hint = {
				.scan_back = DS_CLIENT_NONGKI_SCAN_BACK,
				.scan_fwd = DS_CLIENT_NONGKI_SCAN_FWD,
			};

			pr_warn("[W] [%s] kallsyms default scan failed (reason=%d), widening scan window to 8MiB\n",
				ds_client_mod_name, reason);
			kallrecon_supply(&hint);
			kallrecon_retry();
		}
	}
	if (!klnum_val || !kallrecon_klp) {
		pr_err("[E] [%s] kallsyms recovery failed\n", ds_client_mod_name);
		return -ENODATA;
	}

	rcu_read_lock();
	v1_addr = ds_client_lookup_v1();
	if (v1_addr)
		api = ds_client_call_v1((ds_host_api_v1_fn)v1_addr);
	rcu_read_unlock();

	if (!v1_addr) {
		pr_err("[E] [%s] droid_lkm not loaded (host API symbol missing)\n",
		       ds_client_mod_name);
		return -ENOENT;
	}
	if (!api) {
		pr_err("[E] [%s] droid_lkm host API unavailable\n",
		       ds_client_mod_name);
		return -EAGAIN;
	}
	if (!ds_client_api_header_valid(api, v1_addr) ||
	    !ds_client_api_ops_valid(api)) {
		pr_err("[E] [%s] droid_lkm host API mismatch\n",
		       ds_client_mod_name);
		if (api->provider && api->provider != THIS_MODULE)
			module_put(api->provider);
		return -EINVAL;
	}

	err = ds_client_call_bind(api, THIS_MODULE, ds_client_mod_name);
	if (err) {
		pr_err("[E] [%s] droid_lkm host bind failed: %d\n",
		       ds_client_mod_name, err);
		module_put(api->provider);
		return err;
	}

	WRITE_ONCE(ds_client_api, api);
	smp_wmb();
	return 0;
}

void ds_client_exit(void)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);
	struct module *provider;
	bool put_provider;

	if (!api)
		return;

	provider = api->provider;
	put_provider = ds_client_call_unbind(api, THIS_MODULE);
	WRITE_ONCE(ds_client_api, NULL);
	smp_wmb();

	if (put_provider && provider)
		module_put(provider);
}

__nocfi noinline unsigned long ds_client_sym(const char *name)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api || !name)
		return 0;
	return api->sym(name);
}

int ds_client_bind_syms(const struct ds_compat_sym *tab, unsigned int count)
{
	unsigned int i, missing = 0;

	for (i = 0; i < count; i++) {
		unsigned long addr = ds_client_sym(tab[i].name);

		*tab[i].slot = (void *)addr;
		if (!addr)
			missing++;
	}
	if (!missing)
		return 0;

	pr_info("[I] [%s] %u/%u kernel symbols absent:",
		ds_client_mod_name, missing, count);
	for (i = 0; i < count; i++) {
		if (!*tab[i].slot)
			pr_cont(" %s", tab[i].name);
	}
	pr_cont("\n");
	return missing;
}

__nocfi noinline int
ds_client_hook_install_guard_owner(struct ds_host_hook *h,
				   struct module *owner, const char *sym,
				   const char *wrap, enum ds_hook_guard guard,
				   u32 flags, void **orig)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return -ENODEV;
	return api->hook_install_guard(h, owner ? owner : THIS_MODULE, sym,
				       wrap, guard, flags, orig);
}

int ds_client_hook_install_guard_flags(struct ds_host_hook *h,
				       const char *sym, const char *wrap,
				       enum ds_hook_guard guard, u32 flags,
				       void **orig)
{
	return ds_client_hook_install_guard_owner(h, THIS_MODULE, sym, wrap,
						  guard, flags, orig);
}

int ds_client_hook_install_guard(struct ds_host_hook *h, const char *sym,
				 const char *wrap, enum ds_hook_guard guard,
				 void **orig)
{
	return ds_client_hook_install_guard_flags(h, sym, wrap, guard, 0, orig);
}

__nocfi noinline int
ds_client_hook_install_kprobe_guard(struct ds_host_hook *h, const char *sym,
				    const char *wrap, enum ds_hook_guard guard,
				    void **orig)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return -ENODEV;
	return api->hook_install_kprobe_guard(h, THIS_MODULE, sym, wrap, guard,
					      orig);
}

__nocfi noinline int
ds_client_hook_install_slot_guard_owner(struct ds_host_hook *h,
					struct module *owner, void **slot,
					const void *repl, const char *sym,
					const char *wrap,
					enum ds_hook_guard guard, void **orig)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return -ENODEV;
	return api->hook_install_slot_guard(h, owner ? owner : THIS_MODULE,
					    slot, repl, sym, wrap, guard, orig);
}

int ds_client_hook_install_slot_guard(struct ds_host_hook *h, void **slot,
				      const void *repl, const char *sym,
				      const char *wrap,
				      enum ds_hook_guard guard, void **orig)
{
	return ds_client_hook_install_slot_guard_owner(h, THIS_MODULE, slot,
						       repl, sym, wrap, guard,
						       orig);
}

__nocfi noinline int ds_client_hook_remove_owner(struct ds_host_hook *h,
						 struct module *owner)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return -ENODEV;
	return api->hook_remove(h, owner ? owner : THIS_MODULE);
}

int ds_client_hook_remove(struct ds_host_hook *h)
{
	return ds_client_hook_remove_owner(h, THIS_MODULE);
}

__nocfi noinline unsigned long
ds_client_hook_orig_fallback(const struct ds_host_hook *h)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return h ? READ_ONCE(h->orig) : 0;
	return api->hook_orig_fallback(h);
}

__nocfi noinline void ds_client_hook_leave_slow(struct ds_host_hook *h)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (api)
		api->hook_leave(h);
}

__nocfi noinline const char *ds_client_hook_route_name(enum ds_hook_route route)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return "?";
	return api->hook_route_name(route);
}

__nocfi noinline bool ds_client_hook_nosafe_enabled(void)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return false;
	return api->hook_nosafe_enabled();
}

__nocfi noinline int ds_client_hk_inspect(const char *sym, unsigned long addr,
					  u32 flags,
					  struct hk_inspect_info *out)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return -ENODEV;
	return api->hk_inspect(sym, addr, flags, out);
}

__nocfi noinline void *ds_client_hk_exec_alloc_near(size_t size,
						    unsigned long target)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return NULL;
	return api->hk_exec_alloc_near(size, target);
}

__nocfi noinline void ds_client_hk_exec_free(void *mem, size_t size)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (api)
		api->hk_exec_free(mem, size);
}

__nocfi noinline int ds_client_hk_write_kernel(void *dst, const void *src,
					       size_t len)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return -ENODEV;
	return api->hk_write_kernel(dst, src, len);
}

__nocfi noinline int ds_client_rodata_map(void *dst, size_t len,
					  struct ds_compat_rodata_map *m)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return -ENODEV;
	return api->rodata_map(dst, len, m);
}

__nocfi noinline void ds_client_rodata_unmap(struct ds_compat_rodata_map *m)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (api)
		api->rodata_unmap(m);
}

__nocfi noinline int ds_client_write_ptr(void *dst, unsigned long val)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return -ENODEV;
	return api->write_ptr(dst, val);
}

__nocfi noinline unsigned long ds_client_va_to_pa(unsigned long va)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return 0;
	return api->va_to_pa(va);
}

__nocfi noinline bool ds_client_va_writable(unsigned long va)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return false;
	return api->va_writable(va);
}

__nocfi noinline bool ds_client_layout_init(struct ds_compat_layout *l)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return false;
	return api->layout_init(l);
}

__nocfi noinline void ds_client_layout_report(struct ds_compat_layout *l)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (api)
		api->layout_report(l);
}

__nocfi noinline bool ds_client_layout_verified(u8 state)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return false;
	return api->layout_verified(state);
}

__nocfi noinline const char *ds_client_state_name(u8 state)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return "?";
	return api->state_name(state);
}

__nocfi noinline bool ds_client_ti_btf_available(void)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return false;
	return api->ti_btf_available();
}

__nocfi noinline int ds_client_ti_struct_size(const char *type_name,
					      u32 *size_out)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return -ENODEV;
	return api->ti_struct_size(type_name, size_out);
}

__nocfi noinline int ds_client_ti_member_offset(const char *type_name,
						const char *member_name,
						u32 *off_out, u32 *size_out)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return -ENODEV;
	return api->ti_member_offset(type_name, member_name, off_out, size_out);
}

__nocfi noinline const char *ds_client_userns_native_source(void)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return NULL;
	return api->userns_native_source();
}

__nocfi noinline int
ds_client_ns_kind_register(const struct droid_lkm_ns_kind_reg *kind)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api)
		return -ENODEV;
	return api->ns_kind_register(kind);
}

__nocfi noinline void
ds_client_ns_kind_unregister(const struct droid_lkm_ns_kind_reg *kind)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (api)
		api->ns_kind_unregister(kind);
}

__nocfi noinline void
ds_client_pidns_detach_user_ns(struct user_namespace *uns)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (api)
		api->pidns_detach_user_ns(uns);
}

__nocfi noinline int ds_client_status_cb_register(dlm_status_cb_t cb)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (!api) {
		return -ENODEV;
	}
	return api->status_cb_register(cb);
}

__nocfi noinline void ds_client_status_cb_unregister(dlm_status_cb_t cb)
{
	const struct ds_host_api *api = READ_ONCE(ds_client_api);

	if (api) {
		api->status_cb_unregister(cb);
	}
}
