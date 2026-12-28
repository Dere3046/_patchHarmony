// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <asm/barrier.h>

#include "ds_client.h"
#include "misc.h"
#include "misc_api.h"
#include "misc_proc.h"
#include "misc_svc.h"

struct dlm_hook_impl {
	struct ds_host_hook host;
	struct list_head api_node;
	struct dlm_hook *handle;
	struct module *owner;
};

struct dlm_consumer {
	struct list_head node;
	struct module *owner;
	u32 feat_mask;
};

static DEFINE_MUTEX(dlm_api_lock);
static DEFINE_MUTEX(dlm_hook_lock);
static DEFINE_MUTEX(dlm_status_cb_lock);

static LIST_HEAD(dlm_api_hooks);
static LIST_HEAD(dlm_api_consumers);

static bool dlm_api_ready;
static u32 dlm_api_active_mask;
static dlm_status_cb_t dlm_status_cb_cur;
static struct module *dlm_status_cb_owner;

static DROID_LKM_ENTRY __nocfi noinline unsigned long
dlm_api_sym(const char *name)
{
	return ds_client_sym(name);
}

static int dlm_hook_begin(struct dlm_hook *h, struct module *owner,
			  enum dlm_hook_guard guard,
			  struct dlm_hook_impl **impl_out)
{
	struct dlm_hook_impl *impl;

	if (!h || !owner || owner == THIS_MODULE)
		return -EINVAL;

	impl = kzalloc(sizeof(*impl), GFP_KERNEL);
	if (!impl)
		return -ENOMEM;

	INIT_LIST_HEAD(&impl->api_node);
	impl->handle = h;
	impl->owner = owner;

	mutex_lock(&dlm_hook_lock);
	if (READ_ONCE(h->live) || READ_ONCE(h->impl)) {
		mutex_unlock(&dlm_hook_lock);
		kfree(impl);
		return -EALREADY;
	}

	WRITE_ONCE(h->impl, impl);
	WRITE_ONCE(h->needs_leave, guard == DLM_HOOK_GUARD_TASK);
	smp_wmb();

	*impl_out = impl;
	return 0;
}

static void dlm_hook_finish_locked(struct dlm_hook *h,
				   struct dlm_hook_impl *impl, int ret)
{
	if (!ret) {
		WRITE_ONCE(h->addr, READ_ONCE(impl->host.addr));
		WRITE_ONCE(h->orig, READ_ONCE(impl->host.orig));
		WRITE_ONCE(h->route, READ_ONCE(impl->host.route));
		WRITE_ONCE(h->needs_leave, READ_ONCE(impl->host.needs_leave));
		smp_wmb();
		WRITE_ONCE(h->live, true);
		list_add_tail(&impl->api_node, &dlm_api_hooks);
		return;
	}

	WRITE_ONCE(h->live, false);
	WRITE_ONCE(h->needs_leave, false);
	WRITE_ONCE(h->impl, NULL);
	smp_wmb();
	kfree(impl);
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_hook_install_guard(struct dlm_hook *h, struct module *owner,
			   const char *sym, const char *wrap,
			   enum dlm_hook_guard guard, void **orig)
{
	struct dlm_hook_impl *impl;
	int ret;

	if (!sym || !wrap)
		return -EINVAL;

	ret = dlm_hook_begin(h, owner, guard, &impl);
	if (ret)
		return ret;

	ret = ds_client_hook_install_guard_owner(&impl->host, owner, sym, wrap,
						 (enum ds_hook_guard)guard, 0,
						 orig);
	dlm_hook_finish_locked(h, impl, ret);
	mutex_unlock(&dlm_hook_lock);
	return ret;
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_hook_install_slot_guard(struct dlm_hook *h, struct module *owner,
				void **slot, const void *repl,
				const char *sym, const char *wrap,
				enum dlm_hook_guard guard, void **orig)
{
	struct dlm_hook_impl *impl;
	int ret;

	if (!sym || !wrap)
		return -EINVAL;

	ret = dlm_hook_begin(h, owner, guard, &impl);
	if (ret)
		return ret;

	ret = ds_client_hook_install_slot_guard_owner(&impl->host, owner, slot,
						      repl, sym, wrap,
						      (enum ds_hook_guard)guard,
						      orig);
	dlm_hook_finish_locked(h, impl, ret);
	mutex_unlock(&dlm_hook_lock);
	return ret;
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_hook_remove(struct dlm_hook *h)
{
	struct dlm_hook_impl *impl;
	int ret;

	if (!h)
		return -EINVAL;

	mutex_lock(&dlm_hook_lock);
	impl = READ_ONCE(h->impl);
	if (!impl) {
		mutex_unlock(&dlm_hook_lock);
		return -EINVAL;
	}

	ret = ds_client_hook_remove_owner(&impl->host, impl->owner);
	if (ret) {
		mutex_unlock(&dlm_hook_lock);
		return ret;
	}

	WRITE_ONCE(h->live, false);
	WRITE_ONCE(h->needs_leave, false);
	WRITE_ONCE(h->impl, NULL);
	list_del_init(&impl->api_node);
	mutex_unlock(&dlm_hook_lock);

	synchronize_rcu();
	kfree(impl);
	return 0;
}

static unsigned int dlm_api_cleanup_owner_hooks(struct module *owner)
{
	struct dlm_hook_impl *impl, *tmp;
	unsigned int remaining = 0;
	LIST_HEAD(freed);

	mutex_lock(&dlm_hook_lock);
	list_for_each_entry_safe(impl, tmp, &dlm_api_hooks, api_node) {
		if (impl->owner != owner)
			continue;
		if (ds_client_hook_remove_owner(&impl->host, owner)) {
			remaining++;
			continue;
		}
		if (impl->handle) {
			WRITE_ONCE(impl->handle->live, false);
			WRITE_ONCE(impl->handle->needs_leave, false);
			WRITE_ONCE(impl->handle->impl, NULL);
		}
		list_move_tail(&impl->api_node, &freed);
	}
	mutex_unlock(&dlm_hook_lock);

	if (!list_empty(&freed)) {
		synchronize_rcu();
		list_for_each_entry_safe(impl, tmp, &freed, api_node) {
			list_del_init(&impl->api_node);
			kfree(impl);
		}
	}
	return remaining;
}

static DROID_LKM_ENTRY __nocfi noinline unsigned long
dlm_api_hook_orig_fallback(const struct dlm_hook *h)
{
	struct dlm_hook_impl *impl;

	if (!h)
		return 0;
	impl = READ_ONCE(h->impl);
	if (impl)
		return ds_client_hook_orig_fallback(&impl->host);
	return READ_ONCE(h->orig);
}

static DROID_LKM_ENTRY __nocfi noinline void
dlm_api_hook_leave(struct dlm_hook *h)
{
	struct dlm_hook_impl *impl;

	if (!h)
		return;
	impl = READ_ONCE(h->impl);
	if (impl)
		ds_client_hook_leave_slow(&impl->host);
}

static DROID_LKM_ENTRY __nocfi noinline const char *
dlm_api_hook_route_name(enum dlm_hook_route route)
{
	return ds_client_hook_route_name((enum ds_hook_route)route);
}

static DROID_LKM_ENTRY __nocfi noinline unsigned long
dlm_api_va_to_pa(unsigned long va)
{
	return ds_client_va_to_pa(va);
}

static DROID_LKM_ENTRY __nocfi noinline bool
dlm_api_va_writable(unsigned long va)
{
	return ds_client_va_writable(va);
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_rodata_map(void *dst, size_t len, struct ds_compat_rodata_map *m)
{
	return ds_client_rodata_map(dst, len, m);
}

static DROID_LKM_ENTRY __nocfi noinline void
dlm_api_rodata_unmap(struct ds_compat_rodata_map *m)
{
	ds_client_rodata_unmap(m);
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_write_ptr(void *dst, unsigned long val)
{
	return ds_client_write_ptr(dst, val);
}

static DROID_LKM_ENTRY __nocfi noinline bool
dlm_api_ti_layout_init(struct ds_compat_layout *l)
{
	return ds_client_layout_init(l);
}

static DROID_LKM_ENTRY __nocfi noinline void
dlm_api_ti_layout_report(struct ds_compat_layout *l)
{
	ds_client_layout_report(l);
}

static DROID_LKM_ENTRY __nocfi noinline bool
dlm_api_ti_layout_verified(u8 state)
{
	return ds_client_layout_verified(state);
}

static DROID_LKM_ENTRY __nocfi noinline bool
dlm_api_ti_btf_available(void)
{
	return ds_client_ti_btf_available();
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_ti_struct_size(const char *type_name, u32 *size_out)
{
	return ds_client_ti_struct_size(type_name, size_out);
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_ti_member_offset(const char *type_name, const char *member_name,
			 u32 *off_out, u32 *size_out)
{
	return ds_client_ti_member_offset(type_name, member_name, off_out,
					  size_out);
}

static DROID_LKM_ENTRY __nocfi noinline void
dlm_api_report(struct module *owner, const char *name,
	       const char *state, const char *detail)
{
	droid_lkm_misc_report_owned(owner ? owner : THIS_MODULE, name, state,
				    detail);
}

static DROID_LKM_ENTRY __nocfi noinline void
dlm_api_report_live(struct module *owner, const char *name,
		    const char *state, void (*live)(char *buf, size_t size))
{
	droid_lkm_misc_report_live_owned(owner ? owner : THIS_MODULE, name,
					 state, live);
}

static DROID_LKM_ENTRY __nocfi noinline unsigned int
dlm_api_report_count(const char *state)
{
	return droid_lkm_misc_report_count_raw(state);
}

static DROID_LKM_ENTRY __nocfi noinline const char *
dlm_api_userns_native_source(void)
{
	return ds_client_userns_native_source();
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_ns_kind_register(const struct droid_lkm_ns_kind_reg *kind)
{
	return ds_client_ns_kind_register(kind);
}

static DROID_LKM_ENTRY __nocfi noinline void
dlm_api_ns_kind_unregister(const struct droid_lkm_ns_kind_reg *kind)
{
	ds_client_ns_kind_unregister(kind);
}

static DROID_LKM_ENTRY __nocfi noinline void
dlm_api_pidns_detach_user_ns(struct user_namespace *uns)
{
	ds_client_pidns_detach_user_ns(uns);
}

static DROID_LKM_ENTRY __nocfi noinline bool dlm_api_verbose(void)
{
	return droid_lkm_misc_verbose;
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_status_cb_register(struct module *owner, dlm_status_cb_t cb)
{
	int ret;

	if (!owner || owner == THIS_MODULE || !cb) {
		return -EINVAL;
	}

	mutex_lock(&dlm_status_cb_lock);
	if (dlm_status_cb_cur &&
	    (dlm_status_cb_cur != cb || dlm_status_cb_owner != owner)) {
		mutex_unlock(&dlm_status_cb_lock);
		return -EBUSY;
	}
	ret = ds_client_status_cb_register(cb);
	if (!ret) {
		dlm_status_cb_cur = cb;
		dlm_status_cb_owner = owner;
	}
	mutex_unlock(&dlm_status_cb_lock);
	return ret;
}

static DROID_LKM_ENTRY __nocfi noinline void
dlm_api_status_cb_unregister(struct module *owner, dlm_status_cb_t cb)
{
	if (!owner || owner == THIS_MODULE || !cb) {
		return;
	}

	mutex_lock(&dlm_status_cb_lock);
	if (dlm_status_cb_owner == owner && dlm_status_cb_cur == cb) {
		dlm_status_cb_cur = NULL;
		dlm_status_cb_owner = NULL;
		ds_client_status_cb_unregister(cb);
	}
	mutex_unlock(&dlm_status_cb_lock);
}

static void dlm_api_cleanup_owner_status_cb(struct module *owner)
{
	dlm_status_cb_t cur;

	mutex_lock(&dlm_status_cb_lock);
	if (dlm_status_cb_owner == owner && dlm_status_cb_cur) {
		cur = dlm_status_cb_cur;
		dlm_status_cb_cur = NULL;
		dlm_status_cb_owner = NULL;
		ds_client_status_cb_unregister(cur);
	}
	mutex_unlock(&dlm_status_cb_lock);
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_bind(struct module *owner, u32 feat_mask)
{
	struct dlm_consumer *c, *existing;

	if (!owner || owner == THIS_MODULE)
		return -EINVAL;
	if (!feat_mask || (feat_mask & ~DLM_FEAT_ALL))
		return -EINVAL;

	c = kzalloc(sizeof(*c), GFP_KERNEL);
	if (!c)
		return -ENOMEM;

	mutex_lock(&dlm_api_lock);
	if (!smp_load_acquire(&dlm_api_ready)) {
		mutex_unlock(&dlm_api_lock);
		kfree(c);
		return -EAGAIN;
	}
	if (dlm_api_active_mask & feat_mask) {
		mutex_unlock(&dlm_api_lock);
		kfree(c);
		return -EBUSY;
	}
	list_for_each_entry(existing, &dlm_api_consumers, node) {
		if (existing->owner == owner) {
			mutex_unlock(&dlm_api_lock);
			kfree(c);
			return -EALREADY;
		}
	}

	c->owner = owner;
	c->feat_mask = feat_mask;
	list_add_tail(&c->node, &dlm_api_consumers);
	dlm_api_active_mask |= feat_mask;
	mutex_unlock(&dlm_api_lock);
	return 0;
}

static DROID_LKM_ENTRY __nocfi noinline bool
dlm_api_unbind(struct module *owner)
{
	struct dlm_consumer *c, *found = NULL;
	unsigned int remaining;

	if (!owner || owner == THIS_MODULE)
		return false;

	remaining = dlm_api_cleanup_owner_hooks(owner);
	if (remaining) {
		droid_lkm_misc_err("%s left %u unremovable hook(s) keeping relay pinned\n",
				   owner->name, remaining);
		return false;
	}

	dlm_api_cleanup_owner_status_cb(owner);
	droid_lkm_misc_report_clear_owner(owner);

	mutex_lock(&dlm_api_lock);
	list_for_each_entry(c, &dlm_api_consumers, node) {
		if (c->owner == owner) {
			found = c;
			list_del(&c->node);
			dlm_api_active_mask &= ~c->feat_mask;
			break;
		}
	}
	mutex_unlock(&dlm_api_lock);

	if (found) {
		kfree(found);
		return true;
	}
	return false;
}

static struct droid_lkm_misc_api dlm_api_table = {
	.magic			= DROID_LKM_MISC_API_MAGIC,
	.version		= DROID_LKM_MISC_API_VER,
	.size			= sizeof(struct droid_lkm_misc_api),
	.bind			= dlm_api_bind,
	.unbind			= dlm_api_unbind,
	.sym			= dlm_api_sym,
	.hook_install_guard	= dlm_api_hook_install_guard,
	.hook_install_slot_guard = dlm_api_hook_install_slot_guard,
	.hook_remove		= dlm_api_hook_remove,
	.hook_orig_fallback	= dlm_api_hook_orig_fallback,
	.hook_leave		= dlm_api_hook_leave,
	.hook_route_name	= dlm_api_hook_route_name,
	.va_to_pa		= dlm_api_va_to_pa,
	.va_writable		= dlm_api_va_writable,
	.rodata_map		= dlm_api_rodata_map,
	.rodata_unmap		= dlm_api_rodata_unmap,
	.write_ptr		= dlm_api_write_ptr,
	.ti_layout_init		= dlm_api_ti_layout_init,
	.ti_layout_report	= dlm_api_ti_layout_report,
	.ti_layout_verified	= dlm_api_ti_layout_verified,
	.ti_btf_available	= dlm_api_ti_btf_available,
	.ti_struct_size		= dlm_api_ti_struct_size,
	.ti_member_offset	= dlm_api_ti_member_offset,
	.report			= dlm_api_report,
	.report_live		= dlm_api_report_live,
	.report_count		= dlm_api_report_count,
	.userns_native_source	= dlm_api_userns_native_source,
	.ns_kind_register	= dlm_api_ns_kind_register,
	.ns_kind_unregister	= dlm_api_ns_kind_unregister,
	.pidns_detach_user_ns	= dlm_api_pidns_detach_user_ns,
	.verbose		= dlm_api_verbose,
	.status_cb_register	= dlm_api_status_cb_register,
	.status_cb_unregister	= dlm_api_status_cb_unregister,
};

DROID_LKM_ENTRY __nocfi noinline const struct droid_lkm_misc_api *
droid_lkm_misc_api_v1(void)
{
	if (!smp_load_acquire(&dlm_api_ready))
		return NULL;
	if (!try_module_get(THIS_MODULE))
		return NULL;
	return &dlm_api_table;
}

void dlm_api_init(void)
{
	mutex_lock(&dlm_api_lock);
	dlm_api_table.provider = THIS_MODULE;
	smp_store_release(&dlm_api_ready, true);
	mutex_unlock(&dlm_api_lock);
}

void dlm_api_shutdown(void)
{
	mutex_lock(&dlm_api_lock);
	smp_store_release(&dlm_api_ready, false);
	mutex_unlock(&dlm_api_lock);
}

unsigned long dlm_sym(const char *name)
{
	return ds_client_sym(name);
}

void dlm_report(const char *name, const char *state, const char *detail)
{
	dlm_api_report(THIS_MODULE, name, state, detail);
}
