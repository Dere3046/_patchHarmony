// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 *
 * Provider side of the droid_lkm_misc service API: wraps HooKern (ds_hook),
 * Type_info (ti / ds_compat_layout), rodata mapping, symbol lookup, and
 * control-plane status reporting for both built-in features and standalone
 * consumer modules.
 */

#include <linux/bitops.h>
#include <linux/bug.h>
#include <linux/err.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <asm/barrier.h>

#include "btf.h"
#include "ds_compat.h"
#include "ds_hook.h"
#include "ds_userns.h"
#include "hk_patch.h"
#include "misc.h"
#include "misc_api.h"
#include "misc_proc.h"
#include "misc_svc.h"
#include "type_info.h"

struct dlm_hook_impl {
	struct ds_hook ds;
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
static DEFINE_MUTEX(dlm_ti_lock);

static LIST_HEAD(dlm_api_hooks);
static LIST_HEAD(dlm_api_pending_hooks);
static LIST_HEAD(dlm_api_consumers);

static bool dlm_api_ready;
static u32 dlm_api_builtin_mask;
static u32 dlm_api_active_mask;

static void dlm_api_ensure_ti(void)
{
	struct ti_resolver res = { .name_to_addr = ds_compat_sym };

	if (ti_ready())
		return;

	mutex_lock(&dlm_ti_lock);
	if (!ti_ready())
		(void)ti_init(&res);
	mutex_unlock(&dlm_ti_lock);
}

static void dlm_api_discard_failed_impl(struct dlm_hook_impl *impl)
{
	/*
	 * If HooKern could not restore original bytes it leaves the hook in
	 * HK_HOOK_PENDING linked on its global lists; keep impl alive until
	 * hk_env_exit() instead of freeing memory still referenced by HooKern.
	 */
	if (READ_ONCE(impl->ds.hook.state) == HK_HOOK_PENDING) {
		impl->handle = NULL;
		list_add_tail(&impl->api_node, &dlm_api_pending_hooks);
		return;
	}
	kfree(impl);
}

static DROID_LKM_ENTRY __nocfi noinline unsigned long
dlm_api_sym(const char *name)
{
	return ds_compat_sym(name);
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_hook_install_guard(struct dlm_hook *h, struct module *owner,
			   const char *sym, const char *wrap,
			   enum dlm_hook_guard guard, void **orig)
{
	struct module *eff_owner = owner ? owner : THIS_MODULE;
	struct dlm_hook_impl *impl;
	int ret;

	BUILD_BUG_ON((int)DLM_HOOK_NONE != (int)DS_HOOK_NONE);
	BUILD_BUG_ON((int)DLM_HOOK_SLOT != (int)DS_HOOK_SLOT);
	BUILD_BUG_ON((int)DLM_HOOK_TEXT != (int)DS_HOOK_TEXT);
	BUILD_BUG_ON((int)DLM_HOOK_KPROBE != (int)DS_HOOK_KPROBE);
	BUILD_BUG_ON((int)DLM_HOOK_GUARD_TASK != (int)DS_HOOK_GUARD_TASK);
	BUILD_BUG_ON((int)DLM_HOOK_GUARD_CALLER != (int)DS_HOOK_GUARD_CALLER);

	if (!h || !sym || !wrap)
		return -EINVAL;

	impl = kzalloc(sizeof(*impl), GFP_KERNEL);
	if (!impl)
		return -ENOMEM;

	INIT_LIST_HEAD(&impl->api_node);
	impl->handle = h;
	impl->owner = eff_owner;

	mutex_lock(&dlm_hook_lock);
	if (READ_ONCE(h->live) || READ_ONCE(h->impl)) {
		mutex_unlock(&dlm_hook_lock);
		kfree(impl);
		return -EALREADY;
	}

	/*
	 * Publish impl and conservative task-guard leave flag before arming so
	 * a concurrent wrapper hit during kprobe registration never skips leave.
	 */
	memset(h, 0, sizeof(*h));
	WRITE_ONCE(h->impl, impl);
	WRITE_ONCE(h->needs_leave, guard == DLM_HOOK_GUARD_TASK);
	smp_wmb();

	ret = ds_hook_install_guard_owner(&impl->ds, eff_owner, sym, wrap,
					  (enum ds_hook_guard)guard, 0, orig);
	if (ret) {
		WRITE_ONCE(h->live, false);
		WRITE_ONCE(h->needs_leave, false);
		WRITE_ONCE(h->route, DLM_HOOK_NONE);
		WRITE_ONCE(h->impl, NULL);
		smp_wmb();
		if (READ_ONCE(impl->ds.hook.state) == HK_HOOK_PENDING) {
			dlm_api_discard_failed_impl(impl);
			mutex_unlock(&dlm_hook_lock);
		} else {
			mutex_unlock(&dlm_hook_lock);
			/* Wait for any RCU reader that observed pre-arm h->impl. */
			synchronize_rcu();
			kfree(impl);
		}
		return ret;
	}

	WRITE_ONCE(h->addr, impl->ds.addr);
	WRITE_ONCE(h->orig, impl->ds.orig);
	WRITE_ONCE(h->route, (u8)impl->ds.route);
	WRITE_ONCE(h->needs_leave, ds_hook_needs_task_guard(&impl->ds));
	WRITE_ONCE(h->live, true);
	smp_wmb();

	list_add_tail(&impl->api_node, &dlm_api_hooks);
	mutex_unlock(&dlm_hook_lock);
	return 0;
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_hook_install_slot_guard(struct dlm_hook *h, struct module *owner,
				void **slot, const void *repl,
				const char *sym, const char *wrap,
				enum dlm_hook_guard guard, void **orig)
{
	struct module *eff_owner = owner ? owner : THIS_MODULE;
	struct dlm_hook_impl *impl;
	int ret;

	if (!h || !sym || !wrap)
		return -EINVAL;

	impl = kzalloc(sizeof(*impl), GFP_KERNEL);
	if (!impl)
		return -ENOMEM;

	INIT_LIST_HEAD(&impl->api_node);
	impl->handle = h;
	impl->owner = eff_owner;

	mutex_lock(&dlm_hook_lock);
	if (READ_ONCE(h->live) || READ_ONCE(h->impl)) {
		mutex_unlock(&dlm_hook_lock);
		kfree(impl);
		return -EALREADY;
	}

	memset(h, 0, sizeof(*h));
	WRITE_ONCE(h->impl, impl);
	WRITE_ONCE(h->needs_leave, guard == DLM_HOOK_GUARD_TASK);
	smp_wmb();

	ret = ds_hook_install_slot_guard_owner(&impl->ds, eff_owner, slot, repl,
					       sym, wrap,
					       (enum ds_hook_guard)guard, orig);
	if (ret) {
		WRITE_ONCE(h->live, false);
		WRITE_ONCE(h->needs_leave, false);
		WRITE_ONCE(h->route, DLM_HOOK_NONE);
		WRITE_ONCE(h->impl, NULL);
		smp_wmb();
		if (READ_ONCE(impl->ds.hook.state) == HK_HOOK_PENDING) {
			dlm_api_discard_failed_impl(impl);
			mutex_unlock(&dlm_hook_lock);
		} else {
			mutex_unlock(&dlm_hook_lock);
			/* Wait for any RCU reader that observed pre-arm h->impl. */
			synchronize_rcu();
			kfree(impl);
		}
		return ret;
	}

	WRITE_ONCE(h->addr, impl->ds.addr);
	WRITE_ONCE(h->orig, impl->ds.orig);
	WRITE_ONCE(h->route, (u8)impl->ds.route);
	WRITE_ONCE(h->needs_leave, ds_hook_needs_task_guard(&impl->ds));
	WRITE_ONCE(h->live, true);
	smp_wmb();

	list_add_tail(&impl->api_node, &dlm_api_hooks);
	mutex_unlock(&dlm_hook_lock);
	return 0;
}

/*
 * Two-phase hook teardown (caller holds dlm_hook_lock):
 *   1. For inline/kprobe routes, disable first so no new calls enter the
 *      wrapper, clear h->impl/h->needs_leave, and wait an RCU grace period so
 *      all in-flight RCU readers of h->impl finish BEFORE ds_hook_remove()
 *      calls xa_destroy() and before kfree(impl).
 *   2. For slot routes (no xarray), ds_hook_remove() restores the slot and
 *      runs synchronize_rcu(); we then clear h->impl and wait an RCU grace
 *      period before kfree(impl).
 */
static int dlm_api_hook_remove_locked(struct dlm_hook *h,
				      struct dlm_hook_impl *impl)
{
	int ret;

	if (impl->ds.route != DS_HOOK_SLOT) {
		ret = hk_hook_disable(&impl->ds.hook);
		if (ret)
			return ret;

		if (h) {
			WRITE_ONCE(h->live, false);
			WRITE_ONCE(h->needs_leave, false);
			WRITE_ONCE(h->route, DLM_HOOK_NONE);
			WRITE_ONCE(h->impl, NULL);
		}
		smp_wmb();
		synchronize_rcu();

		ret = ds_hook_remove(&impl->ds);
		if (ret)
			return ret;
	} else {
		ret = ds_hook_remove(&impl->ds);
		if (ret)
			return ret;

		if (h) {
			WRITE_ONCE(h->live, false);
			WRITE_ONCE(h->needs_leave, false);
			WRITE_ONCE(h->route, DLM_HOOK_NONE);
			WRITE_ONCE(h->impl, NULL);
		}
		smp_wmb();
		synchronize_rcu();
	}

	list_del_init(&impl->api_node);
	impl->handle = NULL;
	return 0;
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
	if (!impl || !READ_ONCE(h->live)) {
		mutex_unlock(&dlm_hook_lock);
		return -EINVAL;
	}

	ret = dlm_api_hook_remove_locked(h, impl);
	mutex_unlock(&dlm_hook_lock);
	if (ret)
		return ret;

	kfree(impl);
	return 0;
}

static DROID_LKM_ENTRY __nocfi noinline unsigned long
dlm_api_hook_orig_fallback(const struct dlm_hook *h)
{
	struct dlm_hook_impl *impl;
	unsigned long orig;

	if (!h)
		return 0;

	rcu_read_lock();
	impl = READ_ONCE(h->impl);
	orig = impl ? ds_hook_orig_fallback(&impl->ds) : READ_ONCE(h->orig);
	rcu_read_unlock();
	return orig;
}

static DROID_LKM_ENTRY __nocfi noinline void
dlm_api_hook_leave(struct dlm_hook *h)
{
	struct dlm_hook_impl *impl;

	if (!h)
		return;

	rcu_read_lock();
	impl = READ_ONCE(h->impl);
	if (impl)
		ds_hook_leave(&impl->ds);
	rcu_read_unlock();
}

static DROID_LKM_ENTRY __nocfi noinline const char *
dlm_api_hook_route_name(enum dlm_hook_route route)
{
	return ds_hook_route_name((enum ds_hook_route)route);
}

static DROID_LKM_ENTRY __nocfi noinline unsigned long
dlm_api_va_to_pa(unsigned long va)
{
	unsigned long pa = hk_va_walk_pa(va);

	if (!pa)
		pa = hk_va_to_pa(va);
	return pa;
}

static DROID_LKM_ENTRY __nocfi noinline bool
dlm_api_va_writable(unsigned long va)
{
	return hk_va_writable(va);
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_rodata_map(void *dst, size_t len, struct ds_compat_rodata_map *m)
{
	return ds_compat_rodata_map(dst, len, m);
}

static DROID_LKM_ENTRY __nocfi noinline void
dlm_api_rodata_unmap(struct ds_compat_rodata_map *m)
{
	ds_compat_rodata_unmap(m);
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_write_ptr(void *dst, unsigned long val)
{
	return ds_compat_write(dst, val);
}

static DROID_LKM_ENTRY __nocfi noinline bool
dlm_api_ti_layout_init(struct ds_compat_layout *l)
{
	bool ok;

	mutex_lock(&dlm_ti_lock);
	ok = ds_compat_layout_init(l);
	mutex_unlock(&dlm_ti_lock);
	return ok;
}

static DROID_LKM_ENTRY __nocfi noinline void
dlm_api_ti_layout_report(struct ds_compat_layout *l)
{
	ds_compat_layout_report(l);
}

static DROID_LKM_ENTRY __nocfi noinline bool
dlm_api_ti_layout_verified(u8 state)
{
	return ds_compat_layout_verified(state);
}

static DROID_LKM_ENTRY __nocfi noinline bool
dlm_api_ti_btf_available(void)
{
	dlm_api_ensure_ti();
	return ti_ready() && ti_btf_available();
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_ti_struct_size(const char *type_name, u32 *size_out)
{
	u32 tid = 0, sz;

	if (!type_name || !size_out)
		return -EINVAL;

	dlm_api_ensure_ti();
	if (!ti_ready() || !ti_btf_available())
		return -EOPNOTSUPP;
	if (ti_type_by_name(ti_base(), type_name, BIT(BTF_KIND_STRUCT), &tid))
		return -ENOENT;
	sz = ti_type_size(ti_base(), tid);
	if (!sz)
		return -ENOENT;
	*size_out = sz;
	return 0;
}

static DROID_LKM_ENTRY __nocfi noinline int
dlm_api_ti_member_offset(const char *type_name, const char *member_name,
			 u32 *off_out, u32 *size_out)
{
	u32 tid = 0, mtype = 0, bit_off = 0, bit_sz = 0, sz;

	if (!type_name || !member_name || !off_out)
		return -EINVAL;

	dlm_api_ensure_ti();
	if (!ti_ready() || !ti_btf_available())
		return -EOPNOTSUPP;
	if (ti_type_by_name(ti_base(), type_name, BIT(BTF_KIND_STRUCT), &tid))
		return -ENOENT;
	if (ti_member_info(ti_base(), tid, member_name, &mtype, &bit_off, &bit_sz))
		return -ENOENT;
	if (bit_sz || (bit_off & 7U))
		return -EINVAL;
	if (ti_follow(ti_base(), mtype, &mtype))
		return -EINVAL;
	sz = ti_type_size(ti_base(), mtype);
	*off_out = bit_off / 8U;
	if (size_out)
		*size_out = sz;
	return 0;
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
	return ds_compat_userns_source();
}

static DROID_LKM_ENTRY __nocfi noinline bool
dlm_api_verbose(void)
{
	return droid_lkm_misc_verbose;
}

static unsigned int dlm_api_cleanup_owner_hooks(struct module *owner)
{
	LIST_HEAD(freelist);
	struct dlm_hook_impl *impl, *tmp;
	unsigned int remaining = 0;

	mutex_lock(&dlm_hook_lock);
	list_for_each_entry_safe_reverse(impl, tmp, &dlm_api_hooks, api_node) {
		struct dlm_hook *h;

		if (impl->owner != owner)
			continue;

		h = impl->handle;
		impl->handle = NULL;

		if (impl->ds.live) {
			if (!dlm_api_hook_remove_locked(h, impl))
				list_add_tail(&impl->api_node, &freelist);
			else
				remaining++;
		} else {
			if (h) {
				WRITE_ONCE(h->live, false);
				WRITE_ONCE(h->needs_leave, false);
				WRITE_ONCE(h->route, DLM_HOOK_NONE);
				WRITE_ONCE(h->impl, NULL);
			}
			list_move_tail(&impl->api_node, &freelist);
		}
	}
	mutex_unlock(&dlm_hook_lock);

	list_for_each_entry_safe(impl, tmp, &freelist, api_node) {
		list_del(&impl->api_node);
		kfree(impl);
	}
	return remaining;
}

/*
 * Registers a consumer that already pinned droid_lkm_misc via
 * droid_lkm_misc_api_v1(). On success, ownership of that pin transfers to the
 * consumer record until unbind(); on error, caller drops api->provider.
 */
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
	list_for_each_entry(existing, &dlm_api_consumers, node) {
		if (existing->owner == owner) {
			mutex_unlock(&dlm_api_lock);
			kfree(c);
			return -EALREADY;
		}
	}
	if (feat_mask & dlm_api_builtin_mask) {
		mutex_unlock(&dlm_api_lock);
		kfree(c);
		return -EEXIST;
	}
	if (feat_mask & dlm_api_active_mask) {
		mutex_unlock(&dlm_api_lock);
		kfree(c);
		return -EBUSY;
	}

	c->owner = owner;
	c->feat_mask = feat_mask;
	list_add_tail(&c->node, &dlm_api_consumers);
	dlm_api_active_mask |= feat_mask;
	mutex_unlock(&dlm_api_lock);
	return 0;
}

/*
 * Detaches a consumer without calling module_put(THIS_MODULE) from inside
 * droid_lkm_misc.ko's own .text: returns true so the consumer drops the
 * provider reference after this function's epilogue returns.
 *
 * Fail-closed: if any hook owned by the consumer could not be removed, retain
 * the consumer record, active_mask, and provider reference so droid_lkm_misc
 * stays pinned while those hooks remain active.
 */
static DROID_LKM_ENTRY __nocfi noinline bool
dlm_api_unbind(struct module *owner)
{
	struct dlm_consumer *c, *found = NULL;
	unsigned int remaining;

	if (!owner || owner == THIS_MODULE)
		return false;

	droid_lkm_misc_report_clear_owner(owner);
	remaining = dlm_api_cleanup_owner_hooks(owner);
	if (remaining) {
		droid_lkm_misc_err("consumer %s left %u unremovable hook(s); keeping provider pinned\n",
				   owner->name, remaining);
		return false;
	}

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
	.verbose		= dlm_api_verbose,
};

/*
 * Single non-exported versioned entry point resolved by standalone consumers
 * via KallRecon inside rcu_read_lock(). Non-sleeping: pins droid_lkm_misc and
 * returns the service table (or NULL if not ready/unloading).
 */
DROID_LKM_ENTRY __nocfi noinline const struct droid_lkm_misc_api *
droid_lkm_misc_api_v1(void)
{
	if (!smp_load_acquire(&dlm_api_ready))
		return NULL;
	if (!try_module_get(THIS_MODULE))
		return NULL;
	return &dlm_api_table;
}

void dlm_api_init(u32 builtin_features)
{
	dlm_api_ensure_ti();

	mutex_lock(&dlm_api_lock);
	dlm_api_builtin_mask = builtin_features;
	dlm_api_table.builtin_features = builtin_features;
	dlm_api_table.provider = THIS_MODULE;
	smp_store_release(&dlm_api_ready, true);
	mutex_unlock(&dlm_api_lock);
}

void dlm_api_shutdown(void)
{
	mutex_lock(&dlm_api_lock);
	smp_store_release(&dlm_api_ready, false);
	mutex_unlock(&dlm_api_lock);

	dlm_api_cleanup_owner_hooks(THIS_MODULE);
}

/* Direct facade implementations used by features built into droid_lkm_misc.ko. */
unsigned long dlm_sym(const char *name)
{
	return ds_compat_sym(name);
}

int dlm_hook_install_guard(struct dlm_hook *h, const char *sym,
			   const char *wrap, enum dlm_hook_guard guard,
			   void **orig)
{
	return dlm_api_hook_install_guard(h, THIS_MODULE, sym, wrap, guard,
					  orig);
}

int dlm_hook_install_slot_guard(struct dlm_hook *h, void **slot,
				const void *repl, const char *sym,
				const char *wrap, enum dlm_hook_guard guard,
				void **orig)
{
	return dlm_api_hook_install_slot_guard(h, THIS_MODULE, slot, repl, sym,
					       wrap, guard, orig);
}

int dlm_hook_remove(struct dlm_hook *h)
{
	return dlm_api_hook_remove(h);
}

unsigned long dlm_hook_orig_fallback(const struct dlm_hook *h)
{
	return dlm_api_hook_orig_fallback(h);
}

void dlm_hook_leave_slow(struct dlm_hook *h)
{
	dlm_api_hook_leave(h);
}

const char *dlm_hook_route_name(enum dlm_hook_route route)
{
	return dlm_api_hook_route_name(route);
}

unsigned long dlm_va_to_pa(unsigned long va)
{
	return dlm_api_va_to_pa(va);
}

bool dlm_va_writable(unsigned long va)
{
	return dlm_api_va_writable(va);
}

int dlm_rodata_map(void *dst, size_t len, struct ds_compat_rodata_map *m)
{
	return dlm_api_rodata_map(dst, len, m);
}

void dlm_rodata_unmap(struct ds_compat_rodata_map *m)
{
	dlm_api_rodata_unmap(m);
}

int dlm_write_ptr(void *dst, unsigned long val)
{
	return dlm_api_write_ptr(dst, val);
}

bool dlm_ti_layout_init(struct ds_compat_layout *l)
{
	return dlm_api_ti_layout_init(l);
}

void dlm_ti_layout_report(struct ds_compat_layout *l)
{
	dlm_api_ti_layout_report(l);
}

bool dlm_ti_layout_verified(u8 state)
{
	return dlm_api_ti_layout_verified(state);
}

bool dlm_ti_btf_available(void)
{
	return dlm_api_ti_btf_available();
}

int dlm_ti_struct_size(const char *type_name, u32 *size_out)
{
	return dlm_api_ti_struct_size(type_name, size_out);
}

int dlm_ti_member_offset(const char *type_name, const char *member_name,
			 u32 *off_out, u32 *size_out)
{
	return dlm_api_ti_member_offset(type_name, member_name, off_out,
					size_out);
}

void dlm_report(const char *name, const char *state, const char *detail)
{
	dlm_api_report(THIS_MODULE, name, state, detail);
}

void dlm_report_live(const char *name, const char *state,
		     void (*live)(char *buf, size_t size))
{
	dlm_api_report_live(THIS_MODULE, name, state, live);
}

unsigned int dlm_report_count(const char *state)
{
	return dlm_api_report_count(state);
}

const char *dlm_userns_native_source(void)
{
	return dlm_api_userns_native_source();
}
