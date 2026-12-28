// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <asm/barrier.h>

#include "btf.h"
#include "ds_compat.h"
#include "ds_hook.h"
#include "ds_host.h"
#include "ds_userns.h"
#include "hk.h"
#include "hk_patch.h"
#include "main/pidns/ds_proc.h"
#include "main/pidns/ds_status.h"
#include "type_info.h"

struct ds_host_hook_impl {
	struct ds_hook ds;
	struct list_head host_node;
	struct ds_host_hook *handle;
	struct module *owner;
};

struct ds_host_consumer {
	struct list_head node;
	struct module *owner;
	char name[MODULE_NAME_LEN];
};

static DEFINE_MUTEX(ds_host_lock);
static DEFINE_MUTEX(ds_host_hook_lock);
static DEFINE_MUTEX(ds_host_ti_lock);

static LIST_HEAD(ds_host_consumers);
static LIST_HEAD(ds_host_hooks);
static LIST_HEAD(ds_host_pending_hooks);

static bool ds_host_ready;

static void ds_host_ensure_ti(void)
{
	struct ti_resolver res = { .name_to_addr = ds_compat_sym };

	if (ti_ready())
		return;

	mutex_lock(&ds_host_ti_lock);
	if (!ti_ready())
		(void)ti_init(&res);
	mutex_unlock(&ds_host_ti_lock);
}

static DROID_LKM_ENTRY __nocfi noinline unsigned long
ds_host_api_sym(const char *name)
{
	return ds_compat_sym(name);
}

static int ds_host_hook_begin(struct ds_host_hook *h, struct module *owner,
			      enum ds_hook_guard guard,
			      struct ds_host_hook_impl **impl_out)
{
	struct ds_host_hook_impl *impl;

	if (!h || !owner || owner == THIS_MODULE)
		return -EINVAL;

	impl = kzalloc(sizeof(*impl), GFP_KERNEL);
	if (!impl)
		return -ENOMEM;

	INIT_LIST_HEAD(&impl->host_node);
	impl->handle = h;
	impl->owner = owner;

	mutex_lock(&ds_host_hook_lock);
	if (READ_ONCE(h->live) || READ_ONCE(h->impl)) {
		mutex_unlock(&ds_host_hook_lock);
		kfree(impl);
		return -EALREADY;
	}

	WRITE_ONCE(h->impl, impl);
	WRITE_ONCE(h->needs_leave, guard == DS_HOOK_GUARD_TASK);
	smp_wmb();

	*impl_out = impl;
	return 0;
}

static void ds_host_hook_finish_locked(struct ds_host_hook *h,
				       struct ds_host_hook_impl *impl, int ret)
{
	if (!ret) {
		WRITE_ONCE(h->addr, READ_ONCE(impl->ds.addr));
		WRITE_ONCE(h->orig, READ_ONCE(impl->ds.orig));
		WRITE_ONCE(h->route, (u8)READ_ONCE(impl->ds.route));
		WRITE_ONCE(h->needs_leave, ds_hook_needs_task_guard(&impl->ds));
		smp_wmb();
		WRITE_ONCE(h->live, true);
		list_add_tail(&impl->host_node, &ds_host_hooks);
		return;
	}

	WRITE_ONCE(h->live, false);
	WRITE_ONCE(h->needs_leave, false);
	WRITE_ONCE(h->impl, NULL);
	smp_wmb();

	if (READ_ONCE(impl->ds.hook.state) == HK_HOOK_PENDING) {
		impl->handle = NULL;
		list_add_tail(&impl->host_node, &ds_host_pending_hooks);
		return;
	}
	kfree(impl);
}

static DROID_LKM_ENTRY __nocfi noinline int
ds_host_api_hook_install_guard(struct ds_host_hook *h, struct module *owner,
			       const char *sym, const char *wrap,
			       enum ds_hook_guard guard, u32 flags,
			       void **orig)
{
	struct ds_host_hook_impl *impl;
	int ret;

	if (!sym || !wrap)
		return -EINVAL;

	ret = ds_host_hook_begin(h, owner, guard, &impl);
	if (ret)
		return ret;

	ret = ds_hook_install_guard_owner(&impl->ds, owner, sym, wrap, guard,
					  flags, orig);
	ds_host_hook_finish_locked(h, impl, ret);
	mutex_unlock(&ds_host_hook_lock);
	return ret;
}

static DROID_LKM_ENTRY __nocfi noinline int
ds_host_api_hook_install_kprobe_guard(struct ds_host_hook *h,
				      struct module *owner,
				      const char *sym, const char *wrap,
				      enum ds_hook_guard guard, void **orig)
{
	struct ds_host_hook_impl *impl;
	int ret;

	if (!sym || !wrap)
		return -EINVAL;

	ret = ds_host_hook_begin(h, owner, guard, &impl);
	if (ret)
		return ret;

	ret = ds_hook_install_kprobe_guard_owner(&impl->ds, owner, sym, wrap,
						 guard, orig);
	ds_host_hook_finish_locked(h, impl, ret);
	mutex_unlock(&ds_host_hook_lock);
	return ret;
}

static DROID_LKM_ENTRY __nocfi noinline int
ds_host_api_hook_install_slot_guard(struct ds_host_hook *h,
				    struct module *owner, void **slot,
				    const void *repl, const char *sym,
				    const char *wrap, enum ds_hook_guard guard,
				    void **orig)
{
	struct ds_host_hook_impl *impl;
	int ret;

	if (!sym || !wrap)
		return -EINVAL;

	ret = ds_host_hook_begin(h, owner, guard, &impl);
	if (ret)
		return ret;

	ret = ds_hook_install_slot_guard_owner(&impl->ds, owner, slot, repl,
					       sym, wrap, guard, orig);
	ds_host_hook_finish_locked(h, impl, ret);
	mutex_unlock(&ds_host_hook_lock);
	return ret;
}

static DROID_LKM_ENTRY __nocfi noinline int
ds_host_api_hook_remove(struct ds_host_hook *h, struct module *owner)
{
	struct ds_host_hook_impl *impl;
	int ret;

	if (!h || !owner || owner == THIS_MODULE)
		return -EINVAL;

	mutex_lock(&ds_host_hook_lock);
	impl = READ_ONCE(h->impl);
	if (!impl) {
		mutex_unlock(&ds_host_hook_lock);
		return -EINVAL;
	}
	if (impl->owner != owner) {
		mutex_unlock(&ds_host_hook_lock);
		return -EPERM;
	}

	ret = ds_hook_remove(&impl->ds);
	if (ret) {
		mutex_unlock(&ds_host_hook_lock);
		return ret;
	}

	WRITE_ONCE(h->live, false);
	WRITE_ONCE(h->needs_leave, false);
	WRITE_ONCE(h->impl, NULL);
	list_del_init(&impl->host_node);
	mutex_unlock(&ds_host_hook_lock);

	synchronize_rcu();
	kfree(impl);
	return 0;
}

static unsigned int ds_host_cleanup_owner_hooks(struct module *owner)
{
	struct ds_host_hook_impl *impl, *tmp;
	unsigned int remaining = 0;
	LIST_HEAD(freed);

	mutex_lock(&ds_host_hook_lock);
	list_for_each_entry_safe(impl, tmp, &ds_host_hooks, host_node) {
		if (impl->owner != owner)
			continue;
		if (ds_hook_remove(&impl->ds)) {
			remaining++;
			continue;
		}
		if (impl->handle) {
			WRITE_ONCE(impl->handle->live, false);
			WRITE_ONCE(impl->handle->needs_leave, false);
			WRITE_ONCE(impl->handle->impl, NULL);
		}
		list_move_tail(&impl->host_node, &freed);
	}
	list_for_each_entry(impl, &ds_host_pending_hooks, host_node) {
		if (impl->owner == owner)
			remaining++;
	}
	mutex_unlock(&ds_host_hook_lock);

	if (!list_empty(&freed)) {
		synchronize_rcu();
		list_for_each_entry_safe(impl, tmp, &freed, host_node) {
			list_del_init(&impl->host_node);
			kfree(impl);
		}
	}
	return remaining;
}

static DROID_LKM_ENTRY __nocfi noinline unsigned long
ds_host_api_hook_orig_fallback(const struct ds_host_hook *h)
{
	struct ds_host_hook_impl *impl;

	if (!h)
		return 0;
	impl = READ_ONCE(h->impl);
	if (impl)
		return ds_hook_orig_fallback(&impl->ds);
	return READ_ONCE(h->orig);
}

static DROID_LKM_ENTRY __nocfi noinline void
ds_host_api_hook_leave(struct ds_host_hook *h)
{
	struct ds_host_hook_impl *impl;

	if (!h)
		return;
	impl = READ_ONCE(h->impl);
	if (impl)
		ds_hook_leave(&impl->ds);
}

static DROID_LKM_ENTRY __nocfi noinline const char *
ds_host_api_hook_route_name(enum ds_hook_route route)
{
	return ds_hook_route_name(route);
}

static DROID_LKM_ENTRY __nocfi noinline bool
ds_host_api_hook_nosafe_enabled(void)
{
	return ds_hook_nosafe_enabled();
}

static DROID_LKM_ENTRY __nocfi noinline int
ds_host_api_hk_inspect(const char *sym, unsigned long addr, u32 flags,
		       struct hk_inspect_info *out)
{
	return hk_inspect(sym, addr, flags, out);
}

static DROID_LKM_ENTRY __nocfi noinline void *
ds_host_api_hk_exec_alloc_near(size_t size, unsigned long target)
{
	return hk_exec_alloc_near(size, target);
}

static DROID_LKM_ENTRY __nocfi noinline void
ds_host_api_hk_exec_free(void *mem, size_t size)
{
	hk_exec_free(mem, size);
}

static DROID_LKM_ENTRY __nocfi noinline int
ds_host_api_hk_write_kernel(void *dst, const void *src, size_t len)
{
	return hk_write_kernel(dst, src, len);
}

static DROID_LKM_ENTRY __nocfi noinline int
ds_host_api_rodata_map(void *dst, size_t len, struct ds_compat_rodata_map *m)
{
	return ds_compat_rodata_map(dst, len, m);
}

static DROID_LKM_ENTRY __nocfi noinline void
ds_host_api_rodata_unmap(struct ds_compat_rodata_map *m)
{
	ds_compat_rodata_unmap(m);
}

static DROID_LKM_ENTRY __nocfi noinline int
ds_host_api_write_ptr(void *dst, unsigned long val)
{
	return ds_compat_write(dst, val);
}

static DROID_LKM_ENTRY __nocfi noinline unsigned long
ds_host_api_va_to_pa(unsigned long va)
{
	unsigned long pa = hk_va_walk_pa(va);

	if (!pa)
		pa = hk_va_to_pa(va);
	return pa;
}

static DROID_LKM_ENTRY __nocfi noinline bool
ds_host_api_va_writable(unsigned long va)
{
	return hk_va_writable(va);
}

static DROID_LKM_ENTRY __nocfi noinline bool
ds_host_api_ti_btf_available(void)
{
	ds_host_ensure_ti();
	return ti_ready() && ti_btf_available();
}

static DROID_LKM_ENTRY __nocfi noinline int
ds_host_api_ti_struct_size(const char *type_name, u32 *size_out)
{
	u32 tid = 0, sz;

	if (!type_name || !size_out)
		return -EINVAL;

	ds_host_ensure_ti();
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
ds_host_api_ti_member_offset(const char *type_name, const char *member_name,
			     u32 *off_out, u32 *size_out)
{
	u32 tid = 0, mtype = 0, bit_off = 0, bit_sz = 0, sz;

	if (!type_name || !member_name || !off_out)
		return -EINVAL;

	ds_host_ensure_ti();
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

static DROID_LKM_ENTRY __nocfi noinline const char *
ds_host_api_userns_native_source(void)
{
	return ds_compat_userns_source();
}

static DROID_LKM_ENTRY __nocfi noinline int
ds_host_api_ns_kind_register(const struct droid_lkm_ns_kind_reg *kind)
{
	return droid_lkm_ns_kind_register(kind);
}

static DROID_LKM_ENTRY __nocfi noinline void
ds_host_api_ns_kind_unregister(const struct droid_lkm_ns_kind_reg *kind)
{
	droid_lkm_ns_kind_unregister(kind);
}

static DROID_LKM_ENTRY __nocfi noinline void
ds_host_api_pidns_detach_user_ns(struct user_namespace *uns)
{
	droid_lkm_pidns_detach_user_ns(uns);
}

static DROID_LKM_ENTRY __nocfi noinline int
ds_host_api_status_cb_register(dlm_status_cb_t cb)
{
	return droid_lkm_status_cb_register(cb);
}

static DROID_LKM_ENTRY __nocfi noinline void
ds_host_api_status_cb_unregister(dlm_status_cb_t cb)
{
	droid_lkm_status_cb_unregister(cb);
}

static DROID_LKM_ENTRY __nocfi noinline bool
ds_host_api_layout_init(struct ds_compat_layout *l)
{
	bool ok;

	mutex_lock(&ds_host_ti_lock);
	ok = ds_compat_layout_init(l);
	mutex_unlock(&ds_host_ti_lock);
	return ok;
}

static DROID_LKM_ENTRY __nocfi noinline void
ds_host_api_layout_report(struct ds_compat_layout *l)
{
	ds_compat_layout_report(l);
}

static DROID_LKM_ENTRY __nocfi noinline bool
ds_host_api_layout_verified(u8 state)
{
	return ds_compat_layout_verified(state);
}

static DROID_LKM_ENTRY __nocfi noinline const char *
ds_host_api_state_name(u8 state)
{
	return ds_compat_state_name(state);
}

static DROID_LKM_ENTRY __nocfi noinline int
ds_host_api_bind(struct module *owner, const char *name)
{
	struct ds_host_consumer *c, *existing;

	if (!owner || owner == THIS_MODULE)
		return -EINVAL;

	c = kzalloc(sizeof(*c), GFP_KERNEL);
	if (!c)
		return -ENOMEM;

	mutex_lock(&ds_host_lock);
	if (!smp_load_acquire(&ds_host_ready)) {
		mutex_unlock(&ds_host_lock);
		kfree(c);
		return -EAGAIN;
	}
	list_for_each_entry(existing, &ds_host_consumers, node) {
		if (existing->owner == owner) {
			mutex_unlock(&ds_host_lock);
			kfree(c);
			return -EALREADY;
		}
	}

	c->owner = owner;
	strscpy(c->name, name ? name : owner->name, sizeof(c->name));
	list_add_tail(&c->node, &ds_host_consumers);
	mutex_unlock(&ds_host_lock);
	return 0;
}

static DROID_LKM_ENTRY __nocfi noinline bool
ds_host_api_unbind(struct module *owner)
{
	struct ds_host_consumer *c, *found = NULL;
	unsigned int remaining;

	if (!owner || owner == THIS_MODULE)
		return false;

	remaining = ds_host_cleanup_owner_hooks(owner);
	if (remaining) {
		pr_err("[E] [droid_lkm] host: %s left %u unremovable hook(s); keeping host pinned\n",
		       owner->name, remaining);
		return false;
	}

	mutex_lock(&ds_host_lock);
	list_for_each_entry(c, &ds_host_consumers, node) {
		if (c->owner == owner) {
			found = c;
			list_del(&c->node);
			break;
		}
	}
	mutex_unlock(&ds_host_lock);

	if (found) {
		kfree(found);
		return true;
	}
	return false;
}

static struct ds_host_api ds_host_api_table = {
	.magic			= DS_HOST_API_MAGIC,
	.version		= DS_HOST_API_VER,
	.size			= sizeof(struct ds_host_api),
	.bind			= ds_host_api_bind,
	.unbind			= ds_host_api_unbind,
	.sym			= ds_host_api_sym,
	.hook_install_guard	= ds_host_api_hook_install_guard,
	.hook_install_kprobe_guard = ds_host_api_hook_install_kprobe_guard,
	.hook_install_slot_guard = ds_host_api_hook_install_slot_guard,
	.hook_remove		= ds_host_api_hook_remove,
	.hook_orig_fallback	= ds_host_api_hook_orig_fallback,
	.hook_leave		= ds_host_api_hook_leave,
	.hook_route_name	= ds_host_api_hook_route_name,
	.hook_nosafe_enabled	= ds_host_api_hook_nosafe_enabled,
	.hk_inspect		= ds_host_api_hk_inspect,
	.hk_exec_alloc_near	= ds_host_api_hk_exec_alloc_near,
	.hk_exec_free		= ds_host_api_hk_exec_free,
	.hk_write_kernel	= ds_host_api_hk_write_kernel,
	.rodata_map		= ds_host_api_rodata_map,
	.rodata_unmap		= ds_host_api_rodata_unmap,
	.write_ptr		= ds_host_api_write_ptr,
	.va_to_pa		= ds_host_api_va_to_pa,
	.va_writable		= ds_host_api_va_writable,
	.layout_init		= ds_host_api_layout_init,
	.layout_report		= ds_host_api_layout_report,
	.layout_verified	= ds_host_api_layout_verified,
	.state_name		= ds_host_api_state_name,
	.ti_btf_available	= ds_host_api_ti_btf_available,
	.ti_struct_size		= ds_host_api_ti_struct_size,
	.ti_member_offset	= ds_host_api_ti_member_offset,
	.userns_native_source	= ds_host_api_userns_native_source,
	.ns_kind_register	= ds_host_api_ns_kind_register,
	.ns_kind_unregister	= ds_host_api_ns_kind_unregister,
	.pidns_detach_user_ns	= ds_host_api_pidns_detach_user_ns,
	.status_cb_register	= ds_host_api_status_cb_register,
	.status_cb_unregister	= ds_host_api_status_cb_unregister,
};

DROID_LKM_ENTRY __nocfi noinline const struct ds_host_api *
droid_lkm_host_api_v1(void)
{
	if (!smp_load_acquire(&ds_host_ready))
		return NULL;
	if (!try_module_get(THIS_MODULE))
		return NULL;
	return &ds_host_api_table;
}

void ds_host_init(void)
{
	ds_host_ensure_ti();

	mutex_lock(&ds_host_lock);
	ds_host_api_table.provider = THIS_MODULE;
	smp_store_release(&ds_host_ready, true);
	mutex_unlock(&ds_host_lock);
}

void ds_host_shutdown(void)
{
	mutex_lock(&ds_host_lock);
	smp_store_release(&ds_host_ready, false);
	mutex_unlock(&ds_host_lock);
}
