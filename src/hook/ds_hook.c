// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Dere3046
 */

#include <linux/gfp.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/printk.h>
#include <linux/processor.h>
#include <linux/sched.h>
#include <linux/string.h>

#include "ds_compat.h"
#include "ds_hook.h"
#include "hk_api.h"

#define DS_HOOK_TAG "droid_lkm/hook"

#define ds_hook_info(fmt, ...) pr_info("[I] [" DS_HOOK_TAG "] " fmt, ##__VA_ARGS__)
#define ds_hook_warn(fmt, ...) pr_warn("[W] [" DS_HOOK_TAG "] " fmt, ##__VA_ARGS__)

/*
 * 0 asks the kernel on every install, 1 takes only the entry write, 2 takes only
 * the breakpoint. the forced routes exist so a device can be tested against the
 * mechanism it is not using
 */
static uint ds_hook_mode;
module_param_named(route, ds_hook_mode, uint, 0444);
MODULE_PARM_DESC(route, "0 auto (default), 1 entry write only, 2 breakpoint only");

static bool ds_hook_degrade;
module_param_named(degrade, ds_hook_degrade, bool, 0444);
MODULE_PARM_DESC(degrade,
	"1 keeps running when a container critical hook cannot install, 0 refuses the load");

/*
 * every text write goes through the kernel's own patch primitive: the module
 * fixmap writer faults on the MTK device, so it is not offered at all
 */
void ds_hook_policy_apply(void)
{
	ds_hook_info("policy: route=%u degrade=%d\n", ds_hook_mode,
		     ds_hook_degrade);
}

const char *ds_hook_route_name(enum ds_hook_route route)
{
	static const char *const names[] = {
		[DS_HOOK_NONE] = "none",
		[DS_HOOK_SLOT] = "slot",
		[DS_HOOK_TEXT] = "text",
		[DS_HOOK_KPROBE] = "kprobe",
	};

	if (route > DS_HOOK_KPROBE)
		return "?";
	return names[route];
}

const char *ds_hook_mode_name(void)
{
	if (ds_hook_mode == DS_HOOK_TEXT_ONLY)
		return "text";
	if (ds_hook_mode == DS_HOOK_KPROBE_ONLY)
		return "kprobe";
	return "auto";
}

// every install lands here so the load report can name the ones that failed
#define DS_HOOK_RECORDS 16

static struct ds_hook *ds_hook_list[DS_HOOK_RECORDS];
static unsigned int ds_hook_count;

static bool ds_hook_critical_missing;

static void ds_hook_track(struct ds_hook *h)
{
	unsigned int i;

	for (i = 0; i < ds_hook_count; i++) {
		if (ds_hook_list[i] == h)
			return;
	}
	if (ds_hook_count == DS_HOOK_RECORDS)
		return;
	ds_hook_list[ds_hook_count++] = h;
}

static void ds_hook_publish_orig(struct ds_hook *h, void **orig,
				 unsigned long val)
{
	WRITE_ONCE(h->orig, val);
	if (orig)
		WRITE_ONCE(*orig, (void *)val);
}

unsigned long ds_hook_orig_fallback(const struct ds_hook *h)
{
	unsigned long v;

	if (!h)
		return 0;
	v = READ_ONCE(h->orig);
	if (v)
		return v;
	if (READ_ONCE(h->route) == DS_HOOK_TEXT) {
		v = READ_ONCE(h->hook.orig);
		if (v)
			return v;
	}
	return READ_ONCE(h->addr);
}

static void ds_hook_on_orig(unsigned long orig, void *arg)
{
	struct ds_hook *h = arg;

	ds_hook_publish_orig(h, h ? h->orig_slot : NULL, orig);
}

static int ds_hook_route_install(struct ds_hook *h, const char *sym,
				 const char *wrap, enum ds_hook_route route,
				 enum ds_hook_guard guard, void **orig)
{
	struct hk_hook_cfg cfg = HK_HOOK_CFG_INIT;
	unsigned long addr = hk_resolve(sym);
	int ret;

	if (!addr)
		return -ENODATA;

	memset(&h->hook, 0, sizeof(h->hook));
	cfg.name = sym;
	cfg.repl_name = wrap;
	cfg.on_orig = ds_hook_on_orig;
	cfg.orig_arg = h;
	if (route == DS_HOOK_TEXT) {
		cfg.mode = HK_HOOK_INLINE;
		cfg.ret_mode = HK_INLINE_RET_X17;
		ds_hook_publish_orig(h, orig, 0);
	} else {
		cfg.mode = HK_HOOK_KPROBE;
		cfg.adjust = hk_kprobe_adjust_pad;
		cfg.flags = guard == DS_HOOK_GUARD_CALLER ?
			    HK_HOOK_F_CALLER_GUARD : HK_HOOK_F_TASK_GUARD;
		// publish target before register_kprobe arms the breakpoint
		ds_hook_publish_orig(h, orig, addr);
	}
	WRITE_ONCE(h->route, route);
	WRITE_ONCE(h->addr, addr);
	WRITE_ONCE(h->orig_slot, orig);
	WRITE_ONCE(h->live, true);
	smp_wmb();

	ret = hk_hook_install(&h->hook, &cfg);
	if (ret) {
		WRITE_ONCE(h->live, false);
		WRITE_ONCE(h->route, DS_HOOK_NONE);
		WRITE_ONCE(h->addr, 0);
		ds_hook_publish_orig(h, orig, 0);
		return ret;
	}

	WRITE_ONCE(h->addr, h->hook.addr);
	ds_hook_publish_orig(h, orig, h->hook.orig);
	smp_wmb();
	return 0;
}

static enum ds_hook_route ds_hook_pick(unsigned long addr)
{
	struct hk_inspect_info info = HK_INSPECT_INIT;

	if (hk_inspect(NULL, addr, HK_INSPECT_F_ROUTE | HK_INSPECT_F_KPROBE,
		       &info))
		return DS_HOOK_NONE;
	if (info.route_ok && !info.route.block_map &&
	    (info.route.kind == HK_VA_IMAGE_TEXT ||
	     info.route.kind == HK_VA_VMALLOC))
		return DS_HOOK_TEXT;
	if (info.kp_state == HK_KPROBE_OK)
		return DS_HOOK_KPROBE;
	return DS_HOOK_NONE;
}

static int ds_hook_auto(struct ds_hook *h, const char *sym, const char *wrap,
			enum ds_hook_guard guard, void **orig)
{
	unsigned long addr = hk_resolve(sym);
	enum ds_hook_route route;
	int ret;

	if (!addr) {
		ds_hook_warn("hook %s: unresolved symbol\n", sym);
		return -ENODATA;
	}
	route = ds_hook_pick(addr);
	if (route == DS_HOOK_NONE) {
		ds_hook_warn("hook %s: no route took it (%d)\n", sym,
			     -EOPNOTSUPP);
		return -EOPNOTSUPP;
	}

	ret = ds_hook_route_install(h, sym, wrap, route, guard, orig);
	if (ret && route == DS_HOOK_TEXT)
		ret = ds_hook_route_install(h, sym, wrap, DS_HOOK_KPROBE,
					    guard, orig);
	if (ret)
		ds_hook_warn("hook %s: no route took it (%d)\n", sym, ret);
	return ret;
}

int ds_hook_install_guard(struct ds_hook *h, const char *sym, const char *wrap,
			  enum ds_hook_guard guard, void **orig)
{
	int ret;

	if (!h || !sym || !wrap)
		return -EINVAL;
	if (guard != DS_HOOK_GUARD_TASK && guard != DS_HOOK_GUARD_CALLER)
		return -EINVAL;
	memset(h, 0, sizeof(*h));
	h->name = sym;

	switch (ds_hook_mode) {
	case DS_HOOK_KPROBE_ONLY:
		ret = ds_hook_route_install(h, sym, wrap, DS_HOOK_KPROBE,
					    guard, orig);
		break;
	case DS_HOOK_TEXT_ONLY:
		ret = ds_hook_route_install(h, sym, wrap, DS_HOOK_TEXT, guard,
					    orig);
		break;
	default:
		ret = ds_hook_auto(h, sym, wrap, guard, orig);
		break;
	}

	if (ret)
		return ret;

	ds_hook_track(h);
	ds_hook_info("hook %s on the %s route (entry 0x%016lx orig 0x%016lx)\n",
		     sym, ds_hook_route_name(h->route), h->addr, h->orig);
	return 0;
}

int ds_hook_install(struct ds_hook *h, const char *sym, const char *wrap,
		    void **orig)
{
	return ds_hook_install_guard(h, sym, wrap, DS_HOOK_GUARD_TASK, orig);
}

int ds_hook_install_text(struct ds_hook *h, const char *sym, const char *wrap,
			 void **orig)
{
	struct hk_inspect_info info = HK_INSPECT_INIT;
	int ret;

	if (!h || !sym || !wrap)
		return -EINVAL;
	if (ds_hook_mode == DS_HOOK_KPROBE_ONLY)
		return -EOPNOTSUPP;
	memset(h, 0, sizeof(*h));
	h->name = sym;

	if (!hk_inspect(sym, 0, HK_INSPECT_F_INLINE, &info) &&
	    info.addr && info.inline_state != HK_INLINE_PLAIN) {
		ds_hook_warn("hook %s: entry state %d (%s), text route refused\n",
			     sym, info.inline_state,
			     info.inline_reason ? info.inline_reason : "?");
		return -EOPNOTSUPP;
	}

	ret = ds_hook_route_install(h, sym, wrap, DS_HOOK_TEXT,
				    DS_HOOK_GUARD_TASK, orig);
	if (ret) {
		ds_hook_warn("hook %s: text route failed %d\n", sym, ret);
		return ret;
	}

	ds_hook_track(h);
	ds_hook_info("hook %s on the text route (entry 0x%016lx orig 0x%016lx)\n",
		     sym, h->addr, h->orig);
	return 0;
}

int ds_hook_install_kprobe(struct ds_hook *h, const char *sym,
			   const char *wrap, void **orig)
{
	int ret;

	if (!h || !sym || !wrap)
		return -EINVAL;
	if (ds_hook_mode == DS_HOOK_TEXT_ONLY)
		return -EOPNOTSUPP;
	memset(h, 0, sizeof(*h));
	h->name = sym;

	ret = ds_hook_route_install(h, sym, wrap, DS_HOOK_KPROBE,
				    DS_HOOK_GUARD_TASK, orig);
	if (ret) {
		ds_hook_warn("hook %s: kprobe route failed %d\n", sym, ret);
		return ret;
	}

	ds_hook_track(h);
	ds_hook_info("hook %s on the kprobe route (entry 0x%016lx orig 0x%016lx)\n",
		     sym, h->addr, h->orig);
	return 0;
}

int ds_hook_install_slot(struct ds_hook *h, void **slot, const void *repl,
			 const char *sym, const char *wrap, void **orig)
{
	unsigned long val = (unsigned long)repl;
	unsigned long old, field;
	int ret;

	if (!h || !slot || !repl || !sym || !wrap)
		return -EINVAL;
	/* the old value has to be read before the write replaces it */
	old = READ_ONCE(*(unsigned long *)slot);
	memset(h, 0, sizeof(*h));
	h->name = sym;
	h->slot = slot;
	h->addr = (unsigned long)slot;
	h->route = DS_HOOK_SLOT;
	h->orig_slot = orig;
	ds_hook_publish_orig(h, orig, old);
	smp_wmb();

	field = (unsigned long)slot;
	ret = ds_compat_write(slot, val);
	if (!ret) {
		WRITE_ONCE(h->live, true);
		ds_hook_track(h);
		ds_hook_info("hook %s on the slot route (field 0x%016lx)\n", sym,
			     field);
		return 0;
	}

	/*
	 * the writer said no: name the field, the page and the alias it tried, then
	 * let the function routes carry the replacement
	 */
	ds_hook_warn("hook %s: the field refused the write (%d field=0x%016lx level=%d writable=%d pa=0x%lx), trying the entry routes\n",
		     sym, ret, field, hk_va_level(field), hk_va_writable(field),
		     hk_va_to_pa(field));

	return ds_hook_install(h, sym, wrap, orig);
}

int ds_hook_install_critical(struct ds_hook *h, const char *sym,
			     const char *wrap, void **orig)
{
	int ret = ds_hook_install(h, sym, wrap, orig);

	if (ret)
		ds_hook_critical_missing = true;
	return ret;
}

int ds_hook_install_slot_critical(struct ds_hook *h, void **slot,
				  const void *repl, const char *sym,
				  const char *wrap, void **orig)
{
	int ret = ds_hook_install_slot(h, slot, repl, sym, wrap, orig);

	if (ret)
		ds_hook_critical_missing = true;
	return ret;
}

bool ds_hook_critical_ok(void)
{
	return !ds_hook_critical_missing;
}

bool ds_hook_degrade_enabled(void)
{
	return ds_hook_degrade;
}

bool ds_hook_enter(struct ds_hook *h)
{
	void *old;

	if (!h || READ_ONCE(h->route) != DS_HOOK_KPROBE || !READ_ONCE(h->live))
		return false;
	if (h->hook.flags & (HK_HOOK_F_CALLER_GUARD | HK_HOOK_F_NO_GUARD))
		return true;
	if (!READ_ONCE(h->hook.live_gate))
		return false;
	if (xa_load(&h->hook.tasks, (unsigned long)current))
		return false;
	old = xa_store(&h->hook.tasks, (unsigned long)current, &h->hook,
		       GFP_ATOMIC);
	return !xa_is_err(old);
}

void ds_hook_leave(struct ds_hook *h)
{
	if (h && READ_ONCE(h->route) == DS_HOOK_KPROBE)
		hk_hook_leave(&h->hook);
}

int ds_hook_remove(struct ds_hook *h)
{
	int ret = 0;

	if (!h || !h->live)
		return -EINVAL;

	if (h->route == DS_HOOK_SLOT) {
		ret = ds_compat_write(h->slot, h->orig);
	} else {
		ret = hk_hook_remove(&h->hook);
	}
	if (ret)
		ds_hook_warn("hook %s did not come back (%d)\n", h->name, ret);
	h->live = false;
	return ret;
}

void ds_hook_exit(void)
{
	unsigned int i = ds_hook_count;

	while (i--) {
		if (ds_hook_list[i] && ds_hook_list[i]->live)
			ds_hook_remove(ds_hook_list[i]);
	}
}

int ds_hook_enum(int (*fn)(void *ctx, const struct ds_hook *h), void *ctx)
{
	unsigned int i;
	int ret;

	for (i = 0; i < ds_hook_count; i++) {
		ret = fn(ctx, ds_hook_list[i]);
		if (ret)
			return ret;
	}
	return 0;
}

void ds_hook_report(void)
{
	unsigned int i, live = 0;

	for (i = 0; i < ds_hook_count; i++) {
		if (ds_hook_list[i]->live)
			live++;
		ds_hook_info("hook: %s %s on the %s route\n", ds_hook_list[i]->name,
			     ds_hook_list[i]->live ? "installed" : "NOT installed",
			     ds_hook_route_name(ds_hook_list[i]->route));
	}
	ds_hook_info("hooks: %u/%u installed\n", live, ds_hook_count);
}
