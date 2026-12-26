// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/gfp.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/printk.h>
#include <linux/processor.h>
#include <linux/rcupdate.h>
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

static bool ds_hook_nosafe;
module_param_named(nosafe, ds_hook_nosafe, bool, 0444);
MODULE_PARM_DESC(nosafe,
	"1 bypasses inline/kprobe safety prechecks and disables implicit fallback");

/*
 * every text write goes through the kernel's own patch primitive: the module
 * fixmap writer faults on the MTK device, so it is not offered at all
 */
void ds_hook_policy_apply(void)
{
	ds_hook_info("policy: route=%u degrade=%d nosafe=%d\n", ds_hook_mode,
		     ds_hook_degrade, ds_hook_nosafe);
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

/* keep installs in order for the load report and teardown */
static LIST_HEAD(ds_hook_list);

static bool ds_hook_critical_missing;

static void ds_hook_track(struct ds_hook *h)
{
	if (h->tracked)
		return;
	list_add_tail(&h->node, &ds_hook_list);
	h->tracked = true;
}

static void ds_hook_untrack(struct ds_hook *h)
{
	if (!h->tracked)
		return;
	list_del_init(&h->node);
	h->tracked = false;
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

static u32 ds_hook_effective_flags(u32 flags)
{
	if (ds_hook_nosafe) {
		flags |= DS_HOOK_F_NOSAFE | DS_HOOK_F_NO_FALLBACK;
	}
	return flags;
}

static u32 ds_hook_to_hk_flags(u32 flags)
{
	u32 out = 0;

	if (flags & DS_HOOK_F_ALLOW_PAC) {
		out |= HK_HOOK_F_ALLOW_PAC;
	}
	if (flags & DS_HOOK_F_NO_FALLBACK) {
		out |= HK_HOOK_F_NO_FALLBACK;
	}
	if (flags & DS_HOOK_F_NOSAFE_ENTRY) {
		out |= HK_HOOK_F_NOSAFE_ENTRY;
	}
	if (flags & DS_HOOK_F_NOSAFE_WRITE) {
		out |= HK_HOOK_F_NOSAFE_WRITE;
	}
	if (flags & DS_HOOK_F_NOSAFE_PROBE) {
		out |= HK_HOOK_F_NOSAFE_PROBE;
	}
	return out;
}

static DROID_LKM_ENTRY int ds_hook_owner_kp_pre(struct kprobe *p,
						struct pt_regs *regs)
{
	struct hk_hook *hk = container_of(p, struct hk_hook, u.kp.kp.kp);
	struct ds_hook *h = container_of(hk, struct ds_hook, hook);
	struct module *owner = h->owner ? h->owner : THIS_MODULE;
	unsigned long lr = hk_pac_strip(regs->regs[HK_REG_LR]);

	if (within_module(lr, owner))
		return 0;

	hk_regs_redirect(regs, READ_ONCE(hk->repl));
	return 1;
}

static int ds_hook_route_install(struct ds_hook *h, const char *sym,
				 const char *wrap, enum ds_hook_route route,
				 enum ds_hook_guard guard, u32 flags,
				 void **orig)
{
	struct hk_hook_cfg cfg = HK_HOOK_CFG_INIT;
	unsigned long addr = hk_resolve(sym);
	u32 hk_flags = ds_hook_to_hk_flags(flags);
	char qwrap[MODULE_NAME_LEN + KSYM_NAME_LEN + 2];
	int ret;

	if (!addr) {
		return -ENODATA;
	}

	memset(&h->hook, 0, sizeof(h->hook));
	cfg.name = sym;
	if (h->owner && h->owner != THIS_MODULE) {
		unsigned long repl_addr;

		if (snprintf(qwrap, sizeof(qwrap), "%s:%s", h->owner->name,
			     wrap) >= sizeof(qwrap))
			return -ENAMETOOLONG;
		repl_addr = hk_resolve(qwrap);
		if (!repl_addr)
			repl_addr = hk_resolve(wrap);
		if (!repl_addr || !within_module(repl_addr, h->owner))
			return -ENODATA;
		cfg.repl = (void *)repl_addr;
	} else {
		cfg.repl_name = wrap;
	}
	cfg.on_orig = ds_hook_on_orig;
	cfg.orig_arg = h;
	if (route == DS_HOOK_TEXT) {
		cfg.mode = HK_HOOK_INLINE;
		cfg.ret_mode = HK_INLINE_RET_X17;
		cfg.flags = hk_flags | HK_HOOK_F_NO_FALLBACK;
		ds_hook_publish_orig(h, orig, 0);
	} else {
		cfg.mode = HK_HOOK_KPROBE;
		cfg.adjust = hk_kprobe_adjust_pad;
		cfg.flags = hk_flags | HK_HOOK_F_NO_FALLBACK |
			    (guard == DS_HOOK_GUARD_CALLER ?
			     HK_HOOK_F_CALLER_GUARD : HK_HOOK_F_TASK_GUARD);
		/*
		 * HooKern's built-in CALLER_GUARD checks within_module(LR, THIS_MODULE).
		 * When a standalone consumer module hosts the wrapper, check LR against
		 * that consumer's struct module instead so orig() calls do not re-enter
		 */
		if (guard == DS_HOOK_GUARD_CALLER && h->owner &&
		    h->owner != THIS_MODULE)
			cfg.pre = ds_hook_owner_kp_pre;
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

static enum ds_hook_route ds_hook_pick(unsigned long addr, u32 flags)
{
	struct hk_inspect_info info = HK_INSPECT_INIT;

	if (hk_inspect(NULL, addr, HK_INSPECT_F_ROUTE | HK_INSPECT_F_KPROBE,
		       &info)) {
		return DS_HOOK_NONE;
	}
	if ((info.route_ok || (flags & DS_HOOK_F_NOSAFE_WRITE)) &&
	    (info.route.kind == HK_VA_IMAGE_TEXT ||
	     info.route.kind == HK_VA_VMALLOC)) {
		return DS_HOOK_TEXT;
	}
	if (info.kp_state == HK_KPROBE_OK || (flags & DS_HOOK_F_NOSAFE_PROBE)) {
		return DS_HOOK_KPROBE;
	}
	return DS_HOOK_NONE;
}

static int ds_hook_auto(struct ds_hook *h, const char *sym, const char *wrap,
			enum ds_hook_guard guard, u32 flags, void **orig)
{
	unsigned long addr = hk_resolve(sym);
	enum ds_hook_route route;
	int ret;

	if (!addr) {
		ds_hook_warn("hook %s: unresolved symbol\n", sym);
		return -ENODATA;
	}
	route = ds_hook_pick(addr, flags);
	if (route == DS_HOOK_NONE) {
		ds_hook_warn("hook %s: no route took it (%d)\n", sym,
			     -EOPNOTSUPP);
		return -EOPNOTSUPP;
	}

	ret = ds_hook_route_install(h, sym, wrap, route, guard, flags, orig);
	/*
	 * If inline enable failed and left HooKern tracking h->hook as
	 * HK_HOOK_PENDING, never retry with kprobe on the same struct (which
	 * would memset h->hook while it is still linked in HooKern)
	 */
	if (ret && route == DS_HOOK_TEXT && !(flags & DS_HOOK_F_NO_FALLBACK) &&
	    READ_ONCE(h->hook.state) != HK_HOOK_PENDING) {
		ret = ds_hook_route_install(h, sym, wrap, DS_HOOK_KPROBE,
					    guard, flags, orig);
	}
	if (ret) {
		ds_hook_warn("hook %s: no route took it (%d)\n", sym, ret);
	}
	return ret;
}

int ds_hook_install_guard_owner(struct ds_hook *h, struct module *owner,
				const char *sym, const char *wrap,
				enum ds_hook_guard guard, u32 flags,
				void **orig)
{
	u32 eff = ds_hook_effective_flags(flags);
	int ret;

	if (!h || !sym || !wrap) {
		return -EINVAL;
	}
	if (guard != DS_HOOK_GUARD_TASK && guard != DS_HOOK_GUARD_CALLER) {
		return -EINVAL;
	}
	if (h->tracked) {
		return -EALREADY;
	}
	memset(h, 0, sizeof(*h));
	h->name = sym;
	h->owner = owner ? owner : THIS_MODULE;

	switch (ds_hook_mode) {
	case DS_HOOK_KPROBE_ONLY:
		ret = ds_hook_route_install(h, sym, wrap, DS_HOOK_KPROBE,
					    guard, eff, orig);
		break;
	case DS_HOOK_TEXT_ONLY:
		ret = ds_hook_route_install(h, sym, wrap, DS_HOOK_TEXT, guard,
					    eff | DS_HOOK_F_ALLOW_PAC, orig);
		break;
	default:
		ret = ds_hook_auto(h, sym, wrap, guard, eff, orig);
		break;
	}

	if (ret) {
		return ret;
	}

	ds_hook_track(h);
	ds_hook_info("hook %s on the %s route (entry 0x%016lx orig 0x%016lx)\n",
		     sym, ds_hook_route_name(h->route), h->addr, h->orig);
	return 0;
}

int ds_hook_install_guard_flags(struct ds_hook *h, const char *sym,
				const char *wrap, enum ds_hook_guard guard,
				u32 flags, void **orig)
{
	return ds_hook_install_guard_owner(h, THIS_MODULE, sym, wrap, guard,
					   flags, orig);
}

int ds_hook_install_guard(struct ds_hook *h, const char *sym, const char *wrap,
			  enum ds_hook_guard guard, void **orig)
{
	return ds_hook_install_guard_flags(h, sym, wrap, guard, 0, orig);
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
	if (h->tracked)
		return -EALREADY;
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
				    DS_HOOK_GUARD_TASK,
				    ds_hook_effective_flags(DS_HOOK_F_ALLOW_PAC),
				    orig);
	if (ret) {
		ds_hook_warn("hook %s: text route failed %d\n", sym, ret);
		return ret;
	}

	ds_hook_track(h);
	ds_hook_info("hook %s on the text route (entry 0x%016lx orig 0x%016lx)\n",
		     sym, h->addr, h->orig);
	return 0;
}

int ds_hook_install_kprobe_guard_owner(struct ds_hook *h, struct module *owner,
				       const char *sym, const char *wrap,
				       enum ds_hook_guard guard, void **orig)
{
	int ret;

	if (!h || !sym || !wrap)
		return -EINVAL;
	if (guard != DS_HOOK_GUARD_TASK && guard != DS_HOOK_GUARD_CALLER)
		return -EINVAL;
	if (h->tracked)
		return -EALREADY;
	if (ds_hook_mode == DS_HOOK_TEXT_ONLY)
		return -EOPNOTSUPP;
	memset(h, 0, sizeof(*h));
	h->name = sym;
	h->owner = owner ? owner : THIS_MODULE;

	ret = ds_hook_route_install(h, sym, wrap, DS_HOOK_KPROBE, guard,
				    ds_hook_effective_flags(0), orig);
	if (ret) {
		ds_hook_warn("hook %s: kprobe route failed %d\n", sym, ret);
		return ret;
	}

	ds_hook_track(h);
	ds_hook_info("hook %s on the kprobe route (entry 0x%016lx orig 0x%016lx)\n",
		     sym, h->addr, h->orig);
	return 0;
}

int ds_hook_install_kprobe_guard(struct ds_hook *h, const char *sym,
				 const char *wrap, enum ds_hook_guard guard,
				 void **orig)
{
	return ds_hook_install_kprobe_guard_owner(h, THIS_MODULE, sym, wrap,
						  guard, orig);
}

int ds_hook_install_kprobe(struct ds_hook *h, const char *sym,
			   const char *wrap, void **orig)
{
	return ds_hook_install_kprobe_guard(h, sym, wrap, DS_HOOK_GUARD_TASK,
					    orig);
}

static bool ds_hook_slot_expected(const char *sym, unsigned long expected,
				  unsigned long old)
{
	char jt[KSYM_NAME_LEN];

	if (!expected || old == expected) {
		return true;
	}
	if (snprintf(jt, sizeof(jt), "%s.cfi_jt", sym) < sizeof(jt) &&
	    hk_resolve(jt) == old) {
		return true;
	}
	return false;
}

int ds_hook_install_slot_guard_owner(struct ds_hook *h, struct module *owner,
				     void **slot, const void *repl,
				     const char *sym, const char *wrap,
				     enum ds_hook_guard guard, void **orig)
{
	struct module *eff_owner = owner ? owner : THIS_MODULE;
	unsigned long val = (unsigned long)repl;
	unsigned long old, expected, field;
	int ret;

	if (!h || !sym || !wrap) {
		return -EINVAL;
	}
	if (guard != DS_HOOK_GUARD_TASK && guard != DS_HOOK_GUARD_CALLER) {
		return -EINVAL;
	}
	if (h->tracked) {
		return -EALREADY;
	}

	expected = hk_resolve(sym);
	if (ds_hook_mode == DS_HOOK_KPROBE_ONLY && expected) {
		return ds_hook_install_guard_owner(h, eff_owner, sym, wrap,
						   guard, 0, orig);
	}
	if (!slot || !repl) {
		return ds_hook_install_guard_owner(h, eff_owner, sym, wrap,
						   guard, 0, orig);
	}

	/* the old value has to be read before the write replaces it */
	old = READ_ONCE(*(unsigned long *)slot);
	if (!ds_hook_slot_expected(sym, expected, old)) {
		ds_hook_warn("hook %s: slot holds 0x%016lx, expected 0x%016lx, trying the entry routes\n",
			     sym, old, expected);
		return ds_hook_install_guard_owner(h, eff_owner, sym, wrap,
						   guard, 0, orig);
	}
	memset(h, 0, sizeof(*h));
	h->name = sym;
	h->owner = eff_owner;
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

	ds_hook_publish_orig(h, orig, 0);
	memset(h, 0, sizeof(*h));
	return ds_hook_install_guard_owner(h, eff_owner, sym, wrap, guard, 0,
					   orig);
}

int ds_hook_install_slot_guard(struct ds_hook *h, void **slot, const void *repl,
			       const char *sym, const char *wrap,
			       enum ds_hook_guard guard, void **orig)
{
	return ds_hook_install_slot_guard_owner(h, THIS_MODULE, slot, repl, sym,
						wrap, guard, orig);
}

int ds_hook_install_slot(struct ds_hook *h, void **slot, const void *repl,
			 const char *sym, const char *wrap, void **orig)
{
	return ds_hook_install_slot_guard(h, slot, repl, sym, wrap,
					  DS_HOOK_GUARD_TASK, orig);
}

int ds_hook_install_critical_guard(struct ds_hook *h, const char *sym,
				   const char *wrap, enum ds_hook_guard guard,
				   void **orig)
{
	int ret = ds_hook_install_guard(h, sym, wrap, guard, orig);

	if (ret) {
		ds_hook_critical_missing = true;
	}
	return ret;
}

int ds_hook_install_critical(struct ds_hook *h, const char *sym,
			     const char *wrap, void **orig)
{
	return ds_hook_install_critical_guard(h, sym, wrap, DS_HOOK_GUARD_TASK,
					      orig);
}

int ds_hook_install_slot_critical_guard(struct ds_hook *h, void **slot,
					const void *repl, const char *sym,
					const char *wrap,
					enum ds_hook_guard guard, void **orig)
{
	int ret = ds_hook_install_slot_guard(h, slot, repl, sym, wrap, guard,
					     orig);

	if (ret) {
		ds_hook_critical_missing = true;
	}
	return ret;
}

int ds_hook_install_slot_critical(struct ds_hook *h, void **slot,
				  const void *repl, const char *sym,
				  const char *wrap, void **orig)
{
	return ds_hook_install_slot_critical_guard(h, slot, repl, sym, wrap,
						   DS_HOOK_GUARD_TASK, orig);
}

bool ds_hook_critical_ok(void)
{
	return !ds_hook_critical_missing;
}

bool ds_hook_degrade_enabled(void)
{
	return ds_hook_degrade;
}

bool ds_hook_nosafe_enabled(void)
{
	return ds_hook_nosafe;
}

bool ds_hook_enter(struct ds_hook *h)
{
	if (!h || !READ_ONCE(h->live) || !ds_hook_needs_task_guard(h)) {
		return false;
	}
	return hk_hook_enter(&h->hook);
}

int ds_hook_remove(struct ds_hook *h)
{
	int ret = 0;

	if (!h || !h->live)
		return -EINVAL;

	if (h->route == DS_HOOK_SLOT) {
		ret = ds_compat_write(h->slot, h->orig);
		if (!ret)
			synchronize_rcu();
	} else {
		ret = hk_hook_remove(&h->hook);
	}
	if (ret) {
		ds_hook_warn("hook %s did not come back (%d)\n", h->name, ret);
		return ret;
	}
	WRITE_ONCE(h->live, false);
	ds_hook_untrack(h);
	return 0;
}

void ds_hook_exit(void)
{
	struct ds_hook *h, *tmp;

	list_for_each_entry_safe_reverse(h, tmp, &ds_hook_list, node) {
		if (h->live)
			ds_hook_remove(h);
		else
			ds_hook_untrack(h);
	}
}

int ds_hook_enum(int (*fn)(void *ctx, const struct ds_hook *h), void *ctx)
{
	struct ds_hook *h;
	int ret;

	list_for_each_entry(h, &ds_hook_list, node) {
		ret = fn(ctx, h);
		if (ret)
			return ret;
	}
	return 0;
}

void ds_hook_report(void)
{
	unsigned int live = 0, count = 0;
	struct ds_hook *h;

	list_for_each_entry(h, &ds_hook_list, node) {
		count++;
		if (h->live)
			live++;
		ds_hook_info("hook: %s %s on the %s route\n", h->name,
			     h->live ? "installed" : "NOT installed",
			     ds_hook_route_name(h->route));
	}
	ds_hook_info("hooks: %u/%u installed\n", live, count);
}
