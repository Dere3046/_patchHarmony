// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef DS_HOOK_H
#define DS_HOOK_H

#include <linux/compiler.h>
#include <linux/list.h>
#include <linux/types.h>

#include "hk_api.h"

struct module;

enum ds_hook_route {
	DS_HOOK_NONE = 0,	/* nothing is in place */
	DS_HOOK_SLOT,		/* a pointer in a kernel table was replaced */
	DS_HOOK_TEXT,		/* the entry itself was written */
	DS_HOOK_KPROBE,		/* the entry keeps its bytes, a breakpoint carries the call */
};

enum ds_hook_mode {
	DS_HOOK_AUTO = 0,
	DS_HOOK_TEXT_ONLY,
	DS_HOOK_KPROBE_ONLY,
};

enum ds_hook_guard {
	DS_HOOK_GUARD_TASK = 0,
	DS_HOOK_GUARD_CALLER,
};

#define DS_HOOK_F_ALLOW_PAC		(1U << 0)
#define DS_HOOK_F_NO_FALLBACK		(1U << 1)
#define DS_HOOK_F_NOSAFE_ENTRY		(1U << 2)
#define DS_HOOK_F_NOSAFE_WRITE		(1U << 3)
#define DS_HOOK_F_NOSAFE_PROBE		(1U << 4)
#define DS_HOOK_F_NOSAFE		(DS_HOOK_F_NOSAFE_ENTRY | \
					 DS_HOOK_F_NOSAFE_WRITE | \
					 DS_HOOK_F_NOSAFE_PROBE | \
					 DS_HOOK_F_ALLOW_PAC)

struct ds_hook {
	struct list_head node;
	const char *name;	/* the target as it was named, for the report */
	struct module *owner;	/* module owning the replacement wrapper */
	struct hk_hook hook;	/* transport handle for inline and kprobe routes */
	void **slot;		/* the field the slot route wrote */
	void **orig_slot;
	unsigned long addr;	/* the entry a call lands on */
	unsigned long orig;	/* what the replacement calls to reach the original */
	enum ds_hook_route route;
	bool live;
	bool tracked;
};

/* the module parameters take effect here, before the first install */
void ds_hook_policy_apply(void);

const char *ds_hook_route_name(enum ds_hook_route route);
const char *ds_hook_mode_name(void);

/* a slot that refuses the write falls through to the function routes */
int ds_hook_install(struct ds_hook *h, const char *sym, const char *wrap,
		    void **orig);
int ds_hook_install_guard(struct ds_hook *h, const char *sym, const char *wrap,
			  enum ds_hook_guard guard, void **orig);
int ds_hook_install_guard_flags(struct ds_hook *h, const char *sym,
				const char *wrap, enum ds_hook_guard guard,
				u32 flags, void **orig);
int ds_hook_install_guard_owner(struct ds_hook *h, struct module *owner,
				const char *sym, const char *wrap,
				enum ds_hook_guard guard, u32 flags,
				void **orig);
int ds_hook_install_text(struct ds_hook *h, const char *sym, const char *wrap,
			 void **orig);
int ds_hook_install_kprobe(struct ds_hook *h, const char *sym,
			   const char *wrap, void **orig);
int ds_hook_install_kprobe_guard(struct ds_hook *h, const char *sym,
				  const char *wrap, enum ds_hook_guard guard,
				  void **orig);
int ds_hook_install_kprobe_guard_owner(struct ds_hook *h, struct module *owner,
				       const char *sym, const char *wrap,
				       enum ds_hook_guard guard, void **orig);
int ds_hook_install_slot(struct ds_hook *h, void **slot, const void *repl,
			 const char *sym, const char *wrap, void **orig);
int ds_hook_install_slot_guard(struct ds_hook *h, void **slot, const void *repl,
			       const char *sym, const char *wrap,
			       enum ds_hook_guard guard, void **orig);
int ds_hook_install_slot_guard_owner(struct ds_hook *h, struct module *owner,
				     void **slot, const void *repl,
				     const char *sym, const char *wrap,
				     enum ds_hook_guard guard, void **orig);

/* a replacement whose absence refuses the load unless degrade=1 */
int ds_hook_install_critical(struct ds_hook *h, const char *sym,
			     const char *wrap, void **orig);
int ds_hook_install_critical_guard(struct ds_hook *h, const char *sym,
				    const char *wrap, enum ds_hook_guard guard,
				    void **orig);
int ds_hook_install_slot_critical(struct ds_hook *h, void **slot,
				  const void *repl, const char *sym,
				  const char *wrap, void **orig);
int ds_hook_install_slot_critical_guard(struct ds_hook *h, void **slot,
					const void *repl, const char *sym,
					const char *wrap,
					enum ds_hook_guard guard, void **orig);
bool ds_hook_critical_ok(void);
bool ds_hook_degrade_enabled(void);
bool ds_hook_nosafe_enabled(void);

unsigned long ds_hook_orig_fallback(const struct ds_hook *h);

static inline void *ds_hook_orig(const struct ds_hook *h,
				 void *const *orig_slot)
{
	void *fn = READ_ONCE(*orig_slot);

	if (likely(fn))
		return fn;
	return (void *)ds_hook_orig_fallback(h);
}

#define ds_hook_call_orig(h, orig_ptr) \
	((typeof(orig_ptr))ds_hook_orig((h), (void *const *)&(orig_ptr)))

static inline bool ds_hook_needs_task_guard(const struct ds_hook *h)
{
	return h && READ_ONCE(h->route) == DS_HOOK_KPROBE &&
	       !(h->hook.flags & (HK_HOOK_F_CALLER_GUARD | HK_HOOK_F_NO_GUARD));
}

/* the kprobe route parks the calling task, the replacement clears that here */
static inline void ds_hook_leave(struct ds_hook *h)
{
	if (unlikely(ds_hook_needs_task_guard(h)))
		hk_hook_leave(&h->hook);
}

/*
 * returns true only when a new task-guard mark was inserted, pair with
 * ds_hook_leave() only when it returns true
 */
bool ds_hook_enter(struct ds_hook *h);

int ds_hook_remove(struct ds_hook *h);
void ds_hook_exit(void);
void ds_hook_report(void);

/* walk the installs for a report, a non zero return stops the walk */
int ds_hook_enum(int (*fn)(void *ctx, const struct ds_hook *h), void *ctx);

#endif
