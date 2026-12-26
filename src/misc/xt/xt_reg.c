// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/err.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/netfilter.h>
#include <linux/netfilter/x_tables.h>

#include "misc.h"
#include "misc_proc.h"
#include "misc_svc.h"
#include "xt_ksym.h"
#include "xt_reg.h"

struct droid_lkm_xt_match_nocompat {
	struct list_head list;
	char name[XT_EXTENSION_MAXNAMELEN];
	u_int8_t revision;
	bool (*match)(const struct sk_buff *skb, struct xt_action_param *);
	int (*checkentry)(const struct xt_mtchk_param *);
	void (*destroy)(const struct xt_mtdtor_param *);
	struct module *me;
	const char *table;
	unsigned int matchsize;
	unsigned int usersize;
	unsigned int hooks;
	unsigned short proto;
	unsigned short family;
};

struct droid_lkm_xt_target_nocompat {
	struct list_head list;
	char name[XT_EXTENSION_MAXNAMELEN];
	u_int8_t revision;
	unsigned int (*target)(struct sk_buff *skb, const struct xt_action_param *);
	int (*checkentry)(const struct xt_tgchk_param *);
	void (*destroy)(const struct xt_tgdtor_param *);
	struct module *me;
	const char *table;
	unsigned int targetsize;
	unsigned int usersize;
	unsigned int hooks;
	unsigned short proto;
	unsigned short family;
};

struct droid_lkm_xt_adapt {
	struct list_head node;
	void *orig;
	void *copy;
	unsigned int count;
};

struct droid_lkm_xt_reg_ksym {
	int (*xt_register_matches)(struct xt_match *match, unsigned int n);
	void (*xt_unregister_matches)(struct xt_match *match, unsigned int n);
	int (*xt_register_match)(struct xt_match *match);
	void (*xt_unregister_match)(struct xt_match *match);
	int (*xt_register_targets)(struct xt_target *target, unsigned int n);
	void (*xt_unregister_targets)(struct xt_target *target, unsigned int n);
	int (*xt_register_target)(struct xt_target *target);
	void (*xt_unregister_target)(struct xt_target *target);
	struct xt_match *(*xt_find_match)(u8 af, const char *name, u8 revision);
	struct xt_target *(*xt_find_target)(u8 af, const char *name, u8 revision);
};

static struct droid_lkm_xt_reg_ksym droid_lkm_xt_reg_ks;
static DEFINE_MUTEX(droid_lkm_xt_adapt_lock);
static LIST_HEAD(droid_lkm_xt_adapt_list);
static unsigned int droid_lkm_xt_cur_reg;
static unsigned int droid_lkm_xt_cur_native;

static bool droid_lkm_xt_need_strip_compat(void)
{
#if defined(CONFIG_NETFILTER_XTABLES_COMPAT) && \
	(LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0) || \
	 LINUX_VERSION_CODE >= KERNEL_VERSION(6, 7, 0))
	return !droid_lkm_xt_kernel_has_compat;
#else
	return false;
#endif
}

static void droid_lkm_xt_probe_compat(void)
{
	if (!droid_lkm_xt_match_me_off)
		droid_lkm_xt_match_me_off = droid_lkm_xt_need_strip_compat() ?
			offsetof(struct droid_lkm_xt_match_nocompat, me) :
			offsetof(struct xt_match, me);

	if (!droid_lkm_xt_target_me_off)
		droid_lkm_xt_target_me_off = droid_lkm_xt_need_strip_compat() ?
			offsetof(struct droid_lkm_xt_target_nocompat, me) :
			offsetof(struct xt_target, me);

	droid_lkm_misc_info("xt compat layout: build=%u kernel=%u me_off=%u/%u\n",
			    IS_ENABLED(CONFIG_NETFILTER_XTABLES_COMPAT) ? 1U : 0U,
			    droid_lkm_xt_kernel_has_compat ? 1U : 0U,
			    droid_lkm_xt_match_me_off,
			    droid_lkm_xt_target_me_off);
}

static void droid_lkm_xt_put_found(void *found, u32 me_off)
{
	struct module *me;

	if (!found || IS_ERR(found))
		return;
	me = *(struct module **)((char *)found + me_off);
	module_put(me);
}

static __nocfi noinline bool
droid_lkm_xt_match_decide(u8 family, const char *name, u8 rev,
			  u8 *reg_family_out)
{
	struct xt_match *m;
	bool has_v4 = false, has_v6 = false;

	*reg_family_out = family;
	if (!droid_lkm_xt_reg_ks.xt_find_match)
		return true;

	if (family != NFPROTO_UNSPEC) {
		m = droid_lkm_xt_reg_ks.xt_find_match(family, name, rev);
		if (!IS_ERR(m)) {
			droid_lkm_xt_put_found(m, droid_lkm_xt_match_me_off);
			return false;
		}
		return true;
	}

	m = droid_lkm_xt_reg_ks.xt_find_match(NFPROTO_UNSPEC, name, rev);
	if (!IS_ERR(m)) {
		droid_lkm_xt_put_found(m, droid_lkm_xt_match_me_off);
		return false;
	}

	m = droid_lkm_xt_reg_ks.xt_find_match(NFPROTO_IPV4, name, rev);
	if (!IS_ERR(m)) {
		droid_lkm_xt_put_found(m, droid_lkm_xt_match_me_off);
		has_v4 = true;
	}
	m = droid_lkm_xt_reg_ks.xt_find_match(NFPROTO_IPV6, name, rev);
	if (!IS_ERR(m)) {
		droid_lkm_xt_put_found(m, droid_lkm_xt_match_me_off);
		has_v6 = true;
	}

	if (has_v4 && has_v6)
		return false;
	if (has_v4)
		*reg_family_out = NFPROTO_IPV6;
	else if (has_v6)
		*reg_family_out = NFPROTO_IPV4;
	return true;
}

static __nocfi noinline bool
droid_lkm_xt_target_decide(u8 family, const char *name, u8 rev,
			   u8 *reg_family_out)
{
	struct xt_target *t;
	bool has_v4 = false, has_v6 = false;

	*reg_family_out = family;
	if (!droid_lkm_xt_reg_ks.xt_find_target)
		return true;

	if (family != NFPROTO_UNSPEC) {
		t = droid_lkm_xt_reg_ks.xt_find_target(family, name, rev);
		if (!IS_ERR(t)) {
			droid_lkm_xt_put_found(t, droid_lkm_xt_target_me_off);
			return false;
		}
		return true;
	}

	t = droid_lkm_xt_reg_ks.xt_find_target(NFPROTO_UNSPEC, name, rev);
	if (!IS_ERR(t)) {
		droid_lkm_xt_put_found(t, droid_lkm_xt_target_me_off);
		return false;
	}

	t = droid_lkm_xt_reg_ks.xt_find_target(NFPROTO_IPV4, name, rev);
	if (!IS_ERR(t)) {
		droid_lkm_xt_put_found(t, droid_lkm_xt_target_me_off);
		has_v4 = true;
	}
	t = droid_lkm_xt_reg_ks.xt_find_target(NFPROTO_IPV6, name, rev);
	if (!IS_ERR(t)) {
		droid_lkm_xt_put_found(t, droid_lkm_xt_target_me_off);
		has_v6 = true;
	}

	if (has_v4 && has_v6)
		return false;
	if (has_v4)
		*reg_family_out = NFPROTO_IPV6;
	else if (has_v6)
		*reg_family_out = NFPROTO_IPV4;
	return true;
}

static int droid_lkm_xt_adapt_save(void *orig, void *copy, unsigned int count)
{
	struct droid_lkm_xt_adapt *rec;

	rec = kzalloc(sizeof(*rec), GFP_KERNEL);
	if (!rec)
		return -ENOMEM;

	rec->orig = orig;
	rec->copy = copy;
	rec->count = count;
	mutex_lock(&droid_lkm_xt_adapt_lock);
	list_add_tail(&rec->node, &droid_lkm_xt_adapt_list);
	mutex_unlock(&droid_lkm_xt_adapt_lock);
	return 0;
}

static bool droid_lkm_xt_adapt_take(void *orig, void **copy_out,
				    unsigned int *count_out)
{
	struct droid_lkm_xt_adapt *rec, *tmp;
	bool found = false;

	mutex_lock(&droid_lkm_xt_adapt_lock);
	list_for_each_entry_safe(rec, tmp, &droid_lkm_xt_adapt_list, node) {
		if (rec->orig == orig) {
			*copy_out = rec->copy;
			*count_out = rec->count;
			list_del(&rec->node);
			kfree(rec);
			found = true;
			break;
		}
	}
	mutex_unlock(&droid_lkm_xt_adapt_lock);
	return found;
}

static void droid_lkm_xt_copy_match_nocompat(struct droid_lkm_xt_match_nocompat *dst,
					     const struct xt_match *src,
					     u8 family)
{
	memcpy(dst->name, src->name, sizeof(dst->name));
	dst->revision = src->revision;
	dst->match = src->match;
	dst->checkentry = src->checkentry;
	dst->destroy = src->destroy;
	dst->me = src->me;
	dst->table = src->table;
	dst->matchsize = src->matchsize;
	dst->usersize = src->usersize;
	dst->hooks = src->hooks;
	dst->proto = src->proto;
	dst->family = family;
}

static void droid_lkm_xt_copy_target_nocompat(struct droid_lkm_xt_target_nocompat *dst,
					      const struct xt_target *src,
					      u8 family)
{
	memcpy(dst->name, src->name, sizeof(dst->name));
	dst->revision = src->revision;
	dst->target = src->target;
	dst->checkentry = src->checkentry;
	dst->destroy = src->destroy;
	dst->me = src->me;
	dst->table = src->table;
	dst->targetsize = src->targetsize;
	dst->usersize = src->usersize;
	dst->hooks = src->hooks;
	dst->proto = src->proto;
	dst->family = family;
}

__nocfi noinline int droid_lkm_xt_register_matches(struct xt_match *match,
						   unsigned int n)
{
	bool strip = droid_lkm_xt_need_strip_compat();
	unsigned int i, keep = 0;
	u8 *fams;
	void *copy = NULL;
	int ret;

	if (!droid_lkm_xt_reg_ks.xt_register_matches)
		return -ENOENT;
	if (!n)
		return 0;

	fams = kcalloc(n, sizeof(*fams), GFP_KERNEL);
	if (!fams)
		return -ENOMEM;

	for (i = 0; i < n; i++) {
		if (!droid_lkm_xt_match_decide(match[i].family, match[i].name,
					       match[i].revision, &fams[i])) {
			fams[i] = 0xff;
			droid_lkm_xt_cur_native++;
			continue;
		}
		keep++;
	}

	if (!keep) {
		kfree(fams);
		return droid_lkm_xt_adapt_save(match, NULL, 0);
	}

	if (strip) {
		struct droid_lkm_xt_match_nocompat *arr;
		unsigned int j = 0;

		arr = kcalloc(keep, sizeof(*arr), GFP_KERNEL);
		if (!arr) {
			kfree(fams);
			return -ENOMEM;
		}
		for (i = 0; i < n; i++) {
			if (fams[i] == 0xff)
				continue;
			droid_lkm_xt_copy_match_nocompat(&arr[j++], &match[i],
							 fams[i]);
		}
		copy = arr;
	} else {
		struct xt_match *arr;
		unsigned int j = 0;

		arr = kcalloc(keep, sizeof(*arr), GFP_KERNEL);
		if (!arr) {
			kfree(fams);
			return -ENOMEM;
		}
		for (i = 0; i < n; i++) {
			if (fams[i] == 0xff)
				continue;
			memcpy(&arr[j], &match[i], sizeof(arr[j]));
			arr[j].family = fams[i];
			j++;
		}
		copy = arr;
	}
	kfree(fams);

	ret = droid_lkm_xt_reg_ks.xt_register_matches((struct xt_match *)copy,
						      keep);
	if (ret) {
		kfree(copy);
		return ret;
	}
	ret = droid_lkm_xt_adapt_save(match, copy, keep);
	if (ret) {
		droid_lkm_xt_reg_ks.xt_unregister_matches(
			(struct xt_match *)copy, keep);
		kfree(copy);
		return ret;
	}
	droid_lkm_xt_cur_reg += keep;
	return 0;
}

__nocfi noinline void droid_lkm_xt_unregister_matches(struct xt_match *match,
						      unsigned int n)
{
	unsigned int count = 0;
	void *copy = NULL;

	if (!droid_lkm_xt_reg_ks.xt_unregister_matches)
		return;

	if (droid_lkm_xt_adapt_take(match, &copy, &count)) {
		if (count && copy) {
			droid_lkm_xt_reg_ks.xt_unregister_matches(
				(struct xt_match *)copy, count);
			kfree(copy);
		}
		return;
	}
	droid_lkm_xt_reg_ks.xt_unregister_matches(match, n);
}

__nocfi noinline int droid_lkm_xt_register_match(struct xt_match *match)
{
	bool strip = droid_lkm_xt_need_strip_compat();
	void *copy = NULL;
	u8 fam;
	int ret;

	if (!droid_lkm_xt_reg_ks.xt_register_match)
		return droid_lkm_xt_register_matches(match, 1);

	if (!droid_lkm_xt_match_decide(match->family, match->name,
				       match->revision, &fam)) {
		droid_lkm_xt_cur_native++;
		return droid_lkm_xt_adapt_save(match, NULL, 0);
	}

	if (strip) {
		struct droid_lkm_xt_match_nocompat *arr;

		arr = kzalloc(sizeof(*arr), GFP_KERNEL);
		if (!arr)
			return -ENOMEM;
		droid_lkm_xt_copy_match_nocompat(arr, match, fam);
		copy = arr;
	} else {
		struct xt_match *arr;

		arr = kzalloc(sizeof(*arr), GFP_KERNEL);
		if (!arr)
			return -ENOMEM;
		memcpy(arr, match, sizeof(*arr));
		arr->family = fam;
		copy = arr;
	}

	ret = droid_lkm_xt_reg_ks.xt_register_match((struct xt_match *)copy);
	if (ret) {
		kfree(copy);
		return ret;
	}
	ret = droid_lkm_xt_adapt_save(match, copy, 1);
	if (ret) {
		droid_lkm_xt_reg_ks.xt_unregister_match(
			(struct xt_match *)copy);
		kfree(copy);
		return ret;
	}
	droid_lkm_xt_cur_reg++;
	return 0;
}

__nocfi noinline void droid_lkm_xt_unregister_match(struct xt_match *match)
{
	unsigned int count = 0;
	void *copy = NULL;

	if (!droid_lkm_xt_reg_ks.xt_unregister_match) {
		droid_lkm_xt_unregister_matches(match, 1);
		return;
	}
	if (droid_lkm_xt_adapt_take(match, &copy, &count)) {
		if (count && copy) {
			droid_lkm_xt_reg_ks.xt_unregister_match(
				(struct xt_match *)copy);
			kfree(copy);
		}
		return;
	}
	droid_lkm_xt_reg_ks.xt_unregister_match(match);
}

__nocfi noinline int droid_lkm_xt_register_targets(struct xt_target *target,
						   unsigned int n)
{
	bool strip = droid_lkm_xt_need_strip_compat();
	unsigned int i, keep = 0;
	u8 *fams;
	void *copy = NULL;
	int ret;

	if (!droid_lkm_xt_reg_ks.xt_register_targets)
		return -ENOENT;
	if (!n)
		return 0;

	fams = kcalloc(n, sizeof(*fams), GFP_KERNEL);
	if (!fams)
		return -ENOMEM;

	for (i = 0; i < n; i++) {
		if (!droid_lkm_xt_target_decide(target[i].family,
						target[i].name,
						target[i].revision,
						&fams[i])) {
			fams[i] = 0xff;
			droid_lkm_xt_cur_native++;
			continue;
		}
		keep++;
	}

	if (!keep) {
		kfree(fams);
		return droid_lkm_xt_adapt_save(target, NULL, 0);
	}

	if (strip) {
		struct droid_lkm_xt_target_nocompat *arr;
		unsigned int j = 0;

		arr = kcalloc(keep, sizeof(*arr), GFP_KERNEL);
		if (!arr) {
			kfree(fams);
			return -ENOMEM;
		}
		for (i = 0; i < n; i++) {
			if (fams[i] == 0xff)
				continue;
			droid_lkm_xt_copy_target_nocompat(&arr[j++], &target[i],
							  fams[i]);
		}
		copy = arr;
	} else {
		struct xt_target *arr;
		unsigned int j = 0;

		arr = kcalloc(keep, sizeof(*arr), GFP_KERNEL);
		if (!arr) {
			kfree(fams);
			return -ENOMEM;
		}
		for (i = 0; i < n; i++) {
			if (fams[i] == 0xff)
				continue;
			memcpy(&arr[j], &target[i], sizeof(arr[j]));
			arr[j].family = fams[i];
			j++;
		}
		copy = arr;
	}
	kfree(fams);

	ret = droid_lkm_xt_reg_ks.xt_register_targets((struct xt_target *)copy,
						      keep);
	if (ret) {
		kfree(copy);
		return ret;
	}
	ret = droid_lkm_xt_adapt_save(target, copy, keep);
	if (ret) {
		droid_lkm_xt_reg_ks.xt_unregister_targets(
			(struct xt_target *)copy, keep);
		kfree(copy);
		return ret;
	}
	droid_lkm_xt_cur_reg += keep;
	return 0;
}

__nocfi noinline void droid_lkm_xt_unregister_targets(struct xt_target *target,
						      unsigned int n)
{
	unsigned int count = 0;
	void *copy = NULL;

	if (!droid_lkm_xt_reg_ks.xt_unregister_targets)
		return;

	if (droid_lkm_xt_adapt_take(target, &copy, &count)) {
		if (count && copy) {
			droid_lkm_xt_reg_ks.xt_unregister_targets(
				(struct xt_target *)copy, count);
			kfree(copy);
		}
		return;
	}
	droid_lkm_xt_reg_ks.xt_unregister_targets(target, n);
}

__nocfi noinline int droid_lkm_xt_register_target(struct xt_target *target)
{
	bool strip = droid_lkm_xt_need_strip_compat();
	void *copy = NULL;
	u8 fam;
	int ret;

	if (!droid_lkm_xt_reg_ks.xt_register_target)
		return droid_lkm_xt_register_targets(target, 1);

	if (!droid_lkm_xt_target_decide(target->family, target->name,
					target->revision, &fam)) {
		droid_lkm_xt_cur_native++;
		return droid_lkm_xt_adapt_save(target, NULL, 0);
	}

	if (strip) {
		struct droid_lkm_xt_target_nocompat *arr;

		arr = kzalloc(sizeof(*arr), GFP_KERNEL);
		if (!arr)
			return -ENOMEM;
		droid_lkm_xt_copy_target_nocompat(arr, target, fam);
		copy = arr;
	} else {
		struct xt_target *arr;

		arr = kzalloc(sizeof(*arr), GFP_KERNEL);
		if (!arr)
			return -ENOMEM;
		memcpy(arr, target, sizeof(*arr));
		arr->family = fam;
		copy = arr;
	}

	ret = droid_lkm_xt_reg_ks.xt_register_target((struct xt_target *)copy);
	if (ret) {
		kfree(copy);
		return ret;
	}
	ret = droid_lkm_xt_adapt_save(target, copy, 1);
	if (ret) {
		droid_lkm_xt_reg_ks.xt_unregister_target(
			(struct xt_target *)copy);
		kfree(copy);
		return ret;
	}
	droid_lkm_xt_cur_reg++;
	return 0;
}

__nocfi noinline void droid_lkm_xt_unregister_target(struct xt_target *target)
{
	unsigned int count = 0;
	void *copy = NULL;

	if (!droid_lkm_xt_reg_ks.xt_unregister_target) {
		droid_lkm_xt_unregister_targets(target, 1);
		return;
	}
	if (droid_lkm_xt_adapt_take(target, &copy, &count)) {
		if (count && copy) {
			droid_lkm_xt_reg_ks.xt_unregister_target(
				(struct xt_target *)copy);
			kfree(copy);
		}
		return;
	}
	droid_lkm_xt_reg_ks.xt_unregister_target(target);
}

static void droid_lkm_xt_reg_resolve(void)
{
	droid_lkm_xt_reg_ks.xt_register_matches =
		droid_lkm_xt_ks.xt_register_matches;
	droid_lkm_xt_reg_ks.xt_unregister_matches =
		droid_lkm_xt_ks.xt_unregister_matches;
	droid_lkm_xt_reg_ks.xt_register_match =
		droid_lkm_xt_ks.xt_register_match;
	droid_lkm_xt_reg_ks.xt_unregister_match =
		droid_lkm_xt_ks.xt_unregister_match;
	droid_lkm_xt_reg_ks.xt_register_targets =
		droid_lkm_xt_ks.xt_register_targets;
	droid_lkm_xt_reg_ks.xt_unregister_targets =
		droid_lkm_xt_ks.xt_unregister_targets;
	droid_lkm_xt_reg_ks.xt_register_target =
		droid_lkm_xt_ks.xt_register_target;
	droid_lkm_xt_reg_ks.xt_unregister_target =
		droid_lkm_xt_ks.xt_unregister_target;
	droid_lkm_xt_reg_ks.xt_find_match =
		droid_lkm_xt_ks.xt_find_match;
	droid_lkm_xt_reg_ks.xt_find_target =
		droid_lkm_xt_ks.xt_find_target;
}

struct droid_lkm_misc_xt_item {
	const char *name;
	const char *native;
	int (*init)(void);
	void (*exit)(void);
};

#define XT_NATIVE(_config, _names)	(IS_ENABLED(_config) ? _names : NULL)

extern int droid_lkm_misc_xt_addrtype_init(void);
extern void droid_lkm_misc_xt_addrtype_exit(void);
#ifdef DROID_LKM_XT_EXTRA
extern int droid_lkm_misc_xt_AUDIT_init(void);
extern void droid_lkm_misc_xt_AUDIT_exit(void);
extern int droid_lkm_misc_xt_bpf_init(void);
extern void droid_lkm_misc_xt_bpf_exit(void);
extern int droid_lkm_misc_xt_CHECKSUM_init(void);
extern void droid_lkm_misc_xt_CHECKSUM_exit(void);
extern int droid_lkm_misc_xt_CLASSIFY_init(void);
extern void droid_lkm_misc_xt_CLASSIFY_exit(void);
extern int droid_lkm_misc_xt_cluster_init(void);
extern void droid_lkm_misc_xt_cluster_exit(void);
extern int droid_lkm_misc_xt_cgroup_init(void);
extern void droid_lkm_misc_xt_cgroup_exit(void);
extern int droid_lkm_misc_xt_comment_init(void);
extern void droid_lkm_misc_xt_comment_exit(void);
extern int droid_lkm_misc_xt_connbytes_init(void);
extern void droid_lkm_misc_xt_connbytes_exit(void);
extern int droid_lkm_misc_xt_connlabel_init(void);
extern void droid_lkm_misc_xt_connlabel_exit(void);
extern int droid_lkm_misc_xt_connlimit_init(void);
extern void droid_lkm_misc_xt_connlimit_exit(void);
extern int droid_lkm_misc_xt_connmark_init(void);
extern void droid_lkm_misc_xt_connmark_exit(void);
extern int droid_lkm_misc_xt_CONNSECMARK_init(void);
extern void droid_lkm_misc_xt_CONNSECMARK_exit(void);
extern int droid_lkm_misc_xt_conntrack_init(void);
extern void droid_lkm_misc_xt_conntrack_exit(void);
extern int droid_lkm_misc_xt_cpu_init(void);
extern void droid_lkm_misc_xt_cpu_exit(void);
extern int droid_lkm_misc_xt_CT_init(void);
extern void droid_lkm_misc_xt_CT_exit(void);
extern int droid_lkm_misc_xt_dccp_init(void);
extern void droid_lkm_misc_xt_dccp_exit(void);
extern int droid_lkm_misc_xt_devgroup_init(void);
extern void droid_lkm_misc_xt_devgroup_exit(void);
extern int droid_lkm_misc_xt_dscp_init(void);
extern void droid_lkm_misc_xt_dscp_exit(void);
extern int droid_lkm_misc_xt_DSCP_init(void);
extern void droid_lkm_misc_xt_DSCP_exit(void);
extern int droid_lkm_misc_xt_ecn_init(void);
extern void droid_lkm_misc_xt_ecn_exit(void);
extern int droid_lkm_misc_xt_esp_init(void);
extern void droid_lkm_misc_xt_esp_exit(void);
extern int droid_lkm_misc_xt_hashlimit_init(void);
extern void droid_lkm_misc_xt_hashlimit_exit(void);
extern int droid_lkm_misc_xt_helper_init(void);
extern void droid_lkm_misc_xt_helper_exit(void);
extern int droid_lkm_misc_xt_hl_init(void);
extern void droid_lkm_misc_xt_hl_exit(void);
extern int droid_lkm_misc_xt_HL_init(void);
extern void droid_lkm_misc_xt_HL_exit(void);
extern int droid_lkm_misc_xt_HMARK_init(void);
extern void droid_lkm_misc_xt_HMARK_exit(void);
extern int droid_lkm_misc_xt_IDLETIMER_init(void);
extern void droid_lkm_misc_xt_IDLETIMER_exit(void);
extern int droid_lkm_misc_xt_ipcomp_init(void);
extern void droid_lkm_misc_xt_ipcomp_exit(void);
extern int droid_lkm_misc_xt_iprange_init(void);
extern void droid_lkm_misc_xt_iprange_exit(void);
extern int droid_lkm_misc_xt_l2tp_init(void);
extern void droid_lkm_misc_xt_l2tp_exit(void);
extern int droid_lkm_misc_xt_LED_init(void);
extern void droid_lkm_misc_xt_LED_exit(void);
extern int droid_lkm_misc_xt_length_init(void);
extern void droid_lkm_misc_xt_length_exit(void);
extern int droid_lkm_misc_xt_limit_init(void);
extern void droid_lkm_misc_xt_limit_exit(void);
extern int droid_lkm_misc_xt_LOG_init(void);
extern void droid_lkm_misc_xt_LOG_exit(void);
extern int droid_lkm_misc_xt_mac_init(void);
extern void droid_lkm_misc_xt_mac_exit(void);
extern int droid_lkm_misc_xt_mark_init(void);
extern void droid_lkm_misc_xt_mark_exit(void);
extern int droid_lkm_misc_xt_MASQUERADE_init(void);
extern void droid_lkm_misc_xt_MASQUERADE_exit(void);
extern int droid_lkm_misc_xt_multiport_init(void);
extern void droid_lkm_misc_xt_multiport_exit(void);
extern int droid_lkm_misc_xt_nat_init(void);
extern void droid_lkm_misc_xt_nat_exit(void);
extern int droid_lkm_misc_xt_NETMAP_init(void);
extern void droid_lkm_misc_xt_NETMAP_exit(void);
extern int droid_lkm_misc_xt_NFLOG_init(void);
extern void droid_lkm_misc_xt_NFLOG_exit(void);
extern int droid_lkm_misc_xt_NFQUEUE_init(void);
extern void droid_lkm_misc_xt_NFQUEUE_exit(void);
extern int droid_lkm_misc_xt_owner_init(void);
extern void droid_lkm_misc_xt_owner_exit(void);
extern int droid_lkm_misc_xt_pkttype_init(void);
extern void droid_lkm_misc_xt_pkttype_exit(void);
extern int droid_lkm_misc_xt_policy_init(void);
extern void droid_lkm_misc_xt_policy_exit(void);
extern int droid_lkm_misc_xt_quota_init(void);
extern void droid_lkm_misc_xt_quota_exit(void);
extern int droid_lkm_misc_xt_quota2_init(void);
extern void droid_lkm_misc_xt_quota2_exit(void);
extern int droid_lkm_misc_xt_RATEEST_init(void);
extern void droid_lkm_misc_xt_RATEEST_exit(void);
extern int droid_lkm_misc_xt_rateest_init(void);
extern void droid_lkm_misc_xt_rateest_exit(void);
extern int droid_lkm_misc_xt_realm_init(void);
extern void droid_lkm_misc_xt_realm_exit(void);
extern int droid_lkm_misc_xt_recent_init(void);
extern void droid_lkm_misc_xt_recent_exit(void);
extern int droid_lkm_misc_xt_sctp_init(void);
extern void droid_lkm_misc_xt_sctp_exit(void);
extern int droid_lkm_misc_xt_SECMARK_init(void);
extern void droid_lkm_misc_xt_SECMARK_exit(void);
extern int droid_lkm_misc_xt_socket_init(void);
extern void droid_lkm_misc_xt_socket_exit(void);
extern int droid_lkm_misc_xt_state_init(void);
extern void droid_lkm_misc_xt_state_exit(void);
extern int droid_lkm_misc_xt_statistic_init(void);
extern void droid_lkm_misc_xt_statistic_exit(void);
extern int droid_lkm_misc_xt_string_init(void);
extern void droid_lkm_misc_xt_string_exit(void);
extern int droid_lkm_misc_xt_tcpmss_init(void);
extern void droid_lkm_misc_xt_tcpmss_exit(void);
extern int droid_lkm_misc_xt_TCPMSS_init(void);
extern void droid_lkm_misc_xt_TCPMSS_exit(void);
extern int droid_lkm_misc_xt_TCPOPTSTRIP_init(void);
extern void droid_lkm_misc_xt_TCPOPTSTRIP_exit(void);
extern int droid_lkm_misc_xt_tcpudp_init(void);
extern void droid_lkm_misc_xt_tcpudp_exit(void);
extern int droid_lkm_misc_xt_TEE_init(void);
extern void droid_lkm_misc_xt_TEE_exit(void);
extern int droid_lkm_misc_xt_time_init(void);
extern void droid_lkm_misc_xt_time_exit(void);
extern int droid_lkm_misc_xt_TPROXY_init(void);
extern void droid_lkm_misc_xt_TPROXY_exit(void);
extern int droid_lkm_misc_xt_TRACE_init(void);
extern void droid_lkm_misc_xt_TRACE_exit(void);
extern int droid_lkm_misc_xt_u32_init(void);
extern void droid_lkm_misc_xt_u32_exit(void);
#endif

static const struct droid_lkm_misc_xt_item droid_lkm_misc_xt_items[] = {
	{ "addrtype", NULL,
	  droid_lkm_misc_xt_addrtype_init, droid_lkm_misc_xt_addrtype_exit },
#ifdef DROID_LKM_XT_EXTRA
	{ "AUDIT", NULL,
	  droid_lkm_misc_xt_AUDIT_init, droid_lkm_misc_xt_AUDIT_exit },
	{ "bpf",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_BPF, "bpf"),
	  droid_lkm_misc_xt_bpf_init, droid_lkm_misc_xt_bpf_exit },
	{ "cgroup", NULL,
	  droid_lkm_misc_xt_cgroup_init, droid_lkm_misc_xt_cgroup_exit },
	{ "CHECKSUM", NULL,
	  droid_lkm_misc_xt_CHECKSUM_init, droid_lkm_misc_xt_CHECKSUM_exit },
	{ "CLASSIFY",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_CLASSIFY, "CLASSIFY"),
	  droid_lkm_misc_xt_CLASSIFY_init, droid_lkm_misc_xt_CLASSIFY_exit },
	{ "cluster", NULL,
	  droid_lkm_misc_xt_cluster_init, droid_lkm_misc_xt_cluster_exit },
	{ "comment",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_COMMENT, "comment"),
	  droid_lkm_misc_xt_comment_init, droid_lkm_misc_xt_comment_exit },
	{ "connbytes",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_CONNBYTES, "connbytes"),
	  droid_lkm_misc_xt_connbytes_init, droid_lkm_misc_xt_connbytes_exit },
	{ "connlabel", NULL,
	  droid_lkm_misc_xt_connlabel_init, droid_lkm_misc_xt_connlabel_exit },
	{ "connlimit",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_CONNLIMIT, "connlimit"),
	  droid_lkm_misc_xt_connlimit_init, droid_lkm_misc_xt_connlimit_exit },
	{ "connmark",
	  XT_NATIVE(CONFIG_NETFILTER_XT_CONNMARK, "connmark"),
	  droid_lkm_misc_xt_connmark_init, droid_lkm_misc_xt_connmark_exit },
	{ "CONNSECMARK",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_CONNSECMARK, "CONNSECMARK"),
	  droid_lkm_misc_xt_CONNSECMARK_init, droid_lkm_misc_xt_CONNSECMARK_exit },
	{ "conntrack",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_CONNTRACK, "conntrack"),
	  droid_lkm_misc_xt_conntrack_init, droid_lkm_misc_xt_conntrack_exit },
	{ "cpu", NULL,
	  droid_lkm_misc_xt_cpu_init, droid_lkm_misc_xt_cpu_exit },
	{ "CT",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_CT, "CT"),
	  droid_lkm_misc_xt_CT_init, droid_lkm_misc_xt_CT_exit },
	{ "dccp", NULL,
	  droid_lkm_misc_xt_dccp_init, droid_lkm_misc_xt_dccp_exit },
	{ "devgroup", NULL,
	  droid_lkm_misc_xt_devgroup_init, droid_lkm_misc_xt_devgroup_exit },
	{ "dscp",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_DSCP, "dscp"),
	  droid_lkm_misc_xt_dscp_init, droid_lkm_misc_xt_dscp_exit },
	{ "DSCP",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_DSCP, "DSCP"),
	  droid_lkm_misc_xt_DSCP_init, droid_lkm_misc_xt_DSCP_exit },
	{ "ecn",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_ECN, "ecn"),
	  droid_lkm_misc_xt_ecn_init, droid_lkm_misc_xt_ecn_exit },
	{ "esp",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_ESP, "esp"),
	  droid_lkm_misc_xt_esp_init, droid_lkm_misc_xt_esp_exit },
	{ "hashlimit",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_HASHLIMIT, "hashlimit"),
	  droid_lkm_misc_xt_hashlimit_init, droid_lkm_misc_xt_hashlimit_exit },
	{ "helper",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_HELPER, "helper"),
	  droid_lkm_misc_xt_helper_init, droid_lkm_misc_xt_helper_exit },
	{ "hl",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_HL, "hl"),
	  droid_lkm_misc_xt_hl_init, droid_lkm_misc_xt_hl_exit },
	{ "HL",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_HL, "HL"),
	  droid_lkm_misc_xt_HL_init, droid_lkm_misc_xt_HL_exit },
	{ "HMARK", NULL,
	  droid_lkm_misc_xt_HMARK_init, droid_lkm_misc_xt_HMARK_exit },
	{ "IDLETIMER",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_IDLETIMER, "IDLETIMER"),
	  droid_lkm_misc_xt_IDLETIMER_init, droid_lkm_misc_xt_IDLETIMER_exit },
	{ "ipcomp", NULL,
	  droid_lkm_misc_xt_ipcomp_init, droid_lkm_misc_xt_ipcomp_exit },
	{ "iprange",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_IPRANGE, "iprange"),
	  droid_lkm_misc_xt_iprange_init, droid_lkm_misc_xt_iprange_exit },
	{ "l2tp",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_L2TP, "l2tp"),
	  droid_lkm_misc_xt_l2tp_init, droid_lkm_misc_xt_l2tp_exit },
	{ "LED", NULL,
	  droid_lkm_misc_xt_LED_init, droid_lkm_misc_xt_LED_exit },
	{ "length",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_LENGTH, "length"),
	  droid_lkm_misc_xt_length_init, droid_lkm_misc_xt_length_exit },
	{ "limit",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_LIMIT, "limit"),
	  droid_lkm_misc_xt_limit_init, droid_lkm_misc_xt_limit_exit },
	{ "LOG",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_LOG, "LOG"),
	  droid_lkm_misc_xt_LOG_init, droid_lkm_misc_xt_LOG_exit },
	{ "mac",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_MAC, "mac"),
	  droid_lkm_misc_xt_mac_init, droid_lkm_misc_xt_mac_exit },
	{ "mark",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MARK, "mark"),
	  droid_lkm_misc_xt_mark_init, droid_lkm_misc_xt_mark_exit },
	{ "MASQUERADE",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_MASQUERADE, "MASQUERADE"),
	  droid_lkm_misc_xt_MASQUERADE_init, droid_lkm_misc_xt_MASQUERADE_exit },
	{ "multiport",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_MULTIPORT, "multiport"),
	  droid_lkm_misc_xt_multiport_init, droid_lkm_misc_xt_multiport_exit },
	{ "nat", NULL,
	  droid_lkm_misc_xt_nat_init, droid_lkm_misc_xt_nat_exit },
	{ "NETMAP",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_NETMAP, "NETMAP"),
	  droid_lkm_misc_xt_NETMAP_init, droid_lkm_misc_xt_NETMAP_exit },
	{ "NFLOG",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_NFLOG, "NFLOG"),
	  droid_lkm_misc_xt_NFLOG_init, droid_lkm_misc_xt_NFLOG_exit },
	{ "NFQUEUE",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_NFQUEUE, "NFQUEUE"),
	  droid_lkm_misc_xt_NFQUEUE_init, droid_lkm_misc_xt_NFQUEUE_exit },
	{ "owner",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_OWNER, "owner"),
	  droid_lkm_misc_xt_owner_init, droid_lkm_misc_xt_owner_exit },
	{ "pkttype",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_PKTTYPE, "pkttype"),
	  droid_lkm_misc_xt_pkttype_init, droid_lkm_misc_xt_pkttype_exit },
	{ "policy",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_POLICY, "policy"),
	  droid_lkm_misc_xt_policy_init, droid_lkm_misc_xt_policy_exit },
	{ "quota",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_QUOTA, "quota"),
	  droid_lkm_misc_xt_quota_init, droid_lkm_misc_xt_quota_exit },
	{ "quota2",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_QUOTA2, "quota2"),
	  droid_lkm_misc_xt_quota2_init, droid_lkm_misc_xt_quota2_exit },
	{ "rateest", NULL,
	  droid_lkm_misc_xt_rateest_init, droid_lkm_misc_xt_rateest_exit },
	{ "RATEEST", NULL,
	  droid_lkm_misc_xt_RATEEST_init, droid_lkm_misc_xt_RATEEST_exit },
	{ "realm", NULL,
	  droid_lkm_misc_xt_realm_init, droid_lkm_misc_xt_realm_exit },
	{ "recent",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_RECENT, "recent"),
	  droid_lkm_misc_xt_recent_init, droid_lkm_misc_xt_recent_exit },
	{ "sctp", NULL,
	  droid_lkm_misc_xt_sctp_init, droid_lkm_misc_xt_sctp_exit },
	{ "SECMARK",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_SECMARK, "SECMARK"),
	  droid_lkm_misc_xt_SECMARK_init, droid_lkm_misc_xt_SECMARK_exit },
	{ "socket",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_SOCKET, "socket"),
	  droid_lkm_misc_xt_socket_init, droid_lkm_misc_xt_socket_exit },
	{ "state",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_STATE, "state"),
	  droid_lkm_misc_xt_state_init, droid_lkm_misc_xt_state_exit },
	{ "statistic",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_STATISTIC, "statistic"),
	  droid_lkm_misc_xt_statistic_init, droid_lkm_misc_xt_statistic_exit },
	{ "string",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_STRING, "string"),
	  droid_lkm_misc_xt_string_init, droid_lkm_misc_xt_string_exit },
	{ "tcpmss",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_TCPMSS, "tcpmss"),
	  droid_lkm_misc_xt_tcpmss_init, droid_lkm_misc_xt_tcpmss_exit },
	{ "TCPMSS",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_TCPMSS, "TCPMSS"),
	  droid_lkm_misc_xt_TCPMSS_init, droid_lkm_misc_xt_TCPMSS_exit },
	{ "TCPOPTSTRIP", NULL,
	  droid_lkm_misc_xt_TCPOPTSTRIP_init, droid_lkm_misc_xt_TCPOPTSTRIP_exit },
	{ "tcpudp",
	  XT_NATIVE(CONFIG_NETFILTER_XTABLES, "tcp udp udplite icmp icmp6"),
	  droid_lkm_misc_xt_tcpudp_init, droid_lkm_misc_xt_tcpudp_exit },
	{ "TEE",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_TEE, "TEE"),
	  droid_lkm_misc_xt_TEE_init, droid_lkm_misc_xt_TEE_exit },
	{ "time",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_TIME, "time"),
	  droid_lkm_misc_xt_time_init, droid_lkm_misc_xt_time_exit },
	{ "TPROXY",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_TPROXY, "TPROXY"),
	  droid_lkm_misc_xt_TPROXY_init, droid_lkm_misc_xt_TPROXY_exit },
	{ "TRACE",
	  XT_NATIVE(CONFIG_NETFILTER_XT_TARGET_TRACE, "TRACE"),
	  droid_lkm_misc_xt_TRACE_init, droid_lkm_misc_xt_TRACE_exit },
	{ "u32",
	  XT_NATIVE(CONFIG_NETFILTER_XT_MATCH_U32, "u32"),
	  droid_lkm_misc_xt_u32_init, droid_lkm_misc_xt_u32_exit },
#endif
};

static bool droid_lkm_misc_xt_live[ARRAY_SIZE(droid_lkm_misc_xt_items)];
static unsigned int droid_lkm_misc_xt_registered;

int droid_lkm_misc_xt_init(void)
{
	char name[32];
	bool can_probe;
	unsigned int i;
	int ret;

	droid_lkm_xt_ksym_init();
	droid_lkm_xt_layout_init();
	droid_lkm_xt_reg_resolve();
	droid_lkm_xt_probe_compat();

	if (!droid_lkm_xt_reg_ks.xt_register_matches &&
	    !droid_lkm_xt_reg_ks.xt_register_targets) {
		droid_lkm_misc_report("xt", "unsupported",
				      "xt_register symbols missing");
		return 0;
	}

	can_probe = droid_lkm_xt_reg_ks.xt_find_match ||
		    droid_lkm_xt_reg_ks.xt_find_target;

	for (i = 0; i < ARRAY_SIZE(droid_lkm_misc_xt_items); i++) {
		scnprintf(name, sizeof(name), "xt/%s",
			  droid_lkm_misc_xt_items[i].name);

		if (!can_probe && droid_lkm_misc_xt_items[i].native) {
			droid_lkm_misc_report(name, "native",
					      droid_lkm_misc_xt_items[i].native);
			continue;
		}

		droid_lkm_xt_cur_reg = 0;
		droid_lkm_xt_cur_native = 0;
		ret = droid_lkm_misc_xt_items[i].init();
		if (ret < 0) {
			droid_lkm_misc_err("xt %s failed: %d\n",
					   droid_lkm_misc_xt_items[i].name, ret);
			droid_lkm_misc_xt_exit();
			return ret;
		}
		if (ret > 0) {
			droid_lkm_misc_info("xt skipped: %s\n",
					    droid_lkm_misc_xt_items[i].name);
			continue;
		}
		if (!droid_lkm_xt_cur_reg && droid_lkm_xt_cur_native) {
			droid_lkm_misc_xt_items[i].exit();
			droid_lkm_misc_report(name, "native", "kernel");
			droid_lkm_misc_info("xt native: %s\n",
					    droid_lkm_misc_xt_items[i].name);
			continue;
		}

		droid_lkm_misc_xt_live[i] = true;
		droid_lkm_misc_xt_registered++;
		if (droid_lkm_xt_cur_native)
			droid_lkm_misc_report(name, "ready", "module+kernel");
		droid_lkm_misc_info("xt registered: %s (mod=%u sys=%u)\n",
				    droid_lkm_misc_xt_items[i].name,
				    droid_lkm_xt_cur_reg,
				    droid_lkm_xt_cur_native);
	}

	droid_lkm_misc_report("xt", droid_lkm_misc_xt_registered ? "ready" : "native",
			      droid_lkm_misc_xt_registered ?
			      "each live match reports xt/<name>" :
			      "all matches handled by kernel");
	return 0;
}

void droid_lkm_misc_xt_exit(void)
{
	unsigned int i;

	for (i = ARRAY_SIZE(droid_lkm_misc_xt_items); i-- > 0; ) {
		if (!droid_lkm_misc_xt_live[i])
			continue;
		droid_lkm_misc_xt_live[i] = false;
		droid_lkm_misc_xt_items[i].exit();
	}

	droid_lkm_misc_xt_registered = 0;
}

unsigned int droid_lkm_misc_xt_count(void)
{
	return droid_lkm_misc_xt_registered;
}
