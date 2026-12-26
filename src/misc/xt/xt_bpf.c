// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ported from net/netfilter/xt_bpf.c (android16-6.12).
 *
 * Xtables module to match packets using a BPF filter.
 * Copyright 2013 Google Inc.
 * Written by Willem de Bruijn <willemb@google.com>
 */

/*
 * the ddk builds with CONFIG_NETFILTER_XTABLES_COMPAT and the device kernel without it,
 * the compat fields would move family to an offset the kernel does not read
 */
#undef CONFIG_NETFILTER_XTABLES_COMPAT

#include <linux/module.h>
#include <linux/syscalls.h>
#include <linux/skbuff.h>
#include <linux/filter.h>
#include <linux/bpf.h>
#include <linux/version.h>

#include <linux/netfilter/xt_bpf.h>
#include <linux/netfilter/x_tables.h>

#include "misc.h"
#include "xt_ksym.h"
#include "xt_reg.h"
#include "misc_proc.h"

/* every symbol goes through the thunk table, the device trims unused ksymtab entries */

struct droid_lkm_misc_xt_bpf_ksym {
	int (*bpf_prog_create)(struct bpf_prog **pfp, struct sock_fprog_kern *fprog);
	void (*bpf_prog_destroy)(struct bpf_prog *fp);
	struct bpf_prog *(*bpf_prog_get_type_dev)(u32 ufd, enum bpf_prog_type type,
						  bool attach_drv);
	struct bpf_prog *(*bpf_prog_get_type_path)(const char *name,
						   enum bpf_prog_type type);
};

static struct droid_lkm_misc_xt_bpf_ksym droid_lkm_misc_xt_bpf_ks;

#define bpf_prog_create(...)		droid_lkm_misc_xt_bpf_ks.bpf_prog_create(__VA_ARGS__)
#define bpf_prog_destroy(...)		droid_lkm_misc_xt_bpf_ks.bpf_prog_destroy(__VA_ARGS__)
#define bpf_prog_get_type_path(...)	droid_lkm_misc_xt_bpf_ks.bpf_prog_get_type_path(__VA_ARGS__)

/* the header spelling is an inline over the three argument form */
#define bpf_prog_get_type(_fd, _type)						\
	droid_lkm_misc_xt_bpf_ks.bpf_prog_get_type_dev(_fd, _type, false)

static int droid_lkm_misc_xt_bpf_resolve(void)
{
	const struct {
		const char *name;
		void **slot;
		void *val;
	} syms[] = {
		{ "bpf_prog_create",
		  (void **)&droid_lkm_misc_xt_bpf_ks.bpf_prog_create, droid_lkm_xt_ks.bpf_prog_create },
		{ "bpf_prog_destroy",
		  (void **)&droid_lkm_misc_xt_bpf_ks.bpf_prog_destroy, droid_lkm_xt_ks.bpf_prog_destroy },
		{ "bpf_prog_get_type_dev",
		  (void **)&droid_lkm_misc_xt_bpf_ks.bpf_prog_get_type_dev, droid_lkm_xt_ks.bpf_prog_get_type_dev },
		{ "bpf_prog_get_type_path",
		  (void **)&droid_lkm_misc_xt_bpf_ks.bpf_prog_get_type_path, droid_lkm_xt_ks.bpf_prog_get_type_path },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		*syms[i].slot = syms[i].val;
		if (!*syms[i].slot) {
			droid_lkm_misc_warn("xt_bpf: %s not found\n", syms[i].name);
			droid_lkm_misc_report("xt/bpf", "unsupported", syms[i].name);
			return -ENOENT;
		}
	}

	return 0;
}

static int __bpf_mt_check_bytecode(struct sock_filter *insns, __u16 len,
				   struct bpf_prog **ret)
{
	struct sock_fprog_kern program;

	if (len > XT_BPF_MAX_NUM_INSTR)
		return -EINVAL;

	program.len = len;
	program.filter = insns;

	if (bpf_prog_create(ret, &program)) {
		pr_info_ratelimited("check failed: parse error\n");
		return -EINVAL;
	}

	return 0;
}

static int __bpf_mt_check_fd(int fd, struct bpf_prog **ret)
{
	struct bpf_prog *prog;

	prog = bpf_prog_get_type(fd, BPF_PROG_TYPE_SOCKET_FILTER);
	if (IS_ERR(prog))
		return PTR_ERR(prog);

	*ret = prog;
	return 0;
}

static int __bpf_mt_check_path(const char *path, struct bpf_prog **ret)
{
	if (strnlen(path, XT_BPF_PATH_MAX) == XT_BPF_PATH_MAX)
		return -EINVAL;

	*ret = bpf_prog_get_type_path(path, BPF_PROG_TYPE_SOCKET_FILTER);
	return PTR_ERR_OR_ZERO(*ret);
}

static int bpf_mt_check(const struct xt_mtchk_param *par)
{
	struct xt_bpf_info *info = par->matchinfo;

	return __bpf_mt_check_bytecode(info->bpf_program,
				       info->bpf_program_num_elem,
				       &info->filter);
}

static int bpf_mt_check_v1(const struct xt_mtchk_param *par)
{
	struct xt_bpf_info_v1 *info = par->matchinfo;

	if (info->mode == XT_BPF_MODE_BYTECODE)
		return __bpf_mt_check_bytecode(info->bpf_program,
					       info->bpf_program_num_elem,
					       &info->filter);
	else if (info->mode == XT_BPF_MODE_FD_ELF)
		return __bpf_mt_check_fd(info->fd, &info->filter);
	else if (info->mode == XT_BPF_MODE_PATH_PINNED)
		return __bpf_mt_check_path(info->path, &info->filter);
	else
		return -EINVAL;
}

static bool bpf_mt(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_bpf_info *info = par->matchinfo;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
	return bpf_prog_run(info->filter, skb);
#else
	return BPF_PROG_RUN(info->filter, skb);
#endif
}

static bool bpf_mt_v1(const struct sk_buff *skb, struct xt_action_param *par)
{
	const struct xt_bpf_info_v1 *info = par->matchinfo;

	return !!bpf_prog_run_save_cb(info->filter, (struct sk_buff *) skb);
}

static void bpf_mt_destroy(const struct xt_mtdtor_param *par)
{
	const struct xt_bpf_info *info = par->matchinfo;

	bpf_prog_destroy(info->filter);
}

static void bpf_mt_destroy_v1(const struct xt_mtdtor_param *par)
{
	const struct xt_bpf_info_v1 *info = par->matchinfo;

	bpf_prog_destroy(info->filter);
}

static struct xt_match bpf_mt_reg[] __read_mostly = {
	{
		.name		= "bpf",
		.revision	= 0,
		.family		= NFPROTO_UNSPEC,
		.checkentry	= bpf_mt_check,
		.match		= bpf_mt,
		.destroy	= bpf_mt_destroy,
		.matchsize	= sizeof(struct xt_bpf_info),
		.usersize	= offsetof(struct xt_bpf_info, filter),
		.me		= THIS_MODULE,
	},
	{
		.name		= "bpf",
		.revision	= 1,
		.family		= NFPROTO_UNSPEC,
		.checkentry	= bpf_mt_check_v1,
		.match		= bpf_mt_v1,
		.destroy	= bpf_mt_destroy_v1,
		.matchsize	= sizeof(struct xt_bpf_info_v1),
		.usersize	= offsetof(struct xt_bpf_info_v1, filter),
		.me		= THIS_MODULE,
	},
};

static bool droid_lkm_misc_xt_bpf_up;

int droid_lkm_misc_xt_bpf_init(void)
{
	int ret;

	/* a missing symbol is reported here, 1 tells the manifest to skip the file */
	if (droid_lkm_misc_xt_bpf_resolve())
		return 1;

	ret = droid_lkm_xt_register_matches(bpf_mt_reg, ARRAY_SIZE(bpf_mt_reg));
	if (ret)
		return ret;

	droid_lkm_misc_xt_bpf_up = true;
	droid_lkm_misc_report_counted("xt/bpf", "matches", ARRAY_SIZE(bpf_mt_reg));

	return 0;
}

void droid_lkm_misc_xt_bpf_exit(void)
{
	if (!droid_lkm_misc_xt_bpf_up)
		return;

	droid_lkm_xt_unregister_matches(bpf_mt_reg, ARRAY_SIZE(bpf_mt_reg));
	droid_lkm_misc_xt_bpf_up = false;
}
