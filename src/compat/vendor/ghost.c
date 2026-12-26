// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/list.h>
#include <linux/refcount.h>
#include <linux/string.h>
#include <linux/preempt.h>
#include <linux/threads.h>
#include <linux/compiler.h>
#include <linux/mm.h>

#include "ds_client.h"
#include "ghost.h"
#include "vendor_syms.h"
#include "hk_insn.h"

/* 6.18 builds with -Wmissing-prototypes */
DROID_LKM_ENTRY __nocfi noinline struct task_struct *dlc_ftbv_wrap(pid_t vnr);
DROID_LKM_ENTRY __nocfi noinline struct task_struct *dlc_ftbv_direct(pid_t vnr);

#define DLC_GHOST_TASK_COMM	"ghost-task-sentinel"
#define DLC_GHOST_LOG_MAX	3
#define DLC_VENDOR_PAGE_SLOTS	4
#define DLC_MIDAS_MAX_SITES	8
#define DLC_MIDAS_MAX_INSNS	512

struct dlc_midas_site {
	unsigned long addr;
	u32 orig_insn;
	void *near_stub;
};
#define DLC_GHOST_SIZE_MAX	(64U * 1024U)

static bool dlc_ghost_enable = true;
module_param_named(ghost, dlc_ghost_enable, bool, 0444);
MODULE_PARM_DESC(ghost, "hand out a ghost task when find_task_by_vpid misses, default 1");

static char *dlc_ghost_match = "oplus_";
module_param_named(ghost_match, dlc_ghost_match, charp, 0444);
MODULE_PARM_DESC(ghost_match, "caller module name prefix, * matches all, default oplus_");

static typeof(&find_task_by_vpid) dlc_ftbv_orig;
static typeof(&__module_address) dlc_module_address;
static struct ds_host_hook dlc_ftbv_hook;
static struct task_struct *dlc_ghost_task;
static bool dlc_ghost_ready;
static atomic64_t dlc_ghost_recovered = ATOMIC64_INIT(0);
static atomic64_t dlc_ghost_sentinel = ATOMIC64_INIT(0);

DROID_LKM_ENTRY int dlc_ghost_stats_get(char *buf, const struct kernel_param *kp)
{
	bool active = READ_ONCE(dlc_ghost_ready) && READ_ONCE(dlc_ftbv_hook.live);
	const char *state = !dlc_ghost_enable ? "off" : active ? "active" : "inactive";
	const char *route = active ? ds_client_hook_route_name(READ_ONCE(dlc_ftbv_hook.route)) : "none";

	return scnprintf(buf, PAGE_SIZE, "state=%s route=%s recovered=%lld sentinel=%lld\n",
			 state, route, (long long)atomic64_read(&dlc_ghost_recovered),
			 (long long)atomic64_read(&dlc_ghost_sentinel));
}

/* Hot-path Midas fixed page & 4-entry page ring for multi-page/other callers */
static unsigned long dlc_midas_page;
static unsigned long dlc_vendor_pages[DLC_VENDOR_PAGE_SLOTS];
static atomic_t dlc_vendor_page_idx = ATOMIC_INIT(0);
static struct dlc_midas_site dlc_midas_sites[DLC_MIDAS_MAX_SITES];
static unsigned int dlc_midas_site_cnt;

static bool dlc_ghost_match_module(const char *name)
{
	size_t n;

	if (!dlc_ghost_match || !*dlc_ghost_match)
		return false;
	if (dlc_ghost_match[0] == '*' && !dlc_ghost_match[1])
		return true;
	n = strlen(dlc_ghost_match);
	return strncmp(name, dlc_ghost_match, n) == 0;
}

static __nocfi inline bool dlc_ghost_is_vendor(unsigned long ret_ip)
{
	unsigned long page = ret_ip & PAGE_MASK;
	struct module *mod;
	bool match = false;
	unsigned int i;

	if (unlikely(!page)) {
		return false;
	}

	/* Fast path 1: midas primary page */
	if (likely(page == READ_ONCE(dlc_midas_page))) {
		return true;
	}

	/* Fast path 2: cached vendor module pages */
	for (i = 0; i < DLC_VENDOR_PAGE_SLOTS; i++) {
		if (page == READ_ONCE(dlc_vendor_pages[i])) {
			return true;
		}
	}

	/* Slow path: parse kernel module tree */
	if (dlc_module_address) {
		preempt_disable();
		mod = dlc_module_address(ret_ip);
		if (mod) {
			match = dlc_ghost_match_module(mod->name);
		}
		preempt_enable();

		if (match) {
			if (!READ_ONCE(dlc_midas_page)) {
				WRITE_ONCE(dlc_midas_page, page);
			} else {
				unsigned int idx;

				idx = (unsigned int)atomic_inc_return(
					&dlc_vendor_page_idx) %
				      DLC_VENDOR_PAGE_SLOTS;
				WRITE_ONCE(dlc_vendor_pages[idx], page);
			}
			return true;
		}
	}
	return false;
}

static __nocfi noinline struct task_struct *
dlc_ftbv_handle(pid_t vnr, unsigned long ret_ip)
{
	typeof(&find_task_by_vpid) orig;
	struct task_struct *task = NULL;
	struct task_struct *ghost;
	bool is_vendor = false;

	orig = ds_client_hook_call_orig(&dlc_ftbv_hook, dlc_ftbv_orig);
	if (likely(orig)) {
		task = orig(vnr);
	}

	/* Always clean up hook guard state, even in the race-window where orig is NULL */
	ds_client_hook_leave(&dlc_ftbv_hook);

	if (likely(task)) {
		return task;
	}

	/* If ghost fixups are disabled or task_struct template is not ready */
	if (!READ_ONCE(dlc_ghost_ready)) {
		return task;
	}
	smp_rmb();
	ghost = READ_ONCE(dlc_ghost_task);
	if (!ghost) {
		return NULL;
	}

	/*
	 * Guard 1 (Container isolation / prevent Namespace Escape):
	 * Caller must be verified as an authorized vendor module before
	 * any cross-namespace fallback is permitted. Non-vendor callers
	 * maintain standard isolation and receive native NULL
	 */
	is_vendor = dlc_ghost_is_vendor(ret_ip);
	if (!is_vendor) {
		return task;
	}

	/*
	 * Guard 2 (Root cause self-healing for vendor PID mismatches):
	 * Vendor drivers often supply host init_pid_ns TGIDs. In container
	 * child namespaces, find_task_by_vpid misses. Fall back to init_pid_ns
	 * under rcu_read_lock to retrieve the real task_struct
	 */
	if (dlc_vendor_syms.find_task_by_pid_ns && dlc_vendor_syms.init_pid_ns &&
	    dlc_vendor_syms.task_active_pid_ns) {
		struct pid_namespace *ns =
			dlc_vendor_syms.task_active_pid_ns(current);

		if (ns && ns != dlc_vendor_syms.init_pid_ns) {
			rcu_read_lock();
			task = dlc_vendor_syms.find_task_by_pid_ns(
				vnr, dlc_vendor_syms.init_pid_ns);
			rcu_read_unlock();
			if (task) {
				atomic64_inc(&dlc_ghost_recovered);
				return task;
			}
		}
	}

	/*
	 * Guard 3 (Airbag fallback: Ghost Task Sentinel):
	 * Task is dead or in orig microsecond race window, hand out
	 * sentinel to avert vendor driver null dereference panic
	 */
	if (atomic64_inc_return(&dlc_ghost_sentinel) <= DLC_GHOST_LOG_MAX) {
		pr_info("[I] [droid_lkm_vendor] ghost: pid=%d caller=%pS -> %s (orig=%s)\n",
			(int)vnr, (void *)ret_ip, DLC_GHOST_TASK_COMM,
			orig ? "miss" : "race-guard");
	}
	return ghost;
}

// _RET_IP_ must be read before calling orig
DROID_LKM_ENTRY __nocfi noinline struct task_struct *dlc_ftbv_wrap(pid_t vnr)
{
	return dlc_ftbv_handle(vnr, (unsigned long)_RET_IP_);
}

DROID_LKM_ENTRY __nocfi noinline struct task_struct *dlc_ftbv_direct(pid_t vnr)
{
	return dlc_ftbv_handle(vnr, (unsigned long)_RET_IP_);
}

enum {
	DLC_GHOST_F_PID,
	DLC_GHOST_F_TGID,
	DLC_GHOST_F_COMM,
	DLC_GHOST_F_USAGE,
	DLC_GHOST_F_TASKS,
	DLC_GHOST_F_CHILDREN,
	DLC_GHOST_F_SIBLING,
	DLC_GHOST_F_THREAD_NODE,
	DLC_GHOST_F_PTRACED,
	DLC_GHOST_F_PTRACE_ENTRY,
	/* the anchor writes these and counts a missing one as a failed scan,
	 * ghost itself only reads the fields above */
	DLC_GHOST_F_REAL_CRED,
	DLC_GHOST_F_CRED,
	DLC_GHOST_F_NSPROXY,
	DLC_GHOST_F_THREAD_PID,
	DLC_GHOST_F_MM,
	DLC_GHOST_F_FS,
	DLC_GHOST_F_SIGNAL,
	DLC_GHOST_F_SIGHAND,
	DLC_GHOST_F_FLAGS,
	DLC_GHOST_F_COUNT
};

static struct ds_compat_field dlc_ghost_fields[DLC_GHOST_F_COUNT] = {
	[DLC_GHOST_F_PID] = { .type = "task_struct", .member = "pid" },
	[DLC_GHOST_F_TGID] = { .type = "task_struct", .member = "tgid" },
	[DLC_GHOST_F_COMM] = { .type = "task_struct", .member = "comm" },
	[DLC_GHOST_F_USAGE] = { .type = "task_struct", .member = "usage" },
	[DLC_GHOST_F_TASKS] = { .type = "task_struct", .member = "tasks" },
	[DLC_GHOST_F_CHILDREN] = { .type = "task_struct", .member = "children" },
	[DLC_GHOST_F_SIBLING] = { .type = "task_struct", .member = "sibling" },
	[DLC_GHOST_F_THREAD_NODE] = { .type = "task_struct", .member = "thread_node" },
	[DLC_GHOST_F_PTRACED] = { .type = "task_struct", .member = "ptraced" },
	[DLC_GHOST_F_PTRACE_ENTRY] = { .type = "task_struct", .member = "ptrace_entry" },
	[DLC_GHOST_F_REAL_CRED] = { .type = "task_struct", .member = "real_cred" },
	[DLC_GHOST_F_CRED] = { .type = "task_struct", .member = "cred" },
	[DLC_GHOST_F_NSPROXY] = { .type = "task_struct", .member = "nsproxy" },
	[DLC_GHOST_F_THREAD_PID] = { .type = "task_struct", .member = "thread_pid" },
	[DLC_GHOST_F_MM] = { .type = "task_struct", .member = "mm" },
	[DLC_GHOST_F_FS] = { .type = "task_struct", .member = "fs" },
	[DLC_GHOST_F_SIGNAL] = { .type = "task_struct", .member = "signal" },
	[DLC_GHOST_F_SIGHAND] = { .type = "task_struct", .member = "sighand" },
	[DLC_GHOST_F_FLAGS] = { .type = "task_struct", .member = "flags" },
};

static struct ds_compat_type dlc_ghost_types[] = {
	{ .name = "task_struct" },
};

static struct ds_compat_layout dlc_ghost_layout_table = {
	.module = "droid_lkm_vendor",
	.fields = dlc_ghost_fields,
	.nfields = ARRAY_SIZE(dlc_ghost_fields),
	.types = dlc_ghost_types,
	.ntypes = ARRAY_SIZE(dlc_ghost_types),
};

static u32 dlc_ghost_size;

// offsets come from the running kernel BTF
// a build offset would write pid or comm into whatever the kernel keeps there
static int dlc_ghost_layout(void)
{
	if (!ds_client_layout_init(&dlc_ghost_layout_table))
		return -ENODATA;

	dlc_ghost_size = dlc_ghost_types[0].live;
	/* the anchor backend does not size structs, the build size keeps every
	 * offset it located inside the copy */
	if (!dlc_ghost_size)
		dlc_ghost_size = sizeof(struct task_struct);
	return 0;
}

static bool dlc_ghost_field_fits(unsigned int field, u32 width, u32 alloc_sz)
{
	const struct ds_compat_field *f = &dlc_ghost_fields[field];

	if (f->state != DS_COMPAT_OK && f->state != DS_COMPAT_VERIFIED &&
	    f->state != DS_COMPAT_ANCHORED)
		return false;
	if (f->state == DS_COMPAT_OK && f->live_size != width)
		return false;
	return f->live <= alloc_sz && width <= alloc_sz - f->live;
}

static void *dlc_ghost_at(struct task_struct *ghost, unsigned int field)
{
	return (char *)ghost + dlc_ghost_fields[field].live;
}

/* ghost is a shallow copy of init_task, list heads re-init to self */
static int dlc_ghost_build(void)
{
	unsigned long init_task_addr = dlc_vendor_syms.init_task;
	struct task_struct *ghost;
	unsigned int copy, i;
	u32 alloc_sz;
	int ret;

	if (!init_task_addr)
		return -ENOENT;

	ret = dlc_ghost_layout();
	if (ret) {
		pr_err("[E] [droid_lkm_vendor] ghost: no task_struct offsets for the running kernel (%d)\n",
		       ret);
		return ret;
	}

	alloc_sz = max_t(u32, sizeof(struct task_struct), dlc_ghost_size);
	if (alloc_sz > DLC_GHOST_SIZE_MAX)
		return -E2BIG;
	ghost = kzalloc(alloc_sz, GFP_KERNEL);
	if (!ghost)
		return -ENOMEM;

	if (!dlc_ghost_field_fits(DLC_GHOST_F_PID, sizeof(pid_t), alloc_sz) ||
	    !dlc_ghost_field_fits(DLC_GHOST_F_TGID, sizeof(pid_t), alloc_sz) ||
	    !dlc_ghost_field_fits(DLC_GHOST_F_COMM, TASK_COMM_LEN, alloc_sz) ||
	    !dlc_ghost_field_fits(DLC_GHOST_F_USAGE, sizeof(refcount_t), alloc_sz) ||
	    (dlc_ghost_fields[DLC_GHOST_F_TASKS].live &&
	     !dlc_ghost_field_fits(DLC_GHOST_F_TASKS, sizeof(struct list_head),
				   alloc_sz))) {
		pr_err("[E] [droid_lkm_vendor] ghost: required task_struct fields refused\n");
		ret = -ENODATA;
		goto err_free;
	}

	copy = min(dlc_ghost_size, alloc_sz);
	memcpy(ghost, (void *)init_task_addr, copy);

	/*
	 * an empty list head in init_task points at itself, so every one of them
	 * can be repointed at this copy without knowing the member names, tasks
	 * is linked into the live task list, not self linked, and is reset below
	 */
	for (i = 0; i + sizeof(struct list_head) <= copy;
	     i += sizeof(unsigned long)) {
		unsigned long *p = (unsigned long *)((char *)ghost + i);

		if (p[0] != init_task_addr + i || p[1] != init_task_addr + i)
			continue;
		p[0] = (unsigned long)ghost + i;
		p[1] = p[0];
	}
	if (dlc_ghost_fields[DLC_GHOST_F_TASKS].live)
		INIT_LIST_HEAD(dlc_ghost_at(ghost, DLC_GHOST_F_TASKS));

	strscpy(dlc_ghost_at(ghost, DLC_GHOST_F_COMM), DLC_GHOST_TASK_COMM,
		TASK_COMM_LEN);
	/*
	 * vendors index PID_MAX_DEFAULT sized arrays by p->pid, init_task's
	 * thread_pid is init_struct_pid nr 0 so the vnr helpers agree
	 */
	*(pid_t *)dlc_ghost_at(ghost, DLC_GHOST_F_PID) = 0;
	*(pid_t *)dlc_ghost_at(ghost, DLC_GHOST_F_TGID) = 0;
	refcount_set(dlc_ghost_at(ghost, DLC_GHOST_F_USAGE), 0x40000000);
	WRITE_ONCE(dlc_ghost_task, ghost);
	smp_wmb();
	WRITE_ONCE(dlc_ghost_ready, true);
	return 0;

err_free:
	kfree(ghost);
	return ret;
}

static void dlc_ghost_free_task(bool sync)
{
	struct task_struct *task;

	WRITE_ONCE(dlc_ghost_ready, false);
	task = xchg(&dlc_ghost_task, NULL);
	if (!task)
		return;
	if (sync) {
		unsigned int usage;

		synchronize_rcu();
		usage = refcount_read(dlc_ghost_at(task, DLC_GHOST_F_USAGE));
		if (usage != 0x40000000) {
			pr_warn("[W] [droid_lkm_vendor] ghost: sentinel still referenced (usage=0x%x), retaining on unload\n",
				usage);
			return;
		}
	}
	kfree(task);
}

static void dlc_ghost_prewarm(void)
{
	unsigned long sym_addr;

	/* cross-device fallback chain ordered by specificity */
	sym_addr = dlc_vendor_syms.update_or_create_entry_locked;
	if (!sym_addr)
		sym_addr = dlc_vendor_syms.update_entry_locked;
	if (!sym_addr)
		sym_addr = dlc_vendor_syms.midas_record_task_times;

	if (sym_addr) {
		WRITE_ONCE(dlc_midas_page, sym_addr & PAGE_MASK);
		pr_info("[I] [droid_lkm_vendor] ghost: pre-warmed midas page (0x%lx)\n",
			sym_addr & PAGE_MASK);
	}
}

static unsigned long dlc_ghost_plt_target(unsigned long stub)
{
	u32 insn[4] = { 0 };
	unsigned int i;
	u64 imm64 = 0;

	for (i = 0; i < ARRAY_SIZE(insn); i++) {
		if (copy_from_kernel_nofault(&insn[i],
					     (const void *)(stub + i * 4),
					     sizeof(insn[i]))) {
			return 0;
		}
	}
	/* direct branch B */
	if (hk_insn_is_b(insn[0])) {
		return (unsigned long)((s64)stub + hk_insn_decode_imm26(insn[0]));
	}
	/* ADRP X16, imm, ADD X16, X16, #imm12, BR X16 */
	if ((insn[0] & 0x9F00001Fu) == 0x90000010u &&
	    (insn[1] & 0xFFC003FFu) == 0x91000210u &&
	    insn[2] == HK_INSN_BR_X16) {
		s64 immhi = (s32)((insn[0] >> 5) & 0x7FFFF);
		s64 immlo = (insn[0] >> 29) & 0x3;
		s64 page_off;
		u64 base;
		u32 add_imm = (insn[1] >> 10) & 0xFFF;

		if (immhi & 0x40000) {
			immhi |= ~0x7FFFFLL;
		}
		page_off = ((immhi << 2) | immlo) << 12;
		base = (u64)(((s64)stub & ~0xFFFLL) + page_off);
		return (unsigned long)(base + add_imm);
	}
	/* MOVZ X16, imm0, MOVK X16, imm16, lsl 16, MOVK X16, imm32, lsl 32, BR X16 */
	if ((insn[0] & 0xFFE0001Fu) == 0xD2800010u &&
	    (insn[1] & 0xFFE0001Fu) == 0xF2A00010u &&
	    (insn[2] & 0xFFE0001Fu) == 0xF2C00010u &&
	    insn[3] == HK_INSN_BR_X16) {
		imm64 = 0xFFFF000000000000ULL;
		imm64 |= (u64)((insn[0] >> 5) & 0xFFFFu);
		imm64 |= (u64)((insn[1] >> 5) & 0xFFFFu) << 16;
		imm64 |= (u64)((insn[2] >> 5) & 0xFFFFu) << 32;
		return (unsigned long)imm64;
	}
	return 0;
}

static int dlc_ghost_patch_site(unsigned long site, u32 orig_insn, bool is_bl)
{
	unsigned long dst = (unsigned long)dlc_ftbv_direct;
	s64 diff = (s64)dst - (s64)site;
	void *near_stub = NULL;
	u32 new_insn;
	int ret;

	if (dlc_midas_site_cnt >= DLC_MIDAS_MAX_SITES) {
		return -ENOSPC;
	}
	if (diff < HK_INSN_B_DISP_MIN || diff > HK_INSN_B_DISP_MAX) {
		u32 stub[4] = {
			0x58000050u,			/* ldr x16, #8 */
			HK_INSN_BR_X16,			/* br x16 */
			(u32)(dst & 0xFFFFFFFFu),
			(u32)(dst >> 32),
		};

		near_stub = ds_client_hk_exec_alloc_near(sizeof(stub), site);
		if (!near_stub) {
			return -ENOMEM;
		}
		ret = ds_client_hk_write_kernel(near_stub, stub, sizeof(stub));
		if (ret) {
			ds_client_hk_exec_free(near_stub, sizeof(stub));
			return ret;
		}
		diff = (s64)(unsigned long)near_stub - (s64)site;
		if (diff < HK_INSN_B_DISP_MIN || diff > HK_INSN_B_DISP_MAX) {
			ds_client_hk_exec_free(near_stub, sizeof(stub));
			return -ERANGE;
		}
	}
	new_insn = (is_bl ? HK_INSN_BL_VAL : HK_INSN_B_VAL) |
		   (((u32)(diff >> 2)) & HK_INSN_B_IMM_MASK);
	ret = ds_client_hk_write_kernel((void *)site, &new_insn, sizeof(new_insn));
	if (ret) {
		if (near_stub) {
			ds_client_hk_exec_free(near_stub, 16);
		}
		return ret;
	}
	dlc_midas_sites[dlc_midas_site_cnt].addr = site;
	dlc_midas_sites[dlc_midas_site_cnt].orig_insn = orig_insn;
	dlc_midas_sites[dlc_midas_site_cnt].near_stub = near_stub;
	dlc_midas_site_cnt++;
	return 0;
}

static void dlc_ghost_patch_midas(unsigned long ftbv_addr,
				  unsigned long ftbv_jt)
{
	const struct {
		const char *name;
		unsigned long addr;
	} midas_syms[] = {
		{ "update_or_create_entry_locked",
		  dlc_vendor_syms.update_or_create_entry_locked },
		{ "update_entry_locked",
		  dlc_vendor_syms.update_entry_locked },
		{ "midas_record_task_times",
		  dlc_vendor_syms.midas_record_task_times },
	};
	unsigned int s;

	for (s = 0; s < ARRAY_SIZE(midas_syms); s++) {
		unsigned long fn = midas_syms[s].addr;
		bool ret_seen = false;
		unsigned int i;

		if (!fn) {
			continue;
		}
		for (i = 0; i < DLC_MIDAS_MAX_INSNS; i++) {
			unsigned long pc = fn + (unsigned long)i * 4;
			unsigned long target;
			unsigned long plt_dst;
			u32 insn = 0;

			if (copy_from_kernel_nofault(&insn, (const void *)pc,
						     sizeof(insn))) {
				break;
			}
			if (i > 0 && ret_seen && hk_insn_is_stp_fp_lr(insn)) {
				break;
			}
			if (hk_insn_is_ret(insn)) {
				ret_seen = true;
			}
			if (!hk_insn_is_bl(insn) && !hk_insn_is_b(insn)) {
				continue;
			}
			target = (unsigned long)((s64)pc +
						 hk_insn_decode_imm26(insn));
			plt_dst = dlc_ghost_plt_target(target);
			if (target != ftbv_addr &&
			    (!ftbv_jt || target != ftbv_jt) &&
			    plt_dst != ftbv_addr &&
			    (!ftbv_jt || plt_dst != ftbv_jt)) {
				continue;
			}
			if (!dlc_ghost_patch_site(pc, insn,
						  hk_insn_is_bl(insn))) {
				pr_info("[I] [droid_lkm_vendor] ghost: patched %s+0x%x direct call\n",
					midas_syms[s].name, i * 4);
			}
		}
	}
}

static void dlc_ghost_unpatch_midas(void)
{
	unsigned int i;

	for (i = 0; i < dlc_midas_site_cnt; i++) {
		struct dlc_midas_site *st = &dlc_midas_sites[i];

		(void)ds_client_hk_write_kernel((void *)st->addr, &st->orig_insn,
						sizeof(st->orig_insn));
	}
	if (dlc_midas_site_cnt) {
		synchronize_rcu();
		for (i = 0; i < dlc_midas_site_cnt; i++) {
			if (dlc_midas_sites[i].near_stub) {
				ds_client_hk_exec_free(dlc_midas_sites[i].near_stub, 16);
			}
		}
		dlc_midas_site_cnt = 0;
	}
}

void dlc_ghost_exit(void)
{
	dlc_ghost_unpatch_midas();
	if (dlc_ftbv_hook.live && ds_client_hook_remove(&dlc_ftbv_hook)) {
		pr_warn("[W] [droid_lkm_vendor] ghost: hook removal failed, retaining sentinel\n");
		return;
	}
	dlc_ghost_free_task(true);
}

int dlc_ghost_init(void)
{
	struct hk_inspect_info info = HK_INSPECT_INIT;
	unsigned long ftbv_addr;
	unsigned long ftbv_jt;
	int ret;

	if (!dlc_ghost_enable) {
		return 0;
	}

	ret = dlc_ghost_build();
	if (ret) {
		pr_err("[E] [droid_lkm_vendor] ghost: task_struct template failed (%d)\n",
		       ret);
		goto err_free_task;
	}

	dlc_ghost_prewarm();

	dlc_module_address = (typeof(dlc_module_address))dlc_vendor_syms.module_address;
	if (!dlc_module_address) {
		pr_err("[E] [droid_lkm_vendor] ghost: __module_address not found\n");
		ret = -ENOENT;
		goto err_free_task;
	}

	/*
	 * a branch thunk on an LTO build can make the trampoline loop back into
	 * the patched entry. keep the entry intact and use the caller guard on
	 * the kprobe route for that shape
	 */
	if (!ds_client_hk_inspect("find_task_by_vpid", 0, HK_INSPECT_F_INLINE, &info) &&
	    info.addr && info.inline_state != HK_INLINE_PLAIN &&
	    info.inline_state != HK_INLINE_BRANCHED &&
	    !ds_client_hook_nosafe_enabled()) {
		pr_warn("[W] [droid_lkm_vendor] ghost: find_task_by_vpid entry state %d (%s) target 0x%lx, trying the kprobe route\n",
			info.inline_state,
			info.inline_reason ? info.inline_reason : "?",
			info.target);
		ret = ds_client_hook_install_kprobe_guard(&dlc_ftbv_hook,
							  "find_task_by_vpid",
							  "dlc_ftbv_wrap",
							  DS_HOOK_GUARD_CALLER,
							  (void **)&dlc_ftbv_orig);
	} else {
		ret = ds_client_hook_install_guard_flags(&dlc_ftbv_hook,
							 "find_task_by_vpid",
							 "dlc_ftbv_wrap",
							 DS_HOOK_GUARD_CALLER,
							 DS_HOOK_F_ALLOW_PAC,
							 (void **)&dlc_ftbv_orig);
	}
	if (ret) {
		pr_err("[E] [droid_lkm_vendor] ghost: hook find_task_by_vpid failed %d\n", ret);
		goto err_free_task;
	}
	if (dlc_ftbv_hook.route != DS_HOOK_TEXT) {
		ftbv_addr = dlc_vendor_syms.find_task_by_vpid;
		ftbv_jt = dlc_vendor_syms.find_task_by_vpid_cfi_jt;
		if (ftbv_addr) {
			dlc_ghost_patch_midas(ftbv_addr, ftbv_jt);
		}
	}
	pr_info("[I] [droid_lkm_vendor] ghost: find_task_by_vpid hooked on %s, match=%s\n",
		ds_client_hook_route_name(dlc_ftbv_hook.route),
		dlc_ghost_match ? dlc_ghost_match : "");
	return 0;

err_free_task:
	dlc_ghost_free_task(false);
	return ret;
}
