// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/wait.h>
#include <linux/nsproxy.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/reboot.h>
#include <linux/srcu.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <trace/events/sched.h>
#include <asm/ptrace.h>
#include <asm/unistd.h>
#include <linux/uaccess.h>
#include <linux/capability.h>
#include <linux/user_namespace.h>

#include "ds.h"
#include "ds_ksym.h"
#include "ds_ipcns.h"
#include "ds_pidns.h"
#include "ds_slot.h"
#include "ds_ipc_compat.h"
#include "ipc_mqueue_compat.h"
#include "sc.h"
#include "hk_patch.h"
#include "ds_hook.h"

#ifdef DROID_LKM_NATIVE_PID
#include "compat/nsproxy.h"
#endif

/* 6.18 builds with -Wmissing-prototypes */
struct droid_lkm_clone_ctx;
__nocfi noinline int droid_lkm_clone_ctx_enter(unsigned long flags, struct droid_lkm_clone_ctx *ctx);
__nocfi noinline void droid_lkm_clone_ctx_leave(struct droid_lkm_clone_ctx *ctx, bool failed);
DROID_LKM_ENTRY __nocfi noinline void droid_lkm_switch_wrap(struct task_struct *p, struct nsproxy *new);
DROID_LKM_ENTRY __nocfi noinline void droid_lkm_exit_ns_wrap(struct task_struct *p);
DROID_LKM_ENTRY __nocfi noinline void droid_lkm_do_exit_wrap(long code);
DROID_LKM_ENTRY __nocfi noinline void droid_lkm_free_nsproxy_wrap(struct nsproxy *ns);
DROID_LKM_ENTRY __nocfi noinline struct nsproxy *droid_lkm_cnn_wrap(unsigned long flags, struct task_struct *tsk, struct user_namespace *user_ns, struct fs_struct *fs);
DROID_LKM_ENTRY __nocfi noinline int droid_lkm_cn_wrap(unsigned long flags, struct task_struct *tsk);

typedef long (*droid_lkm_syscall_fn)(const struct pt_regs *regs);

asmlinkage long __arm64_sys_mq_open(const struct pt_regs *regs);
asmlinkage long __arm64_sys_mq_unlink(const struct pt_regs *regs);
asmlinkage long __arm64_sys_mq_timedsend(const struct pt_regs *regs);
asmlinkage long __arm64_sys_mq_timedreceive(const struct pt_regs *regs);
asmlinkage long __arm64_sys_mq_notify(const struct pt_regs *regs);
asmlinkage long __arm64_sys_mq_getsetattr(const struct pt_regs *regs);

asmlinkage long __arm64_sys_msgget(const struct pt_regs *regs);
asmlinkage long __arm64_sys_msgctl(const struct pt_regs *regs);
asmlinkage long __arm64_sys_msgrcv(const struct pt_regs *regs);
asmlinkage long __arm64_sys_msgsnd(const struct pt_regs *regs);
asmlinkage long __arm64_sys_semget(const struct pt_regs *regs);
asmlinkage long __arm64_sys_semctl(const struct pt_regs *regs);
asmlinkage long __arm64_sys_semtimedop(const struct pt_regs *regs);
asmlinkage long __arm64_sys_semop(const struct pt_regs *regs);
asmlinkage long __arm64_sys_shmget(const struct pt_regs *regs);
asmlinkage long __arm64_sys_shmctl(const struct pt_regs *regs);
asmlinkage long __arm64_sys_shmat(const struct pt_regs *regs);
asmlinkage long __arm64_sys_shmdt(const struct pt_regs *regs);

/* 32 bit entry points, the ones arch/arm64/kernel/sys32.c names in the table */
#ifdef CONFIG_COMPAT
asmlinkage long __arm64_compat_sys_mq_open(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_mq_notify(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_mq_getsetattr(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_old_msgctl(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_msgrcv(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_msgsnd(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_old_semctl(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_old_shmctl(const struct pt_regs *regs);
asmlinkage long __arm64_compat_sys_shmat(const struct pt_regs *regs);
#endif

#ifdef CONFIG_COMPAT_32BIT_TIME
asmlinkage long __arm64_sys_mq_timedsend_time32(const struct pt_regs *regs);
asmlinkage long __arm64_sys_mq_timedreceive_time32(const struct pt_regs *regs);
asmlinkage long __arm64_sys_semtimedop_time32(const struct pt_regs *regs);
#endif

static bool droid_lkm_world_task(struct task_struct *t)
{
	struct nsproxy *nsp;

	if (!t)
		return false;
	if (droid_lkm_pidns_is_ours(task_active_pid_ns(t)))
		return true;

	nsp = droid_lkm_task_nsproxy(t);
	if (!nsp)
		return false;
	if (droid_lkm_pidns_is_ours(droid_lkm_nsproxy_pid_ns_for_children(nsp)))
		return true;

	if (droid_lkm_ipcns_is_ours(droid_lkm_nsproxy_ipc_ns(nsp)) &&
	    !droid_lkm_ipcns_is_host(droid_lkm_nsproxy_ipc_ns(nsp)))
		return true;
	return false;
}

static bool droid_lkm_is_droidspaces(void)
{
	struct mm_struct *mm = droid_lkm_task_mm(current);
	const char *comm = droid_lkm_task_comm(current);
	struct file *exe_file;
	bool matched = false;

	if ((droid_lkm_task_flags(current) & PF_KTHREAD) || !mm)
		return false;
	if (strncmp(comm, "droidspaces", 11) != 0 &&
	    strcmp(comm, "[ds-monitor]") != 0)
		return false;

	rcu_read_lock();
	exe_file = rcu_dereference(mm->exe_file);
	if (exe_file && exe_file->f_path.dentry) {
		const char *name = READ_ONCE(exe_file->f_path.dentry->d_name.name);

		if (name)
			matched = strstr(name, "droidspaces") != NULL;
	}
	rcu_read_unlock();
	return matched;
}

static bool droid_lkm_gate_enabled;
module_param_named(gate, droid_lkm_gate_enabled, bool, 0444);
MODULE_PARM_DESC(gate,
	"1 = only serve the droidspaces world (host keeps stock EINVAL/ENOSYS); 0 = full/complete (default)");

static bool droid_lkm_gate_allow(void)
{
	if (!droid_lkm_gate_enabled)
		return true;
	return droid_lkm_world_task(current) || droid_lkm_is_droidspaces();
}

/*
 * One row per syscall the module serves. The 64 bit and the 32 bit table are
 * both patched from this list, so the two sides cannot drift apart. nr is the
 * build's asm/unistd.h number, nr32 is the arm EABI number from
 * arch/arm64/include/asm/unistd32.h (same on 5.10 through 6.12), and sym32 is
 * the entry point the kernel itself puts in compat_sys_call_table, see
 * arch/arm64/kernel/sys32.c. Following the kernel keeps the 32 bit ABI on the
 * old/compat/time32 variants it expects.
 */
#define DROID_LKM_IPC_ROWS(X, X32)						\
	X(mq_open, __NR_mq_open, 274, compat_sys_mq_open, 1)			\
	X(mq_unlink, __NR_mq_unlink, 275, sys_mq_unlink, 1)			\
	X32(mq_timedsend, __NR_mq_timedsend, 276, sys_mq_timedsend_time32, 1)	\
	X32(mq_timedreceive, __NR_mq_timedreceive, 277,				\
	    sys_mq_timedreceive_time32, 1)					\
	X(mq_notify, __NR_mq_notify, 278, compat_sys_mq_notify, 1)		\
	X(mq_getsetattr, __NR_mq_getsetattr, 279, compat_sys_mq_getsetattr, 1)	\
	X(msgget, __NR_msgget, 303, sys_msgget, 0)				\
	X(msgctl, __NR_msgctl, 304, compat_sys_old_msgctl, 0)			\
	X(msgrcv, __NR_msgrcv, 302, compat_sys_msgrcv, 0)			\
	X(msgsnd, __NR_msgsnd, 301, compat_sys_msgsnd, 0)			\
	X(semget, __NR_semget, 299, sys_semget, 0)				\
	X(semctl, __NR_semctl, 300, compat_sys_old_semctl, 0)			\
	X32(semtimedop, __NR_semtimedop, 312, sys_semtimedop_time32, 0)		\
	X(semop, __NR_semop, 298, sys_semop, 0)					\
	X(shmget, __NR_shmget, 307, sys_shmget, 0)				\
	X(shmctl, __NR_shmctl, 308, compat_sys_old_shmctl, 0)			\
	X(shmat, __NR_shmat, 305, compat_sys_shmat, 0)				\
	X(shmdt, __NR_shmdt, 306, sys_shmdt, 0)

static __nocfi noinline long droid_lkm_ipc_orig_call(droid_lkm_syscall_fn *orig,
				    const struct pt_regs *regs)
{
	if (!orig || !*orig)
		return -ENOSYS;
	return (*orig)(regs);
}

/*
 * gate=0 serves everyone, gate=1 only our world, everything else keeps what the
 * kernel had in the slot (ENOSYS on a kernel without the feature).
 */
#define DROID_LKM_IPC_THUNK(name)						\
	static droid_lkm_syscall_fn droid_lkm_orig_##name;			\
	static DROID_LKM_ENTRY long droid_lkm_thunk_##name(const struct pt_regs *regs) \
	{									\
		if (droid_lkm_gate_allow())					\
			return __arm64_sys_##name(regs);			\
		return droid_lkm_ipc_orig_call(&droid_lkm_orig_##name, regs);	\
	}

/*
 * The 32 bit table gets its own thunk per syscall, it has to fall back to the
 * original 32 bit entry and not to the 64 bit one.
 */
#ifdef CONFIG_COMPAT
#define DROID_LKM_IPC_THUNK32(name, sym32)					\
	static droid_lkm_syscall_fn droid_lkm_orig32_##name;			\
	static DROID_LKM_ENTRY long droid_lkm_thunk32_##name(const struct pt_regs *regs) \
	{									\
		if (droid_lkm_gate_allow())					\
			return __arm64_##sym32(regs);				\
		return droid_lkm_ipc_orig_call(&droid_lkm_orig32_##name, regs);	\
	}
#else
#define DROID_LKM_IPC_THUNK32(name, sym32)
#endif

#define DROID_LKM_IPC_DECL(name, nr, nr32, sym32, mq)				\
	DROID_LKM_IPC_THUNK(name)						\
	DROID_LKM_IPC_THUNK32(name, sym32)

/*
 * mq_timedsend, mq_timedreceive and semtimedop take a 32 bit timespec, their
 * entry points only exist with both CONFIG_COMPAT and CONFIG_COMPAT_32BIT_TIME.
 */
#if defined(CONFIG_COMPAT) && defined(CONFIG_COMPAT_32BIT_TIME)
#define DROID_LKM_IPC_DECL32(name, nr, nr32, sym32, mq)				\
	DROID_LKM_IPC_DECL(name, nr, nr32, sym32, mq)
#else
#define DROID_LKM_IPC_DECL32(name, nr, nr32, sym32, mq)				\
	DROID_LKM_IPC_THUNK(name)
#endif

DROID_LKM_IPC_ROWS(DROID_LKM_IPC_DECL, DROID_LKM_IPC_DECL32)

struct droid_lkm_ipc_slot {
	int nr;
	int nr32;			/* 0: no 32 bit entry for this syscall */
	droid_lkm_syscall_fn fn;
	droid_lkm_syscall_fn fn32;	/* NULL when nr32 is 0 */
	droid_lkm_syscall_fn *orig;
	droid_lkm_syscall_fn *orig32;
	const char *name;
	bool needs_mqueue;
};

#ifdef CONFIG_COMPAT
#define DROID_LKM_IPC_ROW(name, nr, nr32, mq)					\
	{ nr, nr32, droid_lkm_thunk_##name, droid_lkm_thunk32_##name,		\
	  &droid_lkm_orig_##name, &droid_lkm_orig32_##name, #name, mq },
#else
#define DROID_LKM_IPC_ROW(name, nr, nr32, mq)					\
	{ nr, 0, droid_lkm_thunk_##name, NULL,					\
	  &droid_lkm_orig_##name, NULL, #name, mq },
#endif

#define DROID_LKM_IPC_ROW_NOC32(name, nr, mq)					\
	{ nr, 0, droid_lkm_thunk_##name, NULL,					\
	  &droid_lkm_orig_##name, NULL, #name, mq },

#define DROID_LKM_IPC_ENTRY(name, nr, nr32, sym32, mq)				\
	DROID_LKM_IPC_ROW(name, nr, nr32, mq)

#if defined(CONFIG_COMPAT) && defined(CONFIG_COMPAT_32BIT_TIME)
#define DROID_LKM_IPC_ENTRY32(name, nr, nr32, sym32, mq)			\
	DROID_LKM_IPC_ROW(name, nr, nr32, mq)
#else
#define DROID_LKM_IPC_ENTRY32(name, nr, nr32, sym32, mq)			\
	DROID_LKM_IPC_ROW_NOC32(name, nr, mq)
#endif

static const struct droid_lkm_ipc_slot droid_lkm_ipc_slots[] = {
	DROID_LKM_IPC_ROWS(DROID_LKM_IPC_ENTRY, DROID_LKM_IPC_ENTRY32)
};

static bool droid_lkm_ipc_patched[ARRAY_SIZE(droid_lkm_ipc_slots)];
static bool droid_lkm_ipc32_patched[ARRAY_SIZE(droid_lkm_ipc_slots)];

static bool droid_lkm_skip_sysvipc;
static bool droid_lkm_no_fake_ns;

/* both tables patched at runtime, 18 syscalls plus unshare/reboot/clone/clone3 */
#define DROID_LKM_SLOT_SAVE_MAX 64

struct droid_lkm_slot_save {
	unsigned long *tab;
	int nr;
	unsigned long orig;
};

static unsigned long *droid_lkm_sys_call_table;
static unsigned long *droid_lkm_compat_sys_call_table;
static struct droid_lkm_slot_save droid_lkm_slot_saves[DROID_LKM_SLOT_SAVE_MAX];
static int droid_lkm_slot_save_cnt;

static int droid_lkm_slot_patch(unsigned long *tab, int nr, unsigned long fn,
				unsigned long *orig_out)
{
	unsigned long orig;
	int i, ret;

	if (!tab || nr < 0)
		return -EINVAL;
	if (droid_lkm_slot_save_cnt >= DROID_LKM_SLOT_SAVE_MAX)
		return -ENOSPC;
	for (i = 0; i < droid_lkm_slot_save_cnt; i++)
		if (droid_lkm_slot_saves[i].tab == tab &&
		    droid_lkm_slot_saves[i].nr == nr)
			return -EEXIST;

	orig = tab[nr];
	if (orig_out) {
		WRITE_ONCE(*orig_out, orig);
		smp_wmb();
	}

	ret = droid_lkm_patch_write(&tab[nr], fn);
	if (ret) {
		if (orig_out)
			WRITE_ONCE(*orig_out, 0);
		return ret;
	}

	droid_lkm_slot_saves[droid_lkm_slot_save_cnt].tab = tab;
	droid_lkm_slot_saves[droid_lkm_slot_save_cnt].nr = nr;
	droid_lkm_slot_saves[droid_lkm_slot_save_cnt].orig = orig;
	droid_lkm_slot_save_cnt++;
	return 0;
}

static void droid_lkm_slot_unpatch(unsigned long *tab, int nr)
{
	int i;

	if (!tab)
		return;
	for (i = 0; i < droid_lkm_slot_save_cnt; i++) {
		if (droid_lkm_slot_saves[i].tab != tab ||
		    droid_lkm_slot_saves[i].nr != nr)
			continue;
		(void)droid_lkm_patch_write(&tab[nr], droid_lkm_slot_saves[i].orig);
		droid_lkm_slot_saves[i] =
			droid_lkm_slot_saves[--droid_lkm_slot_save_cnt];
		return;
	}
}

static int droid_lkm_ipc_attach(unsigned long *tab, int nr, unsigned long fn,
				droid_lkm_syscall_fn *orig, const char *name)
{
	char sym[64] = "?";
	unsigned long cur = 0;

	if (!tab || sc_safe_read(&cur, &tab[nr], sizeof(cur))) {
		droid_lkm_warn("cannot read %s slot %d\n", name, nr);
		return -EIO;
	}
	if (sym_name_at(cur, sym, sizeof(sym)) < 0)
		snprintf(sym, sizeof(sym), "0x%lx", cur);

	if (droid_lkm_slot_patch(tab, nr, fn, (unsigned long *)orig)) {
		droid_lkm_warn("cannot patch %s slot %d\n", name, nr);
		return -EIO;
	}

	droid_lkm_dbg("ipc slot %d (%s) 0x%lx[%s] -> ours\n", nr, name, cur,
		      sym);
	return 0;
}

/*
 * a row is wired only by the owner of its feature. SysV is the case with a
 * twist: the module steps aside only when the running kernel serves the whole
 * stack, because a kernel whose SysV runs against its own ipc namespaces cannot
 * isolate a container the module put in a namespace of its own
 */
static bool droid_lkm_ipc_row_skipped(const struct droid_lkm_ipc_slot *s)
{
	if (s->needs_mqueue)
		return !droid_lkm_mqueue_ready();
	return droid_lkm_caps.sysvipc.owner == DROID_LKM_KERNEL &&
	       droid_lkm_caps.ipc_ns.owner == DROID_LKM_KERNEL;
}

static const char *droid_lkm_ipc_row_reason(const struct droid_lkm_ipc_slot *s)
{
	return s->needs_mqueue ? droid_lkm_caps.posix_mqueue.reason
			       : droid_lkm_caps.sysvipc.reason;
}

static void droid_lkm_slot_patch_ipc_compat(void)
{
	int patched = 0, i;

	if (!droid_lkm_compat_sys_call_table)
		return;

	for (i = 0; i < ARRAY_SIZE(droid_lkm_ipc_slots); i++) {
		const struct droid_lkm_ipc_slot *s = &droid_lkm_ipc_slots[i];

		if (!s->nr32 || !s->fn32) {
			droid_lkm_info("compat ipc %s: no 32 bit entry on this kernel\n",
				       s->name);
			continue;
		}
		if (droid_lkm_ipc_row_skipped(s)) {
			droid_lkm_dbg("skip compat %s: %s\n", s->name,
				      droid_lkm_ipc_row_reason(s));
			continue;
		}
		if (droid_lkm_ipc_attach(droid_lkm_compat_sys_call_table, s->nr32,
					 (unsigned long)s->fn32, s->orig32,
					 s->name))
			continue;
		droid_lkm_ipc32_patched[i] = true;
		patched++;
	}

	droid_lkm_info("compat ipc syscalls wired: %d/%zu\n", patched,
		       ARRAY_SIZE(droid_lkm_ipc_slots));
}

static int droid_lkm_slot_patch_ipc(void)
{
	int patched = 0, skipped = 0, i;

	if (droid_lkm_skip_sysvipc) {
		droid_lkm_info("skip_sysvipc=1, leave kernel entries alone\n");
		return 0;
	}

	for (i = 0; i < ARRAY_SIZE(droid_lkm_ipc_slots); i++) {
		const struct droid_lkm_ipc_slot *s = &droid_lkm_ipc_slots[i];

		if (droid_lkm_ipc_row_skipped(s)) {
			droid_lkm_dbg("skip %s: %s\n", s->name,
				      droid_lkm_ipc_row_reason(s));
			skipped++;
			continue;
		}
		if (droid_lkm_ipc_attach(droid_lkm_sys_call_table, s->nr,
					 (unsigned long)s->fn, s->orig, s->name))
			continue;
		droid_lkm_ipc_patched[i] = true;
		patched++;
	}

	droid_lkm_info("ipc syscalls wired: %d/%zu, %d left to the running kernel\n",
		patched, ARRAY_SIZE(droid_lkm_ipc_slots), skipped);

	droid_lkm_slot_patch_ipc_compat();

	/*
	 * a kernel that owns both families leaves nothing to take over, which is a
	 * complete answer and not a failed install: only a module that owns rows and
	 * cannot attach any of them has to refuse the load
	 */
	if (!patched && !skipped)
		return -ENODATA;
	return 0;
}

#define DROID_LKM_NS_FLAGS                                                            \
	(CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET |            \
	 CLONE_NEWCGROUP | CLONE_NEWTIME)

module_param_named(skip_sysvipc, droid_lkm_skip_sysvipc, bool, 0444);
MODULE_PARM_DESC(skip_sysvipc,
	"do not take over the 18 ipc syscall slots (6 POSIX mqueue + 12 SysV) in the 64 bit and the 32 bit table");

module_param_named(no_fake_ns, droid_lkm_no_fake_ns, bool, 0444);
MODULE_PARM_DESC(no_fake_ns, "diagnostic: fake-success unshare() without attaching our ns");

static droid_lkm_syscall_fn droid_lkm_orig_unshare;
static droid_lkm_syscall_fn droid_lkm_orig_reboot;
static droid_lkm_syscall_fn droid_lkm_orig_clone;
static droid_lkm_syscall_fn droid_lkm_orig_clone3;
static atomic_t droid_lkm_slot_inflight = ATOMIC_INIT(0);
static bool droid_lkm_slot_exiting;
static DECLARE_WAIT_QUEUE_HEAD(droid_lkm_slot_wq);
static atomic_t droid_lkm_free_nsproxy_passthrough = ATOMIC_INIT(0);

static inline void droid_lkm_slot_inflight_put(void)
{
	if (atomic_dec_and_test(&droid_lkm_slot_inflight) &&
	    unlikely(READ_ONCE(droid_lkm_slot_exiting)))
		wake_up(&droid_lkm_slot_wq);
}

static unsigned long __nocfi droid_lkm_sc_resolve(const char *name)
{
	return droid_lkm_sym(name);
}

static int droid_lkm_slot_install_pidns(void)
{
	struct pid_namespace *ns;

	ns = droid_lkm_pidns_create_for_current();
	if (IS_ERR(ns)) {
		droid_lkm_err("cannot create pidns: %ld\n", PTR_ERR(ns));
		return PTR_ERR(ns);
	}

	if (!droid_lkm_task_nsproxy(current)) {
		droid_lkm_err("no nsproxy after unshare\n");
		droid_lkm_pidns_put(ns);
		return -EINVAL;
	}

	droid_lkm_nsproxy_set_pid_ns_for_children(
		droid_lkm_task_nsproxy(current), ns);
	droid_lkm_info("pidns %p attached to %s[%d]\n", ns,
		droid_lkm_task_comm(current), droid_lkm_task_pid(current));
	return 0;
}

static int droid_lkm_slot_install_ipcns(void)
{
	struct ipc_namespace *ns;

	ns = droid_lkm_ipcns_create();
	if (IS_ERR(ns)) {
		droid_lkm_err("cannot create ipcns: %ld\n", PTR_ERR(ns));
		return PTR_ERR(ns);
	}

	if (!droid_lkm_task_nsproxy(current)) {
		droid_lkm_err("no nsproxy after unshare\n");
		droid_lkm_ipcns_put(ns);
		return -EINVAL;
	}

	droid_lkm_nsproxy_set_ipc_ns(droid_lkm_task_nsproxy(current), ns);
	droid_lkm_info("ipcns %p attached to %s[%d]\n", ns,
		droid_lkm_task_comm(current), droid_lkm_task_pid(current));
	return 0;
}

#define DROID_LKM_NS_ALL                                                              \
	(CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNET |            \
	 CLONE_NEWCGROUP | CLONE_NEWTIME | CLONE_NEWPID | CLONE_NEWUSER)

static struct nsproxy *(*droid_lkm_cnn_orig)(unsigned long flags,
				      struct task_struct *tsk,
				      struct user_namespace *user_ns,
				      struct fs_struct *fs);
static struct ds_hook droid_lkm_cnn_hook;
static bool droid_lkm_cnn_hooked;
static int (*droid_lkm_check_unshare_flags_fn)(unsigned long flags);

/*
 * the kernel's nsproxy copy and put paths hand the ipc pointer over without a
 * reference and its put is a stub, so the module keeps one reference per nsproxy
 * and drops it when the last holder goes
 */
static struct ds_hook droid_lkm_switch_hook;
static struct ds_hook droid_lkm_exit_ns_hook;
static struct ds_hook droid_lkm_free_nsproxy_hook;
static struct ds_hook droid_lkm_do_exit_hook;
static void (*droid_lkm_switch_orig)(struct task_struct *p, struct nsproxy *new);
static void (*droid_lkm_exit_ns_orig)(struct task_struct *p);
static void (*droid_lkm_free_nsproxy_orig)(struct nsproxy *ns);
static void (*droid_lkm_do_exit_orig)(long code);

/*
 * Preferred exit cleanup path: native sched_process_exit tracepoint (runs
 * after exit_mm() and before exit_task_namespaces(), zero text patch/kprobe).
 * Resolved dynamically to avoid hard ksymtab dependencies on trimmed GKI.
 */
static struct tracepoint *droid_lkm_exit_tp;
static typeof(&tracepoint_probe_register) droid_lkm_tp_reg_fn;
static typeof(&tracepoint_probe_unregister) droid_lkm_tp_unreg_fn;
static typeof(&synchronize_srcu) droid_lkm_sync_srcu_fn;
static struct srcu_struct *droid_lkm_tp_srcu;
static bool droid_lkm_exit_tp_live;

static __nocfi noinline int droid_lkm_tp_register(struct tracepoint *tp,
						  void *probe, void *data)
{
	if (!droid_lkm_tp_reg_fn)
		return -ENOENT;
	return droid_lkm_tp_reg_fn(tp, probe, data);
}

static __nocfi noinline int droid_lkm_tp_unregister(struct tracepoint *tp,
						    void *probe, void *data)
{
	if (!droid_lkm_tp_unreg_fn)
		return -ENOENT;
	return droid_lkm_tp_unreg_fn(tp, probe, data);
}

static __nocfi noinline void droid_lkm_tp_sync(void)
{
	if (droid_lkm_sync_srcu_fn && droid_lkm_tp_srcu)
		droid_lkm_sync_srcu_fn(droid_lkm_tp_srcu);
	synchronize_rcu();
}

/*
 * Linux 6.16 extended TRACE_EVENT(sched_process_exit) from (struct task_struct *p)
 * to (struct task_struct *p, bool group_dead). Match the exact prototype so
 * CONFIG_CFI_CLANG=y KCFI hash checks pass on both <=6.15 and 6.16+/6.18.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
static DROID_LKM_ENTRY __nocfi noinline void
droid_lkm_sched_process_exit_tp(void *data, struct task_struct *p,
				bool group_dead)
{
	(void)data;
	(void)group_dead;
	droid_lkm_pidns_exit_cleanup(p);
}
#else
static DROID_LKM_ENTRY __nocfi noinline void
droid_lkm_sched_process_exit_tp(void *data, struct task_struct *p)
{
	(void)data;
	droid_lkm_pidns_exit_cleanup(p);
}
#endif

static int droid_lkm_exit_tp_install(void)
{
	int ret;

	/*
	 * Compile-time KCFI prototype gate: unevaluated sizeof() forces strict
	 * function-pointer type matching against <trace/events/sched.h> without
	 * emitting a link-time reference to __tracepoint_sched_process_exit.
	 */
	(void)sizeof(register_trace_sched_process_exit(
		droid_lkm_sched_process_exit_tp, NULL));

	droid_lkm_exit_tp = (struct tracepoint *)droid_lkm_sym(
		"__tracepoint_sched_process_exit");
	droid_lkm_tp_reg_fn = (typeof(&tracepoint_probe_register))droid_lkm_sym(
		"tracepoint_probe_register");
	droid_lkm_tp_unreg_fn =
		(typeof(&tracepoint_probe_unregister))droid_lkm_sym(
			"tracepoint_probe_unregister");
	droid_lkm_sync_srcu_fn = (typeof(&synchronize_srcu))droid_lkm_sym(
		"synchronize_srcu");
	droid_lkm_tp_srcu =
		(struct srcu_struct *)droid_lkm_sym("tracepoint_srcu");

	if (!droid_lkm_exit_tp || !droid_lkm_tp_reg_fn || !droid_lkm_tp_unreg_fn)
		return -ENOENT;

	ret = droid_lkm_tp_register(droid_lkm_exit_tp,
				    droid_lkm_sched_process_exit_tp, NULL);
	if (ret)
		return ret;

	droid_lkm_exit_tp_live = true;
	droid_lkm_info("exit cleanup on sched_process_exit tracepoint\n");
	return 0;
}

static int droid_lkm_exit_tp_remove(void)
{
	int ret;

	if (!droid_lkm_exit_tp_live)
		return 0;
	ret = droid_lkm_tp_unregister(droid_lkm_exit_tp,
				      droid_lkm_sched_process_exit_tp, NULL);
	if (ret) {
		droid_lkm_warn("sched_process_exit tracepoint unregister failed: %d\n",
			       ret);
		return ret;
	}
	droid_lkm_tp_sync();
	droid_lkm_exit_tp_live = false;
	return 0;
}

static void droid_lkm_nsproxy_hold(struct nsproxy *nsp)
{
	if (!nsp || !droid_lkm_nsproxy_ipc_ns(nsp) ||
	    !droid_lkm_ipcns_is_ours(droid_lkm_nsproxy_ipc_ns(nsp)))
		return;
	droid_lkm_nsproxy_set_ipc_ns(nsp,
		droid_lkm_ipcns_get(droid_lkm_nsproxy_ipc_ns(nsp)));
}

static struct nsproxy *droid_lkm_nsproxy_finish(struct nsproxy *nsp, bool hold)
{
	if (!IS_ERR_OR_NULL(nsp) && hold)
		droid_lkm_nsproxy_hold(nsp);
	return nsp;
}

static void droid_lkm_nsproxy_drop(struct ipc_namespace *ipc)
{
	if (ipc && droid_lkm_ipcns_is_ours(ipc))
		droid_lkm_ipcns_put(ipc);
}

static bool droid_lkm_nsproxy_last(struct nsproxy *nsp)
{
	if (!nsp)
		return false;
	/* nsproxy carries a refcount_t from 6.6, an atomic_t before that */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	return refcount_read(&nsp->count) == 1;
#else
	return atomic_read(&nsp->count) == 1;
#endif
}

static __nocfi noinline void droid_lkm_nsproxy_switch_run(struct task_struct *p,
							 struct nsproxy *new,
							 void (*fn)(struct task_struct *,
								    struct nsproxy *))
{
	struct nsproxy *old = droid_lkm_task_nsproxy(p);
	struct ipc_namespace *ipc = NULL;
	bool last = droid_lkm_nsproxy_last(old);

	if (last)
		ipc = droid_lkm_nsproxy_ipc_ns(old);
	fn(p, new);
	if (last)
		droid_lkm_nsproxy_drop(ipc);
}

DROID_LKM_ENTRY __nocfi noinline void droid_lkm_switch_wrap(struct task_struct *p,
						  struct nsproxy *new)
{
	droid_lkm_nsproxy_switch_run(
		p, new,
		ds_hook_call_orig(&droid_lkm_switch_hook, droid_lkm_switch_orig));
	ds_hook_leave(&droid_lkm_switch_hook);
}

DROID_LKM_ENTRY __nocfi noinline void droid_lkm_exit_ns_wrap(struct task_struct *p)
{
	bool drop_here = !READ_ONCE(droid_lkm_free_nsproxy_hook.live) &&
			 !READ_ONCE(droid_lkm_switch_hook.live);
	struct nsproxy *old = drop_here ? droid_lkm_task_nsproxy(p) : NULL;
	struct ipc_namespace *ipc = NULL;
	bool last = drop_here && droid_lkm_nsproxy_last(old);

	if (last)
		ipc = droid_lkm_nsproxy_ipc_ns(old);
	droid_lkm_pidns_exit_cleanup(p);
	ds_hook_call_orig(&droid_lkm_exit_ns_hook, droid_lkm_exit_ns_orig)(p);
	ds_hook_leave(&droid_lkm_exit_ns_hook);
	if (last)
		droid_lkm_nsproxy_drop(ipc);
}

/*
 * a kernel that inlines exit_task_namespaces() into do_exit() never reaches the
 * hook above, which is what 5.15 does: the fake namespace then keeps the dying
 * task as its child_reaper and do_exit walks into the zap stub. do_exit itself
 * is never inlined, so the cleanup is repeated here.
 */
DROID_LKM_ENTRY __nocfi noinline void droid_lkm_do_exit_wrap(long code)
{
	droid_lkm_pidns_exit_cleanup(current);
	ds_hook_call_orig(&droid_lkm_do_exit_hook, droid_lkm_do_exit_orig)(code);
	ds_hook_leave(&droid_lkm_do_exit_hook);
}

DROID_LKM_ENTRY __nocfi noinline void droid_lkm_free_nsproxy_wrap(struct nsproxy *ns)
{
	struct ipc_namespace *ipc = ns ? droid_lkm_nsproxy_ipc_ns(ns) : NULL;

#ifdef DROID_LKM_NATIVE_PID
	if (droid_lkm_pidns_nsproxy_enabled() &&
	    !atomic_read(&droid_lkm_free_nsproxy_passthrough)) {
		droid_native_nsproxy_defer_free(ns);
		ds_hook_leave(&droid_lkm_free_nsproxy_hook);
		return;
	}
#endif
	ds_hook_call_orig(&droid_lkm_free_nsproxy_hook,
			  droid_lkm_free_nsproxy_orig)(ns);
	droid_lkm_nsproxy_drop(ipc);
	ds_hook_leave(&droid_lkm_free_nsproxy_hook);
}

#ifdef DROID_LKM_NATIVE_PID
static DROID_LKM_ENTRY __nocfi noinline void droid_lkm_free_nsproxy_call(struct nsproxy *ns)
{
	typeof(droid_lkm_free_nsproxy_orig) orig =
		ds_hook_call_orig(&droid_lkm_free_nsproxy_hook,
				  droid_lkm_free_nsproxy_orig);
	struct ipc_namespace *ipc = ns ? droid_lkm_nsproxy_ipc_ns(ns) : NULL;
	bool entered;

	if (!orig)
		return;
	entered = ds_hook_enter(&droid_lkm_free_nsproxy_hook);
	orig(ns);
	droid_lkm_nsproxy_drop(ipc);
	if (entered)
		ds_hook_leave(&droid_lkm_free_nsproxy_hook);
}
#endif

/* our own code switches nsproxy too, and has to release what the hook would */
static __nocfi noinline void droid_lkm_nsproxy_switch(struct task_struct *p,
						      struct nsproxy *new)
{
	void (*fn)(struct task_struct *, struct nsproxy *);
	bool entered;

	if (READ_ONCE(droid_lkm_free_nsproxy_hook.live)) {
		if (droid_lkm_ks.switch_task_namespaces)
			droid_lkm_ks.switch_task_namespaces(p, new);
		return;
	}

	fn = READ_ONCE(droid_lkm_switch_orig);
	if (!fn)
		fn = droid_lkm_ks.switch_task_namespaces;
	if (!fn)
		return;
	entered = ds_hook_enter(&droid_lkm_switch_hook);
	droid_lkm_nsproxy_switch_run(p, new, fn);
	if (entered)
		ds_hook_leave(&droid_lkm_switch_hook);
}

static int droid_lkm_nsproxy_release_hooks_install(void)
{
	int ret;

	atomic_set(&droid_lkm_free_nsproxy_passthrough, 0);

	/*
	 * Hook free_nsproxy directly for atomic 1->0 IPC release (no
	 * count==1 TOCTOU and no double-drop between exit_task_namespaces
	 * and switch_task_namespaces), plus native deferred-free when
	 * nsproxy=1. Fall back to switch_task_namespaces only if unavailable.
	 */
	ret = ds_hook_install_guard(&droid_lkm_free_nsproxy_hook,
				    "free_nsproxy",
				    "droid_lkm_free_nsproxy_wrap",
				    DS_HOOK_GUARD_CALLER,
				    (void **)&droid_lkm_free_nsproxy_orig);
	if (ret) {
		if (droid_lkm_pidns_nsproxy_enabled())
			return ret;
		droid_lkm_warn("free_nsproxy hook unavailable (%d), falling back to switch_task_namespaces\n",
			       ret);
		ret = ds_hook_install_guard(&droid_lkm_switch_hook,
					    "switch_task_namespaces",
					    "droid_lkm_switch_wrap",
					    DS_HOOK_GUARD_CALLER,
					    (void **)&droid_lkm_switch_orig);
		if (ret)
			return ret;
	} else {
#ifdef DROID_LKM_NATIVE_PID
		if (droid_lkm_pidns_nsproxy_enabled())
			droid_native_nsproxy_set_free(droid_lkm_free_nsproxy_call);
#endif
	}

	/*
	 * Prefer native sched_process_exit tracepoint (zero text/kprobe detour
	 * on task exit). Fall back to exit_task_namespaces + do_exit only when
	 * the tracepoint cannot be registered.
	 */
	ret = droid_lkm_exit_tp_install();
	if (ret) {
		droid_lkm_info("sched_process_exit tracepoint unavailable (%d), falling back to exit hooks\n",
			       ret);
		ret = ds_hook_install_guard(&droid_lkm_exit_ns_hook,
					    "exit_task_namespaces",
					    "droid_lkm_exit_ns_wrap",
					    DS_HOOK_GUARD_CALLER,
					    (void **)&droid_lkm_exit_ns_orig);
		if (ret) {
			if (droid_lkm_free_nsproxy_hook.live) {
				atomic_set(&droid_lkm_free_nsproxy_passthrough, 1);
#ifdef DROID_LKM_NATIVE_PID
				if (droid_lkm_pidns_nsproxy_enabled()) {
					droid_native_nsproxy_exit();
					droid_native_nsproxy_set_free(NULL);
				}
#endif
				if (!ds_hook_remove(&droid_lkm_free_nsproxy_hook))
					WRITE_ONCE(droid_lkm_free_nsproxy_orig, NULL);
			}
			if (droid_lkm_switch_hook.live &&
			    !ds_hook_remove(&droid_lkm_switch_hook))
				WRITE_ONCE(droid_lkm_switch_orig, NULL);
			return ret;
		}
		ret = ds_hook_install_guard(&droid_lkm_do_exit_hook, "do_exit",
					    "droid_lkm_do_exit_wrap",
					    DS_HOOK_GUARD_CALLER,
					    (void **)&droid_lkm_do_exit_orig);
		if (ret) {
			droid_lkm_warn("do_exit hook failed: %d, cleanup stays on "
				       "exit_task_namespaces only\n", ret);
		}
	}
	return 0;
}

static __nocfi noinline struct nsproxy *droid_lkm_cnn_call(unsigned long flags,
					   struct task_struct *tsk,
					   struct user_namespace *user_ns,
					   struct fs_struct *fs)
{
	struct nsproxy *nsp = ds_hook_call_orig(
		&droid_lkm_cnn_hook, droid_lkm_cnn_orig)(flags, tsk, user_ns,
							 fs);

	ds_hook_leave(&droid_lkm_cnn_hook);
	return nsp;
}

static __nocfi noinline struct nsproxy *
droid_lkm_cnn_orig_direct(unsigned long flags, struct task_struct *tsk,
			  struct user_namespace *user_ns, struct fs_struct *fs)
{
	typeof(droid_lkm_cnn_orig) orig =
		ds_hook_call_orig(&droid_lkm_cnn_hook, droid_lkm_cnn_orig);
	struct nsproxy *nsp;
	bool entered = false;

	if (!orig)
		return ERR_PTR(-ENOSYS);
	if (ds_hook_needs_task_guard(&droid_lkm_cnn_hook)) {
		entered = ds_hook_enter(&droid_lkm_cnn_hook);
		if (!entered)
			return ERR_PTR(-ENOMEM);
	}
	nsp = orig(flags, tsk, user_ns, fs);
	if (entered)
		ds_hook_leave(&droid_lkm_cnn_hook);
	return nsp;
}

DROID_LKM_ENTRY __nocfi noinline struct nsproxy *droid_lkm_cnn_wrap(unsigned long flags,
					     struct task_struct *tsk,
					     struct user_namespace *user_ns,
					     struct fs_struct *fs)
{
	bool kernel_ipc = droid_lkm_ipcns_is_kernel_owned();
	bool want_pid = flags & CLONE_NEWPID;
	bool want_ipc = !kernel_ipc && (flags & CLONE_NEWIPC);
	unsigned long mask = kernel_ipc ? CLONE_NEWPID :
					  (CLONE_NEWPID | CLONE_NEWIPC);
	struct pid_namespace *new_pid = NULL;
	struct ipc_namespace *new_ipc = NULL;
	struct user_namespace *target_uns;
	struct nsproxy *nsp;

	if (!want_pid && !want_ipc)
		return droid_lkm_nsproxy_finish(
			droid_lkm_cnn_call(flags, tsk, user_ns, fs), true);

	if (!droid_lkm_gate_allow())
		return droid_lkm_nsproxy_finish(
			droid_lkm_cnn_call(flags, tsk, user_ns, fs), true);

	target_uns = (user_ns && user_ns != droid_lkm_ks.init_user_ns) ?
			     user_ns :
			     (droid_lkm_task_cred(tsk) ?
				      droid_lkm_task_cred(tsk)->user_ns :
				      NULL);

	if (want_pid) {
		struct pid_namespace *old;

		if (!droid_lkm_task_nsproxy(tsk)) {
			ds_hook_leave(&droid_lkm_cnn_hook);
			return ERR_PTR(-EINVAL);
		}
		old = droid_lkm_nsproxy_pid_ns_for_children(
				droid_lkm_task_nsproxy(tsk));

		if (task_active_pid_ns(current) != old) {
			ds_hook_leave(&droid_lkm_cnn_hook);
			return ERR_PTR(-EINVAL);
		}
		new_pid = droid_lkm_pidns_create_for(old, target_uns);
		if (IS_ERR(new_pid)) {
			droid_lkm_warn("nsproxy: pidns create failed: %ld\n",
				PTR_ERR(new_pid));
			ds_hook_leave(&droid_lkm_cnn_hook);
			return (struct nsproxy *)new_pid;
		}
	}

	if (want_ipc) {
		new_ipc = droid_lkm_ipcns_create_for(target_uns);
		if (IS_ERR(new_ipc)) {
			droid_lkm_warn("nsproxy: ipcns create failed: %ld\n",
				PTR_ERR(new_ipc));
			droid_lkm_pidns_put(new_pid);
			ds_hook_leave(&droid_lkm_cnn_hook);
			return (struct nsproxy *)new_ipc;
		}
	}

	nsp = droid_lkm_cnn_call(flags & ~mask, tsk, user_ns, fs);
	if (IS_ERR(nsp)) {
		droid_lkm_warn("nsproxy: kernel create failed: %ld\n", PTR_ERR(nsp));
		droid_lkm_pidns_put(new_pid);
		droid_lkm_ipcns_put(new_ipc);
		return nsp;
	}

	if (want_pid)
		droid_lkm_nsproxy_set_pid_ns_for_children(nsp, new_pid);
	if (want_ipc)
		droid_lkm_nsproxy_set_ipc_ns(nsp, new_ipc);

	droid_lkm_dbg("nsproxy: flags=0x%lx pid=%d ipc=%d -> %p\n", flags,
	       (int)want_pid, (int)want_ipc, nsp);
	return droid_lkm_nsproxy_finish(nsp, !want_ipc);
}

static int (*droid_lkm_cn_orig)(unsigned long flags, struct task_struct *tsk);
static struct ds_hook droid_lkm_cn_hook;
static bool droid_lkm_cn_hooked;

static void droid_lkm_clone_ctx_rebind(struct task_struct *tsk);

static __nocfi noinline int droid_lkm_cn_call(unsigned long flags,
				      struct task_struct *tsk)
{
	int ret = ds_hook_call_orig(&droid_lkm_cn_hook,
				    droid_lkm_cn_orig)(flags, tsk);

	ds_hook_leave(&droid_lkm_cn_hook);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline int droid_lkm_cn_wrap(unsigned long flags, struct task_struct *tsk)
{
	bool kernel_ipc = droid_lkm_ipcns_is_kernel_owned();
	bool want_pid = flags & CLONE_NEWPID;
	bool want_ipc = !kernel_ipc && (flags & CLONE_NEWIPC);
	unsigned long mask = kernel_ipc ? CLONE_NEWPID :
					  (CLONE_NEWPID | CLONE_NEWIPC);
	unsigned long inner = flags & ~mask;
	struct nsproxy *old_nsp = droid_lkm_task_nsproxy(tsk);
	struct pid_namespace *new_pid = NULL;
	struct ipc_namespace *new_ipc = NULL;
	struct user_namespace *target_uns;
	struct nsproxy *priv;
	int ret;

	droid_lkm_clone_ctx_rebind(tsk);

	if (!want_pid && !want_ipc) {
		ret = droid_lkm_cn_call(flags, tsk);
		if (!ret && !droid_lkm_cnn_hooked &&
		    droid_lkm_task_nsproxy(tsk) != old_nsp)
			droid_lkm_nsproxy_hold(droid_lkm_task_nsproxy(tsk));
		return ret;
	}

	if (!droid_lkm_ks.switch_task_namespaces) {
		ret = droid_lkm_cn_call(flags, tsk);
		if (!ret && !droid_lkm_cnn_hooked &&
		    droid_lkm_task_nsproxy(tsk) != old_nsp)
			droid_lkm_nsproxy_hold(droid_lkm_task_nsproxy(tsk));
		return ret;
	}

	if (!droid_lkm_gate_allow()) {
		ret = droid_lkm_cn_call(flags, tsk);
		if (!ret && !droid_lkm_cnn_hooked &&
		    droid_lkm_task_nsproxy(tsk) != old_nsp)
			droid_lkm_nsproxy_hold(droid_lkm_task_nsproxy(tsk));
		return ret;
	}

	if ((flags & (CLONE_NEWIPC | CLONE_SYSVSEM)) ==
	    (CLONE_NEWIPC | CLONE_SYSVSEM))
		return droid_lkm_cn_call(flags, tsk);

	target_uns = droid_lkm_task_cred(tsk) ?
			     droid_lkm_task_cred(tsk)->user_ns :
			     NULL;

	if (want_pid) {
		struct pid_namespace *old;

		if (!droid_lkm_task_nsproxy(tsk)) {
			ds_hook_leave(&droid_lkm_cn_hook);
			return -EINVAL;
		}
		old = droid_lkm_nsproxy_pid_ns_for_children(
				droid_lkm_task_nsproxy(tsk));

		if (task_active_pid_ns(current) != old) {
			ds_hook_leave(&droid_lkm_cn_hook);
			return -EINVAL;
		}
		new_pid = droid_lkm_pidns_create_for(old, target_uns);
		if (IS_ERR(new_pid)) {
			ds_hook_leave(&droid_lkm_cn_hook);
			return PTR_ERR(new_pid);
		}
	}

	if (want_ipc) {
		new_ipc = droid_lkm_ipcns_create_for(target_uns);
		if (IS_ERR(new_ipc)) {
			droid_lkm_pidns_put(new_pid);
			ds_hook_leave(&droid_lkm_cn_hook);
			return PTR_ERR(new_ipc);
		}
	}

	ret = droid_lkm_cn_call(inner, tsk);
	if (ret) {
		droid_lkm_pidns_put(new_pid);
		droid_lkm_ipcns_put(new_ipc);
		return ret;
	}

	if (!(inner & DROID_LKM_NS_FLAGS)) {
		priv = droid_lkm_cnn_orig_direct(0, tsk,
						 droid_lkm_current_user_ns(),
						 droid_lkm_task_fs(tsk));
		if (IS_ERR(priv)) {
			droid_lkm_pidns_put(new_pid);
			droid_lkm_ipcns_put(new_ipc);
			return PTR_ERR(priv);
		}
		droid_lkm_nsproxy_switch(tsk, priv);
	}

	if (want_pid)
		droid_lkm_nsproxy_set_pid_ns_for_children(
			droid_lkm_task_nsproxy(tsk), new_pid);
	if (want_ipc) {
		struct nsproxy *cur_nsp = droid_lkm_task_nsproxy(tsk);

		if ((inner & DROID_LKM_NS_FLAGS) && droid_lkm_cnn_hooked)
			droid_lkm_nsproxy_drop(droid_lkm_nsproxy_ipc_ns(cur_nsp));
		droid_lkm_nsproxy_set_ipc_ns(cur_nsp, new_ipc);
	} else if (!(inner & DROID_LKM_NS_FLAGS) || !droid_lkm_cnn_hooked) {
		droid_lkm_nsproxy_hold(droid_lkm_task_nsproxy(tsk));
	}

	droid_lkm_dbg("clone ns: flags=0x%lx pid=%d ipc=%d -> %p\n", flags,
	       (int)want_pid, (int)want_ipc, droid_lkm_task_nsproxy(tsk));
	return 0;
}

/* a resolved function has to sit inside the kernel image, the same range the
 * text patch path trusts; without the bounds the range test is skipped */
static bool droid_lkm_kernel_text_addr(unsigned long addr)
{
	if (!droid_lkm_ks.text_start || !droid_lkm_ks.text_end)
		return true;

	return addr >= droid_lkm_ks.text_start && addr < droid_lkm_ks.text_end;
}

/*
 * the kernel keeps check_unshare_flags static and never takes its address, so
 * BTI compiled it without a landing pad and an indirect branch into it faults.
 * a return is not checked by BTI: load the return address, return into the
 * function, and the function's own paciasp/autiasp brings the call back
 */
static __nocfi noinline int droid_lkm_call_flag_check(int (*fn)(unsigned long),
						      unsigned long flags)
{
	register unsigned long arg asm("x0") = flags;
	register unsigned long target asm("x8") = (unsigned long)fn;

	asm volatile(
		"stp	x29, x30, [sp, #-16]!\n"
		"mov	x29, sp\n"
		"adr	x30, 1f\n"
		"ret	x8\n"
		"1:\n"
		"ldp	x29, x30, [sp], #16\n"
		: "+r"(arg)
		: "r"(target)
		: "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x9", "x10", "x11",
		  "x12", "x13", "x14", "x15", "x16", "x17", "cc", "memory");

	return (int)arg;
}

static __nocfi noinline bool droid_lkm_unshare_precheck(unsigned long flags)
{
	unsigned long f = flags;

	if (f & CLONE_NEWUSER)
		f |= CLONE_THREAD | CLONE_FS;
	if (f & CLONE_VM)
		f |= CLONE_SIGHAND;
	if (f & CLONE_SIGHAND)
		f |= CLONE_THREAD;
	if (f & CLONE_NEWNS)
		f |= CLONE_FS;

	if (droid_lkm_check_unshare_flags_fn &&
	    droid_lkm_call_flag_check(droid_lkm_check_unshare_flags_fn, f))
		return false;

	if ((flags & DROID_LKM_NS_ALL) &&
	    !ns_capable(droid_lkm_current_user_ns(), CAP_SYS_ADMIN))
		return false;

	if ((flags & CLONE_NEWPID) && droid_lkm_task_nsproxy(current) &&
	    task_active_pid_ns(current) !=
		    droid_lkm_nsproxy_pid_ns_for_children(
			    droid_lkm_task_nsproxy(current)))
		return false;

	return true;
}

static __nocfi noinline long droid_lkm_unshare_legacy(const struct pt_regs *regs)
{
	struct pt_regs tmp = *regs;
	unsigned long flags = tmp.regs[0];
	bool kernel_ipc = droid_lkm_ipcns_is_kernel_owned();
	bool want_pid = flags & CLONE_NEWPID;
	bool want_ipc = !kernel_ipc && (flags & CLONE_NEWIPC);
	unsigned long mask = kernel_ipc ? CLONE_NEWPID :
					  (CLONE_NEWPID | CLONE_NEWIPC);
	long ret;

	tmp.regs[0] = flags & ~mask;
	if (!(tmp.regs[0] & DROID_LKM_NS_FLAGS))
		tmp.regs[0] |= CLONE_NEWUTS;

	ret = droid_lkm_orig_unshare(&tmp);
	if (ret)
		return ret;

	if (flags & (CLONE_NEWIPC | CLONE_SYSVSEM))
		droid_lkm_exit_sem(current);
	if (flags & CLONE_NEWIPC)
		droid_lkm_exit_shm(current);

	if (want_ipc) {
		ret = droid_lkm_slot_install_ipcns();
		if (ret)
			return ret;
	}
	if (want_pid)
		ret = droid_lkm_slot_install_pidns();

	droid_lkm_keepalive_pin();
	return ret;
}

static DROID_LKM_ENTRY __nocfi noinline long droid_lkm_sys_unshare(const struct pt_regs *regs)
{
	unsigned long flags = regs->regs[0];
	long ret;

	if (!(flags & (CLONE_NEWPID | CLONE_NEWIPC | CLONE_SYSVSEM)))
		return droid_lkm_orig_unshare(regs);

	if (!droid_lkm_gate_allow()) {
		droid_lkm_dbg("unshare: %s[%d] flags=0x%lx NOT ours -> kernel\n",
		       droid_lkm_task_comm(current), droid_lkm_task_pid(current), flags);
		return droid_lkm_orig_unshare(regs);
	}

	if (droid_lkm_no_fake_ns) {
		droid_lkm_warn("no_fake_ns=1: %s[%d] unshare flags=0x%lx -> fake success (nothing attached)\n",
			droid_lkm_task_comm(current), droid_lkm_task_pid(current), flags);
		return 0;
	}

	droid_lkm_dbg("unshare: %s[%d] flags=0x%lx pid=%d ipc=%d sysvsem=%d wrap=%d\n",
	       droid_lkm_task_comm(current), droid_lkm_task_pid(current), flags, !!(flags & CLONE_NEWPID),
	       !!(flags & CLONE_NEWIPC), !!(flags & CLONE_SYSVSEM),
	       (int)droid_lkm_cnn_hooked);

	atomic_inc(&droid_lkm_slot_inflight);
	if (!droid_lkm_cnn_hooked) {
		ret = droid_lkm_unshare_legacy(regs);
		droid_lkm_slot_inflight_put();
		return ret;
	}

	if (!droid_lkm_unshare_precheck(flags)) {
		ret = droid_lkm_orig_unshare(regs);
		droid_lkm_slot_inflight_put();
		return ret;
	}

	if (flags & (CLONE_NEWIPC | CLONE_SYSVSEM))
		droid_lkm_exit_sem(current);
	if (flags & CLONE_NEWIPC)
		droid_lkm_exit_shm(current);

	ret = droid_lkm_orig_unshare(regs);

	if (!ret)
		droid_lkm_keepalive_pin();
	droid_lkm_slot_inflight_put();
	return ret;
}

bool droid_lkm_slot_skip_sysvipc(void) { return droid_lkm_skip_sysvipc; }
bool droid_lkm_slot_no_fake_ns(void) { return droid_lkm_no_fake_ns; }

static DROID_LKM_ENTRY __nocfi noinline long droid_lkm_sys_reboot(const struct pt_regs *regs)
{
	int magic1 = (int)regs->regs[0];
	int magic2 = (int)regs->regs[1];
	unsigned int cmd = (unsigned int)regs->regs[2];
	struct pid_namespace *ns = task_active_pid_ns(current);
	long ret;

	if (!droid_lkm_pidns_is_ours(ns))
		return droid_lkm_orig_reboot(regs);

	if (magic1 != LINUX_REBOOT_MAGIC1 ||
	    (magic2 != LINUX_REBOOT_MAGIC2 && magic2 != LINUX_REBOOT_MAGIC2A &&
	     magic2 != LINUX_REBOOT_MAGIC2B && magic2 != LINUX_REBOOT_MAGIC2C))
		return droid_lkm_orig_reboot(regs);

	ret = droid_lkm_pidns_reboot(ns, cmd);
	if (ret)
		return ret;

	send_sig(SIGKILL, current, 1);
	return 0;
}

static int droid_lkm_nsproxy_hook_install(void)
{
	int ret;

	droid_lkm_check_unshare_flags_fn =
		(int (*)(unsigned long))droid_lkm_sym("check_unshare_flags");
	if (droid_lkm_check_unshare_flags_fn &&
	    !droid_lkm_kernel_text_addr(
		    (unsigned long)droid_lkm_check_unshare_flags_fn)) {
		droid_lkm_warn("check_unshare_flags %lx outside the image\n",
			       (unsigned long)droid_lkm_check_unshare_flags_fn);
		droid_lkm_check_unshare_flags_fn = NULL;
	}

	ret = ds_hook_install_critical_guard(&droid_lkm_cnn_hook,
					     "create_new_namespaces",
					     "droid_lkm_cnn_wrap",
					     DS_HOOK_GUARD_CALLER,
					     (void **)&droid_lkm_cnn_orig);
	if (ret) {
		droid_lkm_warn("nsproxy hook unavailable (%d): clone/clone3 CLONE_NEWPID|NEWIPC stay EINVAL, unshare uses the legacy path\n",
			ret);
		return ret;
	}

	droid_lkm_cnn_hooked = true;
	droid_lkm_info("nsproxy hook: create_new_namespaces 0x%016lx wrapped (orig=0x%016lx check_unshare_flags=0x%lx)\n",
		droid_lkm_cnn_hook.addr, droid_lkm_cnn_hook.orig,
		(unsigned long)droid_lkm_check_unshare_flags_fn);
	return 0;
}

struct droid_lkm_clone_args3 {
	unsigned long long flags, pidfd, child_tid, parent_tid;
	unsigned long long exit_signal, stack, stack_size, tls;
	unsigned long long set_tid, set_tid_size, cgroup;
};

struct droid_lkm_clone_ctx {
	struct list_head node;
	struct task_struct *parent;
	struct nsproxy *old_nsp;
	struct nsproxy *priv;
	struct pid_namespace *new_pid;
	struct ipc_namespace *new_ipc;
	bool want_user;
};

static LIST_HEAD(droid_lkm_clone_user_list);
static DEFINE_SPINLOCK(droid_lkm_clone_user_lock);
static atomic_t droid_lkm_clone_user_active = ATOMIC_INIT(0);

/*
 * When clone()/clone3() combines CLONE_NEWUSER with CLONE_NEWIPC/CLONE_NEWPID,
 * droid_lkm_clone_ctx_enter() pre-creates the module namespaces before
 * copy_process() runs copy_creds(CLONE_NEWUSER). Once copy_creds() installs
 * the child's fake user_ns, copy_namespaces() runs in the same parent context:
 * rebind the pre-created namespaces to the child's fake user_ns here so
 * ownership and refcounting match unshare(CLONE_NEWUSER | CLONE_NEWIPC).
 */
static void droid_lkm_clone_ctx_rebind(struct task_struct *tsk)
{
	struct droid_lkm_clone_ctx *iter;
	struct pid_namespace *rebind_pid = NULL;
	struct ipc_namespace *rebind_ipc = NULL;
	struct user_namespace *child_uns;
	unsigned long flags;

	if (likely(!atomic_read(&droid_lkm_clone_user_active)) || !tsk)
		return;

	child_uns = droid_lkm_task_cred(tsk) ?
			    droid_lkm_task_cred(tsk)->user_ns :
			    NULL;
	if (!child_uns || child_uns == droid_lkm_ks.init_user_ns)
		return;

	spin_lock_irqsave(&droid_lkm_clone_user_lock, flags);
	list_for_each_entry(iter, &droid_lkm_clone_user_list, node) {
		if (iter->parent == current) {
			rebind_pid = iter->new_pid;
			rebind_ipc = iter->new_ipc;
			break;
		}
	}
	spin_unlock_irqrestore(&droid_lkm_clone_user_lock, flags);

	if (rebind_ipc)
		droid_lkm_ipcns_rebind_user_ns(rebind_ipc, child_uns);
	if (rebind_pid)
		droid_lkm_pidns_rebind_user_ns(rebind_pid, child_uns);
}

__nocfi noinline int droid_lkm_clone_ctx_enter(unsigned long flags,
				      struct droid_lkm_clone_ctx *ctx)
{
	bool want_pid = flags & CLONE_NEWPID;
	bool want_ipc = !droid_lkm_ipcns_is_kernel_owned() &&
			(flags & CLONE_NEWIPC);
	struct nsproxy *old_nsp = droid_lkm_task_nsproxy(current);
	struct pid_namespace *save_pid;
	struct pid_namespace *new_pid = NULL;
	struct ipc_namespace *new_ipc = NULL;
	int err;

	memset(ctx, 0, sizeof(*ctx));
	INIT_LIST_HEAD(&ctx->node);
	if (!old_nsp)
		return -EINVAL;

	save_pid = droid_lkm_nsproxy_pid_ns_for_children(old_nsp);

	if (want_pid) {
		if (task_active_pid_ns(current) != save_pid)
			return -EINVAL;
		new_pid = droid_lkm_pidns_create(save_pid);
		if (IS_ERR(new_pid))
			return PTR_ERR(new_pid);
	}

	if (want_ipc) {
		new_ipc = droid_lkm_ipcns_create();
		if (IS_ERR(new_ipc)) {
			err = PTR_ERR(new_ipc);
			goto err_pid;
		}
	}

	ctx->priv = droid_lkm_cnn_orig_direct(0, current,
					      droid_lkm_current_user_ns(),
					      droid_lkm_task_fs(current));
	if (IS_ERR(ctx->priv)) {
		err = PTR_ERR(ctx->priv);
		ctx->priv = NULL;
		goto err_ipc;
	}

	if (want_pid)
		droid_lkm_nsproxy_set_pid_ns_for_children(ctx->priv, new_pid);
	if (want_ipc)
		droid_lkm_nsproxy_set_ipc_ns(ctx->priv, new_ipc);
	else
		droid_lkm_nsproxy_hold(ctx->priv);

	/*
	 * Pin the parent's original nsproxy across the temporary swap so
	 * ctx_leave() restores it directly without allocating a new nsproxy
	 * (infallible under OOM and preserves exact original namespaces).
	 */
	get_nsproxy(old_nsp);
	ctx->parent = current;
	ctx->old_nsp = old_nsp;
	ctx->new_pid = new_pid;
	ctx->new_ipc = new_ipc;
	ctx->want_user = !!(flags & CLONE_NEWUSER) && (want_pid || want_ipc);
	if (ctx->want_user) {
		unsigned long lflags;

		spin_lock_irqsave(&droid_lkm_clone_user_lock, lflags);
		list_add(&ctx->node, &droid_lkm_clone_user_list);
		atomic_inc(&droid_lkm_clone_user_active);
		spin_unlock_irqrestore(&droid_lkm_clone_user_lock, lflags);
	}
	droid_lkm_nsproxy_switch(current, ctx->priv);
	return 0;

err_ipc:
	droid_lkm_ipcns_put(new_ipc);
err_pid:
	droid_lkm_pidns_put(new_pid);
	return err;
}

__nocfi noinline void droid_lkm_clone_ctx_leave(struct droid_lkm_clone_ctx *ctx,
						bool failed)
{
	if (!ctx->priv)
		return;

	if (ctx->want_user) {
		unsigned long lflags;

		spin_lock_irqsave(&droid_lkm_clone_user_lock, lflags);
		list_del_init(&ctx->node);
		atomic_dec(&droid_lkm_clone_user_active);
		spin_unlock_irqrestore(&droid_lkm_clone_user_lock, lflags);
		ctx->want_user = false;
	}

	droid_lkm_nsproxy_switch(current, ctx->old_nsp);
	if (failed && ctx->new_pid)
		droid_lkm_pidns_put(ctx->new_pid);
	else if (!failed)
		droid_lkm_keepalive_pin();
	ctx->parent = NULL;
	ctx->old_nsp = NULL;
	ctx->priv = NULL;
	ctx->new_pid = NULL;
	ctx->new_ipc = NULL;
}

static int droid_lkm_clone_ns_check(unsigned long flags)
{
	if ((flags & CLONE_THREAD) && (flags & (CLONE_NEWUSER | CLONE_NEWPID)))
		return -EINVAL;
	if ((flags & (CLONE_NEWIPC | CLONE_SYSVSEM)) ==
	    (CLONE_NEWIPC | CLONE_SYSVSEM))
		return -EINVAL;
	if (!(flags & CLONE_NEWUSER) &&
	    !ns_capable(droid_lkm_current_user_ns(), CAP_SYS_ADMIN))
		return -EPERM;
	return 0;
}

static unsigned long droid_lkm_clone_ns_mask(void)
{
	return droid_lkm_ipcns_is_kernel_owned() ? CLONE_NEWPID :
						   (CLONE_NEWPID | CLONE_NEWIPC);
}

static __nocfi noinline bool droid_lkm_clone_ns_ready(unsigned long flags)
{
	return (flags & droid_lkm_clone_ns_mask()) && droid_lkm_cnn_hooked &&
	       droid_lkm_ks.switch_task_namespaces && droid_lkm_gate_allow();
}

static DROID_LKM_ENTRY __nocfi noinline long droid_lkm_sys_clone(const struct pt_regs *regs)
{
	struct droid_lkm_clone_ctx ctx;
	struct pt_regs tmp;
	unsigned long flags = regs->regs[0];
	long ret;

	if (!droid_lkm_clone_ns_ready(flags))
		return droid_lkm_orig_clone(regs);
	ret = droid_lkm_clone_ns_check(flags);
	if (ret)
		return ret;

	atomic_inc(&droid_lkm_slot_inflight);
	ret = droid_lkm_clone_ctx_enter(flags, &ctx);
	if (ret) {
		droid_lkm_slot_inflight_put();
		return ret;
	}

	tmp = *regs;
	tmp.regs[0] = flags & ~droid_lkm_clone_ns_mask();
	ret = droid_lkm_orig_clone(&tmp);

	droid_lkm_clone_ctx_leave(&ctx, ret < 0);
	droid_lkm_slot_inflight_put();
	return ret;
}

static DROID_LKM_ENTRY __nocfi noinline long droid_lkm_sys_clone3(const struct pt_regs *regs)
{
	void __user *uargs = (void __user *)regs->regs[0];
	size_t usize = (size_t)regs->regs[1];
	struct droid_lkm_clone_args3 ua, ua2;
	struct droid_lkm_clone_ctx ctx;
	unsigned long flags;
	size_t n;
	long ret;

	if (!uargs || usize < sizeof(unsigned long long))
		return droid_lkm_orig_clone3(regs);

	n = usize < sizeof(ua) ? usize : sizeof(ua);
	memset(&ua, 0, sizeof(ua));
	if (copy_from_user(&ua, uargs, n))
		return droid_lkm_orig_clone3(regs);

	flags = ua.flags;
	if (!droid_lkm_clone_ns_ready(flags))
		return droid_lkm_orig_clone3(regs);
	ret = droid_lkm_clone_ns_check(flags);
	if (ret)
		return ret;

	atomic_inc(&droid_lkm_slot_inflight);
	ret = droid_lkm_clone_ctx_enter(flags, &ctx);
	if (ret) {
		droid_lkm_slot_inflight_put();
		return ret;
	}

	ua2 = ua;
	ua2.flags = flags & ~droid_lkm_clone_ns_mask();
	if (copy_to_user(uargs, &ua2, n)) {
		droid_lkm_clone_ctx_leave(&ctx, true);
		droid_lkm_slot_inflight_put();
		return -EFAULT;
	}

	ret = droid_lkm_orig_clone3(regs);
	(void)copy_to_user(uargs, &ua, n);

	droid_lkm_clone_ctx_leave(&ctx, ret < 0);
	droid_lkm_slot_inflight_put();
	return ret;
}

static int droid_lkm_clone_slot_install(void)
{
	int ret;

	ret = droid_lkm_slot_patch(droid_lkm_sys_call_table, __NR_clone,
		       (unsigned long)droid_lkm_sys_clone,
		       (unsigned long *)&droid_lkm_orig_clone);
	if (ret) {
		droid_lkm_warn("cannot patch clone slot: %d\n", ret);
		return ret;
	}

	ret = droid_lkm_slot_patch(droid_lkm_sys_call_table, __NR_clone3,
		       (unsigned long)droid_lkm_sys_clone3,
		       (unsigned long *)&droid_lkm_orig_clone3);
	if (ret) {
		droid_lkm_warn("cannot patch clone3 slot: %d\n", ret);
		droid_lkm_slot_unpatch(droid_lkm_sys_call_table, __NR_clone);
		synchronize_rcu();
		WRITE_ONCE(droid_lkm_orig_clone, NULL);
		return ret;
	}

	droid_lkm_info("clone slots patched: clone=%d clone3=%d\n", __NR_clone,
		__NR_clone3);
	return 0;
}

static int droid_lkm_copy_namespaces_hook_install(void)
{
	int ret = ds_hook_install_critical_guard(&droid_lkm_cn_hook,
						 "copy_namespaces",
						 "droid_lkm_cn_wrap",
						 DS_HOOK_GUARD_CALLER,
						 (void **)&droid_lkm_cn_orig);

	if (ret) {
		droid_lkm_warn("copy_namespaces hook unavailable (%d)\n", ret);
		return ret;
	}

	droid_lkm_cn_hooked = true;
	droid_lkm_info("ns hook: copy_namespaces 0x%016lx wrapped (orig=0x%016lx)\n",
		droid_lkm_cn_hook.addr, droid_lkm_cn_hook.orig);
	return 0;
}

static struct sc_cfg droid_lkm_sc_cfg;
static const struct sc_layout droid_lkm_sc_layout = {
	.resolve = droid_lkm_sc_resolve,
};

int droid_lkm_slot_init(void)
{
	int ret;

	WRITE_ONCE(droid_lkm_slot_exiting, false);
	droid_lkm_sys_call_table =
		(unsigned long *)droid_lkm_sym("sys_call_table");

#ifdef CONFIG_COMPAT
	droid_lkm_compat_sys_call_table =
		(unsigned long *)droid_lkm_sym("compat_sys_call_table");
	if (!droid_lkm_compat_sys_call_table)
		droid_lkm_info("no compat_sys_call_table in kallsyms, 32 bit ipc syscalls stay ENOSYS\n");
#endif

	memset(&droid_lkm_sc_cfg, 0, sizeof(droid_lkm_sc_cfg));
	droid_lkm_sc_cfg.layout = &droid_lkm_sc_layout;
	droid_lkm_sc_cfg.no_patch = true;
	/*
	 * the kernel primitive is the only write path this project uses, for the
	 * same reason the text writes are pinned to it: a store through a fixmap
	 * alias we computed ourselves is what trips MediaTek kernel protection.
	 * the path is pinned in hk_cfg.write, so the channel takes the kernel
	 * primitive as well and cannot fall back to the slot path
	 */
	strscpy(droid_lkm_sc_cfg.key, "droid_lkm", sizeof(droid_lkm_sc_cfg.key));

	ret = sc_init(&droid_lkm_sc_cfg);
	if (ret) {
		droid_lkm_err("sc_init failed: %d\n", ret);
		return ret;
	}

	ret = droid_lkm_slot_patch(droid_lkm_sys_call_table, __NR_unshare,
		       (unsigned long)droid_lkm_sys_unshare,
		       (unsigned long *)&droid_lkm_orig_unshare);
	if (ret) {
		droid_lkm_err("cannot patch unshare slot: %d\n", ret);
		goto err_sc;
	}

	ret = droid_lkm_slot_patch(droid_lkm_sys_call_table, __NR_reboot,
		       (unsigned long)droid_lkm_sys_reboot,
		       (unsigned long *)&droid_lkm_orig_reboot);
	if (ret) {
		droid_lkm_err("cannot patch reboot slot: %d\n", ret);
		droid_lkm_slot_unpatch(droid_lkm_sys_call_table, __NR_unshare);
		synchronize_rcu();
		WRITE_ONCE(droid_lkm_orig_unshare, NULL);
		goto err_sc;
	}

	ret = droid_lkm_slot_patch_ipc();
	if (ret)
		droid_lkm_warn("sysvipc entries not wired: %d\n", ret);

	/*
	 * the nsproxy hooks are not tied to the text patch path: when the kernel
	 * hides _text the hook layer takes the kprobe route, which is what keeps
	 * CLONE_NEWPID and CLONE_NEWIPC working there
	 */
	if (!droid_lkm_text_patch_ready())
		droid_lkm_info("text patch path unavailable, function hooks take the kprobe route\n");
	droid_lkm_nsproxy_hook_install();
	droid_lkm_copy_namespaces_hook_install();
	if (droid_lkm_nsproxy_release_hooks_install()) {
		droid_lkm_err("nsproxy release hooks unavailable, refusing load\n");
		droid_lkm_slot_exit();
		return -ENODATA;
	}
	droid_lkm_clone_slot_install();

	droid_lkm_info("syscall slots patched: unshare=%d reboot=%d\n", __NR_unshare,
		__NR_reboot);
	return 0;

err_sc:
	sc_exit();
	return ret;
}

void droid_lkm_slot_exit(void)
{
	bool any_slot = false;
	int i;

	WRITE_ONCE(droid_lkm_slot_exiting, true);
	smp_mb();

	/*
	 * Stop syscall entry points first and wait for sleeping callers
	 * (e.g. CLONE_VFORK / unshare) before removing namespace hooks.
	 */
	for (i = 0; i < ARRAY_SIZE(droid_lkm_ipc_slots); i++) {
		const struct droid_lkm_ipc_slot *s = &droid_lkm_ipc_slots[i];

		if (droid_lkm_ipc_patched[i]) {
			droid_lkm_slot_unpatch(droid_lkm_sys_call_table, s->nr);
			droid_lkm_ipc_patched[i] = false;
			any_slot = true;
		}
		if (droid_lkm_ipc32_patched[i]) {
			droid_lkm_slot_unpatch(droid_lkm_compat_sys_call_table,
					       s->nr32);
			droid_lkm_ipc32_patched[i] = false;
			any_slot = true;
		}
	}

	if (droid_lkm_orig_clone3) {
		droid_lkm_slot_unpatch(droid_lkm_sys_call_table, __NR_clone3);
		any_slot = true;
	}
	if (droid_lkm_orig_clone) {
		droid_lkm_slot_unpatch(droid_lkm_sys_call_table, __NR_clone);
		any_slot = true;
	}
	if (droid_lkm_orig_reboot) {
		droid_lkm_slot_unpatch(droid_lkm_sys_call_table, __NR_reboot);
		any_slot = true;
	}
	if (droid_lkm_orig_unshare) {
		droid_lkm_slot_unpatch(droid_lkm_sys_call_table, __NR_unshare);
		any_slot = true;
	}
	if (any_slot)
		synchronize_rcu();

	wait_event(droid_lkm_slot_wq, !atomic_read(&droid_lkm_slot_inflight));
	WRITE_ONCE(droid_lkm_orig_clone3, NULL);
	WRITE_ONCE(droid_lkm_orig_clone, NULL);
	WRITE_ONCE(droid_lkm_orig_reboot, NULL);
	WRITE_ONCE(droid_lkm_orig_unshare, NULL);

	/*
	 * Switch free_nsproxy to passthrough and flush queued deferred work
	 * BEFORE removing the hook so queued workers never jump into a freed
	 * inline trampoline.
	 */
	if (droid_lkm_free_nsproxy_hook.live) {
		atomic_set(&droid_lkm_free_nsproxy_passthrough, 1);
#ifdef DROID_LKM_NATIVE_PID
		if (droid_lkm_pidns_nsproxy_enabled()) {
			synchronize_rcu();
			droid_native_nsproxy_exit();
			droid_native_nsproxy_set_free(NULL);
		}
#endif
		if (!ds_hook_remove(&droid_lkm_free_nsproxy_hook))
			WRITE_ONCE(droid_lkm_free_nsproxy_orig, NULL);
	}
	(void)droid_lkm_exit_tp_remove();
	if (droid_lkm_do_exit_hook.live &&
	    !ds_hook_remove(&droid_lkm_do_exit_hook))
		WRITE_ONCE(droid_lkm_do_exit_orig, NULL);
	if (droid_lkm_exit_ns_hook.live &&
	    !ds_hook_remove(&droid_lkm_exit_ns_hook))
		WRITE_ONCE(droid_lkm_exit_ns_orig, NULL);
	if (droid_lkm_switch_hook.live &&
	    !ds_hook_remove(&droid_lkm_switch_hook))
		WRITE_ONCE(droid_lkm_switch_orig, NULL);
	if (droid_lkm_cnn_hooked) {
		if (!ds_hook_remove(&droid_lkm_cnn_hook)) {
			WRITE_ONCE(droid_lkm_cnn_orig, NULL);
			droid_lkm_cnn_hooked = false;
		}
	}
	if (droid_lkm_cn_hooked) {
		if (!ds_hook_remove(&droid_lkm_cn_hook)) {
			WRITE_ONCE(droid_lkm_cn_orig, NULL);
			droid_lkm_cn_hooked = false;
		}
	}

	sc_exit();
}

bool droid_lkm_slot_ready(void)
{
	return droid_lkm_orig_unshare != NULL && droid_lkm_orig_reboot != NULL;
}

bool droid_lkm_slot_clone_ready(void)
{
	return droid_lkm_orig_clone != NULL && droid_lkm_orig_clone3 != NULL;
}

bool droid_lkm_slot_gate_enabled(void)
{
	return droid_lkm_gate_enabled;
}

static int droid_lkm_slot_count_patched(const bool *arr, size_t n)
{
	size_t i;
	int count = 0;

	for (i = 0; i < n; i++) {
		if (arr[i])
			count++;
	}
	return count;
}

int droid_lkm_slot_ipc_count(void)
{
	return droid_lkm_slot_count_patched(droid_lkm_ipc_patched,
					    ARRAY_SIZE(droid_lkm_ipc_slots));
}

int droid_lkm_slot_ipc32_count(void)
{
	return droid_lkm_slot_count_patched(droid_lkm_ipc32_patched,
					    ARRAY_SIZE(droid_lkm_ipc_slots));
}

int droid_lkm_slot_ipc_total(void)
{
	return (int)ARRAY_SIZE(droid_lkm_ipc_slots);
}
