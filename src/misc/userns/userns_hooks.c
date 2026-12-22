// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 *
 * The chokepoints that cannot be answered by correcting state.
 *
 * Install order (F3 invariant):
 *   1. Credential accounting FIRST (native LSM cred_{prepare,free,transfer}
 *      via security_hook_heads; fallback to ds_hook on prepare_creds,
 *      security_cred_free, and security_transfer_creds).
 *   2. Enforcement & helper hooks (security_capable, capable_wrt_inode_uidgid,
 *      mount_capable, chown_common).
 *   3. Producer hooks LAST (copy_creds, ksys_unshare), gated by
 *      droid_lkm_userns_ready so no fake userns is created until every
 *      accounting and enforcement hook is active.
 */

#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/nsproxy.h>
#include <linux/utsname.h>
#include <linux/cgroup.h>
#include <linux/ipc_namespace.h>
#include <linux/time_namespace.h>
#include <net/net_namespace.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/path.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#include <linux/mnt_idmapping.h>
#endif
#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/hardirq.h>
#include <linux/list.h>
#include <linux/preempt.h>
#include <linux/spinlock.h>
#include <linux/uidgid.h>
#include <asm/barrier.h>
#include <asm/ptrace.h>

#include "misc.h"
#include "misc_layout.h"
#include "misc_ksym.h"
#include "misc_proc.h"
#include "userns.h"
#include "ds_shapes.h"

/* fs/internal.h is not a module header; these are the kernel's own declarations */
bool mount_capable(struct fs_context *fc);
int chown_common(const struct path *path, uid_t user, gid_t group);

bool droid_lkm_userns_has_cred_security;
static bool droid_lkm_userns_ready;

static struct dlm_hook droid_lkm_userns_unshare_hook;
static struct dlm_hook droid_lkm_userns_creds_hook;
static struct dlm_hook droid_lkm_userns_inodecap_hook;
static struct dlm_hook droid_lkm_userns_mountcap_hook;
static struct dlm_hook droid_lkm_userns_seccap_hook;
static struct dlm_hook droid_lkm_userns_chown_hook;
static struct dlm_hook droid_lkm_userns_fchownat_hook;
static struct dlm_hook droid_lkm_userns_fchown_hook;
static struct dlm_hook droid_lkm_userns_chroot_hook;
static struct dlm_hook droid_lkm_userns_incuc_hook;
static struct dlm_hook droid_lkm_userns_allocuc_hook;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
static struct dlm_hook droid_lkm_userns_setcreduc_hook;
#endif

/* Fallback credential accounting hooks (used only when LSM splice is unavailable) */
static struct dlm_hook droid_lkm_userns_prepcred_hook;
static struct dlm_hook droid_lkm_userns_putcred_hook;
static struct dlm_hook droid_lkm_userns_transfer_hook;

static int (*droid_lkm_userns_unshare_orig)(unsigned long flags);
static int (*droid_lkm_userns_creds_orig)(struct task_struct *p,
					  unsigned long clone_flags);

static bool (*droid_lkm_userns_inodecap_orig)(DROID_LKM_IDMAP_PARAM
					      const struct inode *inode, int cap);
static bool (*droid_lkm_userns_mountcap_orig)(struct fs_context *fc);

static struct cred *(*droid_lkm_userns_prepcred_orig)(void);
static void (*droid_lkm_userns_putcred_orig)(struct cred *cred);
static void (*droid_lkm_userns_transfer_orig)(struct cred *new,
					      const struct cred *old);
static int (*droid_lkm_userns_seccap_orig)(const struct cred *cred,
					   struct user_namespace *ns,
					   int cap, unsigned int opts);
static int (*droid_lkm_userns_chown_orig)(const struct path *path,
					  uid_t user, gid_t group);
static long (*droid_lkm_userns_fchownat_orig)(const struct pt_regs *regs);
static long (*droid_lkm_userns_fchown_orig)(const struct pt_regs *regs);
static long (*droid_lkm_userns_chroot_orig)(const struct pt_regs *regs);
static struct ucounts *(*droid_lkm_userns_incuc_orig)(struct user_namespace *ns,
						      kuid_t uid,
						      enum ucount_type type);
static struct ucounts *(*droid_lkm_userns_allocuc_orig)(struct user_namespace *ns,
							kuid_t uid);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
static int (*droid_lkm_userns_setcreduc_orig)(struct cred *new);
#endif

#define DROID_LKM_USERNS_ORIG(_name)                                           \
	dlm_hook_call_orig(&droid_lkm_userns_##_name##_hook,                    \
			  droid_lkm_userns_##_name##_orig)

DROID_LKM_ENTRY __nocfi noinline struct cred *droid_lkm_userns_prepcred_wrap(void)
{
	struct cred *new;
	struct droid_lkm_userns *u;
	typeof(droid_lkm_userns_prepcred_orig) orig = DROID_LKM_USERNS_ORIG(prepcred);

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_prepcred_hook);
		return NULL;
	}

	new = orig();
	dlm_hook_leave(&droid_lkm_userns_prepcred_hook);
	if (!new)
		return NULL;

	/*
	 * In CONFIG_USER_NS=n kernels, prepare_creds() shallow-copies old->user_ns
	 * via memcpy without refcounting. Acquire a reference for our fake userns;
	 * fail closed (strip caps + put_cred + return NULL) if refcount cannot be taken.
	 */
	if (likely(READ_ONCE(new->user_ns) == droid_lkm_userns_init_uns))
		return new;

	u = droid_lkm_userns_from_ns(new->user_ns);
	if (u && !droid_lkm_userns_get(u)) {
		droid_lkm_userns_cred_fail_closed(new);
		put_cred(new);
		return NULL;
	}

	return new;
}

DROID_LKM_ENTRY __nocfi noinline void droid_lkm_userns_putcred_wrap(struct cred *cred)
{
	struct user_namespace *old_uns;
	struct droid_lkm_userns *u = NULL;
	typeof(droid_lkm_userns_putcred_orig) orig = DROID_LKM_USERNS_ORIG(putcred);

	if (cred && unlikely(READ_ONCE(cred->user_ns) != droid_lkm_userns_init_uns)) {
		/*
		 * F2 guard: if lsm_cred_alloc() failed inside prepare_creds(),
		 * no ref was taken; clear user_ns without putting. Otherwise
		 * atomically reset user_ns so double security_cred_free() puts once.
		 */
		if (droid_lkm_userns_has_cred_security && !cred->security) {
			WRITE_ONCE(cred->user_ns, droid_lkm_userns_init_uns);
		} else {
			old_uns = xchg(&cred->user_ns, droid_lkm_userns_init_uns);
			u = droid_lkm_userns_from_ns(old_uns);
		}
	}

	if (orig)
		orig(cred);
	dlm_hook_leave(&droid_lkm_userns_putcred_hook);

	if (u)
		droid_lkm_userns_put(u);
}

DROID_LKM_ENTRY __nocfi noinline void
droid_lkm_userns_transfer_wrap(struct cred *new, const struct cred *old)
{
	typeof(droid_lkm_userns_transfer_orig) orig =
		DROID_LKM_USERNS_ORIG(transfer);

	if (new && old &&
	    unlikely(READ_ONCE(old->user_ns) != droid_lkm_userns_init_uns ||
		     READ_ONCE(new->user_ns) != droid_lkm_userns_init_uns)) {
		struct droid_lkm_userns *old_u =
			droid_lkm_userns_from_ns(READ_ONCE(old->user_ns));
		struct droid_lkm_userns *new_u =
			droid_lkm_userns_from_ns(READ_ONCE(new->user_ns));

		if (old_u != new_u) {
			if (old_u) {
				if (droid_lkm_userns_get(old_u))
					WRITE_ONCE(new->user_ns, &old_u->uns);
				else
					droid_lkm_userns_cred_fail_closed(new);
			} else {
				WRITE_ONCE(new->user_ns,
					   droid_lkm_userns_init_uns);
			}
			if (new_u)
				droid_lkm_userns_put(new_u);
		}
	}

	if (orig)
		orig(new, old);
	dlm_hook_leave(&droid_lkm_userns_transfer_hook);
}

struct droid_lkm_userns_chroot_ctx {
	struct list_head node;
	struct task_struct *task;
	const struct cred *cred;
};

static LIST_HEAD(droid_lkm_userns_chroot_tasks);
static DEFINE_SPINLOCK(droid_lkm_userns_chroot_lock);
static atomic_t droid_lkm_userns_chroot_active = ATOMIC_INIT(0);

static bool droid_lkm_userns_in_chroot(const struct task_struct *task,
				       const struct cred *cred)
{
	struct droid_lkm_userns_chroot_ctx *ctx;
	unsigned long flags;
	bool found = false;

	if (likely(!atomic_read(&droid_lkm_userns_chroot_active)))
		return false;

	spin_lock_irqsave(&droid_lkm_userns_chroot_lock, flags);
	list_for_each_entry(ctx, &droid_lkm_userns_chroot_tasks, node) {
		if (ctx->task == task && ctx->cred == cred) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&droid_lkm_userns_chroot_lock, flags);
	return found;
}

static __nocfi noinline int
droid_lkm_userns_seccap_eval(const struct cred *cred, struct user_namespace *ns,
			     int cap, unsigned int opts,
			     int (*orig)(const struct cred *,
					 struct user_namespace *, int,
					 unsigned int))
{
	struct droid_lkm_userns *targ_u, *cred_u;

	if (!orig)
		return -EINVAL;

	/* Fast path: host check on host credentials */
	if (likely(ns == droid_lkm_userns_init_uns &&
		   (!cred || cred->user_ns == droid_lkm_userns_init_uns)))
		return orig(cred, ns, cap, opts);

	/*
	 * Security boundary 1: a fake user namespace NEVER holds capabilities
	 * over the initial user namespace (host root).
	 *
	 * One narrowly scoped compile-time namespace fixup: under
	 * CONFIG_USER_NS=n, SYSCALL_DEFINE1(chroot) expands current_user_ns()
	 * to &init_user_ns. When the calling task is inside our
	 * __arm64_sys_chroot wrapper with the exact bound cred, translate the
	 * target namespace back to cred->user_ns and delegate to orig(). On
	 * full LTO this runs inside commoncap and the remaining LSM callbacks
	 * are still dispatched by the kernel.
	 */
	if (ns == droid_lkm_userns_init_uns) {
		if (cap == CAP_SYS_CHROOT && in_task() && cred &&
		    cred == droid_lkm_misc_task_cred(current) &&
		    droid_lkm_userns_in_chroot(current, cred)) {
			cred_u = droid_lkm_userns_from_ns(cred->user_ns);
			if (cred_u &&
			    cap_raised(cred->cap_effective, CAP_SYS_CHROOT) &&
			    (cred_u->privileged ||
			     droid_lkm_misc_task_has_nnp(current)))
				return orig(cred, cred->user_ns, cap, opts);
		}
		return -EPERM;
	}

	targ_u = droid_lkm_userns_from_ns(ns);
	if (!targ_u)
		return orig(cred, ns, cap, opts);

	if (!cred)
		return -EPERM;

	cred_u = droid_lkm_userns_from_ns(cred->user_ns);

	/*
	 * P0-1 LPE defense: under CONFIG_USER_NS=n, make_kuid()/make_kgid()
	 * ignore uid_map/gid_map. Confined (!privileged) fake userns tasks
	 * must never pass CAP_SETUID or CAP_SETGID checks (even via the
	 * parent-owner rule), otherwise setresuid(0)/setfsuid(0)/setresgid()
	 * directly mutates global host credentials and bypasses VFS DAC.
	 */
	if ((cap == CAP_SETUID || cap == CAP_SETGID) && !targ_u->privileged) {
		if (!cred_u)
			return orig(cred, droid_lkm_userns_init_uns, cap, opts);
		if (!cred_u->privileged)
			return -EPERM;
	}

	/* When called from the LSM chain, leave native namespace comparisons
	 * to commoncap. No other callback's verdict may be replaced here.
	 */
	if (IS_ENABLED(CONFIG_LTO_CLANG_FULL))
		return orig(cred, ns, cap, opts);

	/*
	 * Mirrors cap_capable() from security/commoncap.c:
	 * examine target namespace and all of its ancestors.
	 */
	while (targ_u) {
		if (cred_u == targ_u) {
			if (cap_raised(cred->cap_effective, cap))
				return 0;
			return -EPERM;
		}

		if (targ_u->uns.level <= (cred_u ? cred_u->uns.level : 0))
			return -EPERM;

		if (targ_u->uns.parent == (cred_u ? &cred_u->uns : droid_lkm_userns_init_uns)) {
			if (uid_eq(cred->euid, targ_u->uns.owner))
				return 0;
			if (cred_u) {
				if (cap_raised(cred->cap_effective, cap))
					return 0;
			} else {
				if (orig(cred, droid_lkm_userns_init_uns, cap, opts) == 0)
					return 0;
			}
			return -EPERM;
		}

		targ_u = droid_lkm_userns_from_ns(targ_u->uns.parent);
	}

	return -EPERM;
}

/*
 * Direct entry point for module-internal callers (e.g. userns_proc.c): works
 * identically whether security_capable is on bhook or kprobe GUARD_CALLER.
 */
__nocfi noinline int droid_lkm_userns_capable(const struct cred *cred,
					      struct user_namespace *ns,
					      int cap, unsigned int opts)
{
	typeof(droid_lkm_userns_seccap_orig) orig = DROID_LKM_USERNS_ORIG(seccap);

	if (IS_ENABLED(CONFIG_LTO_CLANG_FULL) || !orig)
		orig = droid_lkm_misc_ks.security_capable;
	return droid_lkm_userns_seccap_eval(cred, ns, cap, opts, orig);
}

DROID_LKM_ENTRY __nocfi noinline int droid_lkm_userns_seccap_wrap(const struct cred *cred,
						  struct user_namespace *ns,
						  int cap, unsigned int opts)
{
	typeof(droid_lkm_userns_seccap_orig) orig = DROID_LKM_USERNS_ORIG(seccap);
	int ret;

	ret = droid_lkm_userns_seccap_eval(cred, ns, cap, opts, orig);
	dlm_hook_leave(&droid_lkm_userns_seccap_hook);
	if (IS_ENABLED(CONFIG_LTO_CLANG_FULL) && ret &&
	    unlikely(droid_lkm_userns_captrace_on))
		droid_lkm_userns_trace_denied(cred, ns, cap,
					      (unsigned long)__builtin_return_address(0));
	return ret;
}

#define USERNS_NEW_FLAGS (CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | \
			  CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWCGROUP | CLONE_NEWTIME)

/*
 * Validate before publishing even a temporary credential. Ask fork.c to
 * check the thread/sighand/mm constraints using only validation-only bits.
 * In particular no CLONE_FS, CLONE_FILES or CLONE_SYSVSEM can commit here.
 */
static __nocfi noinline int
userns_validate_unshare(unsigned long flags, int (*orig)(unsigned long))
{
	unsigned long check = flags & (CLONE_THREAD | CLONE_VM | CLONE_SIGHAND);

	if (flags & ~(USERNS_NEW_FLAGS | CLONE_NEWUSER | CLONE_THREAD | CLONE_VM |
		      CLONE_SIGHAND | CLONE_FS | CLONE_FILES | CLONE_SYSVSEM))
		return -EINVAL;
	if (flags & (CLONE_NEWUSER | CLONE_NEWPID))
		check |= CLONE_THREAD;
	return check ? orig(check) : 0;
}

/*
 * CONFIG_USER_NS=n folds current_user_ns() to init_user_ns. Always use the
 * explicit-cred helper, whether or not its call in fork.c survived LTO.
 * copy_mnt_ns rewrites root/pwd, so it must only see a private scratch fs.
 * Once fork.c commits the core flags, all remaining operations are infallible.
 */
static __nocfi noinline int
droid_lkm_userns_unshare_current(unsigned long flags, int (*orig)(unsigned long))
{
	unsigned long core = flags & ~USERNS_NEW_FLAGS;
	const struct cred *cred = droid_lkm_misc_task_cred(current);
	struct fs_struct *scratch = NULL;
	struct nsproxy *nsp = NULL;
	int ret;

	if (!(flags & USERNS_NEW_FLAGS))
		return orig(flags);
	if (!cred || !droid_lkm_userns_is_ours(cred->user_ns) ||
	    !cap_raised(cred->cap_effective, CAP_SYS_ADMIN))
		return -EPERM;
	if (flags & CLONE_NEWPID)
		core |= CLONE_THREAD;
	if (flags & CLONE_NEWIPC)
		core |= CLONE_SYSVSEM;
	if (flags & CLONE_NEWNS) {
		core |= CLONE_FS;
		scratch = droid_lkm_misc_ks.copy_fs_struct(droid_lkm_misc_task_fs(current));
		if (!scratch)
			return -ENOMEM;
	}
	ret = droid_lkm_misc_ks.unshare_nsproxy_namespaces(flags, &nsp,
							 (struct cred *)cred, scratch);
	if (ret)
		goto out;
	if (IS_ERR_OR_NULL(nsp)) {
		ret = nsp ? PTR_ERR(nsp) : -EINVAL;
		goto out;
	}
	ret = core ? orig(core) : 0;
	if (ret) {
		/* The unpublished nsproxy has exactly one reference. */
		droid_lkm_misc_ks.free_nsproxy(nsp);
		goto out;
	}
	droid_lkm_misc_ks.switch_task_namespaces(current, nsp);
	if (scratch) {
		struct fs_struct *fs = droid_lkm_misc_task_fs(current);

		droid_lkm_misc_ks.set_fs_root(fs, &scratch->root);
		droid_lkm_misc_ks.set_fs_pwd(fs, &scratch->pwd);
	}
out:
	if (scratch)
		droid_lkm_misc_ks.free_fs_struct(scratch);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline int droid_lkm_userns_unshare_wrap(unsigned long flags)
{
	struct droid_lkm_userns *u;
	struct cred *rb;
	unsigned long rest;
	int ret;
	typeof(droid_lkm_userns_unshare_orig) orig = DROID_LKM_USERNS_ORIG(unshare);

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_unshare_hook);
		return -EINVAL;
	}

	if (!smp_load_acquire(&droid_lkm_userns_ready) ||
	    (!(flags & CLONE_NEWUSER) &&
	     (!(flags & USERNS_NEW_FLAGS) || !droid_lkm_userns_of(current)))) {
		ret = orig(flags);
		dlm_hook_leave(&droid_lkm_userns_unshare_hook);
		return ret;
	}
	ret = userns_validate_unshare(flags, orig);
	if (ret) {
		dlm_hook_leave(&droid_lkm_userns_unshare_hook);
		return ret;
	}
	if (!(flags & CLONE_NEWUSER)) {
		ret = droid_lkm_userns_unshare_current(flags, orig);
		dlm_hook_leave(&droid_lkm_userns_unshare_hook);
		return ret;
	}

	/* allocate before the kernel changes anything, so failure is free */
	u = droid_lkm_userns_create(droid_lkm_userns_of(current));
	if (IS_ERR(u)) {
		dlm_hook_leave(&droid_lkm_userns_unshare_hook);
		return PTR_ERR(u);
	}

	/*
	 * Pre-allocate a private rollback cred before committing the fake
	 * userns cred, so an error in orig(rest) can always commit_creds(rb)
	 * atomically without any OOM failure leaving a fake cred behind.
	 */
	rb = droid_lkm_misc_ks.prepare_creds();
	if (!rb) {
		droid_lkm_userns_put(u);
		dlm_hook_leave(&droid_lkm_userns_unshare_hook);
		return -ENOMEM;
	}

	ret = droid_lkm_userns_install_current(u);
	if (ret) {
		put_cred(rb);
		droid_lkm_userns_put(u);
		dlm_hook_leave(&droid_lkm_userns_unshare_hook);
		return ret;
	}

	/*
	 * Mirror ksys_unshare() in kernel/fork.c: CLONE_NEWUSER implies
	 * CLONE_THREAD (rejects multi-threaded callers) and CLONE_FS (splits
	 * shared fs_struct so a later chroot cannot affect outside tasks).
	 */
	rest = (flags & ~CLONE_NEWUSER) | CLONE_THREAD | CLONE_FS;
	ret = droid_lkm_userns_unshare_current(rest, orig);
	dlm_hook_leave(&droid_lkm_userns_unshare_hook);
	if (ret) {
		droid_lkm_misc_ks.commit_creds(rb);
		droid_lkm_userns_put(u);
		return ret;
	}

	/*
	 * Confined fake userns LPE defense: under CONFIG_USER_NS=n,
	 * bprm_fill_uid() ignores uid_map so setuid binaries would still grant
	 * host root across chroot/bind-mount. Pin PFA_NO_NEW_PRIVS irrevocably
	 * once the unshare succeeds.
	 */
	if (!u->privileged)
		(void)droid_lkm_misc_task_set_nnp(current);

	put_cred(rb);
	droid_lkm_userns_put(u);

	return 0;
}

DROID_LKM_ENTRY __nocfi noinline int droid_lkm_userns_creds_wrap(struct task_struct *p,
						unsigned long clone_flags)
{
	struct droid_lkm_userns *u;
	unsigned long rest;
	int ret;
	typeof(droid_lkm_userns_creds_orig) orig = DROID_LKM_USERNS_ORIG(creds);

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_creds_hook);
		return -EINVAL;
	}

	if (!(clone_flags & CLONE_NEWUSER) || !smp_load_acquire(&droid_lkm_userns_ready)) {
		ret = orig(p, clone_flags);
		dlm_hook_leave(&droid_lkm_userns_creds_hook);
		return ret;
	}

	/*
	 * Mirror copy_process() in kernel/fork.c: CLONE_NEWUSER cannot share
	 * a thread group (CLONE_THREAD) or root/cwd fs_struct (CLONE_FS).
	 */
	if (clone_flags & (CLONE_THREAD | CLONE_FS)) {
		dlm_hook_leave(&droid_lkm_userns_creds_hook);
		return -EINVAL;
	}

	u = droid_lkm_userns_create(droid_lkm_userns_of(current));
	if (IS_ERR(u)) {
		dlm_hook_leave(&droid_lkm_userns_creds_hook);
		return PTR_ERR(u);
	}

	rest = clone_flags & ~CLONE_NEWUSER;
	ret = orig(p, rest);
	dlm_hook_leave(&droid_lkm_userns_creds_hook);
	if (ret) {
		droid_lkm_userns_put(u);
		return ret;
	}

	/* the child has not run and copy_creds() built a fresh credential */
	{
		struct cred *p_real = (struct cred *)droid_lkm_misc_task_real_cred(p);
		struct cred *p_cred = (struct cred *)droid_lkm_misc_task_cred(p);

		if (p_real)
			(void)droid_lkm_userns_install_cred(p_real, u);
		if (p_cred && p_cred != p_real)
			(void)droid_lkm_userns_install_cred(p_cred, u);
	}

	/*
	 * Pin PFA_NO_NEW_PRIVS on confined child before it ever runs; any
	 * later CLONE_FS helper (e.g. Firefox Chroot Helper) inherits it.
	 */
	if (!u->privileged)
		(void)droid_lkm_misc_task_set_nnp(p);

	droid_lkm_userns_put(u);

	return 0;
}

DROID_LKM_ENTRY __nocfi noinline bool droid_lkm_userns_inodecap_wrap(DROID_LKM_IDMAP_PARAM
						     const struct inode *inode,
						     int cap)
{
	struct droid_lkm_userns *u;
	typeof(droid_lkm_userns_inodecap_orig) orig = DROID_LKM_USERNS_ORIG(inodecap);
	bool ok;

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_inodecap_hook);
		return false;
	}

	ok = orig(DROID_LKM_IDMAP_PASS inode, cap);
	dlm_hook_leave(&droid_lkm_userns_inodecap_hook);
	if (ok)
		return true;

	/* an idmapped mount is a different rule set, it arrives with the lens */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	if (!droid_lkm_misc_ks.nop_mnt_idmap ||
	    (const void *)idmap != (const void *)droid_lkm_misc_ks.nop_mnt_idmap)
		return false;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	if (mnt_userns && mnt_userns != &init_user_ns)
		return false;
#endif

	u = droid_lkm_userns_of(current);
	if (!u)
		return false;

	if (!cap_raised(droid_lkm_misc_task_cred(current)->cap_effective, cap))
		return false;

	return droid_lkm_userns_has_mapping(u, __kuid_val(inode->i_uid), true) &&
	       droid_lkm_userns_has_mapping(u, __kgid_val(inode->i_gid), false);
}

DROID_LKM_ENTRY __nocfi noinline bool droid_lkm_userns_mountcap_wrap(struct fs_context *fc)
{
	struct droid_lkm_userns *u;
	typeof(droid_lkm_userns_mountcap_orig) orig = DROID_LKM_USERNS_ORIG(mountcap);
	bool ok;

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_mountcap_hook);
		return false;
	}

	/* Full LTO can inline fs_context_for_mount(). Recover the owner
	 * before VFS checks this fresh context. Never reassign another
	 * caller's context, an existing namespace, or a host-only fs.
	 */
	if (IS_ENABLED(CONFIG_LTO_CLANG_FULL) && fc && fc->fs_type &&
	    fc->purpose == FS_CONTEXT_FOR_MOUNT &&
	    (fc->fs_type->fs_flags & FS_USERNS_MOUNT) &&
	    fc->user_ns == droid_lkm_userns_init_uns &&
	    fc->cred == droid_lkm_misc_task_cred(current)) {
		u = droid_lkm_userns_from_ns(fc->cred->user_ns);
		if (u)
			fc->user_ns = &u->uns;
	}

	ok = orig(fc);
	dlm_hook_leave(&droid_lkm_userns_mountcap_hook);
	if (ok)
		return true;

	if (!fc || !fc->fs_type || (fc->fs_type->fs_flags & FS_USERNS_MOUNT))
		return false;

	if (!cap_raised(droid_lkm_misc_task_cred(current)->cap_effective,
			CAP_SYS_ADMIN))
		return false;

	u = droid_lkm_userns_from_ns(fc->user_ns);
	if (!u || !u->privileged)
		return false;

	return true;
}

/*
 * F8: Intercept chown_common() rather than __arm64_sys_fchownat so fchown,
 * fchownat, compat32 chown*, and io_uring all share one translation point and
 * preserve VFS path-resolution error precedence.
 */
DROID_LKM_ENTRY __nocfi noinline int
droid_lkm_userns_chown_wrap(const struct path *path, uid_t user, gid_t group)
{
	typeof(droid_lkm_userns_chown_orig) orig = DROID_LKM_USERNS_ORIG(chown);
	struct droid_lkm_userns *u;
	u32 id;
	int ret;

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_chown_hook);
		return -EINVAL;
	}

	u = droid_lkm_userns_of(current);
	if (u) {
		if (user != (uid_t)-1) {
			id = droid_lkm_userns_map_down(u, user, true);
			if (id == DROID_LKM_USERNS_ID_UNMAPPED) {
				dlm_hook_leave(&droid_lkm_userns_chown_hook);
				return -EINVAL;
			}
			user = id;
		}
		if (group != (gid_t)-1) {
			id = droid_lkm_userns_map_down(u, group, false);
			if (id == DROID_LKM_USERNS_ID_UNMAPPED) {
				dlm_hook_leave(&droid_lkm_userns_chown_hook);
				return -EINVAL;
			}
			group = id;
		}
	}

	ret = orig(path, user, group);
	dlm_hook_leave(&droid_lkm_userns_chown_hook);
	return ret;
}

/* Syscall-level fallback when ThinLTO inlines chown_common() */
DROID_LKM_ENTRY __nocfi noinline long
droid_lkm_userns_fchownat_wrap(const struct pt_regs *regs)
{
	typeof(droid_lkm_userns_fchownat_orig) orig =
		DROID_LKM_USERNS_ORIG(fchownat);
	struct droid_lkm_userns *u;
	struct pt_regs local_regs;
	u32 id;
	long ret;

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_fchownat_hook);
		return -EINVAL;
	}
	if (!regs) {
		dlm_hook_leave(&droid_lkm_userns_fchownat_hook);
		return -EFAULT;
	}

	u = droid_lkm_userns_of(current);
	if (u) {
		local_regs = *regs;

		if ((uid_t)local_regs.regs[2] != (uid_t)-1) {
			id = droid_lkm_userns_map_down(u, (uid_t)local_regs.regs[2], true);
			if (id == DROID_LKM_USERNS_ID_UNMAPPED) {
				dlm_hook_leave(&droid_lkm_userns_fchownat_hook);
				return -EINVAL;
			}
			local_regs.regs[2] = id;
		}
		if ((gid_t)local_regs.regs[3] != (gid_t)-1) {
			id = droid_lkm_userns_map_down(u, (gid_t)local_regs.regs[3], false);
			if (id == DROID_LKM_USERNS_ID_UNMAPPED) {
				dlm_hook_leave(&droid_lkm_userns_fchownat_hook);
				return -EINVAL;
			}
			local_regs.regs[3] = id;
		}

		ret = orig(&local_regs);
		dlm_hook_leave(&droid_lkm_userns_fchownat_hook);
		return ret;
	}

	ret = orig(regs);
	dlm_hook_leave(&droid_lkm_userns_fchownat_hook);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline long
droid_lkm_userns_fchown_wrap(const struct pt_regs *regs)
{
	typeof(droid_lkm_userns_fchown_orig) orig = DROID_LKM_USERNS_ORIG(fchown);
	struct droid_lkm_userns *u;
	struct pt_regs local_regs;
	u32 id;
	long ret;

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_fchown_hook);
		return -EINVAL;
	}
	if (!regs) {
		dlm_hook_leave(&droid_lkm_userns_fchown_hook);
		return -EFAULT;
	}

	u = droid_lkm_userns_of(current);
	if (u) {
		local_regs = *regs;

		if ((uid_t)local_regs.regs[1] != (uid_t)-1) {
			id = droid_lkm_userns_map_down(u, (uid_t)local_regs.regs[1], true);
			if (id == DROID_LKM_USERNS_ID_UNMAPPED) {
				dlm_hook_leave(&droid_lkm_userns_fchown_hook);
				return -EINVAL;
			}
			local_regs.regs[1] = id;
		}
		if ((gid_t)local_regs.regs[2] != (gid_t)-1) {
			id = droid_lkm_userns_map_down(u, (gid_t)local_regs.regs[2], false);
			if (id == DROID_LKM_USERNS_ID_UNMAPPED) {
				dlm_hook_leave(&droid_lkm_userns_fchown_hook);
				return -EINVAL;
			}
			local_regs.regs[2] = id;
		}

		ret = orig(&local_regs);
		dlm_hook_leave(&droid_lkm_userns_fchown_hook);
		return ret;
	}

	ret = orig(regs);
	dlm_hook_leave(&droid_lkm_userns_fchown_hook);
	return ret;
}

/*
 * Scoped chroot() translation for fake userns: under CONFIG_USER_NS=n,
 * SYSCALL_DEFINE1(chroot) in fs/open.c expands current_user_ns() to
 * &init_user_ns, which security boundary 1 refuses. Register a stack-local
 * (task, cred) token for the duration of orig(regs) only after verifying
 * CAP_SYS_CHROOT and (privileged || PFA_NO_NEW_PRIVS). In seccap_eval(), the
 * matching check is redirected to orig(cred, cred->user_ns, cap, opts) so the
 * full LSM capable chain, VFS path lookup, path_permission, security_path_chroot,
 * and set_fs_root() all execute intact.
 */
DROID_LKM_ENTRY __nocfi noinline long
droid_lkm_userns_chroot_wrap(const struct pt_regs *regs)
{
	typeof(droid_lkm_userns_chroot_orig) orig =
		DROID_LKM_USERNS_ORIG(chroot);
	struct droid_lkm_userns_chroot_ctx ctx;
	const struct cred *cred;
	struct droid_lkm_userns *u;
	unsigned long flags;
	long ret;

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_chroot_hook);
		return -EINVAL;
	}
	if (!regs) {
		dlm_hook_leave(&droid_lkm_userns_chroot_hook);
		return -EFAULT;
	}

	cred = droid_lkm_misc_task_cred(current);
	u = cred ? droid_lkm_userns_from_ns(cred->user_ns) : NULL;
	if (!u) {
		ret = orig(regs);
		dlm_hook_leave(&droid_lkm_userns_chroot_hook);
		return ret;
	}

	if (!cap_raised(cred->cap_effective, CAP_SYS_CHROOT) ||
	    (!u->privileged && !droid_lkm_misc_task_has_nnp(current))) {
		dlm_hook_leave(&droid_lkm_userns_chroot_hook);
		return -EPERM;
	}

	ctx.task = current;
	ctx.cred = cred;
	spin_lock_irqsave(&droid_lkm_userns_chroot_lock, flags);
	list_add(&ctx.node, &droid_lkm_userns_chroot_tasks);
	atomic_inc(&droid_lkm_userns_chroot_active);
	spin_unlock_irqrestore(&droid_lkm_userns_chroot_lock, flags);

	ret = orig(regs);

	spin_lock_irqsave(&droid_lkm_userns_chroot_lock, flags);
	list_del(&ctx.node);
	atomic_dec(&droid_lkm_userns_chroot_active);
	spin_unlock_irqrestore(&droid_lkm_userns_chroot_lock, flags);

	dlm_hook_leave(&droid_lkm_userns_chroot_hook);
	return ret;
}

/*
 * CONFIG_USER_NS=n compiles get_user_ns() / put_user_ns() out to no-op stubs,
 * so struct ucounts never pins a fake user_namespace alive. Redirecting every
 * ucounts lookup/allocation for our fake userns to init_user_ns prevents:
 *   1. Async teardown UAF (e.g. cleanup_net -> dec_ucount -> iter->ns->ucounts
 *      dereferencing a freed droid_lkm_userns).
 *   2. UCOUNT_RLIMIT_NPROC underflow WARNING in dec_rlimit_ucounts() when
 *      execve -> set_cred_ucounts() allocates a fresh zero-count ucounts under
 *      a fake userns while commit_creds() skips inc_rlimit_ucounts().
 */
DROID_LKM_ENTRY __nocfi noinline struct ucounts *
droid_lkm_userns_incuc_wrap(struct user_namespace *ns, kuid_t uid,
			    enum ucount_type type)
{
	typeof(droid_lkm_userns_incuc_orig) orig = DROID_LKM_USERNS_ORIG(incuc);
	struct ucounts *ret;

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_incuc_hook);
		return NULL;
	}

	if (unlikely(ns && ns != droid_lkm_userns_init_uns &&
		     droid_lkm_userns_is_ours(ns)))
		ns = droid_lkm_userns_init_uns;

	ret = orig(ns, uid, type);
	dlm_hook_leave(&droid_lkm_userns_incuc_hook);
	return ret;
}

DROID_LKM_ENTRY __nocfi noinline struct ucounts *
droid_lkm_userns_allocuc_wrap(struct user_namespace *ns, kuid_t uid)
{
	typeof(droid_lkm_userns_allocuc_orig) orig =
		DROID_LKM_USERNS_ORIG(allocuc);
	struct ucounts *ret;

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_allocuc_hook);
		return NULL;
	}

	if (unlikely(ns && ns != droid_lkm_userns_init_uns &&
		     droid_lkm_userns_is_ours(ns)))
		ns = droid_lkm_userns_init_uns;

	ret = orig(ns, uid);
	dlm_hook_leave(&droid_lkm_userns_allocuc_hook);
	return ret;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
DROID_LKM_ENTRY __nocfi noinline int
droid_lkm_userns_setcreduc_wrap(struct cred *new)
{
	typeof(droid_lkm_userns_setcreduc_orig) orig =
		DROID_LKM_USERNS_ORIG(setcreduc);
	struct user_namespace *saved_uns;
	int ret;

	if (!orig) {
		dlm_hook_leave(&droid_lkm_userns_setcreduc_hook);
		return 0;
	}

	if (likely(!new ||
		   READ_ONCE(new->user_ns) == droid_lkm_userns_init_uns)) {
		ret = orig(new);
		dlm_hook_leave(&droid_lkm_userns_setcreduc_hook);
		return ret;
	}

	saved_uns = READ_ONCE(new->user_ns);
	if (droid_lkm_userns_is_ours(saved_uns)) {
		/* Fast path: execve inside fake userns with unchanged uid */
		if (new->ucounts &&
		    new->ucounts->ns == droid_lkm_userns_init_uns &&
		    uid_eq(new->ucounts->uid, new->uid)) {
			dlm_hook_leave(&droid_lkm_userns_setcreduc_hook);
			return 0;
		}
		/*
		 * UID changed (e.g. setuid): temporarily point private
		 * uncommitted cred->user_ns at init_user_ns across orig() so
		 * ThinLTO-inlined alloc_ucounts() still resolves init_user_ns.
		 */
		WRITE_ONCE(new->user_ns, droid_lkm_userns_init_uns);
		ret = orig(new);
		WRITE_ONCE(new->user_ns, saved_uns);
		dlm_hook_leave(&droid_lkm_userns_setcreduc_hook);
		return ret;
	}

	ret = orig(new);
	dlm_hook_leave(&droid_lkm_userns_setcreduc_hook);
	return ret;
}
#endif

static int droid_lkm_userns_hook_install(struct dlm_hook *h, const char *sym,
					 const char *wrap, void **orig,
					 enum dlm_hook_guard guard)
{
	int ret;

	ret = dlm_hook_install_guard(h, sym, wrap, guard, orig);
	if (ret) {
		droid_lkm_misc_warn("hook %s failed: %d\n", sym, ret);
		return ret;
	}

	droid_lkm_misc_dbg("hook %-28s route=%s addr=0x%lx orig=0x%lx\n",
			   sym, dlm_hook_route_name(h->route), h->addr, h->orig);
	return 0;
}

static void droid_lkm_userns_unhook(struct dlm_hook *h, void **orig)
{
	if (h->live && !dlm_hook_remove(h)) {
		if (orig)
			WRITE_ONCE(*orig, NULL);
	}
}

int droid_lkm_userns_hooks_init(void)
{
	const struct cred *cred = droid_lkm_misc_task_cred(current);
	const char *putcred_sym;
	int ret;

	smp_store_release(&droid_lkm_userns_ready, false);
	droid_lkm_userns_has_cred_security = cred && cred->security;

	/*
	 * Step 1: Install reversible enforcement & chown hooks first (while
	 * droid_lkm_userns_ready == false so no fake userns can be created yet).
	 * This avoids splicing irreversible LSM hooks if an earlier hook fails.
	 */
	/* Full LTO embeds security_capable() in callers such as chroot().
	 * Its commoncap callback has the same prototype and remains out of
	 * line. Use one enforcement hook in either build.
	 */
	ret = droid_lkm_userns_hook_install(
		&droid_lkm_userns_seccap_hook,
		IS_ENABLED(CONFIG_LTO_CLANG_FULL) ? "cap_capable" : "security_capable",
		"droid_lkm_userns_seccap_wrap",
		(void **)&droid_lkm_userns_seccap_orig, DLM_HOOK_GUARD_CALLER);
	if (ret)
		return ret;

	ret = droid_lkm_userns_hook_install(
		&droid_lkm_userns_inodecap_hook, "capable_wrt_inode_uidgid",
		"droid_lkm_userns_inodecap_wrap",
		(void **)&droid_lkm_userns_inodecap_orig, DLM_HOOK_GUARD_CALLER);
	if (ret)
		goto out_seccap;

	ret = droid_lkm_userns_hook_install(
		&droid_lkm_userns_mountcap_hook, "mount_capable",
		"droid_lkm_userns_mountcap_wrap",
		(void **)&droid_lkm_userns_mountcap_orig, DLM_HOOK_GUARD_CALLER);
	if (ret)
		goto out_inodecap;

	/*
	 * Pin all struct ucounts allocations/increments for fake userns onto
	 * init_user_ns so async namespace teardown (e.g. cleanup_net ->
	 * dec_ucount) never dereferences a freed fake user_namespace and
	 * execve -> set_cred_ucounts never underflows UCOUNT_RLIMIT_NPROC.
	 */
	ret = droid_lkm_userns_hook_install(
		&droid_lkm_userns_incuc_hook, "inc_ucount",
		"droid_lkm_userns_incuc_wrap",
		(void **)&droid_lkm_userns_incuc_orig, DLM_HOOK_GUARD_CALLER);
	if (ret)
		goto out_mountcap;

	{
		bool has_alloc = false;
		bool has_setcred = false;

		if (droid_lkm_misc_sym("alloc_ucounts")) {
			ret = droid_lkm_userns_hook_install(
				&droid_lkm_userns_allocuc_hook, "alloc_ucounts",
				"droid_lkm_userns_allocuc_wrap",
				(void **)&droid_lkm_userns_allocuc_orig,
				DLM_HOOK_GUARD_CALLER);
			if (ret)
				goto out_incuc;
			has_alloc = true;
		}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
		if (droid_lkm_misc_sym("set_cred_ucounts")) {
			ret = droid_lkm_userns_hook_install(
				&droid_lkm_userns_setcreduc_hook,
				"set_cred_ucounts",
				"droid_lkm_userns_setcreduc_wrap",
				(void **)&droid_lkm_userns_setcreduc_orig,
				DLM_HOOK_GUARD_CALLER);
			if (ret)
				goto out_allocuc;
			has_setcred = true;
		}

		/* P1-4: Report actual ucounts hook coverage honestly */
		if (has_alloc && has_setcred)
			droid_lkm_misc_report("userns ucounts", "ready",
					      "init_user_ns (inc+alloc+setcred)");
		else if (has_setcred)
			droid_lkm_misc_report("userns ucounts", "ready",
					      "init_user_ns (inc+setcred)");
		else if (has_alloc)
			droid_lkm_misc_report("userns ucounts", "ready",
					      "init_user_ns (inc+alloc)");
		else {
			droid_lkm_misc_warn("userns ucounts: neither alloc_ucounts nor set_cred_ucounts found\n");
			droid_lkm_misc_report("userns ucounts", "degraded",
					      "inc_ucount only (cred ucounts hooks absent)");
		}
#else
		(void)has_setcred;
		droid_lkm_misc_report("userns ucounts", "ready",
				      has_alloc ? "init_user_ns (inc+alloc)" :
						  "init_user_ns (inc)");
#endif
	}

	/* Optional chown translation (F8: chown_common preferred over fchownat) */
	if (droid_lkm_misc_sym("chown_common") &&
	    !droid_lkm_userns_hook_install(&droid_lkm_userns_chown_hook,
					   "chown_common",
					   "droid_lkm_userns_chown_wrap",
					   (void **)&droid_lkm_userns_chown_orig,
					   DLM_HOOK_GUARD_CALLER)) {
		droid_lkm_misc_report("userns chown map", "ready",
				      "uid and gid translated at chown_common");
	} else {
		bool got_at = !droid_lkm_userns_hook_install(
			&droid_lkm_userns_fchownat_hook, "__arm64_sys_fchownat",
			"droid_lkm_userns_fchownat_wrap",
			(void **)&droid_lkm_userns_fchownat_orig,
			DLM_HOOK_GUARD_CALLER);
		bool got_fd = droid_lkm_misc_sym("__arm64_sys_fchown") &&
			      !droid_lkm_userns_hook_install(
				      &droid_lkm_userns_fchown_hook,
				      "__arm64_sys_fchown",
				      "droid_lkm_userns_fchown_wrap",
				      (void **)&droid_lkm_userns_fchown_orig,
				      DLM_HOOK_GUARD_CALLER);

		if (got_at && got_fd)
			droid_lkm_misc_report("userns chown map", "ready",
					      "uid and gid translated at fchownat+fchown");
		else if (got_at)
			droid_lkm_misc_report("userns chown map", "ready",
					      "uid and gid translated at fchownat");
		else
			droid_lkm_misc_report("userns chown map", "unsupported",
					      "chown hooks unavailable, ids pass through");
	}

	/*
	 * Optional guarded chroot() support (needed by Firefox/Camoufox Linux
	 * SandboxChroot). Fail-closed unless BTF-verified task atomic_flags
	 * (for PFA_NO_NEW_PRIVS) and current_chrooted() guard are both active.
	 */
	if (droid_lkm_misc_task_atomic_flags_ok &&
	    droid_lkm_misc_ks.current_chrooted &&
	    droid_lkm_misc_sym("__arm64_sys_chroot") &&
	    !droid_lkm_userns_hook_install(&droid_lkm_userns_chroot_hook,
					   "__arm64_sys_chroot",
					   "droid_lkm_userns_chroot_wrap",
					   (void **)&droid_lkm_userns_chroot_orig,
					   DLM_HOOK_GUARD_CALLER)) {
		droid_lkm_misc_report("userns chroot", "ready",
				      "guarded __arm64_sys_chroot (nnp+current_chrooted)");
	} else {
		droid_lkm_misc_report("userns chroot", "unsupported",
				      "requires atomic_flags BTF + current_chrooted + __arm64_sys_chroot");
	}

	/*
	 * Step 2: Install producer hooks (copy_creds, ksys_unshare) while
	 * droid_lkm_userns_ready == false (pure pass-through) BEFORE splicing
	 * irreversible LSM hooks, so a failure here cleanly unwinds everything.
	 */
	ret = droid_lkm_userns_hook_install(
		&droid_lkm_userns_creds_hook, "copy_creds",
		"droid_lkm_userns_creds_wrap",
		(void **)&droid_lkm_userns_creds_orig, DLM_HOOK_GUARD_CALLER);
	if (ret)
		goto out_chown;

	/* ksys_unshare is invoked by userns_selftest.c inside THIS_MODULE -> GUARD_TASK */
	ret = droid_lkm_userns_hook_install(
		&droid_lkm_userns_unshare_hook, "ksys_unshare",
		"droid_lkm_userns_unshare_wrap",
		(void **)&droid_lkm_userns_unshare_orig, DLM_HOOK_GUARD_TASK);
	if (ret)
		goto out_creds;

	/*
	 * Step 3 (F3): Credential accounting LAST (before droid_lkm_userns_ready
	 * flips true). Prefer native BTF-verified LSM security_hook_heads; fall
	 * back to hook-based cred accounting when LSM splice is unavailable.
	 * Once LSM splice succeeds no later step can fail.
	 */
	if (droid_lkm_userns_lsm_init()) {
		putcred_sym = droid_lkm_misc_sym("security_cred_free") ?
			"security_cred_free" : "__put_cred";

		/* putcred runs in RCU softirq: kprobe fallback MUST use CALLER guard */
		ret = droid_lkm_userns_hook_install(
			&droid_lkm_userns_putcred_hook, putcred_sym,
			"droid_lkm_userns_putcred_wrap",
			(void **)&droid_lkm_userns_putcred_orig,
			DLM_HOOK_GUARD_CALLER);
		if (ret)
			goto out_unshare;

		/*
		 * prepare_creds is also called from userns_cred.c inside this
		 * module, so kprobe fallback MUST use GUARD_TASK.
		 */
		ret = droid_lkm_userns_hook_install(
			&droid_lkm_userns_prepcred_hook, "prepare_creds",
			"droid_lkm_userns_prepcred_wrap",
			(void **)&droid_lkm_userns_prepcred_orig,
			DLM_HOOK_GUARD_TASK);
		if (ret)
			goto out_putcred;

		/* Close F1-b KEYCTL_SESSION_TO_PARENT on fallback path too */
		if (droid_lkm_misc_sym("security_transfer_creds")) {
			(void)droid_lkm_userns_hook_install(
				&droid_lkm_userns_transfer_hook,
				"security_transfer_creds",
				"droid_lkm_userns_transfer_wrap",
				(void **)&droid_lkm_userns_transfer_orig,
				DLM_HOOK_GUARD_CALLER);
		}
		droid_lkm_misc_report("userns cred lsm", "fallback",
				      "ds_hook cred accounting");
	}

	smp_wmb();
	smp_store_release(&droid_lkm_userns_ready, true);
	droid_lkm_misc_info("userns hooks installed\n");
	return 0;

out_putcred:
	droid_lkm_userns_unhook(&droid_lkm_userns_putcred_hook,
				(void **)&droid_lkm_userns_putcred_orig);
out_unshare:
	droid_lkm_userns_unhook(&droid_lkm_userns_unshare_hook,
				(void **)&droid_lkm_userns_unshare_orig);
out_creds:
	droid_lkm_userns_unhook(&droid_lkm_userns_creds_hook,
				(void **)&droid_lkm_userns_creds_orig);
out_chown:
	droid_lkm_userns_unhook(&droid_lkm_userns_chroot_hook,
				(void **)&droid_lkm_userns_chroot_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_fchown_hook,
				(void **)&droid_lkm_userns_fchown_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_fchownat_hook,
				(void **)&droid_lkm_userns_fchownat_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_chown_hook,
				(void **)&droid_lkm_userns_chown_orig);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
	droid_lkm_userns_unhook(&droid_lkm_userns_setcreduc_hook,
				(void **)&droid_lkm_userns_setcreduc_orig);
out_allocuc:
#endif
	droid_lkm_userns_unhook(&droid_lkm_userns_allocuc_hook,
				(void **)&droid_lkm_userns_allocuc_orig);
out_incuc:
	droid_lkm_userns_unhook(&droid_lkm_userns_incuc_hook,
				(void **)&droid_lkm_userns_incuc_orig);
out_mountcap:
	droid_lkm_userns_unhook(&droid_lkm_userns_mountcap_hook,
				(void **)&droid_lkm_userns_mountcap_orig);
out_inodecap:
	droid_lkm_userns_unhook(&droid_lkm_userns_inodecap_hook,
				(void **)&droid_lkm_userns_inodecap_orig);
out_seccap:
	droid_lkm_userns_unhook(&droid_lkm_userns_seccap_hook,
				(void **)&droid_lkm_userns_seccap_orig);
	return ret;
}

void droid_lkm_userns_hooks_exit(void)
{
	smp_store_release(&droid_lkm_userns_ready, false);
	smp_wmb();

	droid_lkm_userns_unhook(&droid_lkm_userns_unshare_hook,
				(void **)&droid_lkm_userns_unshare_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_creds_hook,
				(void **)&droid_lkm_userns_creds_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_chroot_hook,
				(void **)&droid_lkm_userns_chroot_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_fchown_hook,
				(void **)&droid_lkm_userns_fchown_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_fchownat_hook,
				(void **)&droid_lkm_userns_fchownat_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_chown_hook,
				(void **)&droid_lkm_userns_chown_orig);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
	droid_lkm_userns_unhook(&droid_lkm_userns_setcreduc_hook,
				(void **)&droid_lkm_userns_setcreduc_orig);
#endif
	droid_lkm_userns_unhook(&droid_lkm_userns_allocuc_hook,
				(void **)&droid_lkm_userns_allocuc_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_incuc_hook,
				(void **)&droid_lkm_userns_incuc_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_mountcap_hook,
				(void **)&droid_lkm_userns_mountcap_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_inodecap_hook,
				(void **)&droid_lkm_userns_inodecap_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_seccap_hook,
				(void **)&droid_lkm_userns_seccap_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_transfer_hook,
				(void **)&droid_lkm_userns_transfer_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_prepcred_hook,
				(void **)&droid_lkm_userns_prepcred_orig);
	droid_lkm_userns_unhook(&droid_lkm_userns_putcred_hook,
				(void **)&droid_lkm_userns_putcred_orig);
}
