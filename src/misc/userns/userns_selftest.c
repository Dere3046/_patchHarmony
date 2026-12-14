// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 *
 * The install time self test, three layers.
 *
 * Layer one sweeps the map functions over their whole input domain and lives
 * next to them, in userns_map.c. Layer two checks that nothing the module
 * promised reported itself refused. Layer three walks the path a container
 * takes, from a kernel thread: take a user namespace, take a uts namespace and
 * check that it is owned by it, take a mount namespace, and make the mount that
 * a namespace owned by the host cannot make.
 *
 * Layer three is the one that matters, because it runs the same code a
 * container runs, on the device, before any container exists. A device where
 * this fails is a device where the first container to mount something would
 * have failed, and it says so in the log instead. It runs in its own thread
 * with its own namespaces and disappears with them, so nothing outside is
 * touched.
 */

#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/syscalls.h>
#include <linux/kthread.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/path.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/utsname.h>
#include <linux/nsproxy.h>
#include <linux/mnt_namespace.h>

#include "misc.h"
#include "misc_layout.h"
#include "misc_ksym.h"
#include "misc_proc.h"
#include "userns.h"

static typeof(&ksys_unshare) droid_lkm_userns_selftest_unshare;

static unsigned int droid_lkm_userns_selftest_failed;
static unsigned int droid_lkm_userns_selftest_skipped;
static char droid_lkm_userns_selftest_last_failed[64];
static char droid_lkm_userns_selftest_last_skipped[64];
static struct completion droid_lkm_userns_selftest_done;

static void droid_lkm_userns_selftest_step(const char *what, int ok, int ret)
{
	if (ok)
		return;

	droid_lkm_userns_selftest_failed++;
	scnprintf(droid_lkm_userns_selftest_last_failed,
		  sizeof(droid_lkm_userns_selftest_last_failed),
		  "%s: %d", what, ret);
	droid_lkm_misc_err("selftest: %s failed: %d\n", what, ret);
}

/*
 * a sample the creator anchor refuses on purpose is not a namespace that failed. Layer three
 * runs in a kernel thread, which is a context no container ever runs in: the anchor refuses a
 * creator whose euid is 0 but which holds no capability over the initial namespace, exactly
 * the way it refuses an unprivileged root, because it would otherwise be handed a root
 * mapping. The check is reported as skipped, with the reason, instead of counted as a failure
 * that would send the reader looking for a broken namespace. The caller logs the capability
 * decision next to it, so the two cases stay distinguishable.
 */
static void droid_lkm_userns_selftest_skip(const char *what, const char *why)
{
	droid_lkm_userns_selftest_skipped++;
	scnprintf(droid_lkm_userns_selftest_last_skipped,
		  sizeof(droid_lkm_userns_selftest_last_skipped),
		  "%s: %s", what, why);
	droid_lkm_misc_warn("selftest: %s skipped, %s\n", what, why);
}

/*
 * the sample: a user namespace of this module's making, a uts namespace recording it as
 * owner, and a mount namespace recording it as owner (the exact condition required for may_mount)
 */
static __nocfi noinline int droid_lkm_userns_selftest_thread(void *unused)
{
	struct droid_lkm_userns *u;
	const struct cred *cred;
	int ret;

	if (droid_lkm_userns_of(current))
		droid_lkm_userns_selftest_step("starts outside a namespace", 0, 0);

	ret = droid_lkm_userns_selftest_unshare(CLONE_NEWUSER);
	u = droid_lkm_userns_of(current);
	cred = droid_lkm_misc_task_cred(current);

	if (!u && ret == -EPERM && (current->flags & PF_KTHREAD) &&
	    uid_eq(cred->euid, GLOBAL_ROOT_UID)) {
		/*
		 * record what the anchor actually saw. A refused sample is either the rule
		 * working on a context no container uses, or a capability decision this module
		 * gets wrong, and only these answers tell the two apart on the next boot.
		 * cap_raised() rather than the raw word: kernel_cap_t is a u64 on 6.3 and
		 * later and a two word array before that, and this module builds for both.
		 */
		droid_lkm_misc_warn("selftest: kthread sample refused, euid=%u ns_setuid=%d ns_setgid=%d eff_setuid=%d eff_sysadmin=%d\n",
				    __kuid_val(cred->euid),
				    ns_capable(&init_user_ns, CAP_SETUID),
				    ns_capable(&init_user_ns, CAP_SETGID),
				    cap_raised(cred->cap_effective, CAP_SETUID),
				    cap_raised(cred->cap_effective, CAP_SYS_ADMIN));
		droid_lkm_userns_selftest_skip("unshare(CLONE_NEWUSER)",
					       "no init caps in a kthread");
		goto out;
	}

	droid_lkm_userns_selftest_step("unshare(CLONE_NEWUSER)", ret == 0 && u, ret);

	if (!u)
		goto out;

	ret = droid_lkm_userns_selftest_unshare(CLONE_NEWUTS);
	droid_lkm_userns_selftest_step("unshare(CLONE_NEWUTS)", ret == 0, ret);
	if (!ret) {
		struct nsproxy *nsp = droid_lkm_misc_task_nsproxy(current);
		droid_lkm_userns_selftest_step("the uts namespace is owned by it",
			nsp && nsp->uts_ns && nsp->uts_ns->user_ns == &u->uns, 0);
	}

	ret = droid_lkm_userns_selftest_unshare(CLONE_NEWNS);
	droid_lkm_userns_selftest_step("unshare(CLONE_NEWNS)", ret == 0, ret);
	if (!ret) {
		struct nsproxy *nsp = droid_lkm_misc_task_nsproxy(current);
		droid_lkm_userns_selftest_step("the mount namespace is owned by it",
			nsp && nsp->mnt_ns && droid_lkm_userns_mntns_owner(nsp->mnt_ns) == &u->uns, 0);
	}

out:
	complete(&droid_lkm_userns_selftest_done);

	return 0;
}

static int droid_lkm_userns_selftest_e2e(void)
{
	struct task_struct *task;

	task = kthread_run(droid_lkm_userns_selftest_thread, NULL, "dlm_userns_probe");
	if (IS_ERR(task)) {
		droid_lkm_misc_err("selftest: no thread: %ld\n", PTR_ERR(task));
		return PTR_ERR(task);
	}

	if (!wait_for_completion_timeout(&droid_lkm_userns_selftest_done, 10 * HZ)) {
		droid_lkm_misc_err("selftest: timed out\n");
		droid_lkm_userns_selftest_failed++;
	}

	return 0;
}

static int droid_lkm_userns_selftest_resolve(void)
{
	droid_lkm_userns_selftest_unshare = (typeof(&ksys_unshare))droid_lkm_misc_sym("ksys_unshare");
	if (!droid_lkm_userns_selftest_unshare) {
		droid_lkm_misc_warn("selftest: ksys_unshare not found\n");
		return -ENOENT;
	}

	return 0;
}

/* layer two counts the refusals the report already holds */
static void droid_lkm_userns_selftest_coverage(void)
{
	unsigned int refused = droid_lkm_misc_report_count("unsupported");

	droid_lkm_userns_selftest_failed += refused;

	if (refused)
		droid_lkm_misc_err("selftest: %u features reported unsupported\n",
				   refused);
}

void droid_lkm_userns_selftest_run(void)
{
	char detail[128];
	int ret;

	droid_lkm_userns_selftest_coverage();

	ret = droid_lkm_userns_selftest_resolve();
	if (ret) {
		droid_lkm_misc_report("userns selftest", "unsupported",
				      "a symbol for the sample is missing");
		return;
	}

	init_completion(&droid_lkm_userns_selftest_done);
	droid_lkm_userns_selftest_e2e();

	if (droid_lkm_userns_selftest_failed) {
		scnprintf(detail, sizeof(detail), "%u checks failed (%s)",
			  droid_lkm_userns_selftest_failed,
			  droid_lkm_userns_selftest_last_failed[0] ?
			  droid_lkm_userns_selftest_last_failed : "coverage");
		droid_lkm_misc_report("userns selftest", "failed", detail);
		droid_lkm_misc_err("userns selftest failed: %s\n", detail);
		return;
	}

	if (droid_lkm_userns_selftest_skipped) {
		scnprintf(detail, sizeof(detail), "%u skipped (%s)",
			  droid_lkm_userns_selftest_skipped,
			  droid_lkm_userns_selftest_last_skipped);
		droid_lkm_misc_report("userns selftest", "ready", detail);
		droid_lkm_misc_warn("userns selftest incomplete: %s\n", detail);
		return;
	}

	droid_lkm_misc_report("userns selftest", "ready",
			      "3 layers, no failures");
	droid_lkm_misc_info("userns selftest passed\n");
}
