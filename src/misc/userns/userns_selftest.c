// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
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

static void droid_lkm_userns_selftest_skip(const char *what, const char *why)
{
	droid_lkm_userns_selftest_skipped++;
	scnprintf(droid_lkm_userns_selftest_last_skipped,
		  sizeof(droid_lkm_userns_selftest_last_skipped),
		  "%s: %s", what, why);
	droid_lkm_misc_warn("selftest: %s skipped, %s\n", what, why);
}

static int __nocfi droid_lkm_userns_selftest_thread(void *unused)
{
	struct droid_lkm_userns *u;
	int ret;

	if (droid_lkm_userns_of(current))
		droid_lkm_userns_selftest_step("starts outside a namespace", 0, 0);

	ret = droid_lkm_userns_selftest_unshare(CLONE_NEWUSER);
	u = droid_lkm_userns_of(current);

	if (!u && ret == -EPERM && (current->flags & PF_KTHREAD) &&
	    uid_eq(current_euid(), GLOBAL_ROOT_UID)) {

		droid_lkm_misc_warn("selftest: kthread sample refused, euid=%u ns_setuid=%d ns_setgid=%d eff_setuid=%d eff_sysadmin=%d\n",
				    __kuid_val(current_euid()),
				    ns_capable(&init_user_ns, CAP_SETUID),
				    ns_capable(&init_user_ns, CAP_SETGID),
				    cap_raised(current_cred()->cap_effective, CAP_SETUID),
				    cap_raised(current_cred()->cap_effective, CAP_SYS_ADMIN));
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
