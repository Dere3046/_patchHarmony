// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Dere3046
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>

#include "ds.h"
#include "ds_ksym.h"
#include "ds_status.h"
#include "ds_ti.h"
#include "ds_hook.h"

// block inserted where task_state prints it
// task_state is inlined so a hook cannot reach inside
static bool droid_lkm_status_enable = true;
module_param_named(nspid, droid_lkm_status_enable, bool, 0444);
MODULE_PARM_DESC(nspid, "emulate the NStgid/NSpid/NSpgid/NSsid lines the kernel omits, on by default");

static bool droid_lkm_status_append;
module_param_named(nspid_append, droid_lkm_status_append, bool, 0444);
MODULE_PARM_DESC(nspid_append,
	"append the NS block at the end of the file instead of the position the kernel prints it in");

static void (*droid_lkm_seq_puts_fn)(struct seq_file *m, const char *s);
static int (*droid_lkm_seq_write_fn)(struct seq_file *m, const void *p,
				     size_t size);
static void (*droid_lkm_seq_putc_fn)(struct seq_file *m, char c);
static void (*droid_lkm_seq_dec_fn)(struct seq_file *m, const char *delimiter,
				    unsigned long long num);

static pid_t (*droid_lkm_task_nr_ns_fn)(struct task_struct *task,
					enum pid_type type,
					struct pid_namespace *ns);

static struct ds_hook droid_lkm_status_hook;
static bool droid_lkm_status_hooked;
static int (*droid_lkm_status_orig)(struct seq_file *m, struct pid_namespace *ns,
				    struct pid *pid, struct task_struct *task);

/* 6.18 builds with -Wmissing-prototypes */
DROID_LKM_ENTRY __nocfi noinline int droid_lkm_status_wrap(struct seq_file *m,
					   struct pid_namespace *ns,
					   struct pid *pid,
					   struct task_struct *task);

// insert stays off until init finds the seq_file offsets
static bool droid_lkm_status_can_insert;
static bool droid_lkm_status_have_sf;
static bool droid_lkm_status_seq_bad;
static u32 droid_lkm_sf_buf, droid_lkm_sf_count, droid_lkm_sf_size;
static u32 droid_lkm_pid_level_off, droid_lkm_pid_numbers_off;
static u32 droid_lkm_upid_ns_off, droid_lkm_upid_stride;

static DEFINE_MUTEX(droid_lkm_status_cb_lock);
static void __rcu *droid_lkm_status_cb;

static __nocfi noinline void droid_lkm_put_str(struct seq_file *m, const char *s)
{
	if (droid_lkm_seq_puts_fn)
		droid_lkm_seq_puts_fn(m, s);
	else
		droid_lkm_seq_write_fn(m, s, strlen(s));
}

static struct pid_namespace *droid_lkm_ns_at(struct pid *pid, int level)
{
	char *base = (char *)pid + droid_lkm_pid_numbers_off;

	return *(struct pid_namespace **)(base + level * droid_lkm_upid_stride +
					  droid_lkm_upid_ns_off);
}

static int droid_lkm_pid_level_of(struct pid *pid)
{
	return *(int *)((char *)pid + droid_lkm_pid_level_off);
}

static int droid_lkm_ns_level_of(struct pid_namespace *ns)
{
	return *(int *)((char *)ns + droid_lkm_layout_off(DROID_LKM_F_PID_NS_LEVEL));
}

// same bytes as array.c
// the trailing newline belongs to the caller
static __nocfi noinline int droid_lkm_ns_block(char *buf, size_t size,
					 struct task_struct *task,
			      struct pid_namespace *ns, struct pid *pid)
{
	static const struct {
		const char *tag;
		enum pid_type type;
	} lines[] = {
		{ "NStgid:", PIDTYPE_TGID },
		{ "NSpid:", PIDTYPE_PID },
		{ "NSpgid:", PIDTYPE_PGID },
		{ "NSsid:", PIDTYPE_SID },
	};
	int from = droid_lkm_ns_level_of(ns);
	int to = droid_lkm_pid_level_of(pid);
	int len = 0;
	unsigned int i;
	int g;

	for (i = 0; i < ARRAY_SIZE(lines); i++) {
		len += scnprintf(buf + len, size - len, "\n%s", lines[i].tag);
		for (g = from; g <= to; g++) {
			pid_t nr = droid_lkm_task_nr_ns_fn(task, lines[i].type,
							   droid_lkm_ns_at(pid, g));

			len += scnprintf(buf + len, size - len, "\t%d", nr);
		}
		if (len >= size)
			return -ENOSPC;
	}

	return len;
}

// append fallback
static __nocfi noinline void droid_lkm_ns_lines(struct seq_file *m,
					       struct task_struct *task,
			       struct pid_namespace *ns, struct pid *pid,
			       enum pid_type type)
{
	int from = droid_lkm_ns_level_of(ns);
	int to = droid_lkm_pid_level_of(pid);
	int g;

	for (g = from; g <= to; g++)
		droid_lkm_seq_dec_fn(m, "\t",
				     (unsigned long long)droid_lkm_task_nr_ns_fn(
					     task, type, droid_lkm_ns_at(pid, g)));
}

static __nocfi noinline void droid_lkm_status_append_block(struct seq_file *m,
					  struct task_struct *task,
					  struct pid_namespace *ns,
					  struct pid *pid)
{
	droid_lkm_put_str(m, "\nNStgid:");
	droid_lkm_ns_lines(m, task, ns, pid, PIDTYPE_TGID);
	droid_lkm_put_str(m, "\nNSpid:");
	droid_lkm_ns_lines(m, task, ns, pid, PIDTYPE_PID);
	droid_lkm_put_str(m, "\nNSpgid:");
	droid_lkm_ns_lines(m, task, ns, pid, PIDTYPE_PGID);
	droid_lkm_put_str(m, "\nNSsid:");
	droid_lkm_ns_lines(m, task, ns, pid, PIDTYPE_SID);
	droid_lkm_seq_putc_fn(m, '\n');
}

// insert before the newline that ends the Groups line
static bool droid_lkm_status_at(const char *buf, unsigned long count,
				unsigned long *at)
{
	const char *p = buf;
	const char *end = buf + count;

	while (p + 8 < end) {
		const char *nl = memchr(p, '\n', end - p - 8);

		if (!nl)
			break;
		if (!memcmp(nl + 1, "Groups:", 7)) {
			const char *eol = memchr(nl + 8, '\n', end - (nl + 8));

			if (!eol)
				return false;
			*at = (unsigned long)(eol - buf);
			return true;
		}
		p = nl + 1;
	}

	return false;
}

static bool droid_lkm_status_insert(struct seq_file *m, struct task_struct *task,
				    struct pid_namespace *ns, struct pid *pid)
{
	char block[512];
	char *buf;
	unsigned long count, size, at;
	int len;

	len = droid_lkm_ns_block(block, sizeof(block), task, ns, pid);
	if (len <= 0)
		return false;

	buf = *(char **)((char *)m + droid_lkm_sf_buf);
	count = *(unsigned long *)((char *)m + droid_lkm_sf_count);
	size = *(unsigned long *)((char *)m + droid_lkm_sf_size);

	/*
	 * the build offsets are the only source for the seq_file prefix, so the
	 * pointers get one sanity pass before the buffer is moved
	 */
	if (!buf || count > size || size < PAGE_SIZE || size > (1U << 20)) {
		if (!droid_lkm_status_seq_bad) {
			droid_lkm_status_seq_bad = true;
			droid_lkm_status_can_insert = false;
			droid_lkm_warn("NSpid emulation: seq_file layout refused (buf=%p count=%lu size=%lu), appending from now on\n",
				       buf, count, size);
		}
		return false;
	}

	if (!droid_lkm_status_at(buf, count, &at) || count + len > size)
		return false;

	memmove(buf + at + len, buf + at, count - at);
	memcpy(buf + at, block, len);
	*(unsigned long *)((char *)m + droid_lkm_sf_count) = count + len;

	return true;
}

static __nocfi noinline void droid_lkm_status_run_cb(struct seq_file *m,
						     struct task_struct *task)
{
	dlm_status_cb_t cb;
	char *buf;
	unsigned long *count_ptr;
	unsigned long count, size;

	if (!droid_lkm_status_have_sf || droid_lkm_status_seq_bad) {
		return;
	}
	if (!rcu_access_pointer(droid_lkm_status_cb)) {
		return;
	}

	rcu_read_lock();
	cb = (dlm_status_cb_t)rcu_dereference(droid_lkm_status_cb);
	if (cb) {
		buf = *(char **)((char *)m + droid_lkm_sf_buf);
		count_ptr = (unsigned long *)((char *)m + droid_lkm_sf_count);
		count = *count_ptr;
		size = *(unsigned long *)((char *)m + droid_lkm_sf_size);
		if (buf && count <= size && size >= PAGE_SIZE &&
		    size <= (1U << 20)) {
			cb(task, buf, count_ptr, size);
		}
	}
	rcu_read_unlock();
}

DROID_LKM_ENTRY __nocfi noinline int droid_lkm_status_wrap(struct seq_file *m,
					   struct pid_namespace *ns,
					   struct pid *pid,
					   struct task_struct *task)
{
	int ret;

	ret = ds_hook_call_orig(&droid_lkm_status_hook, droid_lkm_status_orig)(
		m, ns, pid, task);
	ds_hook_leave(&droid_lkm_status_hook);
	if (ret || !task || !pid)
		return ret;

	if (!droid_lkm_status_can_insert ||
	    !droid_lkm_status_insert(m, task, ns, pid)) {
		droid_lkm_status_append_block(m, task, ns, pid);
	}

	droid_lkm_status_run_cb(m, task);
	return ret;
}

// gki kernel has CONFIG_PID_NS off so proc_pid_status emits no NS lines
int droid_lkm_status_init(void)
{
	int ret;

	if (!droid_lkm_status_enable) {
		droid_lkm_info("NSpid emulation off: nspid=0\n");
		return 0;
	}

	droid_lkm_seq_puts_fn = droid_lkm_ks.__seq_puts;
	droid_lkm_seq_write_fn = droid_lkm_ks.seq_write;
	droid_lkm_seq_putc_fn = droid_lkm_ks.seq_putc;
	droid_lkm_seq_dec_fn = droid_lkm_ks.seq_put_decimal_ull;
	droid_lkm_task_nr_ns_fn = droid_lkm_ks.__task_pid_nr_ns;

	if ((!droid_lkm_seq_puts_fn && !droid_lkm_seq_write_fn) ||
	    !droid_lkm_seq_putc_fn || !droid_lkm_seq_dec_fn ||
	    !droid_lkm_task_nr_ns_fn) {
		droid_lkm_warn("NSpid emulation skipped, helpers missing (puts=%p write=%p putc=%p dec=%p nr_ns=%p)\n",
			       droid_lkm_seq_puts_fn, droid_lkm_seq_write_fn,
			       droid_lkm_seq_putc_fn, droid_lkm_seq_dec_fn,
			       droid_lkm_task_nr_ns_fn);
		return -ENODATA;
	}

	// struct pid offsets are needed by both paths
	// a zero offset here reads pid->count as a level
	if (!droid_lkm_layout_ok(DROID_LKM_F_PID_LEVEL) ||
	    !droid_lkm_layout_ok(DROID_LKM_F_PID_NUMBERS) ||
	    !droid_lkm_layout_ok(DROID_LKM_F_UPID_NS) ||
	    !droid_lkm_layout_ok(DROID_LKM_F_PID_NS_LEVEL) ||
	    !droid_lkm_layout_type_ok(DROID_LKM_T_UPID)) {
		droid_lkm_warn("NSpid emulation skipped, struct pid layout refused\n");
		return -ENODATA;
	}

	droid_lkm_pid_level_off = droid_lkm_layout_off(DROID_LKM_F_PID_LEVEL);
	droid_lkm_pid_numbers_off = droid_lkm_layout_off(DROID_LKM_F_PID_NUMBERS);
	droid_lkm_upid_ns_off = droid_lkm_layout_off(DROID_LKM_F_UPID_NS);
	droid_lkm_upid_stride = droid_lkm_layout_type_size(DROID_LKM_T_UPID);

	if (droid_lkm_layout_ok(DROID_LKM_F_SEQ_FILE_BUF) &&
	    droid_lkm_layout_ok(DROID_LKM_F_SEQ_FILE_COUNT) &&
	    droid_lkm_layout_ok(DROID_LKM_F_SEQ_FILE_SIZE)) {
		droid_lkm_sf_buf = droid_lkm_layout_off(DROID_LKM_F_SEQ_FILE_BUF);
		droid_lkm_sf_count = droid_lkm_layout_off(DROID_LKM_F_SEQ_FILE_COUNT);
		droid_lkm_sf_size = droid_lkm_layout_off(DROID_LKM_F_SEQ_FILE_SIZE);
		droid_lkm_status_have_sf = true;
		droid_lkm_status_can_insert = !droid_lkm_status_append;
	}

	ret = ds_hook_install_guard(&droid_lkm_status_hook, "proc_pid_status",
				    "droid_lkm_status_wrap",
				    DS_HOOK_GUARD_CALLER,
				    (void **)&droid_lkm_status_orig);
	if (ret) {
		droid_lkm_warn("NSpid emulation skipped, proc_pid_status hook failed (%d)\n",
			       ret);
		return ret;
	}

	droid_lkm_status_hooked = true;

	if (droid_lkm_status_can_insert)
		droid_lkm_info("NSpid emulation: block goes where the kernel prints it, after Groups: (nspid_append=0)\n");
	else if (droid_lkm_status_append)
		droid_lkm_warn("NSpid emulation: block is appended at the end of the file (nspid_append=1)\n");
	else
		droid_lkm_warn("NSpid emulation: block is appended at the end, the seq_file offsets are not in BTF\n");
	droid_lkm_info("NSpid emulation: proc_pid_status 0x%016lx wrapped (orig=0x%016lx)\n",
		       droid_lkm_status_hook.addr, droid_lkm_status_hook.orig);
	return 0;
}

bool droid_lkm_status_ready(void)
{
	return droid_lkm_status_hooked;
}

bool droid_lkm_status_can_insert_pos(void)
{
	return droid_lkm_status_can_insert;
}

int droid_lkm_status_cb_register(dlm_status_cb_t cb)
{
	dlm_status_cb_t cur;

	if (!cb) {
		return -EINVAL;
	}

	mutex_lock(&droid_lkm_status_cb_lock);
	cur = (dlm_status_cb_t)rcu_dereference_protected(
		droid_lkm_status_cb,
		lockdep_is_held(&droid_lkm_status_cb_lock));
	if (cur && cur != cb) {
		mutex_unlock(&droid_lkm_status_cb_lock);
		return -EBUSY;
	}
	rcu_assign_pointer(droid_lkm_status_cb, (void *)cb);
	mutex_unlock(&droid_lkm_status_cb_lock);

	if (!droid_lkm_status_hooked || !droid_lkm_status_have_sf) {
		droid_lkm_warn("status callback registered without active seq_file hook\n");
	}
	return 0;
}

void droid_lkm_status_cb_unregister(dlm_status_cb_t cb)
{
	dlm_status_cb_t cur;
	bool cleared = false;

	if (!cb) {
		return;
	}

	mutex_lock(&droid_lkm_status_cb_lock);
	cur = (dlm_status_cb_t)rcu_dereference_protected(
		droid_lkm_status_cb,
		lockdep_is_held(&droid_lkm_status_cb_lock));
	if (cur == cb) {
		rcu_assign_pointer(droid_lkm_status_cb, NULL);
		cleared = true;
	}
	mutex_unlock(&droid_lkm_status_cb_lock);

	if (cleared) {
		synchronize_rcu();
	}
}

void droid_lkm_status_exit(void)
{
	if (droid_lkm_status_hooked) {
		ds_hook_remove(&droid_lkm_status_hook);
		droid_lkm_status_hooked = false;
	}
}
