// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/irqflags.h>
#include <linux/preempt.h>
#include <linux/printk.h>
#include <linux/stddef.h>
#include <asm/sysreg.h>

#include "misc.h"
#include "misc_svc.h"
#include "subuns_compat.h"
#include "subuns_syms.h"

#define SUBUNS_SCTLR_EN \
	(SCTLR_ELx_ENIA | SCTLR_ELx_ENIB | SCTLR_ELx_ENDA | SCTLR_ELx_ENDB)
#define SUBUNS_ISAR1_PAC_MASK	0x00000ff0ULL
#define SUBUNS_ISAR2_APA3_MASK	0x0000f000ULL

_Static_assert(sizeof(struct subuns_pac_keys) == 88, "subuns_pac_keys size");
_Static_assert(offsetof(struct subuns_world, host_regs) == 0, "host_regs");
_Static_assert(offsetof(struct subuns_world, host_sp) == 96, "host_sp");
_Static_assert(offsetof(struct subuns_world, host_x18) == 104, "host_x18");
_Static_assert(offsetof(struct subuns_world, guest_regs) == 112, "guest_regs");
_Static_assert(offsetof(struct subuns_world, guest_sp) == 208, "guest_sp");
_Static_assert(offsetof(struct subuns_world, host_tpidr_el0) == 216,
	       "host_tpidr_el0");
_Static_assert(offsetof(struct subuns_world, host_tpidrro_el0) == 224,
	       "host_tpidrro_el0");
_Static_assert(offsetof(struct subuns_world, guest_tpidrro_el0) == 232,
	       "guest_tpidrro_el0");
_Static_assert(offsetof(struct subuns_world, enter_cookie) == 240,
	       "enter_cookie");
_Static_assert(offsetof(struct subuns_world, guest_stack_top) == 248,
	       "guest_stack_top");
_Static_assert(offsetof(struct subuns_world, saved_pac) == 256, "saved_pac");
_Static_assert(offsetof(struct subuns_world, guest_pac) == 344, "guest_pac");

static bool g_has_pac;

static bool subuns_detect_pac(void)
{
	u64 isar1 = read_sysreg_s(SYS_ID_AA64ISAR1_EL1);

	if (isar1 & SUBUNS_ISAR1_PAC_MASK) {
		return true;
	}
#ifdef SYS_ID_AA64ISAR2_EL1
	if (read_sysreg_s(SYS_ID_AA64ISAR2_EL1) & SUBUNS_ISAR2_APA3_MASK) {
		return true;
	}
#endif
	return false;
}

static __always_inline void subuns_pac_read(struct subuns_pac_keys *k)
{
	if (!g_has_pac) {
		k->sctlr_en = 0;
		return;
	}
	k->ia[0] = read_sysreg_s(SYS_APIAKEYLO_EL1);
	k->ia[1] = read_sysreg_s(SYS_APIAKEYHI_EL1);
	k->ib[0] = read_sysreg_s(SYS_APIBKEYLO_EL1);
	k->ib[1] = read_sysreg_s(SYS_APIBKEYHI_EL1);
	k->da[0] = read_sysreg_s(SYS_APDAKEYLO_EL1);
	k->da[1] = read_sysreg_s(SYS_APDAKEYHI_EL1);
	k->db[0] = read_sysreg_s(SYS_APDBKEYLO_EL1);
	k->db[1] = read_sysreg_s(SYS_APDBKEYHI_EL1);
	k->ga[0] = read_sysreg_s(SYS_APGAKEYLO_EL1);
	k->ga[1] = read_sysreg_s(SYS_APGAKEYHI_EL1);
	k->sctlr_en = read_sysreg(sctlr_el1) & SUBUNS_SCTLR_EN;
}

static __always_inline void subuns_pac_write(const struct subuns_pac_keys *k)
{
	if (!g_has_pac) {
		return;
	}
	write_sysreg_s(k->ia[0], SYS_APIAKEYLO_EL1);
	write_sysreg_s(k->ia[1], SYS_APIAKEYHI_EL1);
	write_sysreg_s(k->ib[0], SYS_APIBKEYLO_EL1);
	write_sysreg_s(k->ib[1], SYS_APIBKEYHI_EL1);
	write_sysreg_s(k->da[0], SYS_APDAKEYLO_EL1);
	write_sysreg_s(k->da[1], SYS_APDAKEYHI_EL1);
	write_sysreg_s(k->db[0], SYS_APDBKEYLO_EL1);
	write_sysreg_s(k->db[1], SYS_APDBKEYHI_EL1);
	write_sysreg_s(k->ga[0], SYS_APGAKEYLO_EL1);
	write_sysreg_s(k->ga[1], SYS_APGAKEYHI_EL1);
	sysreg_clear_set(sctlr_el1, SUBUNS_SCTLR_EN,
			 k->sctlr_en & SUBUNS_SCTLR_EN);
	isb();
}

__nocfi __attribute__((target("branch-protection=none")))
unsigned long subuns_enter(const struct subuns_pac_keys *foreign,
			   struct subuns_pac_keys *saved)
{
	unsigned long cookie;

	preempt_disable();
	local_irq_save(cookie);
	subuns_pac_read(saved);
	subuns_pac_write(foreign);
	return cookie;
}

__nocfi __attribute__((target("branch-protection=none")))
void subuns_leave(unsigned long cookie, const struct subuns_pac_keys *saved)
{
	subuns_pac_write(saved);
	local_irq_restore(cookie);
	preempt_enable();
}

int subuns_compat_init(void)
{
	g_has_pac = subuns_detect_pac();
	droid_lkm_misc_info("compat init pac=%d swapper=%lx voff=%px set_pgd=%px\n",
		g_has_pac ? 1 : 0, subuns_ks.swapper_pg_dir,
		subuns_ks.kimage_voffset, subuns_ks.set_swapper_pgd);
	return 0;
}

void subuns_compat_exit(void)
{
}

int subuns_hook_install(struct dlm_hook *h, const char *sym, const char *wrap,
			void **orig)
{
	return dlm_hook_install_guard(h, sym, wrap, DLM_HOOK_GUARD_CALLER,
				      orig);
}

int subuns_hook_remove(struct dlm_hook *h)
{
	return dlm_hook_remove(h);
}
