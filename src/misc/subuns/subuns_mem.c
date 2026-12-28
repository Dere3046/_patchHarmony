// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/atomic.h>
#include <linux/cpumask.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/gfp.h>
#include <linux/mm.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/preempt.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include <asm/barrier.h>
#include <asm/pgtable.h>
#include <asm/pgtable-prot.h>
#include <asm/sysreg.h>

#include "misc.h"
#include "misc_svc.h"
#include "subuns_compat.h"
#include "subuns_hook.h"
#include "subuns_mem.h"
#include "subuns_syms.h"

#define SUBUNS_WIN_VA_BASE	0xffffff8000000000ULL
#define SUBUNS_WIN_SCAN_LO	256U
#define SUBUNS_WIN_SCAN_HI	508U
#define SUBUNS_STACK_PAGES	(SU_CTL_STACK_SIZE >> PAGE_SHIFT)
#define SUBUNS_GROW_RETRIES	6U
#define SUBUNS_HEADROOM_SLOTS	16U
#define SUBUNS_SHRINK_DELAY_MS	200U

static unsigned int idle_ms = 30000;
module_param(idle_ms, uint, 0644);
MODULE_PARM_DESC(idle_ms, "idle ms before cold sleep reclaim");

struct subuns_mem_region {
	u32 id;
	unsigned long va_off;
	unsigned long chunk_bytes;
	unsigned int chunk_pages;
	unsigned int max_chunks;
	unsigned int n_chunks;
	struct page ***chunks;
};

struct subuns_mem_win {
	unsigned long slot_idx;
	unsigned long va_base;
	unsigned long ctl_entry_va;
	unsigned long hdr_va;
	unsigned long stacks_va;
	unsigned long long *l1_slot;
	struct page *l2_page;
	struct page *l3_pages[512];
	u16 l3_used[512];
	struct page **code_pages;
	unsigned int n_code;
	struct page *hdr_page;
	unsigned int max_cpus;
	struct subuns_world *worlds;
	struct page ***cpu_stacks;
	bool *cpu_stack_mapped;
	struct page **aux_pages;
	bool aux_mapped;
	struct subuns_mem_region regs[3];
};

static const void *g_blob;
static unsigned long g_blob_len;
static unsigned int g_code_pages;
static unsigned int g_max_cpus;

static DEFINE_MUTEX(g_mem_mgmt_lock);
static DEFINE_SPINLOCK(g_grow_lock);
static atomic_t g_mem_state = ATOMIC_INIT(SUBUNS_MEM_COLD);
static atomic_t g_mem_users = ATOMIC_INIT(0);
static atomic_t g_resizing = ATOMIC_INIT(0);

static struct subuns_mem_win *g_mem_win;
static u64 g_code_pte;
static u64 g_data_pte;

static struct delayed_work g_shrink_work;
static struct delayed_work g_sleep_work;

static unsigned int g_mem_pages;
static unsigned int g_peak_pages;
static unsigned int g_stack_pages;
static unsigned int g_stack_cpus;
static u64 g_stats_grows;
static u64 g_stats_shrinks;
static u64 g_stats_wakes;
static u64 g_stats_sleeps;
static u64 g_last_handled;
static u64 g_last_bridged;
static u64 g_last_forks;
static u64 g_last_exits;

static void subuns_dcache_civac_range(unsigned long start, unsigned long len)
{
	unsigned long ctr = read_sysreg(ctr_el0);
	unsigned long line = 4UL << ((ctr >> 16) & 0xfUL);
	unsigned long addr = start & ~(line - 1UL);
	unsigned long end = start + len;

	while (addr < end) {
		asm volatile("dc civac, %0" :: "r"(addr) : "memory");
		addr += line;
	}
	dsb(ish);
}

static bool subuns_swapper_slot_ptr(unsigned long long *slot, pgd_t **out)
{
	unsigned long swapper_pa;
	unsigned long slot_pa;

	if (!subuns_ks.swapper_pg_dir || !subuns_ks.kimage_voffset) {
		return false;
	}
	swapper_pa = subuns_ks.swapper_pg_dir - *subuns_ks.kimage_voffset;
	slot_pa = __pa(slot);
	if (slot_pa < swapper_pa || slot_pa >= swapper_pa + PAGE_SIZE) {
		return false;
	}
	*out = (pgd_t *)(subuns_ks.swapper_pg_dir + (slot_pa - swapper_pa));
	return true;
}

static int subuns_win_l1_table(unsigned long long **l1_va, u64 *l1_pa)
{
	u64 tcr = read_sysreg(tcr_el1);
	u64 ttbr1 = read_sysreg(ttbr1_el1) & GENMASK_ULL(47, 12);
	u64 va_bits = 64 - ((tcr >> 16) & 0x3fULL);
	u64 *l0;
	u64 entry;

	// 4K page granule only almost no current devices ship 16K pages
	if (((tcr >> 30) & 3ULL) != 2ULL || va_bits < 31 || va_bits > 48) {
		return -EOPNOTSUPP;
	}
	if (va_bits <= 39) {
		*l1_pa = ttbr1;
		*l1_va = phys_to_virt(ttbr1);
		return 0;
	}
	l0 = phys_to_virt(ttbr1);
	entry = READ_ONCE(l0[511]);
	if ((entry & 3ULL) != 3ULL) {
		return -ENOENT;
	}
	*l1_pa = entry & GENMASK_ULL(47, 12);
	*l1_va = phys_to_virt(*l1_pa);
	return 0;
}

static __nocfi noinline int subuns_win_set_l1(unsigned long long *slot,
					      u64 desc)
{
	struct ds_compat_rodata_map m;
	pgd_t *pgdp;
	int ret = 0;

	if (dlm_va_writable((unsigned long)slot)) {
		WRITE_ONCE(*slot, desc);
	} else if (subuns_ks.set_swapper_pgd &&
		   subuns_swapper_slot_ptr(slot, &pgdp)) {
		subuns_ks.set_swapper_pgd(pgdp, __pgd(desc));
	} else if (!dlm_rodata_map(slot, sizeof(desc), &m)) {
		WRITE_ONCE(*(unsigned long long *)m.writable, desc);
		dlm_rodata_unmap(&m);
	} else {
		ret = dlm_write_ptr(slot, (unsigned long)desc);
		if (ret) {
			return ret;
		}
	}
	dsb(ishst);
	asm volatile("tlbi vmalle1is\n\tdsb ish\n\tisb" ::: "memory");
	return 0;
}

static int subuns_win_find_slot(const unsigned long long *l1,
				unsigned long *idx_out)
{
	unsigned long i;

	for (i = SUBUNS_WIN_SCAN_HI; i >= SUBUNS_WIN_SCAN_LO; i--) {
		if (!READ_ONCE(l1[i])) {
			*idx_out = i;
			return 0;
		}
	}
	return -ENOSPC;
}

static void subuns_mem_add_pages(unsigned int n)
{
	g_mem_pages += n;
	if (g_mem_pages > g_peak_pages) {
		g_peak_pages = g_mem_pages;
	}
}

static void subuns_mem_sub_pages(unsigned int n)
{
	if (g_mem_pages >= n) {
		g_mem_pages -= n;
	} else {
		g_mem_pages = 0;
	}
}

static void subuns_mem_init_ptes(void)
{
	u64 code_pte;
	u64 data_pte;

	code_pte = pgprot_val(PAGE_KERNEL_EXEC);
	code_pte &= ~PTE_PXN;
#ifdef PTE_WRITE
	code_pte &= ~PTE_WRITE;
#endif
	code_pte |= PTE_RDONLY | PTE_UXN | PTE_AF | PTE_SHARED | PTE_VALID |
		    PTE_TYPE_PAGE;

	data_pte = pgprot_val(PAGE_KERNEL);
	data_pte &= ~PTE_RDONLY;
	data_pte |= PTE_PXN | PTE_UXN | PTE_AF | PTE_SHARED | PTE_VALID |
		    PTE_TYPE_PAGE;

	g_code_pte = code_pte;
	g_data_pte = data_pte;
}

// caller holds g_grow_lock pre_l3 may supply one preallocated L3 page
static int subuns_mem_map_pages_locked(struct subuns_mem_win *win,
				       unsigned long va_off,
				       struct page **pages,
				       unsigned int n_pages,
				       bool is_code,
				       struct page **pre_l3)
{
	unsigned long long *l2_va = page_address(win->l2_page);
	u64 pte_flags = is_code ? g_code_pte : g_data_pte;
	unsigned int i;

	for (i = 0; i < n_pages; i++) {
		unsigned long off = va_off + ((unsigned long)i << PAGE_SHIFT);
		unsigned int l2_idx = (unsigned int)(off >> 21);
		unsigned int l3_idx = (unsigned int)((off >> PAGE_SHIFT) & 511U);
		unsigned long long *l3_va;

		if (l2_idx >= 512U) {
			return -EINVAL;
		}
		if (!win->l3_pages[l2_idx]) {
			struct page *l3p;

			if (!pre_l3 || !*pre_l3) {
				return -ENOMEM;
			}
			l3p = *pre_l3;
			*pre_l3 = NULL;
			win->l3_pages[l2_idx] = l3p;
			win->l3_used[l2_idx] = 0;
			WRITE_ONCE(l2_va[l2_idx], page_to_phys(l3p) | 3ULL);
			subuns_mem_add_pages(1U);
		}
		l3_va = page_address(win->l3_pages[l2_idx]);
		WRITE_ONCE(l3_va[l3_idx],
			   (page_to_phys(pages[i]) & PAGE_MASK) | pte_flags);
		win->l3_used[l2_idx]++;
	}
	dsb(ishst);
	isb();
	return 0;
}

// caller holds g_grow_lock returns freed empty L3 pages in free_l3
static unsigned int subuns_mem_unmap_pages_locked(struct subuns_mem_win *win,
						  unsigned long va_off,
						  unsigned int n_pages,
						  struct page **free_l3,
						  unsigned int max_free)
{
	unsigned long long *l2_va = page_address(win->l2_page);
	unsigned int n_freed = 0;
	unsigned int i;

	for (i = 0; i < n_pages; i++) {
		unsigned long off = va_off + ((unsigned long)i << PAGE_SHIFT);
		unsigned int l2_idx = (unsigned int)(off >> 21);
		unsigned int l3_idx = (unsigned int)((off >> PAGE_SHIFT) & 511U);
		unsigned long long *l3_va;

		if (l2_idx >= 512U || !win->l3_pages[l2_idx]) {
			continue;
		}
		l3_va = page_address(win->l3_pages[l2_idx]);
		if (READ_ONCE(l3_va[l3_idx]) == 0) {
			continue;
		}
		WRITE_ONCE(l3_va[l3_idx], 0ULL);
		if (win->l3_used[l2_idx] > 0) {
			win->l3_used[l2_idx]--;
		}
		if (win->l3_used[l2_idx] == 0) {
			struct page *l3p = win->l3_pages[l2_idx];

			WRITE_ONCE(l2_va[l2_idx], 0ULL);
			win->l3_pages[l2_idx] = NULL;
			subuns_mem_sub_pages(1U);
			if (n_freed < max_free) {
				free_l3[n_freed++] = l3p;
			}
		}
	}
	return n_freed;
}

static void subuns_mem_free_page_array(struct page **arr, unsigned int n)
{
	unsigned int i;

	if (!arr) {
		return;
	}
	for (i = 0; i < n; i++) {
		if (arr[i]) {
			__free_page(arr[i]);
		}
	}
	kfree(arr);
}

static void subuns_mem_flush_tlb(void)
{
	dsb(ishst);
	asm volatile("tlbi vmalle1is\n\tdsb ish\n\tisb" ::: "memory");
}

static struct subuns_mem_region *subuns_mem_find_reg(struct subuns_mem_win *win,
						     u32 reg_id)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(win->regs); i++) {
		if (win->regs[i].id == reg_id) {
			return &win->regs[i];
		}
	}
	return NULL;
}

static su_s64 subuns_mem_raw_call(struct subuns_mem_win *win, int cpu,
				  struct su_ctl_req *req)
{
	struct subuns_world *w = &win->worlds[cpu];

	memset(w, 0, sizeof(*w));
	w->guest_stack_top = win->stacks_va +
			     ((unsigned long)(cpu + 1) * SU_CTL_STACK_SIZE);
	req->state_va = win->hdr_va;
	return subuns_world_call(w, win->ctl_entry_va, (unsigned long)req);
}

static int subuns_mem_ensure_cpu_stack(struct subuns_mem_win *win, int cpu,
				       gfp_t gfp)
{
	struct page **pages = NULL;
	struct page *pre_l3 = NULL;
	unsigned long flags;
	unsigned long va_off;
	unsigned int i;
	int err = 0;

	if (cpu < 0 || (unsigned int)cpu >= win->max_cpus) {
		return -ERANGE;
	}
	if (READ_ONCE(win->cpu_stack_mapped[cpu])) {
		return 0;
	}

	pages = kcalloc(SUBUNS_STACK_PAGES, sizeof(*pages), gfp);
	if (!pages) {
		return -ENOMEM;
	}
	for (i = 0; i < SUBUNS_STACK_PAGES; i++) {
		pages[i] = alloc_page(gfp | __GFP_ZERO);
		if (!pages[i]) {
			subuns_mem_free_page_array(pages, SUBUNS_STACK_PAGES);
			return -ENOMEM;
		}
	}
	va_off = SU_VA_STACKS_OFF + ((unsigned long)cpu * SU_CTL_STACK_SIZE);
	if (!win->l3_pages[va_off >> 21]) {
		pre_l3 = alloc_page(gfp | __GFP_ZERO);
		if (!pre_l3) {
			subuns_mem_free_page_array(pages, SUBUNS_STACK_PAGES);
			return -ENOMEM;
		}
	}

	spin_lock_irqsave(&g_grow_lock, flags);
	if (win->cpu_stack_mapped[cpu]) {
		spin_unlock_irqrestore(&g_grow_lock, flags);
		if (pre_l3) {
			__free_page(pre_l3);
		}
		subuns_mem_free_page_array(pages, SUBUNS_STACK_PAGES);
		return 0;
	}
	err = subuns_mem_map_pages_locked(win, va_off, pages,
					  SUBUNS_STACK_PAGES, false, &pre_l3);
	if (!err) {
		win->cpu_stacks[cpu] = pages;
		WRITE_ONCE(win->cpu_stack_mapped[cpu], true);
		g_stack_pages += SUBUNS_STACK_PAGES;
		g_stack_cpus++;
		subuns_mem_add_pages(SUBUNS_STACK_PAGES);
		pages = NULL;
	}
	spin_unlock_irqrestore(&g_grow_lock, flags);

	if (pre_l3) {
		__free_page(pre_l3);
	}
	if (pages) {
		subuns_mem_free_page_array(pages, SUBUNS_STACK_PAGES);
	}
	return err;
}

static int subuns_mem_grow_region(struct subuns_mem_win *win, u32 reg_id,
				  gfp_t gfp)
{
	struct subuns_mem_region *reg;
	struct page **pages = NULL;
	struct page *pre_l3 = NULL;
	struct su_ctl_req ureq;
	unsigned long flags;
	unsigned long va_off;
	unsigned int idx;
	unsigned int i;
	int cpu;
	int err = 0;

	if (atomic_cmpxchg(&g_resizing, 0, 1) != 0) {
		return -EAGAIN;
	}
	reg = subuns_mem_find_reg(win, reg_id);
	if (!reg) {
		atomic_set(&g_resizing, 0);
		return -EINVAL;
	}
	idx = READ_ONCE(reg->n_chunks);
	if (idx >= reg->max_chunks) {
		atomic_set(&g_resizing, 0);
		return -ENOSPC;
	}

	pages = kcalloc(reg->chunk_pages, sizeof(*pages), gfp);
	if (!pages) {
		atomic_set(&g_resizing, 0);
		return -ENOMEM;
	}
	for (i = 0; i < reg->chunk_pages; i++) {
		pages[i] = alloc_page(gfp | __GFP_ZERO);
		if (!pages[i]) {
			subuns_mem_free_page_array(pages, reg->chunk_pages);
			atomic_set(&g_resizing, 0);
			return -ENOMEM;
		}
	}
	va_off = reg->va_off + ((unsigned long)idx * reg->chunk_bytes);
	if (!win->l3_pages[va_off >> 21]) {
		pre_l3 = alloc_page(gfp | __GFP_ZERO);
		if (!pre_l3) {
			subuns_mem_free_page_array(pages, reg->chunk_pages);
			atomic_set(&g_resizing, 0);
			return -ENOMEM;
		}
	}

	spin_lock_irqsave(&g_grow_lock, flags);
	if (reg->n_chunks != idx || idx >= reg->max_chunks) {
		spin_unlock_irqrestore(&g_grow_lock, flags);
		if (pre_l3) {
			__free_page(pre_l3);
		}
		subuns_mem_free_page_array(pages, reg->chunk_pages);
		atomic_set(&g_resizing, 0);
		return -EAGAIN;
	}
	err = subuns_mem_map_pages_locked(win, va_off, pages,
					  reg->chunk_pages, false, &pre_l3);
	if (!err) {
		reg->chunks[idx] = pages;
		reg->n_chunks = idx + 1U;
		subuns_mem_add_pages(reg->chunk_pages);
		g_stats_grows++;
		pages = NULL;
	}
	spin_unlock_irqrestore(&g_grow_lock, flags);

	if (pre_l3) {
		__free_page(pre_l3);
	}
	if (pages) {
		subuns_mem_free_page_array(pages, reg->chunk_pages);
		atomic_set(&g_resizing, 0);
		return err;
	}

	cpu = get_cpu();
	if (subuns_mem_ensure_cpu_stack(win, cpu, GFP_ATOMIC) == 0) {
		memset(&ureq, 0, sizeof(ureq));
		ureq.op = SU_CTL_MEM_UPDATE_CAPS;
		ureq.out_u32[0] = READ_ONCE(win->regs[0].n_chunks);
		ureq.out_u32[1] = READ_ONCE(win->regs[1].n_chunks);
		ureq.out_u32[2] = READ_ONCE(win->regs[2].n_chunks);
		(void)subuns_mem_raw_call(win, cpu, &ureq);
	}
	put_cpu();
	atomic_set(&g_resizing, 0);
	return 0;
}

static void subuns_mem_free_win(struct subuns_mem_win *win)
{
	unsigned int i;
	unsigned int c;

	if (!win) {
		return;
	}
	if (win->l1_slot) {
		subuns_win_set_l1(win->l1_slot, 0ULL);
		win->l1_slot = NULL;
	}
	for (i = 0; i < ARRAY_SIZE(win->regs); i++) {
		struct subuns_mem_region *reg = &win->regs[i];

		if (reg->chunks) {
			for (c = 0; c < reg->n_chunks; c++) {
				subuns_mem_free_page_array(reg->chunks[c],
							   reg->chunk_pages);
			}
			kfree(reg->chunks);
			reg->chunks = NULL;
		}
		reg->n_chunks = 0;
	}
	if (win->cpu_stacks) {
		for (i = 0; i < win->max_cpus; i++) {
			subuns_mem_free_page_array(win->cpu_stacks[i],
						   SUBUNS_STACK_PAGES);
		}
		kfree(win->cpu_stacks);
		win->cpu_stacks = NULL;
	}
	kfree(win->cpu_stack_mapped);
	kfree(win->worlds);
	if (win->hdr_page) {
		__free_page(win->hdr_page);
		win->hdr_page = NULL;
	}
	if (win->code_pages) {
		subuns_mem_free_page_array(win->code_pages, win->n_code);
		win->code_pages = NULL;
	}
	if (win->aux_pages) {
		subuns_mem_free_page_array(win->aux_pages,
					   (unsigned int)(SU_AUX_BYTES >> PAGE_SHIFT));
		win->aux_pages = NULL;
		win->aux_mapped = false;
	}
	for (i = 0; i < 512U; i++) {
		if (win->l3_pages[i]) {
			__free_page(win->l3_pages[i]);
			win->l3_pages[i] = NULL;
		}
	}
	if (win->l2_page) {
		__free_page(win->l2_page);
		win->l2_page = NULL;
	}
	kfree(win);
}

static int subuns_mem_init_region(struct subuns_mem_win *win,
				  unsigned int slot, u32 id,
				  unsigned long va_off,
				  unsigned long chunk_bytes,
				  unsigned int max_chunks)
{
	struct subuns_mem_region *reg = &win->regs[slot];
	struct page **pages;
	struct page *pre_l3 = NULL;
	unsigned long flags;
	unsigned int i;
	int err;

	reg->id = id;
	reg->va_off = va_off;
	reg->chunk_bytes = chunk_bytes;
	reg->chunk_pages = (unsigned int)(chunk_bytes >> PAGE_SHIFT);
	reg->max_chunks = max_chunks;
	reg->n_chunks = 0;
	reg->chunks = kcalloc(max_chunks, sizeof(*reg->chunks), GFP_KERNEL);
	if (!reg->chunks) {
		return -ENOMEM;
	}

	pages = kcalloc(reg->chunk_pages, sizeof(*pages), GFP_KERNEL);
	if (!pages) {
		return -ENOMEM;
	}
	for (i = 0; i < reg->chunk_pages; i++) {
		pages[i] = alloc_page(GFP_KERNEL | __GFP_ZERO);
		if (!pages[i]) {
			subuns_mem_free_page_array(pages, reg->chunk_pages);
			return -ENOMEM;
		}
	}
	if (!win->l3_pages[va_off >> 21]) {
		pre_l3 = alloc_page(GFP_KERNEL | __GFP_ZERO);
		if (!pre_l3) {
			subuns_mem_free_page_array(pages, reg->chunk_pages);
			return -ENOMEM;
		}
	}

	spin_lock_irqsave(&g_grow_lock, flags);
	err = subuns_mem_map_pages_locked(win, va_off, pages,
					  reg->chunk_pages, false, &pre_l3);
	if (!err) {
		reg->chunks[0] = pages;
		reg->n_chunks = 1U;
		subuns_mem_add_pages(reg->chunk_pages);
		pages = NULL;
	}
	spin_unlock_irqrestore(&g_grow_lock, flags);

	if (pre_l3) {
		__free_page(pre_l3);
	}
	if (pages) {
		subuns_mem_free_page_array(pages, reg->chunk_pages);
	}
	return err;
}

static int subuns_mem_wake_locked(void)
{
	unsigned long long *l1_va = NULL;
	u64 l1_pa = 0;
	unsigned long idx = 0;
	struct subuns_mem_win *win;
	struct page *pre_l3 = NULL;
	struct su_ctl_req req;
	unsigned long flags;
	unsigned int i;
	int cpu;
	int err;

	if (atomic_read(&g_mem_state) == SUBUNS_MEM_ACTIVE) {
		return 0;
	}
	if (!g_blob || !g_blob_len) {
		return -EINVAL;
	}

	err = subuns_win_l1_table(&l1_va, &l1_pa);
	if (err) {
		return err;
	}
	err = subuns_win_find_slot(l1_va, &idx);
	if (err) {
		return err;
	}

	win = kzalloc(sizeof(*win), GFP_KERNEL);
	if (!win) {
		return -ENOMEM;
	}
	win->max_cpus = g_max_cpus;
	win->n_code = g_code_pages;
	win->slot_idx = idx;
	win->va_base = SUBUNS_WIN_VA_BASE + (idx << 30);
	win->ctl_entry_va = win->va_base + SU_VA_CODE_OFF + SU_CTL_ENTRY_OFF;
	win->hdr_va = win->va_base + SU_VA_HDR_OFF;
	win->stacks_va = win->va_base + SU_VA_STACKS_OFF;

	g_mem_pages = 0;
	g_stack_pages = 0;
	g_stack_cpus = 0;

	win->l2_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	win->hdr_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	win->code_pages = kcalloc(win->n_code, sizeof(*win->code_pages),
				  GFP_KERNEL);
	win->worlds = kcalloc(win->max_cpus, sizeof(*win->worlds), GFP_KERNEL);
	win->cpu_stacks = kcalloc(win->max_cpus, sizeof(*win->cpu_stacks),
				  GFP_KERNEL);
	win->cpu_stack_mapped = kcalloc(win->max_cpus,
					sizeof(*win->cpu_stack_mapped),
					GFP_KERNEL);
	if (!win->l2_page || !win->hdr_page || !win->code_pages ||
	    !win->worlds || !win->cpu_stacks || !win->cpu_stack_mapped) {
		err = -ENOMEM;
		goto err_free;
	}
	subuns_mem_add_pages(2U);

	for (i = 0; i < win->n_code; i++) {
		unsigned long off = (unsigned long)i << PAGE_SHIFT;
		unsigned long chunk = g_blob_len - off;
		void *dst;

		win->code_pages[i] = alloc_page(GFP_KERNEL | __GFP_ZERO);
		if (!win->code_pages[i]) {
			err = -ENOMEM;
			goto err_free;
		}
		if (chunk > PAGE_SIZE) {
			chunk = PAGE_SIZE;
		}
		dst = page_address(win->code_pages[i]);
		memcpy(dst, (const char *)g_blob + off, chunk);
		subuns_dcache_civac_range((unsigned long)dst, PAGE_SIZE);
	}
	subuns_mem_add_pages(win->n_code);

	pre_l3 = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!pre_l3) {
		err = -ENOMEM;
		goto err_free;
	}
	spin_lock_irqsave(&g_grow_lock, flags);
	err = subuns_mem_map_pages_locked(win, SU_VA_CODE_OFF, win->code_pages,
					  win->n_code, true, &pre_l3);
	if (!err) {
		err = subuns_mem_map_pages_locked(win, SU_VA_HDR_OFF,
						  &win->hdr_page, 1U, false,
						  &pre_l3);
	}
	spin_unlock_irqrestore(&g_grow_lock, flags);
	if (pre_l3) {
		__free_page(pre_l3);
		pre_l3 = NULL;
	}
	if (err) {
		goto err_free;
	}

	err = subuns_mem_init_region(win, 0, SU_MEM_REG_UNS, SU_VA_UNS_OFF,
				     SU_CHUNK_UNS_BYTES, SU_MAX_UNS_CHUNKS);
	if (err) {
		goto err_free;
	}
	err = subuns_mem_init_region(win, 1, SU_MEM_REG_TASKS, SU_VA_TASKS_OFF,
				     SU_CHUNK_TASKS_BYTES, SU_MAX_TASKS_CHUNKS);
	if (err) {
		goto err_free;
	}
	err = subuns_mem_init_region(win, 2, SU_MEM_REG_NS, SU_VA_NS_OFF,
				     SU_CHUNK_NS_BYTES, SU_MAX_NS_CHUNKS);
	if (err) {
		goto err_free;
	}

	err = subuns_win_set_l1(&l1_va[idx], page_to_phys(win->l2_page) | 3ULL);
	if (err) {
		goto err_free;
	}
	win->l1_slot = &l1_va[idx];
	asm volatile("dsb ishst\n\ttlbi vmalle1is\n\tdsb ish\n\tic ialluis\n\tdsb ish\n\tisb"
		     ::: "memory");

	cpu = get_cpu();
	err = subuns_mem_ensure_cpu_stack(win, cpu, GFP_ATOMIC);
	if (!err) {
		memset(&req, 0, sizeof(req));
		req.op = SU_CTL_INIT;
		req.args[0] = win->va_base + SU_VA_UNS_OFF;
		req.args[1] = win->va_base + SU_VA_TASKS_OFF;
		req.args[2] = win->va_base + SU_VA_NS_OFF;
		req.out_u32[0] = 1U;
		req.out_u32[1] = 1U;
		req.out_u32[2] = 1U;
		err = (int)subuns_mem_raw_call(win, cpu, &req);
	}
	put_cpu();
	if (err) {
		goto err_free;
	}

	WRITE_ONCE(g_mem_win, win);
	smp_mb();
	atomic_set(&g_mem_state, SUBUNS_MEM_ACTIVE);
	g_stats_wakes++;
	droid_lkm_misc_info("mem wake slot=%lu va=%lx pages=%u cpus=%u\n",
		idx, win->va_base, g_mem_pages, win->max_cpus);
	return 0;

err_free:
	subuns_mem_free_win(win);
	g_mem_pages = 0;
	g_stack_pages = 0;
	g_stack_cpus = 0;
	return err;
}

static void subuns_mem_shrink_work_fn(struct work_struct *work)
{
	struct subuns_mem_win *win;
	unsigned int i;

	(void)work;
	mutex_lock(&g_mem_mgmt_lock);
	if (atomic_read(&g_mem_state) != SUBUNS_MEM_ACTIVE) {
		mutex_unlock(&g_mem_mgmt_lock);
		return;
	}
	win = READ_ONCE(g_mem_win);
	if (!win) {
		mutex_unlock(&g_mem_mgmt_lock);
		return;
	}

	for (i = 0; i < ARRAY_SIZE(win->regs); i++) {
		struct subuns_mem_region *reg = &win->regs[i];

		while (READ_ONCE(reg->n_chunks) > 1U) {
			struct su_ctl_req req;
			struct page **drop_pages = NULL;
			struct page *free_l3[8];
			unsigned int n_l3 = 0;
			unsigned int c;
			unsigned long flags;
			su_s64 rc;

			if (atomic_cmpxchg(&g_resizing, 0, 1) != 0) {
				break;
			}
			memset(&req, 0, sizeof(req));
			req.op = SU_CTL_MEM_SHRINK_PREP;
			req.extra = reg->id;
			rc = subuns_ctl_call(&req);
			if (rc != 1) {
				atomic_set(&g_resizing, 0);
				break;
			}
			c = req.out_u32[0];
			spin_lock_irqsave(&g_grow_lock, flags);
			if (reg->n_chunks == c + 1U && c >= 1U) {
				unsigned long va_off = reg->va_off +
					((unsigned long)c * reg->chunk_bytes);

				drop_pages = reg->chunks[c];
				reg->chunks[c] = NULL;
				reg->n_chunks = c;
				n_l3 = subuns_mem_unmap_pages_locked(
					win, va_off, reg->chunk_pages,
					free_l3, ARRAY_SIZE(free_l3));
				subuns_mem_sub_pages(reg->chunk_pages);
				g_stats_shrinks++;
			}
			spin_unlock_irqrestore(&g_grow_lock, flags);
			atomic_set(&g_resizing, 0);

			if (drop_pages) {
				unsigned int k;

				subuns_mem_flush_tlb();
				subuns_mem_free_page_array(drop_pages,
							   reg->chunk_pages);
				for (k = 0; k < n_l3; k++) {
					__free_page(free_l3[k]);
				}
			} else {
				break;
			}
		}
	}
	mutex_unlock(&g_mem_mgmt_lock);
}

static void subuns_mem_sleep_locked(bool force)
{
	struct subuns_mem_win *win;
	struct su_ctl_req req;
	unsigned int tries = 0;

	if (atomic_read(&g_mem_state) != SUBUNS_MEM_ACTIVE) {
		return;
	}
	if (!force && subuns_hook_guest_count() > 0) {
		return;
	}
	win = READ_ONCE(g_mem_win);
	if (!win) {
		return;
	}

	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_STATS;
	if (subuns_ctl_call(&req) == 0) {
		if (!force && (req.stats[0] != 0 || req.stats[1] != 0)) {
			return;
		}
		g_last_handled = req.stats[2];
		g_last_bridged = req.stats[3];
		g_last_forks = req.stats[4];
		g_last_exits = req.stats[5];
	}

	atomic_set(&g_mem_state, SUBUNS_MEM_SLEEPING);
	smp_mb();
	if (!force && subuns_hook_guest_count() > 0) {
		atomic_set(&g_mem_state, SUBUNS_MEM_ACTIVE);
		return;
	}
	while (atomic_read(&g_mem_users) > 0 && tries < 2000U) {
		usleep_range(50, 200);
		tries++;
	}
	synchronize_rcu();

	WRITE_ONCE(g_mem_win, NULL);
	subuns_mem_free_win(win);
	g_mem_pages = 0;
	g_stack_pages = 0;
	g_stack_cpus = 0;
	g_stats_sleeps++;
	atomic_set(&g_mem_state, SUBUNS_MEM_COLD);
	droid_lkm_misc_info("mem cold sleep complete sleeps=%llu peak_pages=%u\n",
		(unsigned long long)g_stats_sleeps, g_peak_pages);
}

static void subuns_mem_sleep_work_fn(struct work_struct *work)
{
	(void)work;
	mutex_lock(&g_mem_mgmt_lock);
	subuns_mem_sleep_locked(false);
	mutex_unlock(&g_mem_mgmt_lock);
}

int subuns_mem_init(const void *blob, unsigned long len)
{
	unsigned long long *l1_va = NULL;
	u64 l1_pa = 0;
	int err;

	if (!blob || !len || len > SU_VA_CODE_MAX) {
		return -EINVAL;
	}
	err = subuns_win_l1_table(&l1_va, &l1_pa);
	if (err) {
		droid_lkm_misc_err("l1 lookup failed: %d\n", err);
		return err;
	}

	subuns_mem_init_ptes();
	g_blob = blob;
	g_blob_len = len;
	g_code_pages = (unsigned int)(PAGE_ALIGN(len) >> PAGE_SHIFT);
	g_max_cpus = min_t(unsigned int, nr_cpu_ids, SU_MEM_MAX_CPUS);
	if (!g_max_cpus) {
		g_max_cpus = 1U;
	}
	g_mem_pages = 0;
	g_peak_pages = 0;
	g_stack_pages = 0;
	g_stack_cpus = 0;
	g_stats_grows = 0;
	g_stats_shrinks = 0;
	g_stats_wakes = 0;
	g_stats_sleeps = 0;
	g_last_handled = 0;
	g_last_bridged = 0;
	g_last_forks = 0;
	g_last_exits = 0;
	atomic_set(&g_mem_state, SUBUNS_MEM_COLD);
	atomic_set(&g_mem_users, 0);
	atomic_set(&g_resizing, 0);

	INIT_DELAYED_WORK(&g_shrink_work, subuns_mem_shrink_work_fn);
	INIT_DELAYED_WORK(&g_sleep_work, subuns_mem_sleep_work_fn);

	droid_lkm_misc_info("elastic mem init cold code_pages=%u max_cpus=%u idle_ms=%u\n",
		g_code_pages, g_max_cpus, idle_ms);
	return 0;
}

void subuns_mem_exit(void)
{
	cancel_delayed_work_sync(&g_sleep_work);
	cancel_delayed_work_sync(&g_shrink_work);
	mutex_lock(&g_mem_mgmt_lock);
	subuns_mem_sleep_locked(true);
	mutex_unlock(&g_mem_mgmt_lock);
	g_blob = NULL;
	g_blob_len = 0;
}

int subuns_mem_ensure_awake(void)
{
	int err;

	if (delayed_work_pending(&g_sleep_work)) {
		cancel_delayed_work(&g_sleep_work);
	}
	if (likely(atomic_read(&g_mem_state) == SUBUNS_MEM_ACTIVE)) {
		return 0;
	}
	mutex_lock(&g_mem_mgmt_lock);
	cancel_delayed_work(&g_sleep_work);
	err = subuns_mem_wake_locked();
	mutex_unlock(&g_mem_mgmt_lock);
	return err;
}

void subuns_mem_ensure_headroom(void)
{
	struct subuns_mem_win *win;
	struct su_ctl_req req;

	if (!subuns_mem_is_active()) {
		return;
	}
	win = READ_ONCE(g_mem_win);
	if (!win) {
		return;
	}
	memset(&req, 0, sizeof(req));
	req.op = SU_CTL_STATS;
	if (subuns_ctl_call(&req) != 0) {
		return;
	}
	if (req.out_u32[0] <= req.out_u32[1] + SUBUNS_HEADROOM_SLOTS ||
	    req.out_u32[0] <= (u32)req.stats[1] + SUBUNS_HEADROOM_SLOTS) {
		(void)subuns_mem_grow_region(win, SU_MEM_REG_UNS, GFP_KERNEL);
	}
	if (req.out_u32[2] <= req.out_u32[3] + SUBUNS_HEADROOM_SLOTS ||
	    req.out_u32[2] <= (u32)req.stats[0] + SUBUNS_HEADROOM_SLOTS) {
		(void)subuns_mem_grow_region(win, SU_MEM_REG_TASKS, GFP_KERNEL);
	}
	if (req.out_u32[4] <= req.out_u32[5] + SUBUNS_HEADROOM_SLOTS ||
	    req.out_u32[4] <= req.out_u32[6] + SUBUNS_HEADROOM_SLOTS) {
		(void)subuns_mem_grow_region(win, SU_MEM_REG_NS, GFP_KERNEL);
	}
}

void subuns_mem_note_exit(int remaining_guests)
{
	if (!subuns_mem_is_active()) {
		return;
	}
	mod_delayed_work(system_wq, &g_shrink_work,
			 msecs_to_jiffies(SUBUNS_SHRINK_DELAY_MS));
	if (remaining_guests <= 0) {
		mod_delayed_work(system_wq, &g_sleep_work,
				 msecs_to_jiffies(idle_ms));
	}
}

bool subuns_mem_is_active(void)
{
	return atomic_read(&g_mem_state) == SUBUNS_MEM_ACTIVE;
}

void subuns_mem_get_stats(struct subuns_mem_stats *out)
{
	struct subuns_mem_win *win;
	unsigned long flags;

	if (!out) {
		return;
	}
	memset(out, 0, sizeof(*out));
	out->state = (enum subuns_mem_state)atomic_read(&g_mem_state);
	out->code_pages = g_code_pages;
	out->max_cpus = g_max_cpus;

	spin_lock_irqsave(&g_grow_lock, flags);
	out->mem_pages = g_mem_pages;
	out->peak_pages = g_peak_pages;
	out->stack_pages = g_stack_pages;
	out->stack_cpus = g_stack_cpus;
	out->grows = g_stats_grows;
	out->shrinks = g_stats_shrinks;
	out->wakes = g_stats_wakes;
	out->sleeps = g_stats_sleeps;
	win = READ_ONCE(g_mem_win);
	if (win && out->state == SUBUNS_MEM_ACTIVE) {
		out->uns_chunks = win->regs[0].n_chunks;
		out->tasks_chunks = win->regs[1].n_chunks;
		out->ns_chunks = win->regs[2].n_chunks;
	}
	spin_unlock_irqrestore(&g_grow_lock, flags);

	out->last_handled = g_last_handled;
	out->last_bridged = g_last_bridged;
	out->last_forks = g_last_forks;
	out->last_exits = g_last_exits;
}

static int subuns_mem_grow_aux(struct subuns_mem_win *win, gfp_t gfp)
{
	unsigned int n_pages = (unsigned int)(SU_AUX_BYTES >> PAGE_SHIFT);
	struct page **pages = NULL;
	struct page *pre_l3 = NULL;
	struct su_ctl_req ureq;
	unsigned long flags;
	unsigned int i;
	int cpu;
	int err = 0;

	if (READ_ONCE(win->aux_mapped)) {
		return 0;
	}
	if (atomic_cmpxchg(&g_resizing, 0, 1) != 0) {
		return -EAGAIN;
	}
	if (READ_ONCE(win->aux_mapped)) {
		atomic_set(&g_resizing, 0);
		return 0;
	}
	pages = kcalloc(n_pages, sizeof(*pages), gfp);
	if (!pages) {
		atomic_set(&g_resizing, 0);
		return -ENOMEM;
	}
	for (i = 0; i < n_pages; i++) {
		pages[i] = alloc_page(gfp | __GFP_ZERO);
		if (!pages[i]) {
			subuns_mem_free_page_array(pages, n_pages);
			atomic_set(&g_resizing, 0);
			return -ENOMEM;
		}
	}
	if (!win->l3_pages[SU_VA_AUX_OFF >> 21]) {
		pre_l3 = alloc_page(gfp | __GFP_ZERO);
		if (!pre_l3) {
			subuns_mem_free_page_array(pages, n_pages);
			atomic_set(&g_resizing, 0);
			return -ENOMEM;
		}
	}

	spin_lock_irqsave(&g_grow_lock, flags);
	if (win->aux_mapped) {
		spin_unlock_irqrestore(&g_grow_lock, flags);
		if (pre_l3) {
			__free_page(pre_l3);
		}
		subuns_mem_free_page_array(pages, n_pages);
		atomic_set(&g_resizing, 0);
		return 0;
	}
	err = subuns_mem_map_pages_locked(win, SU_VA_AUX_OFF, pages, n_pages,
					  false, &pre_l3);
	if (!err) {
		win->aux_pages = pages;
		WRITE_ONCE(win->aux_mapped, true);
		subuns_mem_add_pages(n_pages);
		g_stats_grows++;
		pages = NULL;
	}
	spin_unlock_irqrestore(&g_grow_lock, flags);

	if (pre_l3) {
		__free_page(pre_l3);
	}
	if (pages) {
		subuns_mem_free_page_array(pages, n_pages);
		atomic_set(&g_resizing, 0);
		return err;
	}

	cpu = get_cpu();
	if (subuns_mem_ensure_cpu_stack(win, cpu, GFP_ATOMIC) == 0) {
		memset(&ureq, 0, sizeof(ureq));
		ureq.op = SU_CTL_MEM_UPDATE_CAPS;
		ureq.out_u32[0] = READ_ONCE(win->regs[0].n_chunks);
		ureq.out_u32[1] = READ_ONCE(win->regs[1].n_chunks);
		ureq.out_u32[2] = READ_ONCE(win->regs[2].n_chunks);
		ureq.args[0] = win->va_base + SU_VA_AUX_OFF;
		(void)subuns_mem_raw_call(win, cpu, &ureq);
	}
	put_cpu();
	atomic_set(&g_resizing, 0);
	return 0;
}

su_s64 subuns_ctl_call(struct su_ctl_req *req)
{
	struct subuns_mem_win *win;
	unsigned int attempt;
	su_s64 ret = -ENODEV;
	gfp_t gfp;

	if (!req) {
		return -EINVAL;
	}
	atomic_inc(&g_mem_users);
	smp_mb();
	if (atomic_read(&g_mem_state) != SUBUNS_MEM_ACTIVE) {
		atomic_dec(&g_mem_users);
		return -ENODEV;
	}
	win = READ_ONCE(g_mem_win);
	if (!win) {
		atomic_dec(&g_mem_users);
		return -ENODEV;
	}

	gfp = (in_atomic() || irqs_disabled()) ? GFP_ATOMIC : GFP_KERNEL;
	for (attempt = 0; attempt < SUBUNS_GROW_RETRIES; attempt++) {
		int cpu;
		int serr;
		u32 grow_reg = 0;

		if (gfp == GFP_KERNEL) {
			cpu = raw_smp_processor_id();
			(void)subuns_mem_ensure_cpu_stack(win, cpu, GFP_KERNEL);
		}
		cpu = get_cpu();
		serr = subuns_mem_ensure_cpu_stack(win, cpu, GFP_ATOMIC);
		if (serr) {
			put_cpu();
			ret = serr;
			break;
		}
		ret = subuns_mem_raw_call(win, cpu, req);
		put_cpu();

		if (ret == SU_ERR_GROW_UNS) {
			grow_reg = SU_MEM_REG_UNS;
		} else if (ret == SU_ERR_GROW_TASKS) {
			grow_reg = SU_MEM_REG_TASKS;
		} else if (ret == SU_ERR_GROW_NS) {
			grow_reg = SU_MEM_REG_NS;
		} else if (ret == SU_ERR_GROW_AUX) {
			if (subuns_mem_grow_aux(win, gfp) == -ENOSPC) {
				ret = -ENOSPC;
				break;
			}
			if (atomic_read(&g_mem_state) != SUBUNS_MEM_ACTIVE) {
				ret = -ENODEV;
				break;
			}
			continue;
		} else {
			break;
		}
		if (subuns_mem_grow_region(win, grow_reg, gfp) == -ENOSPC) {
			ret = -ENOSPC;
			break;
		}
		if (atomic_read(&g_mem_state) != SUBUNS_MEM_ACTIVE) {
			ret = -ENODEV;
			break;
		}
	}

	atomic_dec(&g_mem_users);
	if (ret == SU_ERR_GROW_UNS || ret == SU_ERR_GROW_TASKS ||
	    ret == SU_ERR_GROW_NS || ret == SU_ERR_GROW_AUX) {
		return -ENOMEM;
	}
	return ret;
}
