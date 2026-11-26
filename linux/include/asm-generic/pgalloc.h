/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __ASM_GENERIC_PGALLOC_H
#define __ASM_GENERIC_PGALLOC_H

#ifdef CONFIG_MMU

#ifdef CONFIG_TRUSTV
#include <asm/trustV.h>
#include <linux/spinlock.h>

extern unsigned char trustv_ro_bitmap[TRUSTV_RO_PAGES];
extern unsigned int trustv_ro_last;


static DEFINE_SPINLOCK(trustv_ro_lock);

static void *trustv_ro_alloc(void)
{
	unsigned int i, idx;
	void *va = NULL;
	unsigned long flags;

	spin_lock_irqsave(&trustv_ro_lock, flags);
	for (i = 0; i < TRUSTV_RO_PAGES; i++) {
		idx = (trustv_ro_last + i) % TRUSTV_RO_PAGES;
		if (!trustv_ro_bitmap[idx]) {
			trustv_ro_bitmap[idx] = 1;
			trustv_ro_last = idx + 1;
			va = (void *)(TRUSTV_RO_PAGE_START_VA + (idx << PAGE_SHIFT));
			break;
		}
	}
	spin_unlock_irqrestore(&trustv_ro_lock, flags);

	/* This pool is the only source of page table pages. Running out of it
	 * leaves whatever mapping was being built half finished, so it must not
	 * fail silently. */
	if (!va)
		printk_ratelimited(KERN_ALERT
			"TRUSTV: RO page pool exhausted (%u pages)\n",
			(unsigned int)TRUSTV_RO_PAGES);

	return va;
}

static void trustv_ro_free(void *va)
{
	unsigned long addr = (unsigned long)va;
	unsigned long idx;
	unsigned long flags;          /* 추가 */

	if (!va)
		return;
	if (addr < TRUSTV_RO_PAGE_START_VA ||
	    addr >= TRUSTV_RO_PAGE_START_VA + TRUSTV_RO_PAGE_SIZE) {
		printk(KERN_ALERT "TRUSTV: invalid free addr 0x%lx\n", addr);
		return;
	}
	if (addr & (PAGE_SIZE - 1)) {
		printk(KERN_ALERT "TRUSTV: unaligned free addr 0x%lx\n", addr);
		return;
	}

	idx = (addr - TRUSTV_RO_PAGE_START_VA) >> PAGE_SHIFT;

	spin_lock_irqsave(&trustv_ro_lock, flags);
	if (!trustv_ro_bitmap[idx]) {
		spin_unlock_irqrestore(&trustv_ro_lock, flags);   /* unlock 추가 */
		printk(KERN_ALERT "TRUSTV: double free idx 0x%lx addr 0x%lx\n", idx, addr);
		return;
	}
	trustv_ro_bitmap[idx] = 0;
	spin_unlock_irqrestore(&trustv_ro_lock, flags);
}
EXPORT_SYMBOL(trustv_ro_free);
#endif


#define GFP_PGTABLE_KERNEL	(GFP_KERNEL | __GFP_ZERO)
#define GFP_PGTABLE_USER	(GFP_PGTABLE_KERNEL | __GFP_ACCOUNT)

/**
 * __pte_alloc_one_kernel - allocate a page for PTE-level kernel page table
 * @mm: the mm_struct of the current context
 *
 * This function is intended for architectures that need
 * anything beyond simple page allocation.
 *
 * Return: pointer to the allocated memory or %NULL on error
 */
static inline pte_t *__pte_alloc_one_kernel(struct mm_struct *mm)
{
#ifdef CONFIG_TRUSTV
	//printk(KERN_ALERT "TRUSTV ###18");
	return (pte_t *)trustv_ro_alloc();
#else
	return (pte_t *)__get_free_page(GFP_PGTABLE_KERNEL);
#endif
}

#ifndef __HAVE_ARCH_PTE_ALLOC_ONE_KERNEL
/**
 * pte_alloc_one_kernel - allocate a page for PTE-level kernel page table
 * @mm: the mm_struct of the current context
 *
 * Return: pointer to the allocated memory or %NULL on error
 */
static inline pte_t *pte_alloc_one_kernel(struct mm_struct *mm)
{
	return __pte_alloc_one_kernel(mm);
}
#endif

/**
 * pte_free_kernel - free PTE-level kernel page table page
 * @mm: the mm_struct of the current context
 * @pte: pointer to the memory containing the page table
 */
static inline void pte_free_kernel(struct mm_struct *mm, pte_t *pte)
{
#ifdef CONFIG_TRUSTV
	trustv_ro_free(pte);
#else
	free_page((unsigned long)pte);
#endif
}

/**
 * __pte_alloc_one - allocate a page for PTE-level user page table
 * @mm: the mm_struct of the current context
 * @gfp: GFP flags to use for the allocation
 *
 * Allocates a page and runs the pgtable_pte_page_ctor().
 *
 * This function is intended for architectures that need
 * anything beyond simple page allocation or must have custom GFP flags.
 *
 * Return: `struct page` initialized as page table or %NULL on error
 */
 
static inline pgtable_t __pte_alloc_one(struct mm_struct *mm, gfp_t gfp)
{
#ifdef CONFIG_TRUSTV
	//TODO: protect user pte
#else
#endif
	struct page *pte;

	pte = alloc_page(gfp);
	if (!pte)
		return NULL;
	if (!pgtable_pte_page_ctor(pte)) {
		__free_page(pte);
		return NULL;
	}

	return pte;
}

#ifndef __HAVE_ARCH_PTE_ALLOC_ONE
/**
 * pte_alloc_one - allocate a page for PTE-level user page table
 * @mm: the mm_struct of the current context
 *
 * Allocates a page and runs the pgtable_pte_page_ctor().
 *
 * Return: `struct page` initialized as page table or %NULL on error
 */
static inline pgtable_t pte_alloc_one(struct mm_struct *mm)
{
	return __pte_alloc_one(mm, GFP_PGTABLE_USER);
}
#endif

/*
 * Should really implement gc for free page table pages. This could be
 * done with a reference count in struct page.
 */

/**
 * pte_free - free PTE-level user page table page
 * @mm: the mm_struct of the current context
 * @pte_page: the `struct page` representing the page table
 */
static inline void pte_free(struct mm_struct *mm, struct page *pte_page)
{
	pgtable_pte_page_dtor(pte_page);
	__free_page(pte_page);
}


#if CONFIG_PGTABLE_LEVELS > 2

#ifndef __HAVE_ARCH_PMD_ALLOC_ONE
/**
 * pmd_alloc_one - allocate a page for PMD-level page table
 * @mm: the mm_struct of the current context
 *
 * Allocates a page and runs the pgtable_pmd_page_ctor().
 * Allocations use %GFP_PGTABLE_USER in user context and
 * %GFP_PGTABLE_KERNEL in kernel context.
 *
 * Return: pointer to the allocated memory or %NULL on error
 */
 
#ifdef CONFIG_TRUSTV
static inline pmd_t *pmd_alloc_one(struct mm_struct *mm, unsigned long addr)
{
	void *va;
	struct page *page;

	va = trustv_ro_alloc();
	if (!va)
		return NULL;

	page = virt_to_page(va);

	if (!pgtable_pmd_page_ctor(page)) {
		printk("trustv: pmd ctor failed va=%px\n", va);
		trustv_ro_free(va);
		return NULL;
	}

	trustv_emul_ro_memset(va, 0, PAGE_SIZE);
	
	return (pmd_t *)va;
}
#else
static inline pmd_t *pmd_alloc_one(struct mm_struct *mm, unsigned long addr)
{
	struct page *page;
	gfp_t gfp = GFP_PGTABLE_USER;

	if (mm == &init_mm)
		gfp = GFP_PGTABLE_KERNEL;

	page = alloc_pages(gfp, 0);

	if (!page)
		return NULL;

	if (!pgtable_pmd_page_ctor(page)) {
		__free_pages(page, 0);
		return NULL;
	}

	return (pmd_t *)page_address(page);
}
#endif

#endif

#ifndef __HAVE_ARCH_PMD_FREE
static inline void pmd_free(struct mm_struct *mm, pmd_t *pmd)
{
#ifdef CONFIG_TRUSTV
	pgtable_pmd_page_dtor(virt_to_page(pmd));
	trustv_ro_free(pmd);
#else
	BUG_ON((unsigned long)pmd & (PAGE_SIZE-1));
	pgtable_pmd_page_dtor(virt_to_page(pmd));
	free_page((unsigned long)pmd);
#endif
}
#endif

#endif /* CONFIG_PGTABLE_LEVELS > 2 */

#if CONFIG_PGTABLE_LEVELS > 3

#ifndef __HAVE_ARCH_PUD_ALLOC_ONE
/**
 * pud_alloc_one - allocate a page for PUD-level page table
 * @mm: the mm_struct of the current context
 *
 * Allocates a page using %GFP_PGTABLE_USER for user context and
 * %GFP_PGTABLE_KERNEL for kernel context.
 *
 * Return: pointer to the allocated memory or %NULL on error
 */
static inline pud_t *pud_alloc_one(struct mm_struct *mm, unsigned long addr)
{
	gfp_t gfp = GFP_PGTABLE_USER;

	if (mm == &init_mm)
		gfp = GFP_PGTABLE_KERNEL;

#ifdef CONFIG_TRUSTV
	pud_t *ropage = (pud_t*)trustv_ro_alloc();
	if (!ropage)
    		return NULL;

    	trustv_emul_ro_memset(ropage, 0, 0x1000);
    		
  	return ropage;
#else
	return (pud_t *)get_zeroed_page(gfp);
#endif

}
#endif

static inline void pud_free(struct mm_struct *mm, pud_t *pud)
{
	BUG_ON((unsigned long)pud & (PAGE_SIZE-1));
#ifdef CONFIG_TRUSTV
	trustv_ro_free(pud);
#else
	free_page((unsigned long)pud);
#endif
}

#endif /* CONFIG_PGTABLE_LEVELS > 3 */

#ifndef __HAVE_ARCH_PGD_FREE
static inline void pgd_free(struct mm_struct *mm, pgd_t *pgd)
{
#ifdef CONFIG_TRUSTV
	trustv_ro_free(pgd);
#else
	free_page((unsigned long)pgd);
#endif
}
#endif

#endif /* CONFIG_MMU */

#endif /* __ASM_GENERIC_PGALLOC_H */
