/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2012 Regents of the University of California
 */


#ifndef _ASM_RISCV_IRQFLAGS_H
#define _ASM_RISCV_IRQFLAGS_H

#include <asm/processor.h>
#include <asm/csr.h>

#ifdef CONFIG_TRUSTV
#include <asm/trustV.h>
#include <asm/sbi.h>
#define TRUSTV_EXT			0x12345678
#define TRUSTV_EMUL_CSR_WRITE_SSTATUS	0x8
#endif

/* read interrupt enabled status */
static inline unsigned long arch_local_save_flags(void)
{
	return csr_read(CSR_STATUS);
}

/* unconditionally enable interrupts */
static inline void arch_local_irq_enable(void)
{
#ifdef CONFIG_TRUSTV
	sbi_ecall(TRUSTV_EXT, TRUSTV_EMUL_CSR_WRITE_SSTATUS, FLAG_SET_SIE, 0, 0, 0, 0, 0);
#else
	csr_set(CSR_STATUS, SR_IE);
#endif
}

/* unconditionally disable interrupts */
static inline void arch_local_irq_disable(void)
{
#ifdef CONFIG_TRUSTV
	sbi_ecall(TRUSTV_EXT, TRUSTV_EMUL_CSR_WRITE_SSTATUS, FLAG_CLEAR_SIE, 0, 0, 0, 0, 0);
#else
	csr_clear(CSR_STATUS, SR_IE);
#endif
}

/* get status and disable interrupts */
static inline unsigned long arch_local_irq_save(void)
{
	return csr_read_clear(CSR_STATUS, SR_IE);
}

/* test flags */
static inline int arch_irqs_disabled_flags(unsigned long flags)
{
	return !(flags & SR_IE);
}

/* test hardware interrupt enable bit */
static inline int arch_irqs_disabled(void)
{
	return arch_irqs_disabled_flags(arch_local_save_flags());
}

/* set interrupt enabled status */
static inline void arch_local_irq_restore(unsigned long flags)
{
#ifdef CONFIG_TRUSTV
	if (flags & SR_IE)
		sbi_ecall(TRUSTV_EXT, TRUSTV_EMUL_CSR_WRITE_SSTATUS,
			  FLAG_SET_SIE, 0, 0, 0, 0, 0);
#else
	csr_set(CSR_STATUS, flags & SR_IE);
#endif
}

#endif /* _ASM_RISCV_IRQFLAGS_H */
