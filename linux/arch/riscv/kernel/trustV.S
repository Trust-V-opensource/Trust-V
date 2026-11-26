#include <asm/trustV.h>
#include <linux/linkage.h>
#include <asm/csr.h>

#define TRUSTV_EXT		0x12345678
#define TRUSTV_ENTER_VIRTUAL_M	0x100
#define TRUSTV_EXIT_VIRTUAL_M	0x101
#define TRUSTV_SHIELD_MMIO	0x102
#define TRUSTV_KERNEL_TEXT_RO  0x10A

#ifdef __ASSEMBLER__
#define __ASM_STR(x)	x
#else
#define __ASM_STR(x)	#x
#endif

#define __REG_SEL(a, b)	__ASM_STR(a)

#define REG_L			__REG_SEL(ld, lw)

#define SBI_TRAP_REGS_sp	2
#define SBI_TRAP_REGS_OFFSET(x) ((SBI_TRAP_REGS_##x) * __SIZEOF_POINTER__)

/*
ENTRY(ecall_trustV_enterVirtualM)
	//TODO: check the link register to return the kernel code with the Virtual-M privilege.
	
	// a0~a7 is reserved for monitor that a0~a5 is arg0~arg5, a6 is function id, a7 is extion id
	li	a6, TRUSTV_ENTER_VIRTUAL_M
	li	a7, TRUSTV_EXT
	ecall
ENDPROC(ecall_trustV_enterVirtualM)
*/

ENTRY(ecall_trustV_exitVirtualM_count_block)
	// Leave the virtual-M addressing first, so that the RO metadata is accessed by its physical address
	csrr	a6, CSR_MSTATUS
	li	a5, ~SR_MPRV
	and	a6, a5, a6
	csrw	CSR_MSTATUS, a6

	// Increase the transfered block num
	li	a5, TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA
	ld	a6, 0(a5)
	addi	a6, a6, 1
	sd	a6, 0(a5)

	j	ecall_trustV_exitVirtualM
ENDPROC(ecall_trustV_exitVirtualM_count_block)

ENTRY(ecall_trustV_exitVirtualM)
/*
	// mret instruction will return to address saved in CSR_MEPC, and CSR_MEPC have a exception address stored by ecall instruction from kernel, so CSR_MEPC must be added offset 0x4(refer to opensbi/lib/sbi/sbi_ecall.c).
	csrr	a7, CSR_MEPC
	add	a7, a7, 0x4
	csrw	CSR_MEPC, a7
*/

	// NOTE: By default, machine-mode interrupts are disabled, and no M-mode interrupt handler is implemented in our system. If an M-mode interrupt handler exists on a given platform, disable M-mode interrupts upon entering Virtual-M mode and re-enable them upon exiting Virtual-M mode.
	
	// enable interrupt
//	li	a6, (1 << 3)
//	csrs	mstatus, a6
	
	// disable_virtaulization_with_clear_mprv		
	csrr	a6, CSR_MSTATUS
//	li	a5, ~SR_MPP
//	and	a6, a5, a6
//	li	a5, SR_MPP_S
//	or	a6, a5, a6
	
	li	a5, ~SR_MPRV
	and	a6, a5, a6
	li	a5, ~SR_SUM
	and	a6, a5, a6
	csrw	CSR_MSTATUS, a6
	
	/*
	lui     a6, %hi(set_virtualM_stack_as_non_accessable)
	addi    a6, a6, %lo(set_virtualM_stack_as_non_accessable)
	jalr	ra, a6, 0
	*/
	
	/* set virtualM stack as non-accessable */
	csrr	a6, CSR_MHARTID
	li	a5, 0x8
	mul	a6, a5, a6
	li	a5, TRUSTV_KERNEL_PAGE_4KB_PTE_VIRTUAL_M_MODE_STACK_START_PA + TRUSTV_VIRTUAL_M_MODE_STACK_PTE_OFFSET
	add	a6, a5, a6
	lw	a5, 0(a6)
	and	a5, a5, ~PTE_R 
	and	a5, a5, ~PTE_W
	sw	a5, 0(a6)
	sfence.vma
	
	li	a6, KERNEL_PHYSICAL_OFFSET
	sub	sp, sp, a6
	REG_L	sp, SBI_TRAP_REGS_OFFSET(sp)(sp)
	
	// RA store the correct physical return address
	add	ra, ra, a6
	csrw	CSR_MEPC, ra
	
	// a0 is return value, a1 is out_val
	mret
ENDPROC(ecall_trustV_exitVirtualM)

ENTRY(ecall_trustV_shield_mmio)
	// a0~a7 is reserved for monitor that a0~a5 is arg0~arg5, a6 is function id, a7 is extion id
	li	a6, TRUSTV_SHIELD_MMIO
	li	a7, TRUSTV_EXT
	ecall
	ret
ENDPROC(ecall_trustV_shield_mmio)

ENTRY(ecall_trustV_kernel_text_ro)
	// a0~a7 is reserved for monitor that a0~a5 is arg0~arg5, a6 is function id, a7 is extion id
	li	a6, TRUSTV_KERNEL_TEXT_RO
	li	a7, TRUSTV_EXT
	ecall
	ret
ENDPROC(ecall_trustV_kernel_text_ro)
