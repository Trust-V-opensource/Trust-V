#include <linux/linkage.h>
#include <asm-generic/export.h>
#include <asm/asm.h>
#include <asm/csr.h>

#ifdef CONFIG_TRUSTV
#include <asm/trustV.h>
#define TRUSTV_EXT			0x12345678
#define TRUSTV_EMUL_CSR_WRITE_SSTATUS	0x8
#define TRUSTV_SUM_SITE_TAG	0x5a500013

// func trustV_sbi_ecall
// a0~a7 : arg0, arg1, arg2, arg3, arg4, arg5, fid, ext
.macro TRUSTV_SBI_ECALL_EMUL_CSR_WRITE_SSATUS flag
	addi		sp, sp, -0x70
	c.sdsp		a0, 0x0(sp)
	c.sdsp		a1, 0x8(sp)
	c.sdsp		a2, 0x10(sp)
	c.sdsp		a3, 0x18(sp)
	c.sdsp		a4, 0x20(sp)
	c.sdsp		a5, 0x28(sp)
	c.sdsp		a6, 0x30(sp)
	c.sdsp		a7, 0x38(sp)
	c.sdsp		ra, 0x40(sp)
	c.sdsp		t0, 0x48(sp)
	c.sdsp		t1, 0x50(sp)
	c.sdsp		t2, 0x58(sp)
	c.sdsp		t3, 0x60(sp)
	c.sdsp		s0, 0x68(sp)	
 	
	mv		a0, \flag		// arg0
	la		a1, 0x0	// funcid
	li		a3, 0x0			// arg1 
	li		a4, 0x0			// ...
	li		a5, 0x0
	li		a6, TRUSTV_EMUL_CSR_WRITE_SSTATUS
	li		a7, TRUSTV_EXT
	ecall
	.4byte	TRUSTV_SUM_SITE_TAG
	
	c.ldsp		a0, 0x0(sp)
	c.ldsp		a1, 0x8(sp)
	c.ldsp		a2, 0x10(sp)
	c.ldsp		a3, 0x18(sp)
	c.ldsp		a4, 0x20(sp)
	c.ldsp		a5, 0x28(sp)
	c.ldsp		a6, 0x30(sp)
	c.ldsp		a7, 0x38(sp)
	c.ldsp		ra, 0x40(sp)
	c.ldsp		t0, 0x48(sp)
	c.ldsp		t1, 0x50(sp)
	c.ldsp		t2, 0x58(sp)
	c.ldsp		t3, 0x60(sp)
	c.ldsp		s0, 0x68(sp)	
	addi		sp, sp, 0x70
.endm
#endif

	.macro fixup op reg addr lbl
100:
	\op \reg, \addr
	.section __ex_table,"a"
	.balign RISCV_SZPTR
	RISCV_PTR 100b, \lbl
	.previous
	.endm

ENTRY(__asm_copy_to_user)
ENTRY(__asm_copy_from_user)

	/* Enable access to user memory */
#ifdef CONFIG_TRUSTV 
	li t6, FLAG_SET_SUM
	TRUSTV_SBI_ECALL_EMUL_CSR_WRITE_SSATUS t6
#else	
	li t6, SR_SUM
	csrs CSR_STATUS, t6
#endif

	add a3, a1, a2
	/* Use word-oriented copy only if low-order bits match */
	andi t0, a0, SZREG-1
	andi t1, a1, SZREG-1
	bne t0, t1, 2f

	addi t0, a1, SZREG-1
	andi t1, a3, ~(SZREG-1)
	andi t0, t0, ~(SZREG-1)
	/*
	 * a3: terminal address of source region
	 * t0: lowest XLEN-aligned address in source
	 * t1: highest XLEN-aligned address in source
	 */
	bgeu t0, t1, 2f
	bltu a1, t0, 4f
1:
	fixup REG_L, t2, (a1), 10f
	fixup REG_S, t2, (a0), 10f
	addi a1, a1, SZREG
	addi a0, a0, SZREG
	bltu a1, t1, 1b
2:
	bltu a1, a3, 5f

3:
	/* Disable access to user memory */
#ifdef CONFIG_TRUSTV
	li t6, FLAG_CLEAR_SUM
	TRUSTV_SBI_ECALL_EMUL_CSR_WRITE_SSATUS t6
#else	
	csrc CSR_STATUS, t6
#endif
	li a0, 0
	ret
4: /* Edge case: unalignment */
	fixup lbu, t2, (a1), 10f
	fixup sb, t2, (a0), 10f
	addi a1, a1, 1
	addi a0, a0, 1
	bltu a1, t0, 4b
	j 1b
5: /* Edge case: remainder */
	fixup lbu, t2, (a1), 10f
	fixup sb, t2, (a0), 10f
	addi a1, a1, 1
	addi a0, a0, 1
	bltu a1, a3, 5b
	j 3b
ENDPROC(__asm_copy_to_user)
ENDPROC(__asm_copy_from_user)
EXPORT_SYMBOL(__asm_copy_to_user)
EXPORT_SYMBOL(__asm_copy_from_user)


ENTRY(__clear_user)

	/* Enable access to user memory */
#ifdef CONFIG_TRUSTV
	li t6, FLAG_SET_SUM
	TRUSTV_SBI_ECALL_EMUL_CSR_WRITE_SSATUS t6
#else	
	li t6, SR_SUM
	csrs CSR_STATUS, t6
#endif



	add a3, a0, a1
	addi t0, a0, SZREG-1
	andi t1, a3, ~(SZREG-1)
	andi t0, t0, ~(SZREG-1)
	/*
	 * a3: terminal address of target region
	 * t0: lowest doubleword-aligned address in target region
	 * t1: highest doubleword-aligned address in target region
	 */
	bgeu t0, t1, 2f
	bltu a0, t0, 4f
1:
	fixup REG_S, zero, (a0), 11f
	addi a0, a0, SZREG
	bltu a0, t1, 1b
2:
	bltu a0, a3, 5f

3:
	/* Disable access to user memory */
#ifdef CONFIG_TRUSTV
	li t6, FLAG_CLEAR_SUM
	TRUSTV_SBI_ECALL_EMUL_CSR_WRITE_SSATUS t6
#else	
	csrs CSR_STATUS, t6
#endif
	li a0, 0
	ret
4: /* Edge case: unalignment */
	fixup sb, zero, (a0), 11f
	addi a0, a0, 1
	bltu a0, t0, 4b
	j 1b
5: /* Edge case: remainder */
	fixup sb, zero, (a0), 11f
	addi a0, a0, 1
	bltu a0, a3, 5b
	j 3b
ENDPROC(__clear_user)
EXPORT_SYMBOL(__clear_user)

	.section .fixup,"ax"
	.balign 4
	/* Fixup code for __copy_user(10) and __clear_user(11) */
10:
	/* Disable access to user memory */
#ifdef CONFIG_TRUSTV
	li t6, FLAG_CLEAR_SUM
	TRUSTV_SBI_ECALL_EMUL_CSR_WRITE_SSATUS t6
#else	
	csrc CSR_STATUS, t6
#endif
	mv a0, a2
	ret
11:
#ifdef CONFIG_TRUSTV
	li t6, FLAG_CLEAR_SUM
	TRUSTV_SBI_ECALL_EMUL_CSR_WRITE_SSATUS t6
#else	
	csrc CSR_STATUS, t6
#endif
	mv a0, a1
	ret
	.previous
