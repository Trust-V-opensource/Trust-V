/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2020 Western Digital Corporation or its affiliates.
 *
 * Authors:
 *   Anup Patel <anup.patel@wdc.com>
 *   Atish Patra <atish.patra@wdc.com>
 */

#include <sbi/riscv_asm.h>
#include <sbi/sbi_ecall.h>
#include <sbi/sbi_ecall_interface.h>
#include <sbi/sbi_error.h>
#include <sbi/sbi_hart.h>
#include <sbi/sbi_ipi.h>
#include <sbi/sbi_system.h>
#include <sbi/sbi_timer.h>
#include <sbi/sbi_tlb.h>
#include <sbi/sbi_trap.h>
#include <sbi/sbi_types.h>

//TRUSTV
#include "pmp.h"
#include <trustV.h>
#ifdef CONFIG_TRUSTV
#include <sbi/sbi_console.h>
#include <sbi/sbi_string.h>
#include <string.h>
#include <sbi/sbi_platform.h>
#include "hmac_sha3/hmac_sha3.h"
#include "enclave.h"
#include "sm.h"

extern struct enclave enclaves[];
extern int cpu_get_enclave_id();
#define PTE_RWX_MASKING 0xE
#define PTE_D_MASKING 0x80
#define PTE_A_MASKING 0x40
#define PTE_U_MASKING 0x10
#define PTE_X_MASKING 0x8
#define PTE_W_MASKING 0x4
#define PTE_R_MASKING 0x2
#define PTE_V_MASKING 0x1

#define PTE_PPN_MASKING 0x003FFFFFFFFFFC00
#define PTE_PPN_SHIFT 10
#define PTE_PPN_SIZE 9
#define PTE_PPN_NEXT_ENTRY_SHIFT 12
#define PTE_PPN(prev_pgd) ((prev_pgd & PTE_PPN_MASKING) >> PTE_PPN_SHIFT)
#define PTE_VPN2_SHIFT 30
#define PTE_VPN1_SHIFT 21
#define PTE_VPN0_SHIFT 12
#define PTE_VPN_OFFSET 3
#define PTE_VPN2_MASKING 0x0000007FC0000000
#define PTE_VPN1_MASKING 0x000000003FE00000
#define PTE_VPN0_MASKING 0x00000000001FF000
#define PTE_VPN2(virt_addr) (((long int)(virt_addr) & PTE_VPN2_MASKING) >> PTE_VPN2_SHIFT)
#define PTE_VPN1(virt_addr) (((long int)(virt_addr) & PTE_VPN1_MASKING) >> PTE_VPN1_SHIFT)
#define PTE_VPN0(virt_addr) (((long int)(virt_addr) & PTE_VPN0_MASKING) >> PTE_VPN0_SHIFT)
#define PTE_OFFSET_MASKING 0x0000000000000FFF
#define PTE_OFFSET(virt_addr) (((long int)virt_addr & PTE_OFFSET_MASKING))
#define PGD_1GB_PHYS_ADDR(ppn, virt_addr) ((ppn << PTE_PPN_NEXT_ENTRY_SHIFT) | (PTE_VPN2(virt_addr) << PTE_VPN_OFFSET))
#define PTE_2MB_PHYS_ADDR(ppn, virt_addr) ((ppn << PTE_PPN_NEXT_ENTRY_SHIFT) | (PTE_VPN1(virt_addr) << PTE_VPN_OFFSET))
#define PTE_4KB_PHYS_ADDR(ppn, virt_addr) ((ppn << PTE_PPN_NEXT_ENTRY_SHIFT) | (PTE_VPN0(virt_addr) << PTE_VPN_OFFSET))
#define PTR_1GB_PHYS_ADDR(pgd, virt_addr) (((pgd >> (PTE_PPN_SHIFT + PTE_PPN_SIZE*2)) << PTE_VPN2_SHIFT) | (PTE_VPN1((long int)virt_addr) << PTE_VPN1_SHIFT) | (PTE_VPN0((long int)virt_addr) << PTE_VPN0_SHIFT) | (PTE_OFFSET((long int)virt_addr)))
#define PTR_2MB_PHYS_ADDR(pgd, virt_addr) (((pgd >> (PTE_PPN_SHIFT + PTE_PPN_SIZE)) << PTE_VPN1_SHIFT) | (PTE_VPN0((long int)virt_addr) << PTE_VPN0_SHIFT) | (PTE_OFFSET((long int)virt_addr)))
#define PTR_4KB_PHYS_ADDR(pgd, virt_addr) (((pgd >> PTE_PPN_SHIFT) << PTE_VPN0_SHIFT) | PTE_OFFSET((long int)virt_addr))

#define RETURN_PTE		1
#define RETURN_PHYSADDR	2

// return invalid pointer instead of error code because page walking function's return type is phys_addr_t*
#define RETURN_ERROR_INVALID_PTE (void*)0xFFFFFFFFFFFFFFFF
#define RETURN_ERROR_INVALID_RETURN_TYPE (void*)0xFFFFFFFFFFFFFFFE

#define CHAR_DOT 0x2E	// ASCII CODE OF DOT
#define READ 0x1
#define WRITE 0x2

unsigned char* monitor_block_data_buffer = (unsigned char*)TRUSTV_SECURE_IO_BUFFER_MONITOR_START;

#define MAX_ENCLAVES     16
#define ENCLAVE_HASH_LEN 64

#define TRUSTV_KDF_LABEL_MAX_LEN	16
#define TRUSTV_ENCLAVE_KEY_LABEL	"ENCLAVE_KEY"
#define TRUSTV_ENCLAVE_IV_LABEL		"ENCLAVE_IV"

// Derive an enclave secret : HMAC_SHA3(DRK, enclave hash || static label)
// The DRK is located at the head of monitor_block_data_buffer
static void trustV_derive_enclave_secret(int enclave_id, const char *label, unsigned char *hmac_out)
{
	unsigned char msg[ENCLAVE_HASH_LEN + TRUSTV_KDF_LABEL_MAX_LEN];
	size_t label_len = sbi_strlen(label);

	memcpy(msg, enclaves[enclave_id].hash, ENCLAVE_HASH_LEN);
	memcpy(msg + ENCLAVE_HASH_LEN, label, label_len);

	hmac_sha3((unsigned char *)monitor_block_data_buffer, 32, msg, ENCLAVE_HASH_LEN + label_len, hmac_out);
}

#define SWAPPER_PG_DIR_ADDR 0x8deea000
#define FIXMAP_PMD 0x8dee6000
#define FIXMAP_PTE 0x8dee8000

struct mapping_table {
    u8 hash[MAX_ENCLAVES][ENCLAVE_HASH_LEN];
};

static struct mapping_table map_table;

static void dump_hash_hex(const u8 *h)
{
    int j;

    for (j = 0; j < ENCLAVE_HASH_LEN; j++)
        sbi_printf("%02x", h[j]);
}

static inline bool hash_is_all_zero(const u8 *h)
{
    int i;
    for (i = 0; i < ENCLAVE_HASH_LEN; i++) {
        if (h[i] != 0)
            return false;
    }
    return true;
}

static void dump_mapping_table(void)
{
    int i;

    for (i = 0; i < MAX_ENCLAVES; i++) {
        const u8 *h = map_table.hash[i];

        if (hash_is_all_zero(h)) {
            sbi_printf("TRUSTV: trusted storage -> mapping table entry[%d]: unused\n", i);
        } else {
		sbi_printf("TRUSTV: trusted storage -> mapping table entry[%d] hash value: ", i);
		dump_hash_hex(h);
		sbi_printf("\n");
        }
    }
}

static inline bool hash_equal(const u8 *a, const u8 *b)
{
    return memcmp(a, b, ENCLAVE_HASH_LEN) == 0;
}

static int mapping_table_lookup_and_insert(const u8 *hash, bool *updated)
{
    int i;
    int empty_idx = -1;

    *updated = false;

    for (i = 0; i < MAX_ENCLAVES; i++) {
        const u8 *entry = map_table.hash[i];

        if (hash_is_all_zero(entry)) {
            if (empty_idx < 0)
                empty_idx = i;
            continue;
        }

        if (hash_equal(entry, hash)) {
            /* existing entry */
            return i;
        }
    }

    if (empty_idx >= 0) {
        memcpy(map_table.hash[empty_idx], hash, ENCLAVE_HASH_LEN);
        *updated = true;   /* mapping table changed */
        return empty_idx;
    }

    return -1;
}

static int mapping_table_lookup_and_release(const u8 *hash)
{
    int i;

    for (i = 0; i < MAX_ENCLAVES; i++) {
        u8 *entry = map_table.hash[i];

        if (hash_equal(entry, hash)) {
            /* found: clear the entry (release) */
            memset(entry, 0, ENCLAVE_HASH_LEN);
            return i;
        }
    }

    /* not found */
    return -1;
}

__attribute__((noinline)) void sbi_ecall_trustV_debug_point(){
	__asm__ __volatile__ ("nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t");
}

inline __attribute__((always_inline)) void local_flush_tlb_all(){
	__asm__ __volatile__ ("sfence.vma" : : : "memory");	//local_flush_tlb_all();
}

inline __attribute__((always_inline)) void local_flush_icache_all(){
	__asm__ __volatile__ ("fence.i" : : : "memory");	//local_flush_icache_all();
}

inline __attribute__((always_inline)) void local_flush_tlb_and_icache_all(){
	__asm__ __volatile__ ("sfence.vma" : : : "memory");	//local_flush_tlb_all();
	__asm__ __volatile__ ("fence.i" : : : "memory");	//local_flush_icache_all();
}

inline __attribute__((always_inline)) void set_mstatus_mpp_to_u(){
	unsigned long csr_mstatus = csr_read(CSR_MSTATUS);
	csr_mstatus = csr_mstatus & ~SR_MPP;
	csr_write(CSR_MSTATUS, csr_mstatus);
}
inline __attribute__((always_inline)) void set_mstatus_mpp_to_s(){
	unsigned long csr_mstatus = csr_read(CSR_MSTATUS);
	csr_mstatus = csr_mstatus & ~SR_MPP;
	csr_write(CSR_MSTATUS, csr_mstatus);
	csr_set(CSR_MSTATUS, SR_MPP_S);
}	

inline __attribute__((always_inline)) void set_sum(){
	unsigned long csr_mstatus = csr_read(CSR_MSTATUS);
	csr_mstatus = csr_mstatus | SR_SUM;
	csr_write(CSR_MSTATUS, csr_mstatus);
}

inline __attribute__((always_inline)) void clear_sum(){
	unsigned long csr_mstatus = csr_read(CSR_MSTATUS);
	csr_mstatus = csr_mstatus & ~SR_SUM;
	csr_write(CSR_MSTATUS, csr_mstatus);
}

inline __attribute__((always_inline)) void set_fs(){
	unsigned long csr_mstatus = csr_read(CSR_MSTATUS);
	csr_mstatus = csr_mstatus | SR_FS;
	csr_write(CSR_MSTATUS, csr_mstatus);
}

inline __attribute__((always_inline)) void clear_fs(){
	unsigned long csr_mstatus = csr_read(CSR_MSTATUS);
	csr_mstatus = csr_mstatus & ~SR_FS;
	csr_write(CSR_MSTATUS, csr_mstatus);
}

inline __attribute__((always_inline)) void set_sie(){
	unsigned long csr_mstatus = csr_read(CSR_MSTATUS);
	csr_mstatus = csr_mstatus | SR_SIE;
	csr_write(CSR_MSTATUS, csr_mstatus);
}

inline __attribute__((always_inline)) void clear_sie(){
	unsigned long csr_mstatus = csr_read(CSR_MSTATUS);
	csr_mstatus = csr_mstatus & ~SR_SIE;
	csr_write(CSR_MSTATUS, csr_mstatus);
}

inline __attribute__((always_inline)) void set_pte_user_bit(phys_addr_t *pte){
	*pte = *pte | PTE_U;
	local_flush_tlb_all();
}

inline __attribute__((always_inline)) void set_read_only(phys_addr_t *pte){
	*pte = ((*pte | PTE_R) & ~PTE_W) & ~PTE_X;
	local_flush_tlb_all();
}

inline __attribute__((always_inline)) void set_pte_rw_bit(phys_addr_t *pte){
	*pte = *pte | PTE_R | PTE_W;
	local_flush_tlb_all();
}

inline __attribute__((always_inline)) void clear_pte_rw_bit(phys_addr_t *pte){
	*pte = ((*pte & ~PTE_R) & ~PTE_W);
	local_flush_tlb_all();
}

inline __attribute__((always_inline)) void set_mprv(){
	csr_set(CSR_MSTATUS, MSTATUS_MPRV);
}

inline __attribute__((always_inline)) void clear_mprv(){
	csr_clear(CSR_MSTATUS, MSTATUS_MPRV);
}

phys_addr_t* trustV_riscv_sv39_page_walking(virt_addr_t *virt_addr, unsigned int *page_size, int ret_type, int print_log){
	phys_addr_t *pgd_1gb_phys; 	// type u64
	phys_addr_t *pte_2mb_phys;
	phys_addr_t *pte_4kb_phys;
	unsigned long ppn;
	phys_addr_t *phys_addr;
	
	#ifdef CONFIG_TRUSTV_DEBUG
	if(print_log == true)
		sbi_printf("#########TRUSTV: virt_addr : 0x%llx\n", (unsigned long long)virt_addr);
	#endif
		
	ppn = csr_read(CSR_SATP) & SATP32_PPN;
	pgd_1gb_phys = (phys_addr_t*)PGD_1GB_PHYS_ADDR(ppn, virt_addr);
	
	#ifdef CONFIG_TRUSTV_DEBUG
	virt_addr_t *pgd_1gb_virt;
	virt_addr_t *pte_2mb_virt;	// type unsigned long
	virt_addr_t *pte_4kb_virt;
	
	pgd_1gb_virt = (__va(pgd_1gb_phys));
	if(print_log == true){
		sbi_printf("\nTRUSTV: ====================================\n");
		sbi_printf("TRUSTV: page walking start\n");
		sbi_printf("TRUSTV: virt_addr(0x%lx)\n\n", (unsigned long int)virt_addr);
		sbi_printf("TRUSTV: 1GB phys addr: 0x%lx\n", (unsigned long int)pgd_1gb_phys);
		sbi_printf("TRUSTV: 1GB virt : 0x%lx\n", (unsigned long int)pgd_1gb_virt);
		sbi_printf("TRUSTV: 1GB val : 0x%lx\n\n", *pgd_1gb_phys);
	}
	#endif
	
	if((*pgd_1gb_phys & PTE_V_MASKING) == 0){
		#ifdef CONFIG_TRUSTV_DEBUG
		if(print_log == true)
			sbi_printf("TRUSTV: 1GB PTE (0x%llx) is invalid\n", (unsigned long long)pgd_1gb_phys);
		#endif
		
		return RETURN_ERROR_INVALID_PTE;	
	}
	
	if((*pgd_1gb_phys & PTE_RWX_MASKING) != 0){
		#ifdef CONFIG_TRUSTV_DEBUG
		if(print_log == true)
			sbi_printf("TRUSTV: 1GB pte is leaf\n");
		#endif
		phys_addr = (phys_addr_t*)PTR_1GB_PHYS_ADDR(*pgd_1gb_phys, virt_addr);
		#ifdef CONFIG_TRUSTV_DEBUG
		if(print_log == true)
			sbi_printf("TRUSTV: virt_addr(0x%lx) is mapped to phys_addr(0x%lx), val : 0x%lx\n\n", (unsigned long int)virt_addr, (unsigned long int)phys_addr, *phys_addr);
		#endif
		*page_size = SIZE_1GB;
		
		if(ret_type == RETURN_PTE)
			return pgd_1gb_phys;
		else if(ret_type == RETURN_PHYSADDR)
			return phys_addr;
		else{
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: invalid return type\n");
			#endif
			return RETURN_ERROR_INVALID_RETURN_TYPE;
		}
	} else{
		ppn = PTE_PPN(*pgd_1gb_phys);
		pte_2mb_phys = (phys_addr_t*)PTE_2MB_PHYS_ADDR(ppn, virt_addr);
		#ifdef CONFIG_TRUSTV_DEBUG
		pte_2mb_virt = (__va(pte_2mb_phys));
		if(print_log == true){
			sbi_printf("TRUSTV: 2MB pte phys addr: 0x%lx\n", (unsigned long int)pte_2mb_phys);
			sbi_printf("TRUSTV: 2MB pte virt : 0x%lx\n", (unsigned long int)pte_2mb_virt);
			sbi_printf("TRUSTV: 2MB pte val : 0x%lx\n\n", *pte_2mb_phys);
		}
		#endif
		
		if((*pte_2mb_phys & PTE_V_MASKING) == 0){
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: 2MB PTE (0x%llx) is invalid\n", (unsigned long long)pte_2mb_phys);
			#endif
			
			return RETURN_ERROR_INVALID_PTE;	
		}
		
		if((*pte_2mb_phys & PTE_RWX_MASKING) != 0){
			#ifdef CONFIG_TRUSTV_DEBUG
			if(print_log == true)
				sbi_printf("TRUSTV: 2MB pte is leaf\n");
			#endif
			phys_addr = (phys_addr_t*)PTR_2MB_PHYS_ADDR(*pte_2mb_phys, virt_addr);
			#ifdef CONFIG_TRUSTV_DEBUG
			if(print_log == true)
				sbi_printf("TRUSTV: virt_addr(0x%lx) is mapped to phys_addr(0x%lx), val : 0x%lx\n\n", (unsigned long int)virt_addr, (unsigned long int)phys_addr, *phys_addr);
			#endif
			*page_size = SIZE_2MB;
			
			if(ret_type == RETURN_PTE)
				return pte_2mb_phys;
			else if(ret_type == RETURN_PHYSADDR)
				return phys_addr;
			else{
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: invalid return type\n");
				#endif
				return RETURN_ERROR_INVALID_RETURN_TYPE;
			}
		} else{
			ppn = PTE_PPN(*pte_2mb_phys);
			pte_4kb_phys = (phys_addr_t*)PTE_4KB_PHYS_ADDR(ppn, virt_addr);
			#ifdef CONFIG_TRUSTV_DEBUG
			pte_4kb_virt = (__va(pte_4kb_phys));
			if(print_log == true){
				sbi_printf("TRUSTV: 4KB pte phys addr: 0x%lx\n", (unsigned long int)pte_4kb_phys);
				sbi_printf("TRUSTV: 4KB pte virt : 0x%lx\n",(unsigned long int) pte_4kb_virt);
				sbi_printf("TRUSTV: 4KB pte val : 0x%lx\n", *pte_4kb_phys);
			}
			#endif
			
			if((*pte_4kb_phys & PTE_V_MASKING) == 0){
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: 4KB PTE (0x%llx) is invalid\n", (unsigned long long)pte_4kb_phys);
				#endif
				
				return RETURN_ERROR_INVALID_PTE;	
			}
			#ifdef CONFIG_TRUSTV_DEBUG
			if(print_log == true)
				sbi_printf("TRUSTV: 4KB pte is leaf\n\n");
			#endif
			phys_addr = (phys_addr_t*)PTR_4KB_PHYS_ADDR(*pte_4kb_phys, virt_addr);
			#ifdef CONFIG_TRUSTV_DEBUG
			if(print_log == true)
				sbi_printf("TRUSTV: virt_addr(0x%lx) is mapped to phys_addr(0x%lx), val : 0x%lx\n\n", (unsigned long int)virt_addr, (unsigned long int)phys_addr, *phys_addr);
			#endif
			*page_size = SIZE_4KB;
			
			if(ret_type == RETURN_PTE)
				return pte_4kb_phys;
			else if(ret_type == RETURN_PHYSADDR)
				return phys_addr;
			else{
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: invalid return type\n");
				#endif
				return RETURN_ERROR_INVALID_RETURN_TYPE;
			}
		}
	}
}

void mapping_secure_io_buffer_4kb(int enclave_id){
	// Mapping secure io buffer for an enclave
	phys_addr_t *pgd_1gb_phys; 	// type u64
	phys_addr_t *pte_2mb_phys;
	phys_addr_t *pte_4kb_phys;
	unsigned long ppn;
	unsigned long page_2mb_addr = TRUSTV_TEMP_ENCLAVE_PAGE_2MB_PTE_MAPPING_SECURE_IO_BUFFER_ADDR;
	unsigned long page_4KB_addr = TRUSTV_TEMP_ENCLAVE_PAGE_4KB_PTE_MAPPING_SECURE_IO_BUFFER_ADDR;

	if(enclave_id<0 || enclave_id>15){
		sbi_printf("TRUSTV: fatal error\n");
		phys_addr_t *create_panic = 0x0;
		*create_panic = 0x0;
	}
		
		
	#ifdef CONFIG_TRUSTV_DEBUG
	phys_addr_t *temp_phys_addr;
	#endif

	virt_addr_t* virt_addr = (virt_addr_t*)(TRUSTV_SECURE_IO_BUFFER_START + (SIZE_4KB * (enclave_id + 1)));
	phys_addr_t *phys_addr = (phys_addr_t*)virt_addr;
	
	// virt_addr == phys_addr == 0x140200000
	
	#ifdef CONFIG_TRUSTV_DEBUG
	sbi_printf("\nTRUSTV: ====================================\n");
	sbi_printf("TRUSTV: create temporary 4KB mapping\n");
	sbi_printf("TRUSTV: virt_addr : 0x%llx\n", (unsigned long long)virt_addr);
	#endif
	
	ppn = csr_read(CSR_SATP) & SATP32_PPN;
	pgd_1gb_phys = (phys_addr_t*)PGD_1GB_PHYS_ADDR(ppn, virt_addr);
	#ifdef CONFIG_TRUSTV_DEBUG
	sbi_printf("TRUSTV: 1GB phys addr: 0x%lx\n", (unsigned long int)pgd_1gb_phys);
	sbi_printf("TRUSTV: 1GB val : 0x%lx\n\n", *pgd_1gb_phys);
	#endif
	if((*pgd_1gb_phys & PTE_V_MASKING) == 0){
		#ifdef CONFIG_TRUSTV_DEBUG
		sbi_printf("TRUSTV: 1GB PTE (0x%llx) is invalid\n", (unsigned long long)pgd_1gb_phys);
		#endif
		*pgd_1gb_phys = ((page_2mb_addr >> PTE_PPN_NEXT_ENTRY_SHIFT) << PTE_PPN_SHIFT) | PTE_V_MASKING;
		local_flush_tlb_and_icache_all();
		#ifdef CONFIG_TRUSTV_DEBUG
		sbi_printf("TRUSTV: create 1GB PTE 0x%llx (val 0x%llx)\n", (unsigned long long)pgd_1gb_phys, (unsigned long long)*pgd_1gb_phys);
		#endif
		
		return mapping_secure_io_buffer_4kb(enclave_id);
	}
	
	if((*pgd_1gb_phys & PTE_RWX_MASKING) != 0){
		#ifdef CONFIG_TRUSTV_DEBUG
		sbi_printf("TRUSTV: 1GB pte is leaf\n");
		temp_phys_addr = (phys_addr_t*)PTR_1GB_PHYS_ADDR(*pgd_1gb_phys, virt_addr);
		sbi_printf("TRUSTV: virt_addr(0x%lx) is mapped to phys_addr(0x%lx), val : 0x%lx\n", (unsigned long int)virt_addr, (unsigned long int)phys_addr, *phys_addr);
		#endif
	} else{
		ppn = PTE_PPN(*pgd_1gb_phys);
		pte_2mb_phys = (phys_addr_t*)PTE_2MB_PHYS_ADDR(ppn, virt_addr);
		#ifdef CONFIG_TRUSTV_DEBUG
		sbi_printf("TRUSTV: 2MB pte phys addr: 0x%lx\n", (unsigned long int)pte_2mb_phys);
		sbi_printf("TRUSTV: 2MB pte val : 0x%lx\n\n", *pte_2mb_phys);
		#endif
		
		if((*pte_2mb_phys & PTE_V_MASKING) == 0){
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: 2MB PTE (0x%llx) is invalid\n", (unsigned long long)pte_2mb_phys);
			#endif
			*pte_2mb_phys = ((page_4KB_addr >> PTE_PPN_NEXT_ENTRY_SHIFT) << PTE_PPN_SHIFT) | PTE_V_MASKING;
			local_flush_tlb_and_icache_all();
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: create 2MB PTE 0x%llx (val 0x%llx)\n", (unsigned long long)pte_2mb_phys, (unsigned long long)*pte_2mb_phys);
			#endif
					
			return mapping_secure_io_buffer_4kb(enclave_id);	
		}
		
		if((*pte_2mb_phys & PTE_RWX_MASKING) != 0){
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: 2MB pte is leaf\n");
			temp_phys_addr = (phys_addr_t*)PTR_2MB_PHYS_ADDR(*pte_2mb_phys, virt_addr);
			sbi_printf("TRUSTV: virt_addr(0x%lx) is mapped to phys_addr(0x%lx), val : 0x%lx\n", (unsigned long int)virt_addr, (unsigned long int)phys_addr, *phys_addr);
			#endif
		} else{
			ppn = PTE_PPN(*pte_2mb_phys);
			pte_4kb_phys = (phys_addr_t*)PTE_4KB_PHYS_ADDR(ppn, virt_addr);
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: 4KB pte phys addr: 0x%lx\n", (unsigned long int)pte_4kb_phys);
			sbi_printf("TRUSTV: 4KB pte val : 0x%lx\n", *pte_4kb_phys);
			#endif
			if((*pte_4kb_phys & PTE_V_MASKING) == 0){
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: 4KB PTE (0x%llx) is invalid\n", (unsigned long long)pte_4kb_phys);
				#endif
				
				*pte_4kb_phys = (((unsigned long)(phys_addr) >> PTE_PPN_NEXT_ENTRY_SHIFT) << PTE_PPN_SHIFT) | PTE_V_MASKING |  PTE_D_MASKING | PTE_A_MASKING | PTE_U_MASKING | PTE_R_MASKING | PTE_W_MASKING;
				local_flush_tlb_and_icache_all();
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: create 4KB PTE 0x%llx (val 0x%llx)\n", (unsigned long long)pte_4kb_phys, (unsigned long long)*pte_4kb_phys);
				#endif
				
				return mapping_secure_io_buffer_4kb(enclave_id);		
			}
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: 4KB pte is leaf\n\n");
			temp_phys_addr = (phys_addr_t*)PTR_4KB_PHYS_ADDR(*pte_4kb_phys, virt_addr);
			sbi_printf("TRUSTV: virt_addr(0x%lx) is mapped to phys_addr(0x%lx), val : 0x%lx\n", (unsigned long int)virt_addr, (unsigned long int)temp_phys_addr, *temp_phys_addr);
			#endif
		}
	}
}

void unmapping_secure_io_buffer_4kb(int enclave_id){	
	virt_addr_t* virt_addr = (virt_addr_t*)(TRUSTV_SECURE_IO_BUFFER_START + (SIZE_4KB * (enclave_id + 1)));
	
	#ifdef CONFIG_TRUSTV_DEBUG
	sbi_printf("\nTRUSTV: ====================================\n");
	sbi_printf("TRUSTV: remove temporary 4KB mapping\n");
	sbi_printf("TRUSTV: virt_addr : 0x%llx\n", (unsigned long long)virt_addr);
	#endif
	
	unsigned int page_size = 0;
	phys_addr_t *temp_pte = trustV_riscv_sv39_page_walking(virt_addr, &page_size, RETURN_PTE, true);
	*temp_pte = 0;
}

void set_page_user(virt_addr_t *virt_addr, unsigned long long shield_size){
	#ifdef CONFIG_TRUSTV_DEBUG
	sbi_printf("TRUSTV: %s\n", __func__);
	#endif

	// set page to User page
	int i=0;
	unsigned int page_size = 0;
	phys_addr_t *temp_pte = trustV_riscv_sv39_page_walking(virt_addr, &page_size, RETURN_PTE, true);
	#ifdef CONFIG_TRUSTV_DEBUG
	sbi_printf("TRUSTV: %s, page size : %x\n", __func__, page_size);
	sbi_printf("TRUSTV: %s, shield_size : %llx\n", __func__, shield_size);
	#endif
	if(temp_pte == RETURN_ERROR_INVALID_PTE || temp_pte == RETURN_ERROR_INVALID_RETURN_TYPE)
		return;
	
	if(page_size > shield_size){
		#ifdef CONFIG_TRUSTV_DEBUG
		sbi_printf("TRUSTV: %s, before pte : %llx(%lx)\n", __func__, (unsigned long long )temp_pte, *temp_pte);	
		#endif
		set_pte_user_bit(temp_pte);
		#ifdef CONFIG_TRUSTV_DEBUG
		sbi_printf("TRUSTV: %s, after pte : %llx(%lx)\n", __func__, (unsigned long long )temp_pte, *temp_pte);
		#endif		
	}
	else{
		for(i=0; i<shield_size/page_size; i++){
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: %s, before pte : %llx(%lx)\n", __func__, (unsigned long long )temp_pte, *temp_pte);	
			#endif
			set_pte_user_bit(temp_pte);
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: %s, after pte : %llx(%lx)\n", __func__, (unsigned long long )temp_pte, *temp_pte);
			#endif
			temp_pte++;
		}
	}
	#ifdef CONFIG_TRUSTV_DEBUG
	sbi_printf("\n\n");
	#endif
}

void set_page_readonly(virt_addr_t *virt_addr, unsigned long long shield_size){
	#ifdef CONFIG_TRUSTV_DEBUG
	sbi_printf("TRUSTV: %s\n", __func__);
	#endif
	
	// set page to Read-Only
	int i=0;
	unsigned int page_size = 0;
	phys_addr_t *temp_pte = trustV_riscv_sv39_page_walking(virt_addr, &page_size, RETURN_PTE, true);
	#ifdef CONFIG_TRUSTV_DEBUG
	sbi_printf("TRUSTV: %s, page size : 0x%x\n", __func__, page_size);
	sbi_printf("TRUSTV: %s, shield_size : 0x%llx\n", __func__, shield_size);
	#endif
	if(temp_pte == RETURN_ERROR_INVALID_PTE || temp_pte == RETURN_ERROR_INVALID_RETURN_TYPE)
		return;
	for(i=0; i<shield_size/page_size; i++){
		#ifdef CONFIG_TRUSTV_DEBUG
		sbi_printf("TRUSTV: %s, before pte : 0x%llx(0x%lx)\n", __func__, (unsigned long long )temp_pte, *temp_pte);	
		#endif
		set_read_only(temp_pte);
		#ifdef CONFIG_TRUSTV_DEBUG
		sbi_printf("TRUSTV: %s, after pte : 0x%llx(0x%lx)\n", __func__, (unsigned long long )temp_pte, *temp_pte);
		#endif
		temp_pte++;
	}
	#ifdef CONFIG_TRUSTV_DEBUG
	sbi_printf("\n\n");
	#endif
}

void set_4kb_page_accessible(virt_addr_t *virt_addr){	
	unsigned int page_size = 0;
	phys_addr_t *temp_pte = trustV_riscv_sv39_page_walking(virt_addr, &page_size, RETURN_PTE, false);
	
	if(temp_pte == RETURN_ERROR_INVALID_PTE || temp_pte == RETURN_ERROR_INVALID_RETURN_TYPE)
		return;		

	/* The walker returns whichever entry maps virt_addr, and that may be a
	 * 2 MB or 1 GB leaf. Touching the R/W bits of such a leaf rewrites the
	 * mapping of the whole leaf, not of one 4 KB page. */
	if(page_size != SIZE_4KB){
		sbi_printf("TRUSTV: 0x%llx is mapped by a 0x%x byte leaf, not a 4 KB page\n",
			   (unsigned long long)virt_addr, page_size);
		return;
	}

	set_pte_rw_bit(temp_pte);
}

void set_4kb_page_non_accessible(virt_addr_t *virt_addr){
	unsigned int page_size = 0;
	phys_addr_t *temp_pte = trustV_riscv_sv39_page_walking(virt_addr, &page_size, RETURN_PTE, false);
	
	if(temp_pte == RETURN_ERROR_INVALID_PTE || temp_pte == RETURN_ERROR_INVALID_RETURN_TYPE)
		return;

	/* clear_pte_rw_bit() clears R as well as W. On a 2 MB or 1 GB leaf that
	 * leaves V set with R/W/X all cleared, which the hardware reads as a
	 * pointer to the next level while the PPN still points at data. The whole
	 * leaf then faults on every access for the rest of the boot. */
	if(page_size != SIZE_4KB){
		sbi_printf("TRUSTV: 0x%llx is mapped by a 0x%x byte leaf, not a 4 KB page\n",
			   (unsigned long long)virt_addr, page_size);
		return;
	}

	clear_pte_rw_bit(temp_pte);
}

void set_virtualM_stack_as_accessible(int current_hart_id){	
	virt_addr_t* virt_addr = __va(TRUSTV_VIRTUAL_M_MODE_STACK_START + current_hart_id * 0x1000);
	set_4kb_page_accessible(virt_addr);
}

void set_secure_io_buffer_as_accessible(int requester){
	virt_addr_t* virt_addr;
	int enclave_id = cpu_get_enclave_id();
	
	if(requester<0 || requester>16){	// 0~15 is enclave id, 16 is SECURE MONITOR
		sbi_printf("TRUSTV: fatal error\n");
		phys_addr_t *create_panic = 0x0;
		*create_panic = 0x0;
	}
	if(enclave_id < 0 || enclave_id >= MAX_ENCLAVES){
		sbi_printf("TRUSTV: no valid enclave context (id %d)\n", enclave_id);
		return;
	}
	if(requester == SECURE_MONITOR){
		virt_addr = (virt_addr_t*)(__va(TRUSTV_SECURE_IO_BUFFER_START));
	}
	else{
		virt_addr = (virt_addr_t*)(__va(TRUSTV_SECURE_IO_BUFFER_START + (SIZE_4KB * (enclave_id + 1))));
	}
	
	unsigned long long current_enclave_satp = csr_read(CSR_SATP);
	
	unsigned long long kernel_satp = enclaves[enclave_id].threads[0].prev_csrs.satp;
	csr_write(CSR_SATP, kernel_satp);
	
	set_4kb_page_accessible(virt_addr);
	
	csr_write(CSR_SATP, current_enclave_satp);
}

void set_secure_io_buffer_as_non_accessible(int requester){
	virt_addr_t* virt_addr;
	int enclave_id = cpu_get_enclave_id();
	
	if(requester<0 || requester>16){	// 0~15 is enclave id, 16 is SECURE MONITOR
		sbi_printf("TRUSTV: fatal error\n");
		phys_addr_t *create_panic = 0x0;
		*create_panic = 0x0;
	}

	/* enclave_id indexes enclaves[] and selects the page table the walk runs
	 * under. A stale id left behind by a killed enclave would make the walk
	 * use an unrelated SATP and clear R/W on an unrelated mapping. */
	if(enclave_id < 0 || enclave_id >= MAX_ENCLAVES){
		sbi_printf("TRUSTV: no valid enclave context (id %d)\n", enclave_id);
		return;
	}
	
	if(requester == SECURE_MONITOR){
		virt_addr = (virt_addr_t*)(__va(TRUSTV_SECURE_IO_BUFFER_START));
	}
	else{
		virt_addr = (virt_addr_t*)(__va(TRUSTV_SECURE_IO_BUFFER_START + (SIZE_4KB * (enclave_id + 1))));
	}
	
	unsigned long long current_enclave_satp = csr_read(CSR_SATP);
	
	unsigned long long kernel_satp = enclaves[enclave_id].threads[0].prev_csrs.satp;
	csr_write(CSR_SATP, kernel_satp);
	
	set_4kb_page_non_accessible(virt_addr);
	
	csr_write(CSR_SATP, current_enclave_satp);
}

void set_ro_page_to_readonly(){	
	set_page_readonly((void*)TRUSTV_RO_MEM_START_VA, TRUSTV_RO_MEM_SIZE);
	set_page_readonly((void*)TRUSTV_RO_PAGE_START_VA, TRUSTV_RO_PAGE_SIZE);
}

// When an MPRV is set up, physical address which is saved in pointer variable in stack and register, must be converted to virtual address.
inline __attribute__((always_inline)) void enable_virtualization_with_set_up_mprv(){
	unsigned long current_hart_id = csr_read(CSR_MHARTID);	
	register uintptr_t prev_sp asm ("sp");	// physical-m mode stack
	
	unsigned long long new_sp_phys = (unsigned long long)(TRUSTV_VIRTUAL_M_MODE_STACK_START + 0x1000 * (current_hart_id + 1));	// top of virtual-m mode stack
	new_sp_phys -= 0x50;
	*((unsigned long long*)new_sp_phys + 0x9) = prev_sp;	// save physical-m mode stack address into virtual-m mode stack
	sbi_memcpy((unsigned long long*)new_sp_phys, (unsigned long long*)prev_sp, 0x48); // Copy the call stack for trustV handler 
	
	unsigned long long* new_sp = (unsigned long long*)__va(new_sp_phys);
	
	set_sum();
	set_virtualM_stack_as_accessible(current_hart_id);
	
	// set up mprv and replace sp with new_sp
	__asm__ __volatile__("c.mv sp, %0" : : "ir" (new_sp) : "memory");
	
	set_mprv();
}

inline __attribute__((always_inline)) void init_virtualM_stack_mem(){
	#ifdef CONFIG_TRUSTV_DEBUG
	sbi_printf("TRUSTV: %s\n", __func__);
	#endif
	
	memset((void*)TRUSTV_VIRTUAL_M_MODE_STACK_START, 0x0, 0x5000);
	
	virt_addr_t* virt_addr = (virt_addr_t*)__va(TRUSTV_VIRTUAL_M_MODE_STACK_START);	

	unsigned int page_size = 0;
	phys_addr_t *temp_pte = trustV_riscv_sv39_page_walking(virt_addr, &page_size, RETURN_PTE, true);
	
	//split the 2MB page to 4KB pages
	*temp_pte = ((TRUSTV_KERNEL_PAGE_4KB_PTE_VIRTUAL_M_STACK_ADDR >> PTE_PPN_NEXT_ENTRY_SHIFT) << PTE_PPN_SHIFT) | PTE_V_MASKING;
		
	unsigned long long *pte_ptr = (unsigned long long*)TRUSTV_KERNEL_PAGE_4KB_PTE_VIRTUAL_M_STACK_ADDR;
	unsigned long long val = 0xA0400000;	// split 2MB (0xA0400000~0xA0600000)
	int i=0; 
	
	for(i=0; i<512; i++){
		if(i>=507){	// Virtual-M stack (5 entry, non-accessible user page (U bit is set))
			*pte_ptr = (((val >> PTE_PPN_NEXT_ENTRY_SHIFT) << PTE_PPN_SHIFT) + 0x400 * i) | PTE_V_MASKING | PTE_D_MASKING | PTE_A_MASKING | PTE_U_MASKING;
		}
		else{		// Others (readable and writable (U bit is cleared))
			*pte_ptr = (((val >> PTE_PPN_NEXT_ENTRY_SHIFT) << PTE_PPN_SHIFT) + 0x400 * i) | PTE_V_MASKING | PTE_D_MASKING | PTE_A_MASKING | PTE_R_MASKING | PTE_W_MASKING;			
		}
		pte_ptr++;
	}
	local_flush_tlb_and_icache_all();
}

inline __attribute__((always_inline)) void init_monitor_data_mem(){
	#ifdef CONFIG_TRUSTV_DEBUG
	sbi_printf("TRUSTV: %s\n", __func__);
	#endif
	unsigned long long *monitor_data_mem_start = (unsigned long long*)TRUSTV_MONITOR_DATA_MEM_START_PA;
	monitor_data_mem_start++;
	
	int i=0;
	for(i=0; i<TRUSTV_MONITOR_DATA_MEM_SIZE/8; i++){
		*monitor_data_mem_start = 0xCCCCCCCCCCCCCCCC;
		monitor_data_mem_start++;
	}
		
	/* clear page table*/
	memset((void*)TRUSTV_TEMP_ENCLAVE_PAGE_2MB_PTE_MAPPING_SECURE_IO_BUFFER_ADDR, 0x0, 0x1000);
	memset((void*)TRUSTV_TEMP_ENCLAVE_PAGE_4KB_PTE_MAPPING_SECURE_IO_BUFFER_ADDR, 0x0, 0x1000);
	memset((void*)TRUSTV_KERNEL_PAGE_4KB_PTE_SECURE_IO_BUFFER_ADDR, 0x0, 0x1000);
}

inline __attribute__((always_inline)) void init_ro_mem(){
	#ifdef CONFIG_TRUSTV_DEBUG
	sbi_printf("TRUSTV: %s\n", __func__);
	#endif
	unsigned long long *ro_page_mem_start = (unsigned long long*)TRUSTV_RO_MEM_START;
	int i=0;
	for(i=0; i<TRUSTV_RO_MEM_SIZE/8; i++){
		*ro_page_mem_start = 0xCCCCCCCCCCCCCCCC;
		ro_page_mem_start++;
	}
	*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA = false;
	*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA = false;
	*TRUSTV_METADATA_MMC_SPI_CONTEXT_CMD_SEND_PHASE_PA = false;
	*TRUSTV_METADATA_MMC_SPI_CONTEXT_DATA_TRANSFER_PHASE_PA = false;
	*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA = 0;
	*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA = 0;
	*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA = false;
	*TRUSTV_METADATA_INIT_DRK_FLAG_PA = false;
	*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA = 0;
}

inline __attribute__((always_inline)) void init_secure_io_buffer_mem(){
	#ifdef CONFIG_TRUSTV_DEBUG
	sbi_printf("TRUSTV: %s\n", __func__);
	#endif
	unsigned long long *block_data_buffer_mem_start = (unsigned long long*)TRUSTV_SECURE_IO_BUFFER_START;
	int i=0;
	for(i=0; i<TRUSTV_METADATA_BUFFER_SIZE/8; i++){
		*block_data_buffer_mem_start = 0xCCCCCCCCCCCCCCCC;
		block_data_buffer_mem_start++;
	}
	*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA = false;
	*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA = false;
	*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA = 0;
	*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA = 0;
	
	// remove mapping for secure io buffer (4KB * 17)
	unsigned int page_size = 0;
	phys_addr_t *temp_pte = trustV_riscv_sv39_page_walking(TRUSTV_SECURE_IO_BUFFER_START_VA, &page_size, RETURN_PTE, true);
	
	//split 2MB page to 4KB page
	*temp_pte = ((TRUSTV_KERNEL_PAGE_4KB_PTE_SECURE_IO_BUFFER_ADDR >> PTE_PPN_NEXT_ENTRY_SHIFT) << PTE_PPN_SHIFT) | PTE_V_MASKING;
		
	unsigned long long *pte_ptr = (unsigned long long*)TRUSTV_KERNEL_PAGE_4KB_PTE_SECURE_IO_BUFFER_ADDR;
	unsigned long long val = TRUSTV_SECURE_IO_BUFFER_START;
	
	for(i=0; i<512; i++){
		if(i<17){	// Secure I/O buffer (17 entry, non-accessible user page (U bit is set))
			*pte_ptr = (((val >> PTE_PPN_NEXT_ENTRY_SHIFT) << PTE_PPN_SHIFT) + 0x400 * i) | PTE_V_MASKING | PTE_D_MASKING | PTE_A_MASKING | PTE_U_MASKING | PTE_R_MASKING | PTE_W_MASKING;
		}
		else{		// Others (readable and writable kernel page (U bit is cleared))
			*pte_ptr = (((val >> PTE_PPN_NEXT_ENTRY_SHIFT) << PTE_PPN_SHIFT) + 0x400 * i) | PTE_V_MASKING | PTE_D_MASKING | PTE_A_MASKING | PTE_R_MASKING | PTE_W_MASKING;			
		}
		pte_ptr++;
	}
	local_flush_tlb_and_icache_all();
}

void print_monitor_block_data_buffer(){
	unsigned int print_block_length = 0;
	unsigned int num_block = MMC_BLOCK_MAX;
	unsigned int total_block_size = num_block * MMC_BLOCK_SIZE;
	unsigned char *tmp_print_buf = monitor_block_data_buffer;
	
	sbi_printf("\nTRUSTV: [monitor] Print Multi Block [num block : %d, size : 0x%x]\n", num_block, total_block_size);
	
	for (int i = 0; i < num_block; i++) {
		for (int j = 0; j < MMC_BLOCK_SIZE / 16; j++) {
			sbi_printf("TRUSTV: [monitor buffer] %08d: %08x %08x %08x %08x | %c%c%c%c%c%c%c%c%c%c%c%c%c%c%c%c\n", print_block_length,
				*(unsigned int *)(tmp_print_buf + 0x0), *(unsigned int *)(tmp_print_buf + 0x4),
				*(unsigned int *)(tmp_print_buf + 0x8), *(unsigned int *)(tmp_print_buf + 0xc),
				(0x1F < *(tmp_print_buf + 0x0) && *(tmp_print_buf + 0x0) < 0x7F) ? *(tmp_print_buf + 0x0) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x1) && *(tmp_print_buf + 0x1) < 0x7F) ? *(tmp_print_buf + 0x1) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x2) && *(tmp_print_buf + 0x2) < 0x7F) ? *(tmp_print_buf + 0x2) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x3) && *(tmp_print_buf + 0x3) < 0x7F) ? *(tmp_print_buf + 0x3) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x4) && *(tmp_print_buf + 0x4) < 0x7F) ? *(tmp_print_buf + 0x4) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x5) && *(tmp_print_buf + 0x5) < 0x7F) ? *(tmp_print_buf + 0x5) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x6) && *(tmp_print_buf + 0x6) < 0x7F) ? *(tmp_print_buf + 0x6) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x7) && *(tmp_print_buf + 0x7) < 0x7F) ? *(tmp_print_buf + 0x7) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x8) && *(tmp_print_buf + 0x8) < 0x7F) ? *(tmp_print_buf + 0x8) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x9) && *(tmp_print_buf + 0x9) < 0x7F) ? *(tmp_print_buf + 0x9) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0xA) && *(tmp_print_buf + 0xA) < 0x7F) ? *(tmp_print_buf + 0xA) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0xB) && *(tmp_print_buf + 0xB) < 0x7F) ? *(tmp_print_buf + 0xB) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0xC) && *(tmp_print_buf + 0xC) < 0x7F) ? *(tmp_print_buf + 0xC) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0xD) && *(tmp_print_buf + 0xD) < 0x7F) ? *(tmp_print_buf + 0xD) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0xE) && *(tmp_print_buf + 0xE) < 0x7F) ? *(tmp_print_buf + 0xE) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0xF) && *(tmp_print_buf + 0xF) < 0x7F) ? *(tmp_print_buf + 0xF) : CHAR_DOT);

			tmp_print_buf += 0x10;
			print_block_length += 0x10;
		}
	}
}

const char *metadata_string[] = {
	"TRUSTV_METADATA_MMC_SPI_MMIO_ADDR",
	"TRUSTV_METADATA_MMC_SPI_SHIELD_FLAG",
	"TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_BDEV_ADDR",
	"TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_NUMBER",
	"TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_SIZE",
	"TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_START_SECTOR",
	"TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_END_SECTOR",
	"TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ",
	"TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE",
	"TRUSTV_METADATA_MMC_SPI_CONTEXT_CMD_SEND_PHASE",
	"TRUSTV_METADATA_MMC_SPI_CONTEXT_DATA_TRANSFER_PHASE",
	"TRUSTV_METADATA_MMC_SPI_CRC_BUFFER_ADDR",
	"TRUSTV_METADATA_MMC_SPI_HOST_ONES_ADDR",
	"TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ",
	"TRUSTV_METADATA_INIT_DRK_FLAG",
	"TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_ENCLAVE_OWNED_TRUSTED_PARTITION_INDEX",
	"TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM",
	"TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM",
	"TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR",
	"TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_FLAG"
};

const char *get_metadata_string(unsigned long long phys_addr) {
    if (TRUSTV_METADATA_PA <= phys_addr && phys_addr < (TRUSTV_METADATA_PA + TRUSTV_METADATA_BUFFER_SIZE)) {
    	int idx = ((phys_addr - TRUSTV_METADATA_PA) / 0x8);
        return metadata_string[idx];
    } else {
        return "FATAL ERROR";
    }
}

uint8_t hexCharToByte(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    } else if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    } else if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return 0;
}

void hexStringToByteArray(const char* hexString, uint8_t* byteArray, size_t byteArraySize) {
    size_t hexLen = sbi_strlen((char*)hexString);
    size_t index = 0;
    for (size_t i = 0; i < hexLen && index < byteArraySize; i += 2) {
        byteArray[index] = (hexCharToByte(hexString[i]) << 4) | hexCharToByte(hexString[i + 1]);
        index++;
    }
}

#define TRUSTV_KERNEL_TEXT_START_PA  (0xffffffe000200000UL - KERNEL_PHYSICAL_OFFSET)
#define TRUSTV_KERNEL_TEXT_END_PA    (0xffffffe0008fe4eeUL - KERNEL_PHYSICAL_OFFSET)


static void trustv_pte_violation(const char *reason,
                                 phys_addr_t ptep_pa,
                                 unsigned long pte_val,
                                 phys_addr_t ppn)
{
	sbi_printf("TRUSTV: PTE VIOLATION [%s] ptep=0x%lx val=0x%lx ppn=0x%lx\n",
	           reason, (unsigned long)ptep_pa, pte_val, (unsigned long)ppn);
	*(volatile unsigned long *)0 = 0;
}

static int trustv_hits_monitor(phys_addr_t ppn, unsigned long sz)
{
	return (ppn < SMM_BASE + SMM_SIZE) && (SMM_BASE < ppn + sz);
}

static int trustv_hits_monitor_extra(phys_addr_t ppn, unsigned long sz)
{
	return (ppn < TRUSTV_MONITOR_EXTRA_MEM_START + TRUSTV_MONITOR_EXTRA_MEM_SIZE)
	    && (TRUSTV_MONITOR_EXTRA_MEM_START < ppn + sz);
}

static int trustv_hits_ro_mem(phys_addr_t ppn, unsigned long sz)
{
	return (ppn < TRUSTV_RO_MEM_START + TRUSTV_RO_MEM_SIZE)
	    && (TRUSTV_RO_MEM_START < ppn + sz);
}

static int trustv_hits_ro_page(phys_addr_t ppn, unsigned long sz)
{
	return (ppn < TRUSTV_RO_PAGE_START + TRUSTV_RO_PAGE_SIZE)
	    && (TRUSTV_RO_PAGE_START < ppn + sz);
}


static int trustv_hits_secure_io_buffer(phys_addr_t ppn, unsigned long sz)
{
	return (ppn < TRUSTV_SECURE_IO_BUFFER_START + TRUSTV_SECURE_IO_BUFFER_SIZE)
	    && (TRUSTV_SECURE_IO_BUFFER_START < ppn + sz);
}

static int trustv_hits_kernel_text(phys_addr_t ppn, unsigned long sz)
{
	return (ppn < TRUSTV_KERNEL_TEXT_END_PA)
	    && (TRUSTV_KERNEL_TEXT_START_PA < ppn + sz);
}

static int trustv_hits_enclave(phys_addr_t target_pa, unsigned long sz)
{
    int eid, i;

    for (eid = 0; eid < 16; eid++) {
        if (!(enclaves[eid].state >= 0))
            continue;

        for (i = 0; i < ENCLAVE_REGIONS_MAX; i++) {
            uintptr_t base, size;

            if (enclaves[eid].regions[i].type != REGION_EPM)
                continue;

            base = pmp_region_get_addr(enclaves[eid].regions[i].pmp_rid);
            size = pmp_region_get_size(enclaves[eid].regions[i].pmp_rid);

            if ((target_pa < base + size) && (base < target_pa + sz))
                return 1;
        }
    }
    return 0;
}


void trustv_verify_pte(phys_addr_t ptep_pa, unsigned long pte_val)
{
    phys_addr_t target_pa;
    if (!(pte_val & PTE_V))
        return;

    target_pa = (pte_val >> 10) << 12;
    if (trustv_hits_monitor(target_pa, SIZE_4KB))
        trustv_pte_violation("PTE map SM memory", ptep_pa, pte_val, target_pa);
    if (trustv_hits_monitor_extra(target_pa, SIZE_4KB))
        trustv_pte_violation("PTE map monitor extra", ptep_pa, pte_val, target_pa);
    if (trustv_hits_ro_mem(target_pa, SIZE_4KB))
        trustv_pte_violation("PTE map RO/metadata", ptep_pa, pte_val, target_pa);
    if (trustv_hits_ro_page(target_pa, SIZE_4KB) && (pte_val & PTE_W))
	trustv_pte_violation("PTE map page table pool as writable", ptep_pa, pte_val, target_pa);
    if (trustv_hits_secure_io_buffer(target_pa, SIZE_4KB))
        trustv_pte_violation("PTE map secure IO", ptep_pa, pte_val, target_pa);
    if (trustv_hits_kernel_text(target_pa, SIZE_4KB) && (pte_val & PTE_W))
        trustv_pte_violation("PTE read-only kernel text", ptep_pa, pte_val, target_pa);
    if (trustv_hits_enclave(target_pa, SIZE_4KB))
        trustv_pte_violation("PTE map enclave EPM", ptep_pa, pte_val, target_pa);
}

void trustv_verify_pud_pmd(phys_addr_t entry_pa, unsigned long entry_val)
{
    phys_addr_t target_pa;
    if (!(entry_val & PTE_V))
        return;
    target_pa = (entry_val >> 10) << 12;
    if (entry_val & PTE_RWX) {
        if (trustv_hits_monitor(target_pa, SIZE_2MB))
            trustv_pte_violation("huge map SM memory", entry_pa, entry_val, target_pa);
        if (trustv_hits_monitor_extra(target_pa, SIZE_2MB))
            trustv_pte_violation("huge map monitor extra", entry_pa, entry_val, target_pa);
        if (trustv_hits_ro_mem(target_pa, SIZE_2MB))
            trustv_pte_violation("huge map RO/metadata", entry_pa, entry_val, target_pa);
	if (trustv_hits_ro_page(target_pa, SIZE_2MB) && (entry_val & PTE_W))
	    trustv_pte_violation("PTE map page table pool as writable", entry_pa, entry_val, target_pa);
        if (trustv_hits_secure_io_buffer(target_pa, SIZE_2MB))
            trustv_pte_violation("huge map secure IO", entry_pa, entry_val, target_pa);
        if (trustv_hits_kernel_text(target_pa, SIZE_2MB) && (entry_val & PTE_W))
            trustv_pte_violation("huge read-only kernel text", entry_pa, entry_val, target_pa);
        if (trustv_hits_enclave(target_pa, SIZE_2MB))
            trustv_pte_violation("huge map enclave EPM", entry_pa, entry_val, target_pa);
    }
}

static int trustv_protection_active = 0;

#define SATP64_MODE_SHIFT   60
#define SATP64_PPN_MASK     ((1UL << 44) - 1)
#define SATP_MODE_OF(v)     (((v) >> SATP64_MODE_SHIFT) & 0xfUL)
#define SATP_ROOT_PA_OF(v)  ((phys_addr_t)((v) & SATP64_PPN_MASK) << 12)

int trustv_verify_satp(unsigned long val)
{
	phys_addr_t root_page = SATP_ROOT_PA_OF(val);

	if (!trustv_protection_active)
		return 0;

	if (SATP_MODE_OF(val) != SATP_MODE_SV39) {
		sbi_printf("TRUSTV: SATP VIOLATION [%s] satp=0x%lx\n",
			   "mode must stay Sv39", val);
		*(volatile unsigned long *)0 = 0;
	}

	if (root_page < TRUSTV_RO_PAGE_START || root_page >= (TRUSTV_RO_PAGE_START+TRUSTV_RO_PAGE_SIZE)) {
		sbi_printf("TRUSTV: SATP VIOLATION [%s] satp=0x%lx root_page_pa=0x%lx\n",
			   "root_page not in page table pool", val, (unsigned long)root_page);
		*(volatile unsigned long *)0 = 0;
	}

	return 0;
}

/* ---- SSTATUS policy ---- */
#define TRUSTV_SSTATUS_PINNED \
	(SSTATUS_MXR)

static inline int trustv_secure_io_active(void)
{
	return *(volatile unsigned long *)
		TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_FLAG_PA == 0x1;
}

static void trustv_sstatus_violation(const char *reason, unsigned long flag,
				     unsigned long cur, unsigned long req)
{
	sbi_printf("TRUSTV: SSTATUS VIOLATION [%s] flag=%lu cur=0x%lx req=0x%lx\n",
		   reason, flag, cur, req);
	*(volatile unsigned long *)0 = 0;
}

#define TRUSTV_KERNEL_TEXT_START_VA	0xffffffe000200000UL	/* _stext */
#define TRUSTV_KERNEL_TEXT_END_VA	0xffffffe0008fe4eeUL	/* _etext */

#define TRUSTV_SUM_SITE_TAG		0x5a500013U	/* addi x0, x0, 0x5a5 : HINT(nop). must match the kernel's tag */
#define TRUSTV_MMIO_SPI_PTE_PA	0xa2033028UL
#define TRUSTV_MMIO_SPI_PTE		((volatile phys_addr_t *)TRUSTV_MMIO_SPI_PTE_PA)

#define TRUSTV_SIO_BUF_PAGES	17	/* monitor 1 + enclave 16 */
#define TRUSTV_PTE_RW_BITS	(PTE_R | PTE_W)	

#define TRUSTV_MMIO_SHIELDED() \
	(*(volatile unsigned char *)TRUSTV_METADATA_MMC_SPI_SHIELD_FLAG_PA == 1)

#define TRUSTV_PT_ENTRIES	512
#define TRUSTV_SHADOW_PAGES	5		/* root, l1_buf, l0_buf, l1_mmio, l0_mmio */

#define TRUSTV_VPN2(va)		(((va) >> 30) & 0x1ff)
#define TRUSTV_VPN1(va)		(((va) >> 21) & 0x1ff)
#define TRUSTV_VPN0(va)		(((va) >> 12) & 0x1ff)

#define TRUSTV_PTE_PA(pte)	(((((unsigned long long)(pte)) >> 10) & 0xfffffffffffULL) << 12)
#define TRUSTV_TABLE_PTE(pa)	(((((unsigned long long)(pa)) >> 12) << 10) | PTE_V)
#define TRUSTV_PTE_IS_TABLE(pte) \
	(((pte) & PTE_V) && !((pte) & (PTE_R | PTE_W | PTE_X)))

enum { TRUSTV_SH_ROOT, TRUSTV_SH_L1_BUF, TRUSTV_SH_L0_BUF,
       TRUSTV_SH_L1_MMIO, TRUSTV_SH_L0_MMIO };

#define MAX_HARTS		5
static unsigned long long trustv_real_satp[MAX_HARTS];
static unsigned long long trustv_shadow_satp[MAX_HARTS];

static inline unsigned long long *trustv_shadow_page(unsigned long h, int n)
{
	return (unsigned long long *)(TRUSTV_SHADOW_PT_BASE_PA +
		(h * TRUSTV_SHADOW_PAGES + n) * 4096UL);
}

static void trustv_pt_copy(unsigned long long *dst, const unsigned long long *src)
{
	int i;
	for (i = 0; i < TRUSTV_PT_ENTRIES; i++)
		dst[i] = src[i];
}

static void trustv_shadow_fail(const char *why)	/* fail-closed */
{
	sbi_printf("TRUSTV: shadow PT build failed: %s\n", why);
	sbi_hart_hang();
}

static void trustv_shadow_enter(void)
{
	unsigned long h = csr_read(CSR_MHARTID);
	unsigned long long satp = csr_read(CSR_SATP);
	unsigned long long *rsrc, *root, *l1b, *l0b, *l1m, *l0m, *src, *src0;
	unsigned long long *buf_pte =
		(unsigned long long *)TRUSTV_KERNEL_PAGE_4KB_PTE_SECURE_IO_BUFFER_ADDR;
	unsigned long long pte;
	int i;

	if (trustv_real_satp[h]) {
		if (satp == trustv_shadow_satp[h])
			return;
	}

	rsrc = (unsigned long long *)((satp & SATP32_PPN) << 12);
	root = trustv_shadow_page(h, TRUSTV_SH_ROOT);
	l1b  = trustv_shadow_page(h, TRUSTV_SH_L1_BUF);
	l0b  = trustv_shadow_page(h, TRUSTV_SH_L0_BUF);
	l1m  = trustv_shadow_page(h, TRUSTV_SH_L1_MMIO);
	l0m  = trustv_shadow_page(h, TRUSTV_SH_L0_MMIO);

	trustv_pt_copy(root, rsrc);

	/* Secure I/O buffer : root -> L1 -> L0 */
	pte = rsrc[TRUSTV_VPN2(TRUSTV_SIO_BUF_VA)];
	if (!TRUSTV_PTE_IS_TABLE(pte))
		trustv_shadow_fail("buf root");
	src = (unsigned long long *)TRUSTV_PTE_PA(pte);
	trustv_pt_copy(l1b, src);
	pte = src[TRUSTV_VPN1(TRUSTV_SIO_BUF_VA)];
	if (!TRUSTV_PTE_IS_TABLE(pte) || TRUSTV_PTE_PA(pte) != (unsigned long)buf_pte)
		trustv_shadow_fail("buf l1");
	trustv_pt_copy(l0b, buf_pte);
	for (i = 0; i < TRUSTV_SIO_BUF_PAGES; i++)
		l0b[TRUSTV_VPN0(TRUSTV_SIO_BUF_VA) + i] &=
			~(unsigned long long)TRUSTV_PTE_RW_BITS;
	l1b[TRUSTV_VPN1(TRUSTV_SIO_BUF_VA)]  = TRUSTV_TABLE_PTE(l0b);
	root[TRUSTV_VPN2(TRUSTV_SIO_BUF_VA)] = TRUSTV_TABLE_PTE(l1b);

	/* SPI MMIO : root -> L1 -> L0 */
	if (TRUSTV_MMIO_SHIELDED()) {
		pte = rsrc[TRUSTV_VPN2(TRUSTV_MMIO_SPI_VA)];
		if (!TRUSTV_PTE_IS_TABLE(pte))
			trustv_shadow_fail("mmio root");
		src = (unsigned long long *)TRUSTV_PTE_PA(pte);
		trustv_pt_copy(l1m, src);
		pte = src[TRUSTV_VPN1(TRUSTV_MMIO_SPI_VA)];
		if (!TRUSTV_PTE_IS_TABLE(pte))
			trustv_shadow_fail("mmio l1");
		src0 = (unsigned long long *)TRUSTV_PTE_PA(pte);
		if ((unsigned long)&src0[TRUSTV_VPN0(TRUSTV_MMIO_SPI_VA)] !=
		    TRUSTV_MMIO_SPI_PTE_PA)
			trustv_shadow_fail("mmio pte pa");
		trustv_pt_copy(l0m, src0);
		l0m[TRUSTV_VPN0(TRUSTV_MMIO_SPI_VA)] &=
			~(unsigned long long)TRUSTV_PTE_RW_BITS;
		l1m[TRUSTV_VPN1(TRUSTV_MMIO_SPI_VA)]  = TRUSTV_TABLE_PTE(l0m);
		root[TRUSTV_VPN2(TRUSTV_MMIO_SPI_VA)] = TRUSTV_TABLE_PTE(l1m);
	}

	trustv_real_satp[h]   = satp;
	trustv_shadow_satp[h] = (satp & ~(unsigned long long)SATP32_PPN) |
				(((unsigned long long)root) >> 12);
	csr_write(CSR_SATP, trustv_shadow_satp[h]);
	local_flush_tlb_all();	
}

static void trustv_shadow_exit(void)
{
	unsigned long h = csr_read(CSR_MHARTID);

	if (!trustv_real_satp[h])
		return;
	
	if (csr_read(CSR_SATP) == trustv_shadow_satp[h])
		csr_write(CSR_SATP, trustv_real_satp[h]);
	trustv_real_satp[h] = 0;
	trustv_shadow_satp[h] = 0;
	local_flush_tlb_all();
}

static void trustv_guard_apply(bool guard_on)
{
	if (!trustv_protection_active)
		return;

	if (guard_on)
		trustv_shadow_enter();
	else
		trustv_shadow_exit();
}

static int trustv_sum_site_allowed(void)
{
	unsigned long mepc = csr_read(CSR_MEPC);
	unsigned long pa;
	unsigned int w;

	if (mepc < TRUSTV_KERNEL_TEXT_START_VA || mepc + 8 > TRUSTV_KERNEL_TEXT_END_VA)
		return 0;

	pa = mepc - KERNEL_PHYSICAL_OFFSET;
	/* RVC: 2-byte aligned possible -> read halfwords (an unaligned 32-bit load traps in M-mode) */
	w = (unsigned int)*(volatile unsigned short *)(pa + 4) |
	    ((unsigned int)*(volatile unsigned short *)(pa + 6) << 16);

	return w == TRUSTV_SUM_SITE_TAG;
}

void trustv_verify_sstatus(unsigned long flag, unsigned long write_val)
{
	unsigned long cur;
	int sio;

	if (!trustv_protection_active)
		return;

	cur = csr_read(CSR_SSTATUS);
	sio = trustv_secure_io_active();

	switch (flag) {
	case FLAG_SET_SUM:
		if (!trustv_sum_site_allowed())
			trustv_sstatus_violation(sio ? "SUM set outside gate during secure I/O"
						     : "SUM set outside gate",
						 flag, cur, 0);
		break;

	case FLAG_WRITE_VALUE:
		/* MXR must not change */
		if ((write_val ^ cur) & TRUSTV_SSTATUS_PINNED)
			trustv_sstatus_violation("pinned field change",
						 flag, cur, write_val);

		if (write_val & SSTATUS_SUM) {
			if (!trustv_sum_site_allowed())
				trustv_sstatus_violation(sio ? "SUM set outside gate during secure I/O"
							     : "SUM set outside gate",
							 flag, cur, write_val);
		}
		break;

	default:
		/* CLEAR_SUM, SET_FS, CLEAR_FS, CLEAR_SUM_FS, FLAG_SET_SIE, CLEAR_SIE: always allowed */
		break;
	}
}


static int sbi_ecall_trustV_handler(unsigned long extid, unsigned long funcid,
				  const struct sbi_trap_regs *regs,
				  unsigned long *out_val,
				  struct sbi_trap_info *out_trap)
{
	switch (funcid){
		case TRUSTV_TEST_ECALL:
		{
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: TRUSTV_TEST_ECALL\n");
			#endif
			sbi_ecall_trustV_debug_point();
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV11: TRUSTV_MONITOR_EXTRA_MEM_START : 0x%lx\n", TRUSTV_MONITOR_EXTRA_MEM_START);
			sbi_printf("TRUSTV11: TRUSTV_MONITOR_EXTRA_MEM_PA : 0x%lx\n", TRUSTV_MONITOR_EXTRA_MEM_PA);
			sbi_printf("TRUSTV11: TRUSTV_MONITOR_EXTRA_MEM_TOP_PA : 0x%lx\n", TRUSTV_MONITOR_EXTRA_MEM_TOP_PA);
			sbi_printf("TRUSTV11: CORE0_MSCRATCH_PA : 0x%lx\n", CORE0_MSCRATCH_PA);
			sbi_printf("TRUSTV11: CORE1_MSCRATCH_PA : 0x%lx\n", CORE1_MSCRATCH_PA);
			#endif
			break;
		}
		case TRUSTV_ACTIVATE_PROTECTION:
		{
			trustv_protection_active = 1;
			
			break;
		}
		case TRUSTV_TEST_IS_MPRV_SET:
		{
			if(csr_read(CSR_MSTATUS) & MSTATUS_MPRV)
				*out_val = true;
			else
				*out_val = false;
			break;
		}
		case TRUSTV_INIT:
		{
			sbi_printf("TRUSTV: TRUSTV_INIT\n");
			
			// this code must be called at once by the coldboot core
			unsigned long long *boot_flag_addr = (unsigned long long *)TRUSTV_MONITOR_BOOT_FLAG_PA;
			unsigned long current_hard_id = csr_read(CSR_MHARTID);
			
			// add boot count
			(*boot_flag_addr)++;
			if(*boot_flag_addr==TRUSTV_FLAG_BOOT_IS_COLDBOOT){	
				init_monitor_data_mem();	
				init_secure_io_buffer_mem();	
				init_virtualM_stack_mem();

				set_ro_page_to_readonly();
				sbi_printf("TRUSTV: core%lx cold boot complete\n", current_hard_id);
			}
			else if(*boot_flag_addr==TRUSTV_FLAG_BOOT_COMPLETE){
				sbi_printf("TRUSTV: core%lx warm boot complete\n", current_hard_id);
				sbi_printf("TRUSTV: all core boot complete\n");
			}
			else
				sbi_printf("TRUSTV: core%lx warm boot complete\n", current_hard_id);
				
			break;
		}
			
		case TRUSTV_EMUL_SET_PUD:
		case TRUSTV_EMUL_SET_PMD:
		{
		    unsigned long *entry_ptr = (unsigned long *)__pa(regs->a0);
		    unsigned long  entry_val = *(unsigned long *)__pa(regs->a1);

		    if (trustv_protection_active)
			trustv_verify_pud_pmd((phys_addr_t)entry_ptr, entry_val);

		    *entry_ptr = entry_val;
		    break;
		}
		case TRUSTV_EMUL_SET_PTE:
		{
		    unsigned long *ptep = (unsigned long *)__pa(regs->a0);
		    unsigned long  pte_val = *(unsigned long *)__pa(regs->a1);

		    if (trustv_protection_active)
			trustv_verify_pte((phys_addr_t)ptep, pte_val);

		    *ptep = pte_val;
		    break;
		}
		case TRUSTV_EMUL_CSR_WRITE_SATP:
		{
			unsigned long long write_val = (unsigned long long)regs->a0;

			trustv_verify_satp(write_val);
			
			csr_write(CSR_SATP, write_val);
			local_flush_tlb_all();
			break;
		}
		case TRUSTV_EMUL_CSR_WRITE_TVEC:
		{
			sbi_printf("TRUSTV: TRUSTV_EMUL_CSR_WRITE_TVEC\n");
			unsigned long long write_val = (unsigned long long)regs->a0;
			
			if (trustv_protection_active){
				sbi_printf("TRUSTV: SYSTEM REGISTER VIOLATION [%s] val=0x%llx\n",
				   "TVEC is protected", write_val);
				*(volatile unsigned long *)0 = 0;
			}
				
			csr_write(CSR_STVEC, write_val);
			break;
		}
		case TRUSTV_EMUL_CSR_WRITE_SSTATUS:
		{	
			struct sbi_trap_regs *tmp_regs = (struct sbi_trap_regs*)regs;
			
			unsigned long long flag = (unsigned long long)regs->a0;
			
			trustv_verify_sstatus(flag, regs->a1);
			
			switch (flag) {
				case FLAG_SET_SUM:
				{
					set_sum();
					trustv_guard_apply(true);
					break;
				}

				case FLAG_CLEAR_SUM:
				{
					clear_sum();
					trustv_guard_apply(false);
					break;
				}
				case FLAG_SET_FS:
				{
					set_fs();
					break;
				}
				case FLAG_CLEAR_FS:
				{
					clear_fs();
					break;
				}

				case FLAG_CLEAR_SUM_FS:
				{
					clear_sum();
					clear_fs();
					trustv_guard_apply(false);
					break;
				}
				case FLAG_SET_SIE:
				{
					set_sie();
					break;
				}
				case FLAG_CLEAR_SIE:
				{
					clear_sie();
					break;
				}
				case FLAG_WRITE_VALUE:
				{
					unsigned long write_val = regs->a1;
					bool sum_on = (write_val & SSTATUS_SUM) != 0;
					bool return_to_user = (write_val & SSTATUS_SPP) == 0;

					csr_write(CSR_SSTATUS, write_val);
					trustv_guard_apply(sum_on || return_to_user);
					
					break;
				}
			    default:
				// Handle unexpected value or no action needed
				break;
			}
			
			tmp_regs->mstatus = csr_read(CSR_MSTATUS);  // update trap context
			
			break;
		}
		case TRUSTV_SHIELD_MMIO:
		{			
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: %s (TRUSTV_SHIELD_MMIO)\n", __func__);
			sbi_printf("TRUSTV: virt addr : 0x%llx, size : 0x%llx\n", (unsigned long long)regs->a0, (unsigned long long)regs->a1);
			#endif
			
			virt_addr_t *shield_start_addr = (virt_addr_t*)regs->a0;
			unsigned long long shield_size = regs->a1;

			// virt_addr(0xffffffd004005000) is mapped to phys_addr(0x10050000) 
			// This address corresponds to the 'spi@10050000' node (qspi2) in the device tree (fu540-c000.dtsi)	
			if (shield_start_addr != (void *)TRUSTV_MMIO_SPI_VA) {
				sbi_printf("TRUSTV: [error] shield_start_addr is not equal to MMIO of SPI controller\n");
				
				phys_addr_t *create_panic = (phys_addr_t *)0x0;
				*create_panic = 0x0;  // intentionally trigger panic
			}
			
			set_page_user(shield_start_addr, shield_size);
			*TRUSTV_METADATA_MMC_SPI_SHIELD_FLAG_PA = true;
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SHIELD_FLAG)\n");
			sbi_printf("TRUSTV: -> value : 0x1, virt addr : 0x%llx (phys addr : 0x%llx)\n", (unsigned long long)TRUSTV_METADATA_MMC_SPI_SHIELD_FLAG_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SHIELD_FLAG_PA);
			#endif
			
			local_flush_tlb_and_icache_all();
			
			break;
		}
		case TRUSTV_METADATA_WRITE64:
		{
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: %s (TRUSTV_METADATA_WRITE64)\n", __func__);
			#endif
			if(TRUSTV_METADATA_VA>(unsigned long long)regs->a1 || TRUSTV_METADATA_VA+TRUSTV_METADATA_BUFFER_SIZE<(unsigned long long)regs->a1){
				sbi_printf("TRUSTV: [error] requested metadata buffer addr is incorrect\n");
				return -1;
			}
			#ifdef CONFIG_TRUSTV_DEBUG
			virt_addr_t* virt_addr = (void*)regs->a1;
			#endif
			phys_addr_t* phys_addr = __pa((void*)regs->a1);
			unsigned long long write_val = regs->a0;
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: metadata write (%s)\n", get_metadata_string((unsigned long long)phys_addr));
			sbi_printf("TRUSTV: -> value : 0x%llx, virt addr : 0x%llx (phys addr : 0x%llx)\n", write_val, (unsigned long long)virt_addr, (unsigned long long)phys_addr);
			#endif
			
			if(phys_addr == TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA || 
			   phys_addr == TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA ||
			   phys_addr == TRUSTV_METADATA_MMC_SPI_CONTEXT_CMD_SEND_PHASE_PA ||
			   phys_addr == TRUSTV_METADATA_MMC_SPI_CONTEXT_DATA_TRANSFER_PHASE_PA || 
			   phys_addr == TRUSTV_METADATA_MMC_SPI_CRC_BUFFER_ADDR_PA || 
			   phys_addr == TRUSTV_METADATA_MMC_SPI_HOST_ONES_ADDR_PA || 
			   phys_addr == TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA ||
			   phys_addr == TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_FLAG_PA){
				*phys_addr = write_val;
			}
			else{	// These metadata must be written only once at boot time, such as a kernel variable (const).
		
				if(*phys_addr != 0xCCCCCCCCCCCCCCCC){
					sbi_printf("TRUSTV: [error] These metadata are written only once\n");
					}
				else
					*phys_addr = write_val;
			}
			
			local_flush_tlb_and_icache_all();
			
			break;
		}
		case TRUSTV_MAPPING_SECURE_IO_BUFFER_FOR_ENCLAVE:
		{
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: %s (TRUSTV_MAPPING_DATA_BUFFER_TO_ENCLAVE)\n", __func__);
			#endif
			virt_addr_t *enclave_ptr = (virt_addr_t*)regs->a0;	// struct variable in enclave memory
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: enclave_ptr_va : 0x%llx\n", (unsigned long long)enclave_ptr);
			#endif
			unsigned int page_size = 0;

			phys_addr_t *enclave_ptr_pa = trustV_riscv_sv39_page_walking(enclave_ptr, &page_size, RETURN_PHYSADDR, true);
			if(enclave_ptr_pa == RETURN_ERROR_INVALID_PTE || enclave_ptr_pa == RETURN_ERROR_INVALID_RETURN_TYPE)
				return -1;
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: enclave_ptr_pa : 0x%llx\n", (unsigned long long)enclave_ptr_pa);
			#endif
			
			unsigned long long enclave_id = cpu_get_enclave_id();
			if(enclave_id<0 || enclave_id>15){
				sbi_printf("TRUSTV: fatal error\n");
				phys_addr_t *create_panic = 0x0;
				*create_panic = 0x0;
			}

			mapping_secure_io_buffer_4kb((int)enclave_id);			// the enclave page table
				
			// Save the enclave virtual address of the 4KB secure I/O buffer to the enclave pointer.
			*enclave_ptr_pa = TRUSTV_SECURE_IO_BUFFER_START + (SIZE_4KB * (enclave_id + 1));

			*out_val = 0;
			
			sbi_ecall_trustV_debug_point();

			break;
		}
		case TRUSTV_UNMAPPING_SECURE_IO_BUFFER_FOR_ENCLAVE:
		{
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: %s (TRUSTV_UNMAPPING_SECURE_IO_BUFFER_FOR_ENCLAVE)\n", __func__);
			sbi_printf("TRUSTV: ####################################");
			#endif
			
					
			unsigned long long enclave_id = cpu_get_enclave_id();
			if(enclave_id<0 || enclave_id>15){
				sbi_printf("TRUSTV: fatal error\n");
				phys_addr_t *create_panic = 0x0;
				*create_panic = 0x0;
			}
			
			unmapping_secure_io_buffer_4kb((int)enclave_id);			// the enclave page table

			break;
		}
		case TRUSTV_EMUL_METADATA:	// This API is called by the enclave, not by trustV_metadata_write64() from the kernel.
		{
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: %s (TRUSTV_EMUL_METADATA)\n", __func__);
			#endif
			
			int ops_type = (int)regs->a0;
			int ops_size = (int)regs->a1;
			
			if(ops_size <= 0 || ops_size > SIZE_4KB / MMC_BLOCK_SIZE)
				return -1;
			
			if(ops_type==READ){
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA = true;
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA = false;
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA);
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA);
				#endif
			}
			else{
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA = false;
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA = true;
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA);
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA);
				#endif
			}
			
			*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA = ops_size;
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM)\n");
			sbi_printf("TRUSTV: -> value : 0x%x, virt addr : 0x%llx (phys addr : 0x%llx)\n", ops_size, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA);
			#endif
			
			if(*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA == false){	
				// Save the kernel virtual address of the 4KB secure I/O buffer to metadata
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA = (unsigned long long)(__va(TRUSTV_SECURE_IO_BUFFER_START + (SIZE_4KB * (cpu_get_enclave_id() + 1))));
				
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA);
				#endif
			}
			else{
				sbi_printf("TRUSTV: fatal error!!\n");
				sbi_printf("TRUSTV: Secure I/O is already in progress!!\n");

				phys_addr_t *create_panic = 0x0;
				*create_panic = 0x0;
			}
			
			local_flush_tlb_and_icache_all();
			
			break;
		}

#define ENCLAVE_OWNS_TRUSTED_PARTITION       0  /* enclave already owns a trusted partition */
#define NEED_TO_UPDATE_SM_TRUSTED_PARTITION  1  /* enclave owns a trusted partition, but the SM mapping table must be updated */
#define TRUSTED_STORAGE_UNAVAILABLE          2  /* mapping table full */

		case TRUSTV_ENCLAVE_PREPARE_SECURE_IO:
		{
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: TRUSTV_ENCLAVE_PREPARE_SECURE_IO\n");
			#endif
			
			unsigned int page_size = 0;
			virt_addr_t *enclave_ret_val = (virt_addr_t*)regs->a0;
			phys_addr_t *enclave_ret_val_pa = trustV_riscv_sv39_page_walking(enclave_ret_val, &page_size, RETURN_PHYSADDR, true);
			
			int enclave_id = cpu_get_enclave_id();
			int idx;
			bool mapping_updated;

			idx = mapping_table_lookup_and_insert(enclaves[enclave_id].hash, &mapping_updated);

			if (idx < 0) {
			    sbi_printf("TRUSTV: failed to map enclave\n");
			    *enclave_ret_val_pa = TRUSTED_STORAGE_UNAVAILABLE;
			    return idx;
			}

			*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_ENCLAVE_OWNED_TRUSTED_PARTITION_INDEX_PA = idx;
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_ENCLAVE_OWNED_TRUSTED_PARTITION_INDEX_PA)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_ENCLAVE_OWNED_TRUSTED_PARTITION_INDEX_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_ENCLAVE_OWNED_TRUSTED_PARTITION_INDEX_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_ENCLAVE_OWNED_TRUSTED_PARTITION_INDEX_PA);
			#endif

			sbi_printf("TRUSTV: This requester enclave mapped to mapping table entry '%d'\n", idx);

			if(mapping_updated){
				memcpy((uint8_t *)monitor_block_data_buffer + 48, &map_table, MAX_ENCLAVES * ENCLAVE_HASH_LEN);
				*enclave_ret_val_pa = NEED_TO_UPDATE_SM_TRUSTED_PARTITION;
			}
			else
				*enclave_ret_val_pa = ENCLAVE_OWNS_TRUSTED_PARTITION;
			
			break;
		}			
		case TRUSTV_ENCLAVE_FINISH_SECURE_IO:
		case TRUSTV_ENCLAVE_FINISH_RELEASE_TRUSTED_PARTITION:
		{		
			#ifdef CONFIG_TRUSTV_DEBUG
			if(funcid == TRUSTV_ENCLAVE_FINISH_SECURE_IO)
				sbi_printf("TRUSTV: TRUSTV_ENCLAVE_FINISH_SECURE_IO\n");
			if(funcid == TRUSTV_ENCLAVE_FINISH_RELEASE_TRUSTED_PARTITION)
				sbi_printf("TRUSTV: TRUSTV_ENCLAVE_FINISH_RELEASE_TRUSTED_PARTITION\n");
			#endif
			
			if(*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA !=  *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA){
				sbi_printf("TRUSTV: secure monitor: Fatal Error!!!! the requested block size is unmatched\n");

				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA = 0;
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA = 0;

				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA);
				
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA);
				#endif
				
				return -1;
			}
			else{
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA = 0;
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA = 0;
				
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA);
				
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA);
				#endif
			}
			
			break;
		}
		case TRUSTV_SM_START_LOAD_TRUSTED_PARTITION:
		{
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: TRUSTV_SM_START_LOAD_TRUSTED_PARTITION\n");
			#endif

			if(*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA == false){	
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA = (unsigned long long)(__va(TRUSTV_SECURE_IO_BUFFER_MONITOR_START));
				
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA);
				#endif
			}
			else{
				sbi_printf("TRUSTV: fatal error!!\n");
				sbi_printf("TRUSTV: Secure I/O is already in progress!!\n");

				phys_addr_t *create_panic = 0x0;
				*create_panic = 0x0;
			}

			*(phys_addr_t*)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA = true;
			
			*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA = true;
			*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA = false;		
			*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA = 0x8;

			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA);
				
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA);
				
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA);
				
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA);
				
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA);
			#endif
			
			break;
		}
		case TRUSTV_SM_FINISH_LOAD_TRUSTED_PARTITION:
		{
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: TRUSTV_SM_FINISH_LOAD_TRUSTED_PARTITION\n");
			#endif

			if(*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA !=  *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA){
				sbi_printf("TRUSTV: secure monitor: Fatal Error!!!! the requested block size is unmatched\n");
				
				*(phys_addr_t*)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA = false;
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA = 0;
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA = 0;
				
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA);
				
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA);
				
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA);
				#endif
				
				return -1;
			}
			else{
				print_monitor_block_data_buffer();
			
				*(phys_addr_t*)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA = false;
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA = 0;
			
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA = 0;
				
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA);
				
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA);
				
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA);
				#endif
				
				memcpy(&map_table, (uint8_t *)monitor_block_data_buffer + 48, MAX_ENCLAVES * ENCLAVE_HASH_LEN);
				
				dump_mapping_table();
			}
			break;
		}
		case TRUSTV_SM_START_UPDATE_TRUSTED_PARTITION:
		case TRUSTV_SM_START_RESET_TRUSTED_PARTITION:	/* for test: reset the SM trusted partition and provision a test device root key */
		{
			#ifdef CONFIG_TRUSTV_DEBUG
			if(funcid == TRUSTV_SM_START_UPDATE_TRUSTED_PARTITION)
				sbi_printf("TRUSTV: TRUSTV_SM_START_UPDATE_TRUSTED_PARTITION\n");
			if(funcid == TRUSTV_SM_START_RESET_TRUSTED_PARTITION)
				sbi_printf("TRUSTV: TRUSTV_SM_START_RESET_TRUSTED_PARTITION\n");
			#endif

			/* for test: reset the SM trusted partition and provision a test device root key */
			if(funcid == TRUSTV_SM_START_RESET_TRUSTED_PARTITION){
				/* provisioning device root key into the secure monitor sector of secure storage */
				sbi_printf("TRUSTV: ########## Reset SM's trusted partition including the mapping table ##########\n");
				sbi_printf("TRUSTV: ########## Provisioning the device root key ##########");
				
				/* * Test-only DRK and IV. * */
				const char *DRKHex = "DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF";	/* 32 bytes */
				const char *ivHex  = "DEADBEEFDEADBEEFDEADBEEFDEADBEEF";					/* 16 bytes */
			    	unsigned char* secure_io_buffer = (unsigned char*)TRUSTV_SECURE_IO_BUFFER_MONITOR_START;

				memset(secure_io_buffer, 0x0, 4096);	
			   	hexStringToByteArray(DRKHex, secure_io_buffer, 32);
				hexStringToByteArray(ivHex, secure_io_buffer + 32, 16);
				
				memset(&map_table, 0x0, sizeof(map_table));
			}
			/* for test: reset the SM trusted partition and provision a test device root key */
			
			print_monitor_block_data_buffer();
			
			if(*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA == false){	
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA = (unsigned long long)(__va(TRUSTV_SECURE_IO_BUFFER_MONITOR_START));
				
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA);
				#endif
			}
			else{
				sbi_printf("TRUSTV: fatal error!!\n");
				sbi_printf("TRUSTV: Secure I/O is already in progress!!\n");

				phys_addr_t *create_panic = 0x0;
				*create_panic = 0x0;
			}
			
			*(phys_addr_t*)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA = true;
			

			*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA = false;
			*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA = true;
			*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA = 0x8;

			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA);
				
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA);
				
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA);
				
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA);
				
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA);
			#endif
			
			break;
		}
		case TRUSTV_SM_FINISH_UPDATE_TRUSTED_PARTITION:
		{
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: TRUSTV_SM_FINISH_UPDATE_TRUSTED_PARTITION\n");
			#endif

			if(*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA !=  *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA){
				sbi_printf("TRUSTV: secure monitor: Fatal Error!!!! the requested block size is unmatched\n");
				
				*(phys_addr_t*)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA = false;
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA = 0;
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA = 0;
				
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA);
				
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA);
				
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA);
				#endif
				
				return -1;
			}
			else{
				*(phys_addr_t*)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA = false;
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA = 0;
			
				*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA = 0;
				
				#ifdef CONFIG_TRUSTV_DEBUG
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA);
				
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA);
				
				sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA)\n");
				sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA);
				#endif
			}
			break;
		}
		case TRUSTV_DUMP_MAPPING_TABLE:
		{
			dump_mapping_table();
			break;
		}
		case TRUSTV_GET_ENCLAVE_KEY:
		{
			unsigned int page_size = 0;
			virt_addr_t *enclave_key_va = (virt_addr_t*)regs->a0;
			virt_addr_t *iv_va = (virt_addr_t*)regs->a1;

			int enclave_id = cpu_get_enclave_id();
			char key_hmac[64] = {0};
			char iv_hmac[64] = {0};

			// Only a running enclave can derive its key
			if(enclave_id < 0 || enclave_id >= MAX_ENCLAVES)
				return -1;

			phys_addr_t *enclave_key = trustV_riscv_sv39_page_walking(enclave_key_va, &page_size, RETURN_PHYSADDR, true);
			phys_addr_t *iv = trustV_riscv_sv39_page_walking(iv_va, &page_size, RETURN_PHYSADDR, true);

			trustV_derive_enclave_secret(enclave_id, TRUSTV_ENCLAVE_KEY_LABEL, (unsigned char*)key_hmac);
			trustV_derive_enclave_secret(enclave_id, TRUSTV_ENCLAVE_IV_LABEL, (unsigned char*)iv_hmac);

			memcpy((unsigned char*)enclave_key, key_hmac, 32);
			memcpy((unsigned char*)iv, iv_hmac, 16);
				
			#ifdef CONFIG_TRUSTV_DEBUG
			unsigned int *ptr;
				
    			sbi_printf("key_label : %s\n", TRUSTV_ENCLAVE_KEY_LABEL);
    			sbi_printf("iv_label : %s\n", TRUSTV_ENCLAVE_IV_LABEL);
				
 			sbi_printf("enclave key hex(64byte) : ");
 			ptr = (unsigned int *)key_hmac;
 			for (int i=0; i<8; i++){
 				sbi_printf("0x%08x ", *ptr);	
 				ptr++;
 			}
 			sbi_printf("\n");
				
 			sbi_printf("enclave iv hex(64byte) : ");
 			ptr = (unsigned int *)iv_hmac;
 			for (int i=0; i<8; i++){
 				sbi_printf("0x%08x ", *ptr);
 				ptr++;
 			}
 			sbi_printf("\n");
				
 			sbi_printf("enclave_key(32byte) : ");
 			ptr = (unsigned int *)enclave_key;
 			for (int i=0; i<4; i++){
 				sbi_printf("0x%08x ", *ptr);
 				ptr++;
			}
			sbi_printf("\n");
			
 			sbi_printf("enclave iv(16byte) : ");
 			ptr = (unsigned int *)iv;
 			for (int i=0; i<2; i++){
 				sbi_printf("0x%08x ", *ptr);
 				ptr++;
 			}
 			sbi_printf("\n");
			#endif
				
			break;
		}
		case TRUSTV_ENCLAVE_START_RELEASE_TRUSTED_PARTITION:
		{
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: TRUSTV_ENCLAVE_START_RELEASE_TRUSTED_PARTITION\n");
			#endif
			
			unsigned int page_size = 0;
			virt_addr_t *enclave_ret_val = (virt_addr_t*)regs->a0;
			phys_addr_t *enclave_ret_val_pa = trustV_riscv_sv39_page_walking(enclave_ret_val, &page_size, RETURN_PHYSADDR, true);
			
			int enclave_id = cpu_get_enclave_id();
			int idx;

			idx = mapping_table_lookup_and_release(enclaves[enclave_id].hash);

			if (idx < 0) {
			    sbi_printf("TRUSTV: There is no trusted partition owned by the enclave %d\n", enclave_id);
			    *enclave_ret_val_pa = TRUSTED_STORAGE_UNAVAILABLE;
			    return idx;
			}

			*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_ENCLAVE_OWNED_TRUSTED_PARTITION_INDEX_PA = idx;
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_ENCLAVE_OWNED_TRUSTED_PARTITION_INDEX_PA)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_ENCLAVE_OWNED_TRUSTED_PARTITION_INDEX_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_ENCLAVE_OWNED_TRUSTED_PARTITION_INDEX_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_ENCLAVE_OWNED_TRUSTED_PARTITION_INDEX_PA);
			#endif
			
			#ifdef CONFIG_TRUSTV_DEBUG
			dump_mapping_table();
			sbi_printf("TRUSTV: Mapping table entry %d has been cleared\n", idx);
			#endif

			memcpy((uint8_t *)monitor_block_data_buffer + 48, &map_table, MAX_ENCLAVES * ENCLAVE_HASH_LEN);
			*enclave_ret_val_pa = NEED_TO_UPDATE_SM_TRUSTED_PARTITION;
			
			break;
		}
		case TRUSTV_ENCLAVE_ONGOING_RELEASE_TRUSTED_PARTITION:
		{
			#ifdef CONFIG_TRUSTV_DEBUG
			sbi_printf("TRUSTV: TRUSTV_ENCLAVE_ONGOING_RELEASE_TRUSTED_PARTITION\n");
			#endif
			// Reset enclave trusted partition to 0			
			*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA = (unsigned long long)(__va(TRUSTV_SECURE_IO_BUFFER_START + (SIZE_4KB * (cpu_get_enclave_id() + 1))));

			unsigned char* secure_io_buffer = (unsigned char*)(TRUSTV_SECURE_IO_BUFFER_START + (SIZE_4KB * (cpu_get_enclave_id() + 1)));
			memset(secure_io_buffer, 0x0, 4096);	
				
			*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA = 8;
			*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA = false;
			*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA = true;
				
			#ifdef CONFIG_TRUSTV_DEBUG							
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA);

			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA);
			
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA);
				
			sbi_printf("TRUSTV: metadata write (TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE)\n");
			sbi_printf("TRUSTV: -> value : 0x%lx, virt addr : 0x%llx (phys addr : 0x%llx)\n", *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_VA, (unsigned long long)TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA);				
			#endif
			
			break;
		}
		case TRUSTV_KERNEL_TEXT_RO:
		{
			sbi_printf("TRUSTV: TRUSTV_KERNEL_TEXT_RO\n");
			sbi_printf("TRUSTV: The kernel text region is already mapped as read-only\n");
			init_ro_mem();
			
			break;
		}
		case TRUSTV_EMUL_RO_PAGE_MEMSET:
		{
			unsigned int page_size = 0;
			
			phys_addr_t *target = trustV_riscv_sv39_page_walking((void *)regs->a0, &page_size, RETURN_PHYSADDR, false);
			unsigned long value = regs->a1;
			unsigned long size = regs->a2;
			
			//TODO: verify whether the a0 target RO page memory

			memset(target, value, size);
			break;
		}

		case TRUSTV_EMUL_RO_PAGE_MEMCPY:
		{
			unsigned int page_size = 0;
			
			phys_addr_t *target = trustV_riscv_sv39_page_walking((void *)regs->a0, &page_size, RETURN_PHYSADDR, false);
			phys_addr_t *source = trustV_riscv_sv39_page_walking((void *)regs->a1, &page_size, RETURN_PHYSADDR, false);
			unsigned long size = regs->a2;
			
			//TODO: verify whether the a0 and a1 target RO page memory

			memcpy(target, source, size);
			break;
		}
		case TRUSTV_SET_PAGE_RO:
		{
			unsigned int page_size = 0;
			
			phys_addr_t *target = trustV_riscv_sv39_page_walking((void *)regs->a0, &page_size, RETURN_PHYSADDR, false);
			phys_addr_t *temp_pte = trustV_riscv_sv39_page_walking((void *)regs->a0, &page_size, RETURN_PTE, true);

			sbi_printf("TRUSTV: SET_PAGE_RO 0x%lx (virtaddr: 0x%lx)\n", (unsigned long)target, (unsigned long)regs->a0);
			
			if((unsigned long)target == (unsigned long)SWAPPER_PG_DIR_ADDR){
				/* swapper_pg_dir is protected by being mapped read-only in create_pgd_mapping() (linux/arch/riscv/mm/init.c) */
				sbi_printf("TRUSTV: SWAPPER_PG_DIR_ADDR\n");
			}
			else if((unsigned long)target == (unsigned long)FIXMAP_PMD){
				unsigned long old_entry = *temp_pte;
				unsigned long phys_base;
				unsigned long flags;
				unsigned long *new_pte;
				unsigned long i;
				unsigned long target_va = (unsigned long)regs->a0;
				unsigned long index;

				phys_base = (old_entry >> 10) << 12;
				flags = old_entry & 0x3FF;

				new_pte = (unsigned long *)RO_PTE_FOR_FIXMAP_PMD;

				for(i = 0; i < 512; i++){
					unsigned long pa = phys_base + (i << 12);
					new_pte[i] = ((pa >> 12) << 10) | flags;
				}

				index = (target_va >> 12) & 0x1FF;

				new_pte[index] &= ~PTE_W;

				*temp_pte = ((unsigned long)RO_PTE_FOR_FIXMAP_PMD >> 12 << 10) | PTE_V;

				asm volatile("sfence.vma");

				sbi_printf("TRUSTV: after split 0x%lx (val: 0x%lx)\n",
					(unsigned long)temp_pte, *temp_pte);
			}
			else if((unsigned long)target == (unsigned long)FIXMAP_PTE){
				sbi_printf("##############TRUSTV: FIXMAP_PTE\n");				
				*temp_pte = ((*temp_pte | PTE_R) & ~PTE_W);
				asm volatile("sfence.vma");
				
				sbi_printf("TRUSTV: after SET_PAGE_RO 0x%lx (val: 0x%lx)\n", (unsigned long)temp_pte, *temp_pte);
			}
			break;
		}
	}
	
	return 0;
}
struct sbi_ecall_extension ecall_trustV = {
	.extid_start = TRUSTV_EXT,
	.extid_end = TRUSTV_EXT,
	.handle = sbi_ecall_trustV_handler,
};

#endif

static int sbi_ecall_time_handler(unsigned long extid, unsigned long funcid,
				  const struct sbi_trap_regs *regs,
				  unsigned long *out_val,
				  struct sbi_trap_info *out_trap)
{
	int ret = 0;

	if (funcid == SBI_EXT_TIME_SET_TIMER) {
#if __riscv_xlen == 32
		sbi_timer_event_start((((u64)regs->a1 << 32) | (u64)regs->a0));
#else
		sbi_timer_event_start((u64)regs->a0);
#endif
	} else
		ret = SBI_ENOTSUPP;

	return ret;
}

struct sbi_ecall_extension ecall_time = {
	.extid_start = SBI_EXT_TIME,
	.extid_end = SBI_EXT_TIME,
	.handle = sbi_ecall_time_handler,
};

static int sbi_ecall_rfence_handler(unsigned long extid, unsigned long funcid,
				    const struct sbi_trap_regs *regs,
				    unsigned long *out_val,
				    struct sbi_trap_info *out_trap)
{
	int ret = 0;
	unsigned long vmid;
	struct sbi_tlb_info tlb_info;
	u32 source_hart = current_hartid();

	if (funcid >= SBI_EXT_RFENCE_REMOTE_HFENCE_GVMA_VMID &&
	    funcid <= SBI_EXT_RFENCE_REMOTE_HFENCE_VVMA)
		if (!misa_extension('H'))
			return SBI_ENOTSUPP;

	switch (funcid) {
	case SBI_EXT_RFENCE_REMOTE_FENCE_I:
		SBI_TLB_INFO_INIT(&tlb_info, 0, 0, 0, 0,
				  sbi_tlb_local_fence_i, source_hart);
		ret = sbi_tlb_request(regs->a0, regs->a1, &tlb_info);
		break;
	case SBI_EXT_RFENCE_REMOTE_HFENCE_GVMA:
		SBI_TLB_INFO_INIT(&tlb_info, regs->a2, regs->a3, 0, 0,
				  sbi_tlb_local_hfence_gvma, source_hart);
		ret = sbi_tlb_request(regs->a0, regs->a1, &tlb_info);
		break;
	case SBI_EXT_RFENCE_REMOTE_HFENCE_GVMA_VMID:
		SBI_TLB_INFO_INIT(&tlb_info, regs->a2, regs->a3, 0, regs->a4,
				  sbi_tlb_local_hfence_gvma_vmid,
				  source_hart);
		ret = sbi_tlb_request(regs->a0, regs->a1, &tlb_info);
		break;
	case SBI_EXT_RFENCE_REMOTE_HFENCE_VVMA:
		vmid = (csr_read(CSR_HGATP) & HGATP_VMID_MASK);
		vmid = vmid >> HGATP_VMID_SHIFT;
		SBI_TLB_INFO_INIT(&tlb_info, regs->a2, regs->a3, 0, vmid,
				  sbi_tlb_local_hfence_vvma, source_hart);
		ret = sbi_tlb_request(regs->a0, regs->a1, &tlb_info);
		break;
	case SBI_EXT_RFENCE_REMOTE_HFENCE_VVMA_ASID:
		vmid = (csr_read(CSR_HGATP) & HGATP_VMID_MASK);
		vmid = vmid >> HGATP_VMID_SHIFT;
		SBI_TLB_INFO_INIT(&tlb_info, regs->a2, regs->a3, regs->a4,
				  vmid, sbi_tlb_local_hfence_vvma_asid,
				  source_hart);
		ret = sbi_tlb_request(regs->a0, regs->a1, &tlb_info);
		break;
	case SBI_EXT_RFENCE_REMOTE_SFENCE_VMA:
		SBI_TLB_INFO_INIT(&tlb_info, regs->a2, regs->a3, 0, 0,
				  sbi_tlb_local_sfence_vma, source_hart);
		ret = sbi_tlb_request(regs->a0, regs->a1, &tlb_info);
		break;
	case SBI_EXT_RFENCE_REMOTE_SFENCE_VMA_ASID:
		SBI_TLB_INFO_INIT(&tlb_info, regs->a2, regs->a3, regs->a4, 0,
				  sbi_tlb_local_sfence_vma_asid, source_hart);
		ret = sbi_tlb_request(regs->a0, regs->a1, &tlb_info);
		break;
	default:
		ret = SBI_ENOTSUPP;
	};

	return ret;
}

struct sbi_ecall_extension ecall_rfence = {
	.extid_start = SBI_EXT_RFENCE,
	.extid_end = SBI_EXT_RFENCE,
	.handle = sbi_ecall_rfence_handler,
};

static int sbi_ecall_ipi_handler(unsigned long extid, unsigned long funcid,
				 const struct sbi_trap_regs *regs,
				 unsigned long *out_val,
				 struct sbi_trap_info *out_trap)
{
	int ret = 0;

	if (funcid == SBI_EXT_IPI_SEND_IPI)
		ret = sbi_ipi_send_smode(regs->a0, regs->a1);
	else
		ret = SBI_ENOTSUPP;

	return ret;
}

struct sbi_ecall_extension ecall_ipi = {
	.extid_start = SBI_EXT_IPI,
	.extid_end = SBI_EXT_IPI,
	.handle = sbi_ecall_ipi_handler,
};

static int sbi_ecall_srst_handler(unsigned long extid, unsigned long funcid,
				  const struct sbi_trap_regs *regs,
				  unsigned long *out_val,
				  struct sbi_trap_info *out_trap)
{
	if (funcid == SBI_EXT_SRST_RESET) {
		if ((((u32)-1U) <= ((u64)regs->a0)) ||
		    (((u32)-1U) <= ((u64)regs->a1)))
			return SBI_EINVAL;

		switch (regs->a0) {
		case SBI_SRST_RESET_TYPE_SHUTDOWN:
		case SBI_SRST_RESET_TYPE_COLD_REBOOT:
		case SBI_SRST_RESET_TYPE_WARM_REBOOT:
			break;
		default:
			return SBI_EINVAL;
		}

		switch (regs->a1) {
		case SBI_SRST_RESET_REASON_NONE:
		case SBI_SRST_RESET_REASON_SYSFAIL:
			break;
		default:
			return SBI_EINVAL;
		}

		if (sbi_system_reset_supported(regs->a0, regs->a1))
			sbi_system_reset(regs->a0, regs->a1);
	}

	return SBI_ENOTSUPP;
}

static int sbi_ecall_srst_probe(unsigned long extid, unsigned long *out_val)
{
	u32 type, count = 0;

	/*
	 * At least one standard reset types should be supported by
	 * the platform for SBI SRST extension to be usable.
	 */

	for (type = 0; type <= SBI_SRST_RESET_TYPE_LAST; type++) {
		if (sbi_system_reset_supported(type,
					SBI_SRST_RESET_REASON_NONE))
			count++;
	}

	*out_val = (count) ? 1 : 0;
	return 0;
}

struct sbi_ecall_extension ecall_srst = {
	.extid_start = SBI_EXT_SRST,
	.extid_end = SBI_EXT_SRST,
	.handle = sbi_ecall_srst_handler,
	.probe = sbi_ecall_srst_probe,
};
