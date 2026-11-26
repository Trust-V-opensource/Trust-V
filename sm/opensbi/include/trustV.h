#ifndef __TRUSTV_H__
#define __TRUSTV_H__
#define CONFIG_TRUSTV 1
//#define CONFIG_TRUSTV_DEBUG 1
#include <sbi/riscv_asm.h>
#define SR_MPP		_AC(0x00001800, UL) /* Previously Machine */
#define SR_MPRV	_AC(0x00020000, UL) /* Modify PRiVilge */
#define SR_MPP_S	_AC(0x00000800, UL)
#define SR_SUM		_AC(0x00040000, UL)
#define SR_FS		_AC(0x00006000, UL) /* Floating-point Status */
#define SR_SIE		_AC(0x00000002, UL) /* Supervisor Interrupt Enable */
/*
//these macro which define monitor call numbers are defined in sbi_ecall_interface.h
#define TRUSTV_TEST_ECALL 0x0
#define TRUSTV_INIT 0x1
*/

#define __va(phys_addr) (virt_addr_t*)((unsigned long long)phys_addr + KERNEL_PHYSICAL_OFFSET)
#define __pa(virt_addr) (phys_addr_t*)((unsigned long long)virt_addr - KERNEL_PHYSICAL_OFFSET)

// __ASSEMBLER__
// This defined section is not implemented in assembly code (.S)
#ifndef __ASSEMBLER__ 

/*
#define trustV_print_log(fmt, ...) \
    sbi_printf("[TRUSTV: %s: %d][%s] " fmt "\t\t\t\n", \
    __FILE__, __LINE__, __func__);
  */  
typedef unsigned long		u64;
typedef u64		phys_addr_t;
typedef u64		virt_addr_t;

/* Page Global Directory entry */
typedef struct {
	unsigned long pgd;
} pgd_t;

/* Page Upper Directory entry */
typedef struct {
	unsigned long pud;
} pud_t;

/* Page Middle Directory entry */
typedef struct {
	unsigned long pmd;
} pmd_t;

/* Page Table entry */
typedef struct {
	unsigned long pte;
} pte_t;

typedef struct {
	unsigned long pgprot;
} pgprot_t;

typedef struct page *pgtable_t;

#define pgd_val(x)	((x).pgd)
#define pud_val(x)	((x).pud)
#define pmd_val(x)      ((x).pmd)
#define pte_val(x)	((x).pte)
#define pgprot_val(x)	((x).pgprot)

#define __pgd(x)	((pgd_t) { (x) })
#define __pud(x)	((pud_t) { (x) })
#define __pmd(x)        ((pmd_t) { (x) })
#define __pte(x)	((pte_t) { (x) })
#define __pgprot(x)	((pgprot_t) { (x) })

// declare functions in sbi_ecall_replace.c
void sbi_ecall_trustV_debug_point(void);
void local_flush_tlb_all(void);
void local_flush_icache_all(void);
void local_flush_tlb_and_icache_all(void);
void set_mstatus_mpp_to_u(void);
void set_mstatus_mpp_to_s(void);
void set_sum(void);
void clear_sum(void);
void clear_fs(void);
void set_sie(void);
void clear_sie(void);
void set_pte_user_bit(phys_addr_t *pte);
void set_read_only(phys_addr_t *pte);
void set_mprv(void);
void clear_mprv(void);
phys_addr_t* trustV_riscv_sv39_page_walking(virt_addr_t *virt_addr, unsigned int *page_size, int ret_type, int print_log);
void set_virtualM_stack_as_accessable(int current_hart_id);
void mapping_secure_io_buffer_4kb();
void set_page_user(virt_addr_t *virt_addr, unsigned long long shield_size);
void set_page_readonly(virt_addr_t *virt_addr, unsigned long long shield_size);
void init_monitor_data_mem(void);
void set_ro_page_to_readonly(void);
void enable_virtualization_with_set_up_mprv(void);
void disable_virtaulization_with_clear_mprv(void);
void init_ro_page_mem(void);
void init_secure_io_buffer_mem(void);
void init_virtualM_stack_mem(void);
void trustV_kernel_text_ro(void);

void set_secure_io_buffer_to_user_page(void);
void print_monitor_block_data_buffer(void);

extern const char *metadata_string[];
extern const char *get_metadata_string(unsigned long long phys_addr);
#endif 
// __ASSEMBLER__

// --------------------- shared with sm/opensbi/include/trustV.h and linux/arch/riscv/include/asm/trustV.h----------------------
#define FLAG_SET_SUM 0x1
#define FLAG_CLEAR_SUM 0x2
#define FLAG_SET_FS 0x3
#define FLAG_CLEAR_FS 0x4
#define FLAG_CLEAR_SUM_FS 0x5
#define FLAG_SET_SIE 0x6
#define FLAG_CLEAR_SIE 0x7
#define FLAG_WRITE_VALUE 0x8


#define MMC_BLOCK_SIZE 512
#define MMC_BLOCK_MAX 8
	
#define SIZE_1GB 		0x40000000
#define SIZE_2MB 		0x200000
#define SIZE_4KB 		0x1000

/* page table entry (PTE) fields */
#define PTE_V                _UL(0x001) /* Valid */
#define PTE_R                _UL(0x002) /* Read */
#define PTE_W                _UL(0x004) /* Write */
#define PTE_X                _UL(0x008) /* Execute */
#define PTE_RWX	      _UL(0x00E)
#define PTE_U                _UL(0x010) /* User */
#define PTE_G                _UL(0x020) /* Global */
#define PTE_A                _UL(0x040) /* Accessed */
#define PTE_D                _UL(0x080) /* Dirty */
#define PTE_SOFT             _UL(0x300) /* Reserved for Software */

#define KERNEL_PHYSICAL_OFFSET _UL(0xFFFFFFDF7FE00000)

#define TRUSTV_SECURE_IO_BUFFER_START				_UL(0x140200000)
#define TRUSTV_SECURE_IO_BUFFER_SIZE				_UL(0x11000)	// 17kb = {4kb * (enclave[16] + monitor(1))}
#define TRUSTV_SECURE_IO_BUFFER_START_VA			(u64*)(TRUSTV_SECURE_IO_BUFFER_START + KERNEL_PHYSICAL_OFFSET)	

#define TRUSTV_SECURE_IO_BUFFER_MONITOR_START			(u64*)TRUSTV_SECURE_IO_BUFFER_START
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE0_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 1)	// 8block
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE1_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 2)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE2_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 3)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE3_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 4)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE4_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 5)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE5_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 6)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE6_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 7)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE7_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 8)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE8_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 9)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE9_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 10)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE10_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 11)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE11_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 12)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE12_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 13)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE13_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 14)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE14_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 15)
#define TRUSTV_SECURE_IO_BUFFER_ENCLAVE15_START		(u64*)(TRUSTV_SECURE_IO_BUFFER_START + SIZE_4KB * 16)

#define TRUSTV_RO_MEM_START								_UL(0xA1000000)
#define TRUSTV_RO_MEM_SIZE								_UL(0x00800000)
#define TRUSTV_RO_MEM_START_VA							(TRUSTV_RO_MEM_START + KERNEL_PHYSICAL_OFFSET)

#define TRUSTV_MMIO_SPI_VA	0xffffffd004005000UL

#define TRUSTV_SHADOW_PT_SIZE		_UL(0x00020000)
#define TRUSTV_SHADOW_PT_BASE_PA	(TRUSTV_RO_MEM_START + TRUSTV_RO_MEM_SIZE - TRUSTV_SHADOW_PT_SIZE)	/* 0xA17E0000 */
#define TRUSTV_SIO_BUF_VA		((unsigned long)TRUSTV_SECURE_IO_BUFFER_START_VA)

#define TRUSTV_METADATA_BUFFER_SIZE      						_UL(0x1000)

#define TRUSTV_RO_PAGE_START								_UL(0xA2000000)
#define TRUSTV_RO_PAGE_SIZE								_UL(0x00600000)
#define TRUSTV_RO_PAGES  								(TRUSTV_RO_PAGE_SIZE >> PAGE_SHIFT) 

#define TRUSTV_RO_PAGE_START_VA							(TRUSTV_RO_PAGE_START + KERNEL_PHYSICAL_OFFSET)

// Split the 2 MB page table entry and mark the 4 KB page of the FIXMAP_PMD region as read-only.
// => 0xA1001000 ~ 0xA1000FFF (4KB)
#define RO_PTE_FOR_FIXMAP_PMD 0xA1001000
#define RO_PTE_FOR_FIXMAP_PTE 0xA1002000


// FOR READ-ONLY PAGE TABLES => 0xA1100000 ~ 0xA1700000
// METADATA BUFFER => 0xA1000000 ~ 0xA1000FFF (4KB)
#define TRUSTV_METADATA_VA      							TRUSTV_RO_MEM_START_VA
#define TRUSTV_METADATA_MMC_SPI_MMIO_ADDR_VA 						(u64*)(TRUSTV_METADATA_VA)
#define TRUSTV_METADATA_MMC_SPI_SHIELD_FLAG_VA 					(u64*)(TRUSTV_METADATA_VA + 0x8)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_GENDISK_ADDR_VA 			(u64*)(TRUSTV_METADATA_VA + 0x10)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_NUMBER_VA 			(u64*)(TRUSTV_METADATA_VA + 0x18)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_SIZE_VA 			(u64*)(TRUSTV_METADATA_VA + 0x20)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_START_SECTOR_VA 		(u64*)(TRUSTV_METADATA_VA + 0x28)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_END_SECTOR_VA 		(u64*)(TRUSTV_METADATA_VA + 0x30)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_VA 			(u64*)(TRUSTV_METADATA_VA + 0x38)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_VA 			(u64*)(TRUSTV_METADATA_VA + 0x40)
#define TRUSTV_METADATA_MMC_SPI_CONTEXT_CMD_SEND_PHASE_VA 				(u64*)(TRUSTV_METADATA_VA + 0x48)
#define TRUSTV_METADATA_MMC_SPI_CONTEXT_DATA_TRANSFER_PHASE_VA 			(u64*)(TRUSTV_METADATA_VA + 0x50)
#define TRUSTV_METADATA_MMC_SPI_CRC_BUFFER_ADDR_VA 					(u64*)(TRUSTV_METADATA_VA + 0x58)
#define TRUSTV_METADATA_MMC_SPI_HOST_ONES_ADDR_VA 					(u64*)(TRUSTV_METADATA_VA + 0x60)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_VA 			(u64*)(TRUSTV_METADATA_VA + 0x68)
#define TRUSTV_METADATA_INIT_DRK_FLAG_VA		 				(u64*)(TRUSTV_METADATA_VA + 0x70)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_ENCLAVE_OWNED_TRUSTED_PARTITION_INDEX_VA 		(u64*)(TRUSTV_METADATA_VA + 0x78)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_VA	(u64*)(TRUSTV_METADATA_VA + 0x80)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_VA	(u64*)(TRUSTV_METADATA_VA + 0x88)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA	(u64*)(TRUSTV_METADATA_VA + 0x90)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_FLAG_VA		(u64*)(TRUSTV_METADATA_VA + 0x98)

#define TRUSTV_METADATA_PA      							TRUSTV_RO_MEM_START
#define TRUSTV_METADATA_MMC_SPI_MMIO_ADDR_PA 						(u64*)(TRUSTV_METADATA_PA)
#define TRUSTV_METADATA_MMC_SPI_SHIELD_FLAG_PA 					(u64*)(TRUSTV_METADATA_PA + 0x8)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_GENDISK_ADDR_PA 			(u64*)(TRUSTV_METADATA_PA + 0x10)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_NUMBER_PA 			(u64*)(TRUSTV_METADATA_PA + 0x18)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_SIZE_PA 			(u64*)(TRUSTV_METADATA_PA + 0x20)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_START_SECTOR_PA 		(u64*)(TRUSTV_METADATA_PA + 0x28)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_END_SECTOR_PA 		(u64*)(TRUSTV_METADATA_PA + 0x30)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_PA 			(u64*)(TRUSTV_METADATA_PA + 0x38)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_PA 			(u64*)(TRUSTV_METADATA_PA + 0x40)
#define TRUSTV_METADATA_MMC_SPI_CONTEXT_CMD_SEND_PHASE_PA 				(u64*)(TRUSTV_METADATA_PA + 0x48)
#define TRUSTV_METADATA_MMC_SPI_CONTEXT_DATA_TRANSFER_PHASE_PA 			(u64*)(TRUSTV_METADATA_PA + 0x50)
#define TRUSTV_METADATA_MMC_SPI_CRC_BUFFER_ADDR_PA 					(u64*)(TRUSTV_METADATA_PA + 0x58)
#define TRUSTV_METADATA_MMC_SPI_HOST_ONES_ADDR_PA 					(u64*)(TRUSTV_METADATA_PA + 0x60)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SM_IO_REQ_PA 			(u64*)(TRUSTV_METADATA_PA + 0x68)
#define TRUSTV_METADATA_INIT_DRK_FLAG_PA		 				(u64*)(TRUSTV_METADATA_PA + 0x70)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_ENCLAVE_OWNED_TRUSTED_PARTITION_INDEX_PA 		(u64*)(TRUSTV_METADATA_PA + 0x78)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_PA	(u64*)(TRUSTV_METADATA_PA + 0x80)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA	(u64*)(TRUSTV_METADATA_PA + 0x88)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA	(u64*)(TRUSTV_METADATA_PA + 0x90)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_FLAG_PA		(u64*)(TRUSTV_METADATA_PA + 0x98)

#define TRUSTV_MONITOR_EXTRA_MEM_START			_UL(0xA0000000)
#define TRUSTV_MONITOR_EXTRA_MEM_SIZE				_UL(0x00600000)
// --------------------- shared with sm/opensbi/include/trustV.h and linux/arch/riscv/include/asm/trustV.h----------------------


#define TRUSTV_MONITOR_EXTRA_MEM_PA 			TRUSTV_MONITOR_EXTRA_MEM_START
#define TRUSTV_MONITOR_EXTRA_MEM_VA 			TRUSTV_MONITOR_EXTRA_MEM_START + KERNEL_PHYSICAL_OFFSET	// 0xFFFFFFE01FE00000
#define TRUSTV_MONITOR_EXTRA_MEM_TOP_PA 		TRUSTV_MONITOR_EXTRA_MEM_PA + TRUSTV_MONITOR_EXTRA_MEM_SIZE
#define TRUSTV_MONITOR_EXTRA_MEM_TOP_VA 		TRUSTV_MONITOR_EXTRA_MEM_VA + TRUSTV_MONITOR_EXTRA_MEM_SIZE // 0xFFFFFFE0203FF000

#define CORE0_MSCRATCH_PA 	TRUSTV_MONITOR_EXTRA_MEM_TOP_PA - SBI_PLATFORM_DEFAULT_HART_STACK_SIZE + 0x1000
#define CORE1_MSCRATCH_PA 	(CORE0_MSCRATCH_PA - SBI_PLATFORM_DEFAULT_HART_STACK_SIZE)
#define CORE2_MSCRATCH_PA 	(CORE1_MSCRATCH_PA - SBI_PLATFORM_DEFAULT_HART_STACK_SIZE)
#define CORE3_MSCRATCH_PA 	(CORE2_MSCRATCH_PA - SBI_PLATFORM_DEFAULT_HART_STACK_SIZE)
#define CORE4_MSCRATCH_PA 	(CORE3_MSCRATCH_PA - SBI_PLATFORM_DEFAULT_HART_STACK_SIZE)

#define CORE0_MSCRATCH_VA 	TRUSTV_MONITOR_EXTRA_MEM_TOP_VA - SBI_PLATFORM_DEFAULT_HART_STACK_SIZE + 0x1000 // 0xFFFFFFE0203FF000
#define CORE1_MSCRATCH_VA 	(CORE0_MSCRATCH_VA - SBI_PLATFORM_DEFAULT_HART_STACK_SIZE)
#define CORE2_MSCRATCH_VA 	(CORE1_MSCRATCH_VA - SBI_PLATFORM_DEFAULT_HART_STACK_SIZE)
#define CORE3_MSCRATCH_VA 	(CORE2_MSCRATCH_VA - SBI_PLATFORM_DEFAULT_HART_STACK_SIZE)
#define CORE4_MSCRATCH_VA 	(CORE3_MSCRATCH_VA - SBI_PLATFORM_DEFAULT_HART_STACK_SIZE)

#define TRUSTV_VIRTUAL_M_MODE_STACK_START 			_UL(0xA05FB000)
/*
0xA05FB000 ~ 0xA0600000 reserved to TRUSTV_VIRTUAL_M_MODE_STACK_START
-0xA05FF000 ~ 0xA0600000 reserved CORE0_STACK
-0xA05FE000 ~ 0xA05FF000 reserved CORE1_STACK
-0xA05FD000 ~ 0xA05FE000 reserved CORE2_STACK
-0xA05FC000 ~ 0xA05FD000 reserved CORE3_STACK
-0xA05FB000 ~ 0xA05FC000 reserved CORE4_STACK
*/

/*
-0xA05F0000 ~ 0xA05F6000 reserved extra monitor data memory for trustV
--0xA05F0000 boot_flag
--0xA05F0008 secondary_boot_flag (this flag setted by firstboot cpu)
*/

#define TRUSTV_MONITOR_DATA_MEM_START_PA 		_UL(0xA05F0000)
#define TRUSTV_MONITOR_DATA_MEM_START_VA 		__va(TRUSTV_MONITOR_DATA_MEM_START_PA)
#define TRUSTV_MONITOR_DATA_MEM_SIZE 			_UL(0x00006000)

#define TRUSTV_MONITOR_BOOT_FLAG_PA 			_UL(0xA05F0000)
#define TRUSTV_MONITOR_BOOT_FLAG_VA 			__va(TRUSTV_MONITOR_BOOT_FLAG_PA)
//#define TRUSTV_MONITOR_SECONDARYBOOT_FLAG_PA 	_UL(0xA05F0008)
//#define TRUSTV_MONITOR_SECONDARYBOOT_FLAG_VA 	__va(TRUSTV_MONITOR_SECONDARYBOOT_FLAG_PA)
#define TRUSTV_FLAG_BOOT_START 			_UL(0x0)
#define TRUSTV_FLAG_BOOT_IS_COLDBOOT 			_UL(0x1)
#define TRUSTV_FLAG_BOOT_COMPLETE 			_UL(0x4)

#define SECURE_MONITOR 16

// TEMP_PTE_FOR_SECURE_IO_BUFFER => 0xA1001000 ~ 0xA1001FFF (512 entry)
// TEMP_PTE_FOR_SECURE_IO_BUFFER => 0xA1002000 ~ 0xA1003000 (512 entry)
#define TRUSTV_TEMP_ENCLAVE_PAGE_2MB_PTE_MAPPING_SECURE_IO_BUFFER_ADDR 			_UL(0xA05E4000)
#define TRUSTV_TEMP_ENCLAVE_PAGE_4KB_PTE_MAPPING_SECURE_IO_BUFFER_ADDR 			_UL(0xA05E5000)
#define TRUSTV_KERNEL_PAGE_4KB_PTE_SECURE_IO_BUFFER_ADDR		 			_UL(0xA05E6000)
#define TRUSTV_KERNEL_PAGE_4KB_PTE_VIRTUAL_M_STACK_ADDR					_UL(0xA05E7000)

#endif // __TRUSTV_H__
