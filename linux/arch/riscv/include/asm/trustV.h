#ifndef __TRUSTV_H__
#define __TRUSTV_H__

#ifdef CONFIG_TRUSTV
//#include <linux/memory.h>
//#include <asm/sbi.h>

#define SBI_PLATFORM_DEFAULT_HART_STACK_SIZE 0x2000

#define TRUSTV_IOCTL_TEST_ECALL 0x12
#define TRUSTV_IOCTL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE 0x14

#define TRUSTV_IOCTL_TEST_EMUL_TVEC 0x100



/*
//these macro which define monitor call numbers are defined in sbi.h
#define TRUSTV_TEST_ECALL 0x0
#define TRUSTV_INIT 0x1
*/

#define IS_BOOT_TIME -1
#define BOOT_COMPLETE 0
#define SATP_MODE_BIT	0xF000000000000000

// __ASSEMBLER__
// This defined section is not implemented in assembly code (.S)
#ifndef __ASSEMBLER__ 

enum ENUM_MMC_COMMAND {	// mapping MMC COMMAND to CMD index. [CMD0~CMD63]
	GO_IDLE_STATE = 0,	// Detailed Command Description : https://www.sdcard.org/downloads/pls/
	reserved1, ALL_SEND_CID, SET_DSR, SEND_RELATIVE_ADDR, reserved2, NOT_DEFINED1, SELECT_DESELECT_CARD, SEND_IF_COND, SEND_CSD, SEND_CID, VOLTAGE_SWITCH, STOP_TRANSMISSION, SEND_STATUS_SEND_TASK_STATUS, reserved3, GO_INACTIVE_STATE, SET_BLOCKLEN, READ_SINGLE_BLOCK, READ_MULTIPLE_BLOCK, SEND_TUNING_BLOCK, SPEED_CLASS_CONTROL, NOT_DEFINED2, reserved4, SET_BLOCK_COUNT, WRITE_BLOCK, WRITE_MULTIPLE_BLOCK, reserved5, PROGRAM_CSD, SET_WRITE_PROT, CLR_WRITE_PROT, SEND_WRITE_PROT, reserved6, ERASE_WR_BLK_START, ERASE_WR_BLK_END, NOT_DEFINED3, NOT_DEFINED4, NOT_DEFINED5, NOT_DEFINED6, ERASE, reserved7, Defined_by_DPS_Spec, reserved8, LOCK_UNLOCK, NOT_DEFINED7, NOT_DEFINED8, NOT_DEFINED9, NOT_DEFINED10, NOT_DEFINED11, NOT_DEFINED12, NOT_DEFINED13, NOT_DEFINED14, reserved9, Commands_for_SDIO1, Commands_for_SDIO2, Commands_for_SDIO3, APP_CMD, GEN_CMD, NOT_DEFINED15, NOT_DEFINED16, NOT_DEFINED17, reserved10, reserved11, reserved12, reserved13,
};

extern const char *mmc_cmd_string[];
extern const char *get_cmd_string(int cmd_number);

#ifdef CONFIG_TRUSTV_DEBUG
#define trustV_print_log() \
    printk("TRUSTV: %s [%s: %d]\n", \
    __func__, __FILE__, __LINE__);
#else
#define trustV_print_log() do { } while (0)
#endif
    
typedef u64		phys_addr_t;
typedef u64		virt_addr_t;

extern void test_trustV_debug_point(void);
extern int test_check_boot_time(void);

#define TRUSTV_ENTER_VIRTUAL_M_ID		0x100
#define TRUSTV_EXT_ID				0x12345678

static __always_inline void ecall_trustV_enterVirtualM(
    u64 arg0, u64 arg1, u64 arg2, u64 arg3, u64 arg4, u64 arg5)
{
    register u64 a0 asm("a0") = arg0;
    register u64 a1 asm("a1") = arg1;
    register u64 a2 asm("a2") = arg2;
    register u64 a3 asm("a3") = arg3;
    register u64 a4 asm("a4") = arg4;
    register u64 a5 asm("a5") = arg5;

    asm volatile(
        "li a6, %[fid]\n\t"
        "li a7, %[eid]\n\t"
        "ecall\n\t"
        : "+r"(a0), "+r"(a1), "+r"(a2), "+r"(a3), "+r"(a4), "+r"(a5)
        : [fid] "i"(TRUSTV_ENTER_VIRTUAL_M_ID),
          [eid] "i"(TRUSTV_EXT_ID)
        : "t0", "t1", "t2", "t3", "a6", "a7", "memory"
    );
}

// Dummy byte used on the SPI bus when an access is rejected by trustV_verify_memops()
#define TRUSTV_SPI_DUMMY_BYTE 0xFF

#define TRUSTV_VERIFY_LAST_BYTE 1

#define TRUSTV_TRANSFERRED_BLOCK_NUM_PA_RAW (0xA1000000 + 0x88)

#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA \
	((u64 *)TRUSTV_TRANSFERRED_BLOCK_NUM_PA_RAW)
	
void ecall_trustV_exitVirtualM(u64, u64, u64, u64, u64, u64, u64, u64);
extern void ecall_trustV_exitVirtualM_count_block(void);

phys_addr_t* trustV_riscv_sv39_page_walking(virt_addr_t *virt_addr, unsigned int *page_size, int ret_type);
void ecall_trustV_shield_mmio(virt_addr_t *virt_addr, u64 shield_size, u64 context, u64, u64 ,u64, u64, u64);
void ecall_trustV_kernel_text_ro(u64, u64, u64, u64, u64, u64, u64, u64);

inline int trustV_verify_memops(u32* value, virt_addr_t addr);

void trustV_priv_ops_write32(u32* value, virt_addr_t addr);
u32 trustV_priv_ops_read32(virt_addr_t addr, u8* rx_ptr);

void trustV_priv_ops_write64(u64 value, virt_addr_t addr);
u64 trustV_priv_ops_read64(virt_addr_t addr);

void trustV_priv_ops_memcpy(u64 dst, u64 src, size_t);
void trustV_load_DRK_into_monitor(void);

void trustv_emul_ro_memset(void *target, u64 value, u64 size);
void trustv_emul_ro_memcpy(void *target, void *source, u64 size);

void trustv_set_page_ro(void *target);

int trustV_sm_load_mapping_table_and_drk_from_trusted_partition(void);

extern unsigned char trustv_ro_bitmap[];
extern unsigned int trustv_ro_last;

#define _FLAG_SET_SUM 0x1
#define TRUSTV_SUM_SITE_TAG 0x5a500013	/* addi x0, x0, 0x5a5 : HINT(nop). marks an ecall that may set SUM */
#define TRUSTV_SSTATUS_FID	0x8	/* function ID of TRUSTV_EMUL_CSR_WRITE_SSTATUS (sbi.h, irqflags.h). Must match the monitor */
static __always_inline void __enable_user_access(void)
{
	register unsigned long a0 asm("a0") = _FLAG_SET_SUM;
	register unsigned long a1 asm("a1") = 0;
	register unsigned long a6 asm("a6") = TRUSTV_SSTATUS_FID;
	register unsigned long a7 asm("a7") = TRUSTV_EXT_ID;

	asm volatile("ecall\n\t"
		     ".4byte %[tag]"
		     : "+r"(a0), "+r"(a1)	/* SBI returns error in a0, value in a1 */
		     : "r"(a6), "r"(a7), [tag] "i"(TRUSTV_SUM_SITE_TAG)
		     : "memory");
}


void __disable_user_access(void);



//void set_virtualM_stack_as_non_accessable(void); // Running in the Physical-M mode
//void set_4kb_page_non_accesable(virt_addr_t *virt_addr); // Running in the Physical-M mode

#define trustV_enterVirtualM() ecall_trustV_enterVirtualM(0,0,0,0,0,0)
#define trustV_exitVirtualM() ecall_trustV_exitVirtualM(0,0,0,0,0,0,0,0)
#define trustV_shield_mmio(virt_addr, shield_size, context) ecall_trustV_shield_mmio(virt_addr, shield_size, context, 0, 0, 0, 0, 0)
#define trustV_metadata_write64(value, virt_addr) sbi_ecall(TRUSTV_EXT, TRUSTV_METADATA_WRITE64, value, virt_addr, 0, 0, 0, 0);
#define trustV_kernel_text_ro() ecall_trustV_kernel_text_ro(0,0,0,0,0,0,0,0)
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

#define TRUSTV_METADATA_BUFFER_SIZE      						_UL(0x1000)

#define TRUSTV_RO_PAGE_START								_UL(0xA2000000)
#define TRUSTV_RO_PAGE_SIZE								_UL(0x00600000)
#define TRUSTV_RO_PAGES  								(TRUSTV_RO_PAGE_SIZE >> PAGE_SHIFT) 

#define TRUSTV_RO_PAGE_START_VA							(TRUSTV_RO_PAGE_START + KERNEL_PHYSICAL_OFFSET)

// Split the 2 MB page table entry and mark the 4 KB page of the FIXMAP_PMD region as read-only.
// => 0xA1001000 ~ 0xA1000FFF (4KB)
#define RO_PTE_FOR_FIXMAP_PMD 0xA1001000
#define RO_PTE_FOR_FIXMAP_PTE 0xA1002000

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
#ifdef __ASSEMBLER__
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA	(TRUSTV_METADATA_PA + 0x88)
#else
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_PA	(u64*)(TRUSTV_METADATA_PA + 0x88)
#endif

#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_PA	(u64*)(TRUSTV_METADATA_PA + 0x90)
#define TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_FLAG_PA		(u64*)(TRUSTV_METADATA_PA + 0x98)

#define TRUSTV_MONITOR_EXTRA_MEM_START			_UL(0xA0000000)
#define TRUSTV_MONITOR_EXTRA_MEM_SIZE				_UL(0x00600000)
// --------------------- shared with sm/opensbi/include/trustV.h and linux/arch/riscv/include/asm/trustV.h----------------------
#define TRUSTV_KERNEL_PAGE_4KB_PTE_SECURE_IO_BUFFER_ADDR_VA 		_UL(0xA05E6000) + KERNEL_PHYSICAL_OFFSET
#define TRUSTV_KERNEL_PAGE_4KB_PTE_VIRTUAL_M_MODE_STACK_START_VA 	_UL(0xA05E7000) + KERNEL_PHYSICAL_OFFSET
#define TRUSTV_VIRTUAL_M_MODE_STACK_START_VA 				_UL(0xA05EB000) + KERNEL_PHYSICAL_OFFSET
#define TRUSTV_KERNEL_PAGE_4KB_PTE_VIRTUAL_M_MODE_STACK_START_PA	_UL(0xA05E7000)
#define TRUSTV_VIRTUAL_M_MODE_STACK_PTE_OFFSET			0xFD8





#endif
#endif // __TRUSTV_H__
