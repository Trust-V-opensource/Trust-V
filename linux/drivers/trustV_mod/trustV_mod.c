#ifdef CONFIG_TRUSTV
#include <linux/module.h>  
#include <linux/kernel.h>  
#include <linux/cdev.h>  
#include <linux/device.h>  
#include <linux/fs.h>            
#include <linux/slab.h>  
#include <asm/uaccess.h>  
#include <asm/sbi.h>
#include <asm/trustV.h>
#include <asm/io.h>
#include <asm/tlbflush.h>
#include <asm/cacheflush.h>

#include <linux/genhd.h>
#include <linux/mmc/host.h>
#include <linux/mmc/card.h>
#include <linux/blkdev.h>
#include <linux/slab.h>
#include <linux/mmc/core.h>
#include <linux/blk-mq.h>
#include <linux/namei.h>
#include "./../../fs/internal.h"
#include <linux/delay.h>

#define PTE_RWX_MASKING 0xE
#define PTE_D_MASKING 0x80
#define PTE_A_MASKING 0x40
#define PTE_U_MASKING 0x10
#define PTE_X_MASKING 0x8
#define PTE_W_MASKING 0x4
#define PTE_R_MASKING 0x2
#define PTE_V_MASKING 0x1

#define RETURN_PTE		1
#define RETURN_PHYSADDR	2

// return invalid pointer instead of error code because page walking function's return type is phys_addr_t*
#define RETURN_ERROR_INVALID_PTE (void*)0xFFFFFFFFFFFFFFFF
#define RETURN_ERROR_INVALID_RETURN_TYPE (void*)0xFFFFFFFFFFFFFFFE


#define SIFIVE_SPI_TXDATA_DATA_MASK      0xffU
#define SIFIVE_SPI_RXDATA_DATA_MASK      0xffU
#define SIFIVE_SPI_REG_CSID              0x10 /* Chip select ID */
#define SIFIVE_SPI_REG_TXDATA            0x48 /* Tx FIFO data */
#define SIFIVE_SPI_REG_RXDATA            0x4c /* Rx FIFO data */

dev_t id;  
struct cdev cdev;  
struct class *class;  
struct device *dev;  


int read_abs_lba_4k_bdev(struct block_device *bdev, sector_t abs_lba)
{
    struct bio *bio = NULL;
    struct page *page = NULL;
    int ret = 0;

    if (!bdev)
        return -EINVAL;

    page = alloc_page(GFP_KERNEL);
    if (!page)
        return -ENOMEM;

    bio = bio_alloc(GFP_KERNEL, 1);
    if (!bio) {
        ret = -ENOMEM;
        goto out_free_page;
    }

    bio_set_dev(bio, bdev);
    bio->bi_iter.bi_sector = abs_lba;
    bio_set_op_attrs(bio, REQ_OP_READ, 0);

    if (bio_add_page(bio, page, SIZE_4KB, 0) != SIZE_4KB) {
        ret = -EIO;
        goto out_bio_put;
    }

    if (WARN_ON_ONCE(irqs_disabled() || in_atomic() || preempt_count())) {
        pr_err("bio in bad context: irqs=%d atomic=%d preempt=%d\n",
               irqs_disabled(), in_atomic(), preempt_count());
        ret = -EDEADLK;
        goto out_bio_put; 
    }

    ret = submit_bio_wait(bio);

out_bio_put:
    bio_put(bio);
out_free_page:
    __free_page(page);
    return ret;
}

#define DEVICE_NAME "trustV_mod"  
#define PTE_RWX_MASKING 0xe
#define PTE_PPN_MASKING 0x003FFFFFFFFFFC00
#define PTE_PPN_SHIFT 10
#define PTE_PPN_SIZE 9
#define PTE_PPN_NEXT_ENTRY_SHIFT 12
#define PTE_PPN(priv_pgd) ((priv_pgd & PTE_PPN_MASKING) >> PTE_PPN_SHIFT)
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

int trustV_mod_open (struct inode *inode, struct file *filp)  
{      
    return 0;  
}  
    
int trustV_mod_close (struct inode *inode, struct file *filp)  
{  
    return 0;  
}  

void test_trustV_debug_point(){
	#ifdef CONFIG_TRUSTV_DEBUG
	printk("TRUSTV: debug point");
	#endif
	__asm__ __volatile__ ("nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t");
}
EXPORT_SYMBOL(test_trustV_debug_point);  

int trustV_test_virtualM(unsigned int a, unsigned int b, unsigned long long* ptr){
	*ptr = a + b;
	return *ptr;
}

phys_addr_t* trustV_riscv_sv39_page_walking(virt_addr_t *virt_addr, unsigned int *page_size, int ret_type){
	phys_addr_t *pgd_1gb_phys; 	// type u64
	phys_addr_t *pte_2mb_phys;
	phys_addr_t *pte_4kb_phys;
	unsigned long ppn;
	phys_addr_t *phys_addr;
	
		
	ppn = csr_read(CSR_SATP) & SATP_PPN;
	pgd_1gb_phys = (phys_addr_t*)PGD_1GB_PHYS_ADDR(ppn, virt_addr);
	
	#ifdef CONFIG_TRUSTV_DEBUG
	virt_addr_t *pgd_1gb_virt;
	virt_addr_t *pte_2mb_virt;	// type unsigned long
	virt_addr_t *pte_4kb_virt;
	
	pgd_1gb_virt = (__va(pgd_1gb_phys));
	
	printk("\nTRUSTV: ====================================\n");
	printk("TRUSTV: page walking start\n");
	printk("TRUSTV: virt_addr(0x%lx)\n\n", (unsigned long int)virt_addr);
	printk("TRUSTV: 1GB phys addr: 0x%lx\n", (unsigned long int)pgd_1gb_phys);
	printk("TRUSTV: 1GB virt : 0x%lx\n", (unsigned long int)pgd_1gb_virt);
	printk("TRUSTV: 1GB val : 0x%lx\n\n", *pgd_1gb_phys);
	#endif
	
	if((*pgd_1gb_phys & PTE_V_MASKING) == 0){
		#ifdef CONFIG_TRUSTV_DEBUG
		printk("TRUSTV: 1GB PTE (0x%llx) is invalid\n", (unsigned long long)pgd_1gb_phys);
		#endif
		
		return RETURN_ERROR_INVALID_PTE;	
	}
	
	if((*pgd_1gb_phys & PTE_RWX_MASKING) != 0){
		#ifdef CONFIG_TRUSTV_DEBUG
		printk("TRUSTV: 1GB pte is leaf\n");
		#endif
		phys_addr = (phys_addr_t*)PTR_1GB_PHYS_ADDR(*pgd_1gb_phys, virt_addr);
		#ifdef CONFIG_TRUSTV_DEBUG
		printk("TRUSTV: virt_addr(0x%lx) is mapped to phys_addr(0x%lx), val : 0x%lx\n\n", (unsigned long int)virt_addr, (unsigned long int)phys_addr, *phys_addr);
		#endif
		*page_size = SIZE_1GB;
		
		if(ret_type == RETURN_PTE)
			return pgd_1gb_phys;
		else if(ret_type == RETURN_PHYSADDR)
			return phys_addr;
		else{
			#ifdef CONFIG_TRUSTV_DEBUG
			printk("TRUSTV: invalid return type\n");
			#endif
			return RETURN_ERROR_INVALID_RETURN_TYPE;
		}
	} else{
		ppn = PTE_PPN(*pgd_1gb_phys);
		pte_2mb_phys = (phys_addr_t*)PTE_2MB_PHYS_ADDR(ppn, virt_addr);
		#ifdef CONFIG_TRUSTV_DEBUG
		pte_2mb_virt = (__va(pte_2mb_phys));
		printk("TRUSTV: 2MB pte phys addr: 0x%lx\n", (unsigned long int)pte_2mb_phys);
		printk("TRUSTV: 2MB pte virt : 0x%lx\n", (unsigned long int)pte_2mb_virt);
		printk("TRUSTV: 2MB pte val : 0x%lx\n\n", *pte_2mb_phys);
		#endif
		
		if((*pte_2mb_phys & PTE_V_MASKING) == 0){
			#ifdef CONFIG_TRUSTV_DEBUG
			printk("TRUSTV: 2MB PTE (0x%llx) is invalid\n", (unsigned long long)pte_2mb_phys);
			#endif
			
			return RETURN_ERROR_INVALID_PTE;	
		}
		
		if((*pte_2mb_phys & PTE_RWX_MASKING) != 0){
			#ifdef CONFIG_TRUSTV_DEBUG
			printk("TRUSTV: 2MB pte is leaf\n");
			#endif
			phys_addr = (phys_addr_t*)PTR_2MB_PHYS_ADDR(*pte_2mb_phys, virt_addr);
			#ifdef CONFIG_TRUSTV_DEBUG
			printk("TRUSTV: virt_addr(0x%lx) is mapped to phys_addr(0x%lx), val : 0x%lx\n\n", (unsigned long int)virt_addr, (unsigned long int)phys_addr, *phys_addr);
			#endif
			*page_size = SIZE_2MB;
			
			if(ret_type == RETURN_PTE)
				return pte_2mb_phys;
			else if(ret_type == RETURN_PHYSADDR)
				return phys_addr;
			else{
				#ifdef CONFIG_TRUSTV_DEBUG
				printk("TRUSTV: invalid return type\n");
				#endif
				return RETURN_ERROR_INVALID_RETURN_TYPE;
			}
		} else{
			ppn = PTE_PPN(*pte_2mb_phys);
			pte_4kb_phys = (phys_addr_t*)PTE_4KB_PHYS_ADDR(ppn, virt_addr);
			#ifdef CONFIG_TRUSTV_DEBUG
			pte_4kb_virt = (__va(pte_4kb_phys));
			printk("TRUSTV: 4KB pte phys addr: 0x%lx\n", (unsigned long int)pte_4kb_phys);
			printk("TRUSTV: 4KB pte virt : 0x%lx\n",(unsigned long int) pte_4kb_virt);
			printk("TRUSTV: 4KB pte val : 0x%lx\n", *pte_4kb_phys);
			#endif
			
			if((*pte_4kb_phys & PTE_V_MASKING) == 0){
				#ifdef CONFIG_TRUSTV_DEBUG
				printk("TRUSTV: 4KB PTE (0x%llx) is invalid\n", (unsigned long long)pte_4kb_phys);
				#endif
				
				return RETURN_ERROR_INVALID_PTE;	
			}
			#ifdef CONFIG_TRUSTV_DEBUG
			printk("TRUSTV: 4KB pte is leaf\n\n");
			#endif
			phys_addr = (phys_addr_t*)PTR_4KB_PHYS_ADDR(*pte_4kb_phys, virt_addr);
			#ifdef CONFIG_TRUSTV_DEBUG
			printk("TRUSTV: virt_addr(0x%lx) is mapped to phys_addr(0x%lx), val : 0x%lx\n\n", (unsigned long int)virt_addr, (unsigned long int)phys_addr, *phys_addr);
			#endif
			*page_size = SIZE_4KB;
			
			if(ret_type == RETURN_PTE)
				return pte_4kb_phys;
			else if(ret_type == RETURN_PHYSADDR)
				return phys_addr;
			else{
				#ifdef CONFIG_TRUSTV_DEBUG
				printk("TRUSTV: invalid return type\n");
				#endif
				return RETURN_ERROR_INVALID_RETURN_TYPE;
			}
		}
	}
}

// Check whether ptr is in [start, start + size)
#define TRUSTV_IN_RANGE(ptr, start, size) (((ptr) >= (start)) && ((ptr) < ((start) + (size))))

/*
 * Verify the buffer pointer used by the SPI driver for a TXDATA/RXDATA access
 * while a data block of a secure I/O is being transferred.
 * Return 0 if the access is allowed (or the check does not apply), -1 on violation.
 */
inline int trustV_verify_memops(u32* value, virt_addr_t addr){
	// The check applies only to TXDATA/RXDATA accesses in the data transfer phase of a secure I/O
	if((*TRUSTV_METADATA_MMC_SPI_SHIELD_FLAG_VA != true) ||
		((*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_READ_VA != true) && (*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_WRITE_VA != true)) ||
		(*TRUSTV_METADATA_MMC_SPI_CONTEXT_DATA_TRANSFER_PHASE_VA != true) ||
		(((addr - SIFIVE_SPI_REG_TXDATA) != *TRUSTV_METADATA_MMC_SPI_MMIO_ADDR_VA) && ((addr - SIFIVE_SPI_REG_RXDATA) != *TRUSTV_METADATA_MMC_SPI_MMIO_ADDR_VA)))
		return 0;

	// struct scratch of mmc_spi (status, token, crc) : total size is 0x20 and crc_val is at offset 0x1E
	if(TRUSTV_IN_RANGE((virt_addr_t)value, *TRUSTV_METADATA_MMC_SPI_CRC_BUFFER_ADDR_VA - 0x1E, 0x20))
		return 0;

	// Dummy TX data (host->ones). The SPI driver advances the pointer byte by byte
	if(TRUSTV_IN_RANGE((virt_addr_t)value, *TRUSTV_METADATA_MMC_SPI_HOST_ONES_ADDR_VA, MMC_BLOCK_SIZE))
		return 0;

	if(*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_VA < *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_VA){
		// The last byte of the block : the caller must count this block in the monitor
		if((virt_addr_t)value == *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA + (*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_VA * MMC_BLOCK_SIZE) + MMC_BLOCK_SIZE - 1)
			return TRUSTV_VERIFY_LAST_BYTE;

		// The block of the secure I/O buffer that is being transferred now
		if(TRUSTV_IN_RANGE((virt_addr_t)value, *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA + (*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_VA * MMC_BLOCK_SIZE), MMC_BLOCK_SIZE))
			return 0;
	}

	return -1;
}


void trustV_priv_ops_write32(u32* value, virt_addr_t addr){	// u32 *value is tx_ptr (the secure io buffer)
	int ret = 0;
	trustV_enterVirtualM();
	if((addr - *TRUSTV_METADATA_MMC_SPI_MMIO_ADDR_VA) == SIFIVE_SPI_REG_TXDATA){
		ret = trustV_verify_memops(value, addr);
		if(ret != -1)
			asm volatile ("sw %0, 0(%1)" : : "r" (*(u8*)value & SIFIVE_SPI_TXDATA_DATA_MASK), "r" (addr));
		else	// Send a dummy byte instead so that the SPI FIFO stays in sync
			asm volatile ("sw %0, 0(%1)" : : "r" (TRUSTV_SPI_DUMMY_BYTE), "r" (addr));
	}
	else if((addr - *TRUSTV_METADATA_MMC_SPI_MMIO_ADDR_VA) == SIFIVE_SPI_REG_CSID)
		asm volatile ("sw %0, 0(%1)" : : "r" (*(u8*)value), "r" (addr));
	else
		asm volatile ("sw %0, 0(%1)" : : "r" (*value), "r" (addr));

	if(ret == TRUSTV_VERIFY_LAST_BYTE)
		ecall_trustV_exitVirtualM_count_block();	// Count the block in the physical-M
	else
		trustV_exitVirtualM();

	if(ret == -1){
		// printk() must be called after trustV_exitVirtualM()
		printk_ratelimited(KERN_ERR "TRUSTV: Fatal Error!!!! the secure i/o buffer is unmatched (tx) : ptr : 0x%llx, buffer base : 0x%llx, transferred block num : %llu, requested block num : %llu\n",
			(unsigned long long)value,
			(unsigned long long)*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA,
			(unsigned long long)*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_VA,
			(unsigned long long)*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_VA);
	}
}

u32 trustV_priv_ops_read32(virt_addr_t addr, u8* rx_ptr){
	u32 data;
	int ret = 0;

	trustV_enterVirtualM();
	if(((addr - *TRUSTV_METADATA_MMC_SPI_MMIO_ADDR_VA) == SIFIVE_SPI_REG_RXDATA) && (*TRUSTV_METADATA_MMC_SPI_CONTEXT_DATA_TRANSFER_PHASE_VA == true) && (rx_ptr != NULL)){
		ret = trustV_verify_memops((void*)rx_ptr, addr);
		if(ret != -1){
			asm volatile ("lw %0, 0(%1)" : "=r" (*rx_ptr) : "r" (addr));	// Copy directly secure storage data into the secure i/o buffer
			*rx_ptr &= SIFIVE_SPI_RXDATA_DATA_MASK;
		}
		else	// Drain the RX FIFO without storing the byte so that the SPI FIFO stays in sync
			asm volatile ("lw %0, 0(%1)" : "=r" (data) : "r" (addr));

		data = TRUSTV_SPI_DUMMY_BYTE; // Return dummy data into kernel variable
	}
	else{
		asm volatile ("lw %0, 0(%1)" : "=r" (data) : "r" (addr));		// It is not secure storage data but SD Card's response for SPI protocol
	}

	if(ret == TRUSTV_VERIFY_LAST_BYTE)
		ecall_trustV_exitVirtualM_count_block();	// Count the block in the physical-M
	else
		trustV_exitVirtualM();

	if(ret == -1){
		// printk() must be called after trustV_exitVirtualM()
		printk_ratelimited(KERN_ERR "TRUSTV: Fatal Error!!!! the secure i/o buffer is unmatched (rx) : ptr : 0x%llx, buffer base : 0x%llx, transferred block num : %llu, requested block num : %llu\n",
			(unsigned long long)rx_ptr,
			(unsigned long long)*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_SECURE_IO_BUFFER_VIRTADDR_VA,
			(unsigned long long)*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_TRANSFERRED_BLOCK_NUM_VA,
			(unsigned long long)*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_CONTEXT_REQUESTED_BLOCK_NUM_VA);
	}

	return data;
}



void __disable_user_access(){
	sbi_ecall(TRUSTV_EXT, TRUSTV_EMUL_CSR_WRITE_SSTATUS, FLAG_CLEAR_SUM, 0,0,0,0,0);
}

void trustv_emul_ro_memset(void *target, u64 value, u64 size)
{
	sbi_ecall(TRUSTV_EXT, TRUSTV_EMUL_RO_PAGE_MEMSET, (unsigned long)target, value, size,0,0,0);
}

void trustv_emul_ro_memcpy(void *target, void *source, u64 size)
{
	sbi_ecall(TRUSTV_EXT, TRUSTV_EMUL_RO_PAGE_MEMCPY, (unsigned long)target, (unsigned long)source, size,0,0,0);
}

void trustv_set_page_ro(void *target){
	sbi_ecall(TRUSTV_EXT, TRUSTV_SET_PAGE_RO, (unsigned long)target, 0,0,0,0,0);
}

unsigned char trustv_ro_bitmap[TRUSTV_RO_PAGES];
unsigned int trustv_ro_last;

void trustV_priv_ops_write64(u64 value, virt_addr_t addr){
	// TODO: verify mmio_addr
	trustV_enterVirtualM();
	asm volatile ("sd %0, 0(%1)" : : "r" (value), "r" (addr));
	trustV_exitVirtualM();
}

u64 trustV_priv_ops_read64(virt_addr_t addr){
	// TODO: verify mmio_addr
	u64 data;
	trustV_enterVirtualM();
	asm volatile ("ld %0, 0(%1)" : "=r" (data) : "r" (addr));
	trustV_exitVirtualM();
	
	return data;
}

void trustV_priv_ops_memcpy(u64 dst, u64 src, size_t size) {
	trustV_enterVirtualM();
	asm volatile (
		"copy_loop:\n"
		"    lw t0, 0(%1)\n"    
		"    sw t0, 0(%0)\n"    
		"    addi %0, %0, 4\n"  
		"    addi %1, %1, 4\n"  
		"    addi %2, %2, -4\n" 
		"    bgtz %2, copy_loop\n" 
		:
		: "r" (dst), "r" (src), "r" (size)
		: "memory"
	);
	trustV_exitVirtualM();
}

int trustV_submit_secure_io_to_trusted_storage(void){
	struct block_device *bdev;
	int ret;
	fmode_t mode = FMODE_READ;

	bdev = blkdev_get_by_dev(disk_devt(*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_GENDISK_ADDR_VA), mode, NULL);
	if (IS_ERR(bdev)) {
		ret = PTR_ERR(bdev);
		pr_err("blkdev_get_by_dev(%u:%u) failed: %d\n",
		       MAJOR(disk_devt(*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_GENDISK_ADDR_VA)), MINOR(disk_devt(*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_GENDISK_ADDR_VA)), ret);
		return ret;
	}

	ret = read_abs_lba_4k_bdev(bdev, *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_START_SECTOR_VA);
	if (ret)
		pr_err("bio read failed: %d\n", ret);

	blkdev_put(bdev, mode);
	
	return 0;
}

    
int trustV_sm_load_mapping_table_and_drk_from_trusted_partition()
{
	/* Read the SM-owned trusted partition and load mapping table + DRK into SM at boot time. */
	
	struct block_device *bdev;
	int ret;
	fmode_t mode = FMODE_READ;

	sbi_ecall(TRUSTV_EXT, TRUSTV_SM_START_LOAD_TRUSTED_PARTITION,
	          0, 0, 0, 0, 0, 0);
	          
	bdev = blkdev_get_by_dev(disk_devt(*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_GENDISK_ADDR_VA), mode, NULL);
	if (IS_ERR(bdev)) {
		ret = PTR_ERR(bdev);
		pr_err("blkdev_get_by_dev(%u:%u) failed: %d\n",
		       MAJOR(disk_devt(*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_GENDISK_ADDR_VA)), MINOR(disk_devt(*TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_GENDISK_ADDR_VA)), ret);
		return ret;
	}
	
	ret = read_abs_lba_4k_bdev(bdev, *TRUSTV_METADATA_MMC_SPI_SECURE_STORAGE_PARTITION_START_SECTOR_VA);
	if (ret)
		pr_err("bio read failed: %d\n", ret);

	blkdev_put(bdev, mode);

	sbi_ecall(TRUSTV_EXT,
	          TRUSTV_SM_FINISH_LOAD_TRUSTED_PARTITION,
	          0, 0, 0, 0, 0, 0);

	return ret;
}
    
long trustV_mod_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)  
{  
	switch(cmd)
	{
		case TRUSTV_IOCTL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE:
		{
			#ifdef CONFIG_TRUSTV_DEBUG
			printk("\n");
			trustV_print_log();
			printk("TRUSTV: trustV mod ioctl enclave request block operation\n");
			#endif
			
			trustV_submit_secure_io_to_trusted_storage();
			
			break;
		}
	}
	
    return 0;  

} 
EXPORT_SYMBOL(trustV_mod_ioctl);  
    
struct file_operations simple_fops =  
{  
    .owner           = THIS_MODULE,      
    .unlocked_ioctl  = trustV_mod_ioctl,      
    .open            = trustV_mod_open,       
    .release         = trustV_mod_close,    
};  
    
int trustV_dev_init(void)  
{  
    int ret;  
    
    ret = alloc_chrdev_region( &id, 0, 1, DEVICE_NAME );  
    if ( ret ){  
        printk( "alloc_chrdev_region error %d\n", ret );  
        return ret;  
    }  
    
    cdev_init( &cdev, &simple_fops );  
    cdev.owner = THIS_MODULE;  
    
    ret = cdev_add( &cdev, id, 1 );  
    if (ret){  
        printk( "cdev_add error %d\n", ret );  
        unregister_chrdev_region( id, 1 );  
        return ret;  
    }  
    
    class = class_create( THIS_MODULE, DEVICE_NAME );  
    if ( IS_ERR(class)){  
        ret = PTR_ERR( class );  
        printk( "class_create error %d\n", ret );  
    
        cdev_del( &cdev );  
        unregister_chrdev_region( id, 1 );  
        return ret;  
    }  
    
    dev = device_create( class, NULL, id, NULL, DEVICE_NAME );  
    if ( IS_ERR(dev) ){  
        ret = PTR_ERR(dev);  
        printk( "device_create error %d\n", ret );  
    
        class_destroy(class);  
        cdev_del( &cdev );  
        unregister_chrdev_region( id, 1 );  
        return ret;  
    }  
    
    
    return 0;  
}  
    
void trustV_dev_exit(void)  
{  
    device_destroy(class, id );  
    class_destroy(class);  
    cdev_del( &cdev );  
    unregister_chrdev_region( id, 1 );  
}  
module_init(trustV_dev_init);
module_exit(trustV_dev_exit);

MODULE_LICENSE("Dual BSD/GPL");  
#endif
