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
#include <linux/highmem.h>
#include <linux/genhd.h>
#include <linux/mmc/host.h>
#include <linux/mmc/card.h>
#include <linux/blkdev.h>
#include <linux/slab.h>
#include <linux/mmc/core.h>
#include <linux/blk-mq.h>
#include <linux/namei.h>
#include "./../../fs/internal.h"
#include <linux/blkdev.h>
#include <linux/bio.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/uaccess.h>

dev_t id1;  
struct cdev cdev1;  
struct class *class1;  
struct device *dev1;  
static const char *kv_path = "/dev/mmcblk0p6";

#define TRUSTV_IOC_MAGIC   'T'
#define TRUSTV_KV_LEN      4096

struct trustv_kv_req {
    uint64_t offset_bytes;   // KV_OFFSET_BYTES
    uint32_t len;            // 4096
    uint32_t is_write;       // 1=write, 0=read
    uint64_t user_ptr;       // (uint64_t)(uintptr_t)buffer
};

#define TRUSTV_IOCTL_KV_RW  _IOWR(TRUSTV_IOC_MAGIC, 0x30, struct trustv_kv_req)

static struct block_device* kv_bdev;
static DEFINE_MUTEX(kv_lock);

static int trustv_submit_bio_4k(bool is_write, u64 offset_bytes, void __user* ubuf)
{
    int ret = 0;
    struct bio* bio = NULL;
    struct page* page = NULL;
    void* kaddr;
    sector_t sector;


    if ((offset_bytes & 511) != 0)
        return -EINVAL;


    sector = (sector_t)(offset_bytes >> 9);

    page = alloc_page(GFP_KERNEL);
    if (!page) return -ENOMEM;

kaddr = kmap(page);
/* ... */


    if (is_write) {
        if (copy_from_user(kaddr, ubuf, TRUSTV_KV_LEN)) {
            ret = -EFAULT;
            goto out_unmap;
        }
        //flush_dcache_page(page);
    }

    bio = bio_alloc(GFP_KERNEL, 1);
    if (!bio) { ret = -ENOMEM; goto out_unmap; }

    bio_set_dev(bio, kv_bdev);
    bio->bi_iter.bi_sector = sector;

    if (bio_add_page(bio, page, TRUSTV_KV_LEN, 0) != TRUSTV_KV_LEN) {
        ret = -EIO;
        goto out_bio;
    }

    bio_set_op_attrs(bio, is_write ? REQ_OP_WRITE : REQ_OP_READ, 0);

    ret = submit_bio_wait(bio);
    if (ret) goto out_bio;

    if (!is_write) {
        //invalidate_kernel_vmap_range(kaddr, TRUSTV_KV_LEN);
        if (copy_to_user(ubuf, kaddr, TRUSTV_KV_LEN)) {
            ret = -EFAULT;
            goto out_bio;
        }
    }

out_bio:
    bio_put(bio);
out_unmap:
    kunmap(page);
    __free_page(page);
    return ret;
}

#define DEVICE_NAME "trustV_test_mod"  

int trustV_mod_test_open (struct inode *inode, struct file *filp)  
{      
    return 0;  
}  
    
int trustV_mod_test_close (struct inode *inode, struct file *filp)  
{  
    return 0;  
}  

    
long trustV_mod_test_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)  
{  
int ret = 0;
    kv_bdev = blkdev_get_by_path(kv_path, FMODE_READ | FMODE_WRITE, THIS_MODULE);
    if (IS_ERR(kv_bdev)) {
        ret = PTR_ERR(kv_bdev);
        kv_bdev = NULL;
        printk("trustV_test_mod: blkdev_get_by_path(%s) failed ret=%d\n", kv_path, ret);
        return ret;
    }
    
    struct trustv_kv_req req;

    if (cmd != TRUSTV_IOCTL_KV_RW)
        return -ENOTTY;

    if (copy_from_user(&req, (void __user*)arg, sizeof(req)))
        return -EFAULT;

    if (req.len != TRUSTV_KV_LEN)
        return -EINVAL;

    if (!kv_bdev)
        return -ENODEV;

    //mutex_lock(&kv_lock);

    ret = trustv_submit_bio_4k(req.is_write, req.offset_bytes,
                                   (void __user*)(uintptr_t)req.user_ptr);
    //mutex_unlock(&kv_lock);
    return ret;
	
    return 0;  

} 
EXPORT_SYMBOL(trustV_mod_test_ioctl);  
    
struct file_operations simple_test_fops =  
{  
    .owner           = THIS_MODULE,      
    .unlocked_ioctl  = trustV_mod_test_ioctl,      
    .open            = trustV_mod_test_open,       
    .release         = trustV_mod_test_close,    
};  
    
int trustV_test_dev_init(void)  
{  
    int ret;  




    ret = alloc_chrdev_region( &id1, 0, 1, DEVICE_NAME );  
    if ( ret ){  
        printk( "alloc_chrdev_region error %d\n", ret );  
        return ret;  
    }  
    
    cdev_init( &cdev1, &simple_test_fops );  
    cdev1.owner = THIS_MODULE;  
    
    ret = cdev_add( &cdev1, id1, 1 );  
    if (ret){  
        printk( "cdev_add error %d\n", ret );  
        unregister_chrdev_region( id1, 1 );  
        return ret;  
    }  
    
    class1 = class_create( THIS_MODULE, DEVICE_NAME );  
    if ( IS_ERR(class1)){  
        ret = PTR_ERR( class1 );  
        printk( "class_create error %d\n", ret );  
    
        cdev_del( &cdev1 );  
        unregister_chrdev_region( id1, 1 );  
        return ret;  
    }  
    
    dev1 = device_create( class1, NULL, id1, NULL, DEVICE_NAME );  
    if ( IS_ERR(dev1) ){  
        ret = PTR_ERR(dev1);  
        printk( "device_create error %d\n", ret );  
    
        class_destroy(class1);  
        cdev_del( &cdev1 );  
        unregister_chrdev_region( id1, 1 );  
        return ret;  
    }  
    
    
    return 0;  
}  
    
void trustV_test_dev_exit(void)  
{  
    device_destroy(class1, id1 );  
    class_destroy(class1);  
    cdev_del( &cdev1 );  
    unregister_chrdev_region( id1, 1 );  
}  
module_init(trustV_test_dev_init);
module_exit(trustV_test_dev_exit);

MODULE_LICENSE("Dual BSD/GPL");  
