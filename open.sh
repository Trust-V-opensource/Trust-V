gedit &
#trustV header
#gedit ~/Desktop/TrustV/linux/arch/riscv/Kconfig
#gedit ~/Desktop/TrustV/linux/arch/riscv/include/asm/trustV.h
#gedit ~/Desktop/TrustV/sm/opensbi/include/trustV.h
#gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/trustV_storage/eapp/trustV.h
#gedit ~/Desktop/TrustV/runtime/include/trustV.h

#define csr
gedit ~/Desktop/TrustV/linux/arch/riscv/include/asm/csr.h
gedit ~/Desktop/TrustV/sm/opensbi/include/sbi/riscv_encoding.h

#sbi_ecall header
gedit ~/Desktop/TrustV/sm/opensbi/lib/sbi/sbi_ecall.c
gedit ~/Desktop/TrustV/sm/opensbi/include/sbi/sbi_ecall.h
gedit ~/Desktop/TrustV/linux/arch/riscv/include/asm/sbi.h
gedit ~/Desktop/TrustV/sm/opensbi/include/sbi/sbi_ecall_interface.h 

#monitor
gedit ~/Desktop/TrustV/sm/opensbi/lib/sbi/sbi_trap.c
gedit ~/Desktop/TrustV/sm/opensbi/firmware/fw_base.S
gedit ~/Desktop/TrustV/sm/opensbi/include/sbi/sbi_trap.h
gedit ~/Desktop/TrustV/sm/opensbi/include/sbi/sbi_scratch.h
#gedit ~/Desktop/TrustV/sm/opensbi/lib/sbi/sbi_ecall_replace.c

#kernel
gedit ~/Desktop/TrustV/linux/arch/riscv/kernel/trustV.S
#gedit ~/Desktop/TrustV/linux/drivers/trustV_mod/trustV_mod.c
gedit ~/Desktop/TrustV/linux/kernel/sched/idle.c

#sd card
#gedit ~/Desktop/TrustV/linux/block/blk-core.c
gedit ~/Desktop/TrustV/linux/block/blk-mq.c
gedit ~/Desktop/TrustV/linux/block/blk-mq-sched.c
gedit ~/Desktop/TrustV/linux/drivers/mmc/core/queue.c
gedit ~/Desktop/TrustV/linux/drivers/mmc/core/block.c
gedit ~/Desktop/TrustV/linux/drivers/mmc/core/core.c
#gedit ~/Desktop/TrustV/linux/drivers/mmc/host/mmc_spi.c
#gedit ~/Desktop/TrustV/linux/drivers/spi/spi.c
#gedit ~/Desktop/TrustV/linux/drivers/spi/spi-sifive.c
gedit ~/Desktop/TrustV/linux/block/genhd.c
gedit ~/Desktop/TrustV/linux/block/partitions/core.c
gedit ~/Desktop/TrustV/linux/drivers/mmc/core/mmc.c
gedit ~/Desktop/TrustV/linux/drivers/mmc/core/sd.c

#example app and runtime APIs for enclave
gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/trustV_storage/CMakeLists.txt

gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/trustV_storage/host/host_trustV_storage.cpp
gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/trustV_storage/eapp/eapp_trustV_storage.c
gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/trustV_storage/eapp/trustV.h
gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/no_trustV_data_sealing/host/host_no_trustV_data_sealing.cpp
gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/no_trustV_data_sealing/eapp/eapp_no_trustV_data_sealing.c


gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/trustV_derive_enclave_key/host/host_trustV_derive_enclave_key.cpp
gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/trustV_derive_enclave_key/eapp/eapp_trustV_derive_enclave_key.c
gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/trustV_derive_enclave_key/eapp/trustV.h


gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/trustV_storage_kv/host/host_trustV_storage_kv.cpp
gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/trustV_storage_kv/eapp/eapp_trustV_storage_kv.c
gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/no_trustV_storage_kv/host/host_no_trustV_storage_kv.cpp
gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/no_trustV_storage_kv/eapp/eapp_no_trustV_storage_kv.c

gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/trustV_storage_test_enclave_reset_mapping_table/eapp/eapp_trustV_storage_test_enclave_reset_mapping_table.c
gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/trustV_storage_test_enclave_reset_mapping_table/host/host_trustV_storage_test_enclave_reset_mapping_table.cpp

gedit ~/Desktop/TrustV/linux/drivers/trustV_test_mod/trustV_test_mod.c

gedit ~/Desktop/TrustV/linux/arch/riscv/include/asm/trustV.h	#temp
gedit ~/Desktop/TrustV/sm/opensbi/include/trustV.h		#temp
gedit ~/Desktop/TrustV/sm/opensbi/lib/sbi/sbi_ecall_replace.c	#temp
gedit ~/Desktop/TrustV/linux/drivers/trustV_mod/trustV_mod.c	#temp
gedit ~/Desktop/TrustV/linux/block/blk-core.c			#temp
gedit ~/Desktop/TrustV/linux/drivers/mmc/host/mmc_spi.c		#temp
gedit ~/Desktop/TrustV/linux/drivers/spi/spi-sifive.c		#temp
gedit ~/Desktop/TrustV/linux/arch/riscv/Kconfig			#temp

#gedit ~/Desktop/TrustV/sdk/examples/trustv_examples/trustV_storage/eapp/trustV.h	#temp
gedit ~/Desktop/TrustV/runtime/include/trustV.h			#temp
gedit ~/Desktop/TrustV/runtime/call/syscall.c
gedit ~/Desktop/TrustV/runtime/include/call/syscall.h
gedit ~/Desktop/TrustV/runtime/call/sbi.c
gedit ~/Desktop/TrustV/runtime/include/call/sbi.h

#enclave
gedit ~/Desktop/TrustV/sdk/src/host/Enclave.cpp
gedit ~/Desktop/TrustV/sdk/src/host/KeystoneDevice.cpp 
gedit ~/Desktop/TrustV/sdk/src/host/Memory.cpp
gedit ~/Desktop/TrustV/sdk/src/host/PhysicalEnclaveMemory.cpp
gedit ~/Desktop/TrustV/linux-keystone-driver/keystone.c
gedit ~/Desktop/TrustV/linux-keystone-driver/keystone-enclave.c
gedit ~/Desktop/TrustV/linux-keystone-driver/keystone-page.c
gedit ~/Desktop/TrustV/linux-keystone-driver/keystone-ioctl.c
gedit ~/Desktop/TrustV/linux-keystone-driver/keystone-sbi.c

#unset PMP
gedit ~/Desktop/TrustV/sm/src/enclave.c
gedit ~/Desktop/TrustV/sm/src/sm.c
gedit ~/Desktop/TrustV/sm/src/pmp.c
gedit ~/Desktop/TrustV/sm/src/pmp.h
gedit ~/Desktop/TrustV/sm/src/ipi.c

#emulrating update page table and system register
gedit ~/Desktop/TrustV/linux/init/main.c
gedit ~/Desktop/TrustV/linux/kernel/fork.c
gedit ~/Desktop/TrustV/linux/mm/memory.c
gedit ~/Desktop/TrustV/linux/mm/ioremap.c
gedit ~/Desktop/TrustV/linux/arch/arc/mm/ioremap.c
gedit ~/Desktop/TrustV/linux/arch/riscv/mm/init.c
gedit ~/Desktop/TrustV/linux/arch/riscv/include/asm/pgtable-64.h
gedit ~/Desktop/TrustV/linux/arch/riscv/include/asm/pgtable.h
gedit ~/Desktop/TrustV/linux/arch/alpha/include/asm/pgtable.h
gedit ~/Desktop/TrustV/linux/arch/riscv/include/asm/pgalloc.h
gedit ~/Desktop/TrustV/linux/include/asm-generic/pgalloc.h
gedit ~/Desktop/TrustV/linux/arch/arc/include/asm/pgalloc.h
gedit ~/Desktop/TrustV/linux/mm/pgalloc-track.h

gedit ~/Desktop/TrustV/linux/arch/riscv/include/asm/page.h

gedit ~/Desktop/TrustV/linux/arch/riscv/mm/context.c
gedit ~/Desktop/TrustV/linux/arch/riscv/kernel/head.S
gedit ~/Desktop/TrustV/linux/arch/riscv/kernel/entry.S
gedit ~/Desktop/TrustV/linux/arch/riscv/lib/uaccess.S
gedit ~/Desktop/TrustV/linux/arch/riscv/include/asm/uaccess.h
gedit ~/Desktop/TrustV/linux/arch/riscv/kernel/fpu.S
gedit ~/Desktop/TrustV/linux/arch/riscv/include/asm/irqflags.h

#gedit ~/Desktop/TrustV/sdk/src/app/syscall.c
#gedit ~/Desktop/TrustV/runtime/sys/entry.S
#gedit ~/Desktop/TrustV/sdk/src/edge/edge_dispatch.c
#gedit ~/Desktop/TrustV/sdk/src/host/Enclave.cpp
#gedit ~/Desktop/TrustV/sdk/include/host/Enclave.hpp
#gedit ~/Desktop/TrustV/sdk/src/host/KeystoneDevice.cpp 
