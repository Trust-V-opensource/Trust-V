//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#ifndef __SBI_H_
#define __SBI_H_

#include <stdint.h>
#include <stddef.h>

#define SBI_SET_TIMER 0
#define SBI_CONSOLE_PUTCHAR 1
#define SBI_CONSOLE_GETCHAR 2

#define SBI_SM_CREATE_ENCLAVE    2001
#define SBI_SM_DESTROY_ENCLAVE   2002
#define SBI_SM_RUN_ENCLAVE       2003
#define SBI_SM_RESUME_ENCLAVE    2005
#define SBI_SM_RANDOM            3001
#define SBI_SM_ATTEST_ENCLAVE    3002
#define SBI_SM_GET_SEALING_KEY   3003
#define SBI_SM_STOP_ENCLAVE      3004
#define SBI_SM_EXIT_ENCLAVE      3006
#define SBI_SM_CALL_PLUGIN       4000

/* Plugin IDs and Call IDs */
#define SM_MULTIMEM_PLUGIN_ID   0x01
#define SM_MULTIMEM_CALL_GET_SIZE 0x01
#define SM_MULTIMEM_CALL_GET_ADDR 0x02

/* CONFIG_TRUSTV */
uintptr_t
sbi_trustV_mapping_secure_io_buffer_for_enclave(uintptr_t buffer_addr);
uintptr_t
sbi_trustV_emul_metadata(uintptr_t ops_type, uintptr_t ops_size);
uintptr_t
sbi_trustV_prepare_secure_io_to_get_DRK(void);
uintptr_t
sbi_trustV_get_enclave_key(uintptr_t enclave_key_buffer_addr, uintptr_t iv_buffer_addr);
uintptr_t
sbi_trustV_prepare_trusted_storage(void);
uintptr_t
sbi_trustV_get_transfered_block_num(void);
uintptr_t
sbi_trustV_finish_secure_io(void);
uintptr_t
sbi_trustV_unmapping_secure_io_buffer_for_enclave(void);

#define TRUSTV_EXT 0x12345678
#define TRUSTV_MAPPING_SECURE_IO_BUFFER_FOR_ENCLAVE 0x104
#define TRUSTV_EMUL_METADATA 0x105
#define TRUSTV_GET_TRANSFERRED_BLOCK_NUM 0x106
#define TRUSTV_UNMAPPING_SECURE_IO_BUFFER_FOR_ENCLAVE 0x107

#define TRUSTV_PREPARE_SECURE_IO_TO_GET_DRK 0x108
#define TRUSTV_GET_ENCLAVE_KEY 0x109

#define TRUSTV_PREPARE_TRUSTED_STORAGE 0x10B

/* CONFIG_TRUSTV */
void
sbi_putchar(char c);
void
sbi_set_timer(uint64_t stime_value);
uintptr_t
sbi_stop_enclave(uint64_t request);
void
sbi_exit_enclave(uint64_t retval);
uintptr_t
sbi_random();
uintptr_t
sbi_query_multimem(size_t *size);
uintptr_t
sbi_query_multimem_addr(uintptr_t *addr);
uintptr_t
sbi_attest_enclave(void* report, void* buf, uintptr_t len);
uintptr_t
sbi_get_sealing_key(uintptr_t key_struct, uintptr_t key_ident, uintptr_t len);

#endif
