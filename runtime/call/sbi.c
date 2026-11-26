#include "call/sbi.h"

#include "mm/vm_defs.h"

#define SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE 0x08424b45

#define SBI_CALL(___ext, ___which, ___arg0, ___arg1, ___arg2)    \
  ({                                                             \
    register uintptr_t a0 __asm__("a0") = (uintptr_t)(___arg0);  \
    register uintptr_t a1 __asm__("a1") = (uintptr_t)(___arg1);  \
    register uintptr_t a2 __asm__("a2") = (uintptr_t)(___arg2);  \
    register uintptr_t a6 __asm__("a6") = (uintptr_t)(___which); \
    register uintptr_t a7 __asm__("a7") = (uintptr_t)(___ext);   \
    __asm__ volatile("ecall"                                     \
                     : "+r"(a0)                                  \
                     : "r"(a1), "r"(a2), "r"(a6), "r"(a7)        \
                     : "memory");                                \
    a0;                                                          \
  })

/* Lazy implementations until SBI is finalized */
#define SBI_CALL_0(___ext, ___which) SBI_CALL(___ext, ___which, 0, 0, 0)
#define SBI_CALL_1(___ext, ___which, ___arg0) SBI_CALL(___ext, ___which, ___arg0, 0, 0)
#define SBI_CALL_2(___ext, ___which, ___arg0, ___arg1) \
  SBI_CALL(___ext, ___which, ___arg0, ___arg1, 0)
#define SBI_CALL_3(___ext, ___which, ___arg0, ___arg1, ___arg2) \
  SBI_CALL(___ext, ___which, ___arg0, ___arg1, ___arg2)

void
sbi_putchar(char character) {
  SBI_CALL_1(SBI_CONSOLE_PUTCHAR, 0, character);
}

void
sbi_set_timer(uint64_t stime_value) {
#if __riscv_xlen == 32
  SBI_CALL_2(SBI_SET_TIMER, 0, stime_value, stime_value >> 32);
#else
  SBI_CALL_1(SBI_SET_TIMER, 0, stime_value);
#endif
}

uintptr_t
sbi_stop_enclave(uint64_t request) {
  return SBI_CALL_1(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE, SBI_SM_STOP_ENCLAVE, request);
}

void
sbi_exit_enclave(uint64_t retval) {
  SBI_CALL_1(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE, SBI_SM_EXIT_ENCLAVE, retval);
}

/* CONFIG_TRUSTV */
uintptr_t
sbi_trustV_mapping_secure_io_buffer_for_enclave(uintptr_t buffer_addr) {
  return SBI_CALL_1(TRUSTV_EXT, TRUSTV_MAPPING_SECURE_IO_BUFFER_FOR_ENCLAVE, buffer_addr);
}

uintptr_t
sbi_trustV_emul_metadata(uintptr_t ops_type, uintptr_t ops_size) {
  return SBI_CALL_2(TRUSTV_EXT, TRUSTV_EMUL_METADATA, ops_type, ops_size);
}

uintptr_t
sbi_trustV_sm_start_load_trusted_partition(){
  return SBI_CALL_0(TRUSTV_EXT, TRUSTV_SM_START_LOAD_TRUSTED_PARTITION);
}

uintptr_t
sbi_trustV_sm_finish_load_trusted_partition(){
  return SBI_CALL_0(TRUSTV_EXT, TRUSTV_SM_FINISH_LOAD_TRUSTED_PARTITION);
}

uintptr_t
sbi_trustV_sm_start_update_trusted_partition(){
  return SBI_CALL_0(TRUSTV_EXT, TRUSTV_SM_START_UPDATE_TRUSTED_PARTITION);
}

uintptr_t
sbi_trustV_sm_finish_update_trusted_partition(){
  return SBI_CALL_0(TRUSTV_EXT, TRUSTV_SM_FINISH_UPDATE_TRUSTED_PARTITION);
}

uintptr_t
sbi_trustV_sm_start_reset_trusted_partition(){
  return SBI_CALL_0(TRUSTV_EXT, TRUSTV_SM_START_RESET_TRUSTED_PARTITION);
}

uintptr_t
sbi_trustV_enclave_prepare_secure_io(uintptr_t sm_trusted_partition_update_flag){
  return SBI_CALL_1(TRUSTV_EXT, TRUSTV_ENCLAVE_PREPARE_SECURE_IO, sm_trusted_partition_update_flag);
}

uintptr_t
sbi_trustV_enclave_finish_secure_io(){
  return SBI_CALL_0(TRUSTV_EXT, TRUSTV_ENCLAVE_FINISH_SECURE_IO);
}

uintptr_t
sbi_trustV_unmapping_secure_io_buffer_for_enclave(){
  return SBI_CALL_0(TRUSTV_EXT, TRUSTV_UNMAPPING_SECURE_IO_BUFFER_FOR_ENCLAVE);
}

uintptr_t
sbi_trustV_get_enclave_key(uintptr_t enclave_key_buffer_addr, uintptr_t iv_buffer_addr) {
  return SBI_CALL_2(TRUSTV_EXT, TRUSTV_GET_ENCLAVE_KEY, enclave_key_buffer_addr, iv_buffer_addr);
}

uintptr_t
sbi_trustV_enclave_start_release_trusted_partition(uintptr_t retval){
  return SBI_CALL_1(TRUSTV_EXT, TRUSTV_ENCLAVE_START_RELEASE_TRUSTED_PARTITION, retval);
}

uintptr_t
sbi_trustV_enclave_ongoing_release_trusted_partition(){
  return SBI_CALL_0(TRUSTV_EXT, TRUSTV_ENCLAVE_ONGOING_RELEASE_TRUSTED_PARTITION);
}

uintptr_t
sbi_trustV_enclave_finish_release_trusted_partition(){
  return SBI_CALL_0(TRUSTV_EXT, TRUSTV_ENCLAVE_FINISH_RELEASE_TRUSTED_PARTITION);
}

uintptr_t
sbi_trustV_dump_mapping_table(){
  return SBI_CALL_0(TRUSTV_EXT, TRUSTV_DUMP_MAPPING_TABLE);
}
    		
/* CONFIG_TRUSTV */

uintptr_t
sbi_random() {
  SBI_CALL_0(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE, SBI_SM_RANDOM);
  register uintptr_t a1 __asm__("a1");
  return a1;
}

uintptr_t
sbi_query_multimem(size_t *size) {
  return SBI_CALL_3(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE,
      SBI_SM_CALL_PLUGIN, SM_MULTIMEM_PLUGIN_ID, SM_MULTIMEM_CALL_GET_SIZE, size);
}

uintptr_t
sbi_query_multimem_addr(uintptr_t *addr) {
  return SBI_CALL_3(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE,
      SBI_SM_CALL_PLUGIN, SM_MULTIMEM_PLUGIN_ID, SM_MULTIMEM_CALL_GET_ADDR, addr);
}

uintptr_t
sbi_attest_enclave(void* report, void* buf, uintptr_t len) {
  return SBI_CALL_3(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE, SBI_SM_ATTEST_ENCLAVE, report, buf, len);
}

uintptr_t
sbi_get_sealing_key(uintptr_t key_struct, uintptr_t key_ident, uintptr_t len) {
  return SBI_CALL_3(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE, SBI_SM_GET_SEALING_KEY, key_struct, key_ident, len);
}
