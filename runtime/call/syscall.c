//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#include <stdint.h>
#include <stddef.h>
#include <sys/select.h>
#include "call/syscall.h"
#include "util/string.h"
#include "edge_call.h"
#include "uaccess.h"
#include "mm/mm.h"
#include "util/rt_util.h"

/* CONFIG_TRUSTV */
#include "trustV.h"
#ifdef USE_PAGE_CRYPTO
#include "call/linux_wrap.h"
#endif /* USE_PAGE_CRYPTO */
/* CONFIG_TRUSTV */

#include "call/syscall_nums.h"

#ifdef USE_IO_SYSCALL
#include "call/io_wrap.h"
#endif /* USE_IO_SYSCALL */

#ifdef USE_LINUX_SYSCALL
#include "call/linux_wrap.h"
#endif /* USE_LINUX_SYSCALL */

#ifdef USE_NET_SYSCALL
#include "call/net_wrap.h"
#endif /* USE_NET_SYSCALL */

extern void exit_enclave(uintptr_t arg0);

uintptr_t dispatch_edgecall_syscall(struct edge_syscall* syscall_data_ptr, size_t data_len){
  int ret;

  // Syscall data should already be at the edge_call_data section
  /* For now we assume by convention that the start of the buffer is
   * the right place to put calls */
  struct edge_call* edge_call = (struct edge_call*)shared_buffer;

  edge_call->call_id = EDGECALL_SYSCALL;


  if(edge_call_setup_call(edge_call, (void*)syscall_data_ptr, data_len) != 0){
    return -1;
  }

  ret = sbi_stop_enclave(1);

  if (ret != 0) {
    return -1;
  }

  if(edge_call->return_data.call_status != CALL_STATUS_OK){
    return -1;
  }

  uintptr_t return_ptr;
  size_t return_len;
  if(edge_call_ret_ptr(edge_call, &return_ptr, &return_len) != 0){
    return -1;
  }

  if(return_len < sizeof(uintptr_t)){
    return -1;
  }

  return *(uintptr_t*)return_ptr;
}

uintptr_t dispatch_edgecall_ocall( unsigned long call_id,
				   void* data, size_t data_len,
				   void* return_buffer, size_t return_len){

  uintptr_t ret;
  /* For now we assume by convention that the start of the buffer is
   * the right place to put calls */
  struct edge_call* edge_call = (struct edge_call*)shared_buffer;

  /* We encode the call id, copy the argument data into the shared
   * region, calculate the offsets to the argument data, and then
   * dispatch the ocall to host */
  
/* CONFIG_TRUSTV */
/*
  uintptr_t pa = translate((uintptr_t)&dispatch_edgecall_ocall);
  uintptr_t va = __va(pa);
  printf("pa : %llx\n", (unsigned long long)pa);
  printf("va : %llx\n", (unsigned long long)va);
  
  pa = TRUSTV_MONITOR_ENCLAVE_SHARED_MEMORY;
  alloc_page(vpn(pa), PTE_R | PTE_W | PTE_D | PTE_A | PTE_U)
  
  printf("dispatch_edgecall_ocall va : %llx\n", (unsigned long long)&dispatch_edgecall_ocall);
  printf("dispatch_edgecall_ocall pa : %llx\n", (unsigned long long)translate((uintptr_t)&dispatch_edgecall_ocall));
  printf("TRUSTV_MONITOR_ENCLAVE_SHARED_MEMORY pa : %llx\n", TRUSTV_MONITOR_ENCLAVE_SHARED_MEMORY);
  printf("TRUSTV_MONITOR_ENCLAVE_SHARED_MEMORY pa translate(va) : %llx\n", (unsigned long long)translate(TRUSTV_MONITOR_ENCLAVE_SHARED_MEMORY));
  printf("TRUSTV_MONITOR_ENCLAVE_SHARED_MEMORY va value : %llx\n", *(u64*)TRUSTV_MONITOR_ENCLAVE_SHARED_MEMORY);
  */
/* CONFIG_TRUSTV */

  edge_call->call_id = call_id;
  uintptr_t buffer_data_start = edge_call_data_ptr();

  if(data_len > (shared_buffer_size - (buffer_data_start - shared_buffer))){
    goto ocall_error;
  }
  //TODO safety check on source
  copy_from_user((void*)buffer_data_start, (void*)data, data_len);

  if(edge_call_setup_call(edge_call, (void*)buffer_data_start, data_len) != 0){
    goto ocall_error;
  }

  ret = sbi_stop_enclave(1);

  if (ret != 0) {
    goto ocall_error;
  }

  if(edge_call->return_data.call_status != CALL_STATUS_OK){
    goto ocall_error;
  }

  if( return_len == 0 ){
    /* Done, no return */
    return (uintptr_t)NULL;
  }

  uintptr_t return_ptr;
  size_t ret_len_untrusted;
  if(edge_call_ret_ptr(edge_call, &return_ptr, &ret_len_untrusted) != 0){
    goto ocall_error;
  }

  /* Done, there was a return value to copy out of shared mem */
  /* TODO This is currently assuming return_len is the length, not the
     value passed in the edge_call return data. We need to somehow
     validate these. The size in the edge_call return data is larger
     almost certainly.*/
  copy_to_user(return_buffer, (void*)return_ptr, return_len);

  return 0;

 ocall_error:
  /* TODO In the future, this should fault */
  return 1;
}

uintptr_t handle_copy_from_shared(void* dst, uintptr_t offset, size_t size){

  /* This is where we would handle cache side channels for a given
     platform */

  /* The only safety check we do is to confirm all data comes from the
   * shared region. */
  uintptr_t src_ptr;
  if(edge_call_get_ptr_from_offset(offset, size,
				   &src_ptr) != 0){
    return 1;
  }

  return copy_to_user(dst, (void*)src_ptr, size);
}

void init_edge_internals(){
  edge_call_init_internals(shared_buffer, shared_buffer_size);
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
    size_t hexLen = strlen(hexString);
    size_t index = 0;
    for (size_t i = 0; i < hexLen && index < byteArraySize; i += 2) {
        byteArray[index] = (hexCharToByte(hexString[i]) << 4) | hexCharToByte(hexString[i + 1]);
        index++;
    }
}

void handle_syscall(struct encl_ctx* ctx)
{
  uintptr_t n = ctx->regs.a7;
  uintptr_t arg0 = ctx->regs.a0;
  uintptr_t arg1 = ctx->regs.a1;
  uintptr_t arg2 = ctx->regs.a2;
  uintptr_t arg3 = ctx->regs.a3;
  uintptr_t arg4 = ctx->regs.a4;

  // We only use arg5 in these for now, keep warnings happy.
#if defined(USE_LINUX_SYSCALL) || defined(USE_IO_SYSCALL)
  uintptr_t arg5 = ctx->regs.a5;
#endif /* IO_SYSCALL */
  uintptr_t ret = 0;

  ctx->regs.sepc += 4;

  switch (n) {
  case(RUNTIME_SYSCALL_EXIT):
    sbi_exit_enclave(arg0);
    break;
  case(RUNTIME_SYSCALL_OCALL):
    ret = dispatch_edgecall_ocall(arg0, (void*)arg1, arg2, (void*)arg3, arg4);
    break;
  case(RUNTIME_SYSCALL_SHAREDCOPY):
    ret = handle_copy_from_shared((void*)arg0, arg1, arg2);
    break;
  case(RUNTIME_SYSCALL_ATTEST_ENCLAVE):;
    copy_from_user((void*)rt_copy_buffer_2, (void*)arg1, arg2);

    ret = sbi_attest_enclave(rt_copy_buffer_1, rt_copy_buffer_2, arg2);

    /* TODO we consistently don't have report size when we need it */
    copy_to_user((void*)arg0, (void*)rt_copy_buffer_1, 2048);
    //print_strace("[ATTEST] p1 0x%p->0x%p p2 0x%p->0x%p sz %lx = %lu\r\n",arg0,arg0_trans,arg1,arg1_trans,arg2,ret);
    break;
  case(RUNTIME_SYSCALL_GET_SEALING_KEY):;
    /* Stores the key receive structure */
    uintptr_t buffer_1_pa = kernel_va_to_pa(rt_copy_buffer_1);

    /* Stores the key identifier */
    uintptr_t buffer_2_pa = kernel_va_to_pa(rt_copy_buffer_2);

    if (arg1 > sizeof(rt_copy_buffer_1) ||
        arg3 > sizeof(rt_copy_buffer_2)) {
      ret = -1;
      break;
    }

    copy_from_user(rt_copy_buffer_2, (void *)arg2, arg3);

    ret = sbi_get_sealing_key(buffer_1_pa, buffer_2_pa, arg3);

    if (!ret) {
      copy_to_user((void *)arg0, (void *)rt_copy_buffer_1, arg1);
    }

    /* Delete key from copy buffer */
    memset(rt_copy_buffer_1, 0x00, sizeof(rt_copy_buffer_1));

    break;

  /* CONFIG_TRUSTV */
  case(RUNTIME_SYSCALL_TRUSTV):
    switch(arg0){	// arg0 is call_id
    	case (TRUSTV_SYSCALL_MAPPING_SECURE_IO_BUFFER_FOR_ENCLAVE):
    	{
    		ret = sbi_trustV_mapping_secure_io_buffer_for_enclave(arg1);
    		break;
    	}
    	case (TRUSTV_SYSCALL_REQUEST_METADATA_EMUL):
    	{
    		ret = sbi_trustV_emul_metadata(arg1, arg2);
    		break;
    	}
    	case (TRUSTV_SYSCALL_UNMAPPING_SECURE_IO_BUFFER_FOR_ENCLAVE):
    	{
    		ret = sbi_trustV_unmapping_secure_io_buffer_for_enclave();
    		break;
    	}    	
    	case (TRUSTV_SYSCALL_SM_START_LOAD_TRUSTED_PARTITION):
    	{
    		ret = sbi_trustV_sm_start_load_trusted_partition();
    		break;
    	}
    	case (TRUSTV_SYSCALL_SM_FINISH_LOAD_TRUSTED_PARTITION):
    	{
    		ret = sbi_trustV_sm_finish_load_trusted_partition();
    		
    		break;
    	}
    	case (TRUSTV_SYSCALL_SM_START_UPDATE_TRUSTED_PARTITION):
    	{
    		ret = sbi_trustV_sm_start_update_trusted_partition();
    		break;
    	}
    	case (TRUSTV_SYSCALL_SM_FINISH_UPDATE_TRUSTED_PARTITION):
    	{
    		ret = sbi_trustV_sm_finish_update_trusted_partition();
    		
    		break;
    	}
    	case (TRUSTV_SYSCALL_SM_START_RESET_TRUSTED_PARTITION):	// for test
    	{
    		ret = sbi_trustV_sm_start_reset_trusted_partition();
    		
    		break;
    	}
    	case (TRUSTV_SYSCALL_ENCLAVE_PREPARE_SECURE_IO):
    	{
    		ret = sbi_trustV_enclave_prepare_secure_io(arg1);
    		
    		break;
    	}
    	case (TRUSTV_SYSCALL_ENCLAVE_FINISH_SECURE_IO):
    	{
    		ret = sbi_trustV_enclave_finish_secure_io();
    		
    		break;
    	}
    	case (TRUSTV_SYSCALL_ENCLAVE_START_RELEASE_TRUSTED_PARTITION):
    	{
    		ret = sbi_trustV_enclave_start_release_trusted_partition(arg1);
    		
    		break;
    	}
    	case (TRUSTV_SYSCALL_ENCLAVE_ONGOING_RELEASE_TRUSTED_PARTITION):
    	{
    		ret = sbi_trustV_enclave_ongoing_release_trusted_partition();
    		
    		break;
    	}
    	case (TRUSTV_SYSCALL_ENCLAVE_FINISH_RELEASE_TRUSTED_PARTITION):
    	{
    		ret = sbi_trustV_enclave_finish_release_trusted_partition();
    		
    		break;
    	}
    	case (TRUSTV_SYSCALL_DUMP_MAPPING_TABLE):
    	{
    		ret = sbi_trustV_dump_mapping_table();
    		break;
    	}

    	case (TRUSTV_SYSCALL_AES_ENCRYPT):
    	{
		unsigned char rt_buffer_plain[4096]; 
		unsigned char rt_buffer_cipher[4096];    		
    		uint8_t enclave_key[32] = {0};
 		uint8_t iv[16] = {0};
 		
 		copy_from_user((void*)rt_buffer_plain, (void*)arg1, arg2);
 		copy_from_user(enclave_key, (void*)arg3, 32);
 		copy_from_user(iv, (void*)arg4, 16);
   		
  		WORD key_sched[80];
  		aes_key_setup(enclave_key, key_sched, 256);
  		aes_encrypt_ctr((uint8_t*)rt_buffer_plain, arg2, (uint8_t*)rt_buffer_cipher, key_sched, 256, iv);
  		copy_to_user((void*)arg1, (void*)rt_buffer_cipher, arg2);
  		
    		break;
    	}
    	case (TRUSTV_SYSCALL_AES_DECRYPT):
    	{
		unsigned char rt_buffer_cipher[4096];
		unsigned char rt_buffer_decipher[4096];
    		uint8_t enclave_key[32] = {0};
 		uint8_t iv[16] = {0};
 		
    		copy_from_user((void*)rt_buffer_cipher, (void*)arg1, arg2);
 		copy_from_user(enclave_key, (void*)arg3, 32);
 		copy_from_user(iv, (void*)arg4, 16);
 		
  		WORD key_sched[80];
  		aes_key_setup(enclave_key, key_sched, 256);
  		aes_decrypt_ctr((uint8_t*)rt_buffer_cipher, arg2, (uint8_t*)rt_buffer_decipher, key_sched, 256, iv);
  		copy_to_user((void*)arg1, (void*)rt_buffer_decipher, arg2);
  		
    		break;
    	}
    	case(TRUSTV_SYSCALL_GET_ENCLAVE_KEY):
	{
		ret = sbi_trustV_get_enclave_key(arg1, arg2);
		break;
	}
    }
    break;
  /* CONFIG_TRUSTV */

#ifdef USE_LINUX_SYSCALL
  case(SYS_clock_gettime):
    ret = linux_clock_gettime((__clockid_t)arg0, (struct timespec*)arg1);
    break;

  case(SYS_getrandom):
    ret = linux_getrandom((void*)arg0, (size_t)arg1, (unsigned int)arg2);
    break;

  case(SYS_rt_sigprocmask):
    ret = linux_rt_sigprocmask((int)arg0, (const sigset_t*)arg1, (sigset_t*)arg2);
    break;

  case(SYS_getpid):
    ret = linux_getpid();
    break;

  case(SYS_uname):
    ret = linux_uname((void*) arg0);
    break;

  case(SYS_rt_sigaction):
    ret = linux_RET_ZERO_wrap(n);
    break;

  case(SYS_set_tid_address):
    ret = linux_set_tid_address((int*) arg0);
    break;

  case(SYS_brk):
    ret = syscall_brk((void*) arg0);
    break;

  case(SYS_mmap):
    ret = syscall_mmap((void*) arg0, (size_t)arg1, (int)arg2,
                       (int)arg3, (int)arg4, (__off_t)arg5);
    break;

  case(SYS_munmap):
    ret = syscall_munmap((void*) arg0, (size_t)arg1);
    break;

  case(SYS_exit):
  case(SYS_exit_group):
    print_strace("[runtime] exit or exit_group (%lu)\r\n",n);
    sbi_exit_enclave(arg0);
    break;
#endif /* USE_LINUX_SYSCALL */

#ifdef USE_IO_SYSCALL
  case(SYS_read):
    ret = io_syscall_read((int)arg0, (void*)arg1, (size_t)arg2);
    break;
  case(SYS_write):
    ret = io_syscall_write((int)arg0, (void*)arg1, (size_t)arg2);
    break;
  case(SYS_writev):
    ret = io_syscall_writev((int)arg0, (const struct iovec*)arg1, (int)arg2);
    break;
  case(SYS_readv):
    ret = io_syscall_readv((int)arg0, (const struct iovec*)arg1, (int)arg2);
    break;
  case(SYS_openat):
    ret = io_syscall_openat((int)arg0, (char*)arg1, (int)arg2, (mode_t)arg3);
    break;
  case(SYS_unlinkat):
    ret = io_syscall_unlinkat((int)arg0, (char*)arg1, (int)arg2);
    break;
  case(SYS_fstatat):
    ret = io_syscall_fstatat((int)arg0, (char*)arg1, (struct stat*)arg2, (int)arg3);
    break;
  case(SYS_fstat): 
    ret = io_syscall_fstat((int)arg0, (struct stat*)arg1); 
    break;
  case(SYS_lseek):
    ret = io_syscall_lseek((int)arg0, (off_t)arg1, (int)arg2);
    break;
  case(SYS_ftruncate):
    ret = io_syscall_ftruncate((int)arg0, (off_t)arg1);
    break;
  case(SYS_sync):
    ret = io_syscall_sync();
    break;
  case(SYS_fsync):
    ret = io_syscall_fsync((int)arg0);
    break;
  case(SYS_close):
    ret = io_syscall_close((int)arg0);
    break;
  case(SYS_epoll_create1):
    ret = io_syscall_epoll_create((int) arg0); 
    break;
  case(SYS_epoll_ctl):
    ret = io_syscall_epoll_ctl((int) arg0, (int) arg1, (int) arg2, (uintptr_t) arg3); 
    break;
  case(SYS_epoll_pwait):
    ret = io_syscall_epoll_pwait((int) arg0, (uintptr_t) arg1, (int) arg2, (int) arg3); 
    break;
  case(SYS_fcntl): 
    ret = io_syscall_fcntl((int)arg0, (int)arg1, (uintptr_t)arg2);
    break;
  case(SYS_chdir): 
    ret = io_syscall_chdir((char *) arg0);
    break;
  case(SYS_renameat2): 
    ret = io_syscall_renameat2((int) arg0, (uintptr_t) arg1,  (int) arg2, (uintptr_t) arg3, (int) arg4);
    break;
  case(SYS_umask): 
    ret = io_syscall_umask((int) arg0);
    break;
  case(SYS_getcwd): 
    ret = io_syscall_getcwd((char *)arg0, (size_t)arg1); 
    break;
  case(SYS_pipe2):
    ret = io_syscall_pipe((int*)arg0);
    break;

#endif /* USE_IO_SYSCALL */

#ifdef USE_NET_SYSCALL
  case(SYS_socket):
    ret = io_syscall_socket((int) arg0, (int) arg1, (int) arg2); 
    break; 
  case(SYS_setsockopt):
    ret = io_syscall_setsockopt((int) arg0, (int) arg1, (int) arg2, (int *) arg3, (int) arg4); 
    break; 
  case (SYS_bind):
    ret = io_syscall_bind((int) arg0, (uintptr_t) arg1, (int) arg2);
    break;
  case (SYS_listen):
    ret = io_syscall_listen((int) arg0, (uintptr_t) arg1);
    break;
  case (SYS_accept):
    ret = io_syscall_accept((int) arg0, (uintptr_t) arg1, (uintptr_t) arg2);
    break;
  case(SYS_recvfrom):
    ret = io_syscall_recvfrom((int) arg0, (uintptr_t) arg1, (int) arg2, (int) arg3, (uintptr_t) arg4, (uintptr_t) arg5);
    break;
  case(SYS_sendto):
    ret = io_syscall_sendto((int) arg0, (uintptr_t) arg1, (int) arg2, (int) arg3, (uintptr_t) arg4, (int) arg5);
    break;
  case(SYS_sendfile):
    ret = io_syscall_sendfile((int) arg0, (int) arg1, (uintptr_t) arg2, (int) arg3);
    break;
  case(SYS_getpeername): 
    ret = io_syscall_getpeername((int) arg0,  (uintptr_t) arg1, (uintptr_t) arg2);
    break;
  case(SYS_getsockname): 
    ret = io_syscall_getsockname((int) arg0,  (uintptr_t) arg1, (uintptr_t) arg2);
    break;
  case(SYS_getuid): 
    ret = io_syscall_getuid(); 
    break; 
  case(SYS_pselect6): 
    ret = io_syscall_pselect((int) arg0, (uintptr_t) arg1, (uintptr_t) arg2, (uintptr_t) arg3, (uintptr_t) arg4, (uintptr_t) arg5);
    break;
#endif /* USE_NET_SYSCALL */


  case(RUNTIME_SYSCALL_UNKNOWN):
  default:
    print_strace("[runtime] syscall %ld not implemented\r\n", (unsigned long) n);
    ret = -1;
    break;
  }

  /* store the result in the stack */
  ctx->regs.a0 = ret;
  return;
}
