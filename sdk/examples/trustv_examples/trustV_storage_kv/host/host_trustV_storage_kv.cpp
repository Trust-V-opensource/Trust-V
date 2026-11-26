//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#include "edge/edge_call.h"
#include "host/keystone.h"
#include <fstream>
#include <stdlib.h>

extern "C" {
	#include <stdio.h>
}

using namespace Keystone;

#define SIZE_1GB 0x40000000
#define SIZE_2MB 0x200000
#define SIZE_4KB 0x1000
#define MMC_BLOCK_SIZE 512
#define MMC_BLOCK_MAX 8	// data buffer size is 512 * 8 = 4kb (per enclave)
#define CHAR_DOT 0x2E	// ASCII CODE OF DOT

#define TRUSTV_IOCTL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE 0x14
#define OCALL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE 0x8
#define OCALL_GET_BLOCK_NUM 0x9

/* One entry is 64 bytes, so a 4 KB trusted partition holds 64 of them. */
#define MAX_KV_ENTRIES 64

void
get_block_num_wrapper(void* buffer);

/* Number of key-value entries given on the command line
 * (0: release the trusted partition, 1~MAX_KV_ENTRIES: run the kv test).
 * The eapp works in entries, not blocks; it derives the block count itself. */
static unsigned long requested_kv_num = 0;

void
submit_secure_io_to_trusted_storage_wrapper(void* buffer);

unsigned long
submit_secure_io_to_trusted_storage(char* str) {
	int fd = 0;
  
  	if ((fd = open("/dev/trustV_mod", O_RDWR)) < 0){
		printf("Cannot open /dev/trustV_mod. Try again later.\n");
	}

	if (ioctl(fd, TRUSTV_IOCTL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE, NULL)){
		printf("Cannot TRUSTV_IOCTL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE.\n");
	}

	if (close(fd) != 0){
		printf("Cannot close.\n");	
	} 
	
	return 0;
}


int
main(int argc, char** argv) {
  Enclave enclave;
  Params params;
	/* Default to a full partition when no argument is given */
	if(argc < 4){
		requested_kv_num = MAX_KV_ENTRIES;
	}
	else{
		char* endptr = NULL;

		requested_kv_num = strtoul(argv[3], &endptr, 10);
		if(argv[3][0] == '\0' || *endptr != '\0' || requested_kv_num > MAX_KV_ENTRIES){
			printf("Usage: <package>.ke -- [entries] (0: release, 1~%d: test, default: %d)\n", MAX_KV_ENTRIES, MAX_KV_ENTRIES);
			return -1;
		}
	}

  params.setFreeMemSize(1024 * 1024);
  params.setUntrustedMem(DEFAULT_UNTRUSTED_PTR, 1024 * 1024);

  enclave.init(argv[1], argv[2], params);

  enclave.registerOcallDispatch(incoming_call_dispatch);
  register_call(OCALL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE, submit_secure_io_to_trusted_storage_wrapper);
  register_call(OCALL_GET_BLOCK_NUM, get_block_num_wrapper);

  edge_call_init_internals(
      (uintptr_t)enclave.getSharedBuffer(), enclave.getSharedBufferSize());

  enclave.run();

  return 0;
}

void
submit_secure_io_to_trusted_storage_wrapper(void* buffer) {
  /* Parse and validate the incoming call data */
  struct edge_call* edge_call = (struct edge_call*)buffer;
  uintptr_t call_args;
  unsigned long ret_val;
  size_t arg_len;
  if (edge_call_args_ptr(edge_call, &call_args, &arg_len) != 0) {
    edge_call->return_data.call_status = CALL_STATUS_BAD_OFFSET;
    return;
  }

  /* Pass the arguments from the eapp to the exported ocall function */
  ret_val = submit_secure_io_to_trusted_storage((char*)call_args);

  /* Setup return data from the ocall function */
  uintptr_t data_section = edge_call_data_ptr();
  memcpy((void*)data_section, &ret_val, sizeof(unsigned long));
  if (edge_call_setup_ret(
          edge_call, (void*)data_section, sizeof(unsigned long))) {
    edge_call->return_data.call_status = CALL_STATUS_BAD_PTR;
  } else {
    edge_call->return_data.call_status = CALL_STATUS_OK;
  }

  /* This will now eventually return control to the enclave */
  return;
}

void
get_block_num_wrapper(void* buffer) {
  struct edge_call* edge_call = (struct edge_call*)buffer;

  /* The eapp sends no meaningful argument; just return the entry count */
  uintptr_t data_section = edge_call_data_ptr();
  memcpy((void*)data_section, &requested_kv_num, sizeof(unsigned long));
  if (edge_call_setup_ret(
          edge_call, (void*)data_section, sizeof(unsigned long))) {
    edge_call->return_data.call_status = CALL_STATUS_BAD_PTR;
  } else {
    edge_call->return_data.call_status = CALL_STATUS_OK;
  }

  return;
}
