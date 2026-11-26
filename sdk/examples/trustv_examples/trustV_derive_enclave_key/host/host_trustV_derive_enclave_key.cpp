//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#include "edge/edge_call.h"
#include "host/keystone.h"

extern "C" {
	#include <stdio.h>
}


#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <errno.h>
#include <string.h>


#define TRUSTV_IOCTL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE 0x14
#define OCALL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE 0x8

using namespace Keystone;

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
	
	#ifdef CONFIG_TRUSTV_DEBUG
	printf("Enclave said: \"%s\"\n", str);
	#endif
	
	return 0;
}

int
main(int argc, char** argv) {
  Enclave enclave;
  Params params;

  params.setFreeMemSize(1024 * 1024);
  params.setUntrustedMem(DEFAULT_UNTRUSTED_PTR, 1024 * 1024);

  enclave.init(argv[1], argv[2], params);

  enclave.registerOcallDispatch(incoming_call_dispatch);
  edge_call_init_internals(
      (uintptr_t)enclave.getSharedBuffer(), enclave.getSharedBufferSize());

  register_call(OCALL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE, submit_secure_io_to_trusted_storage_wrapper);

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
