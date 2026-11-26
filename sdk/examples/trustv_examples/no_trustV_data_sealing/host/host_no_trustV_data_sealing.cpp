//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#include "edge/edge_call.h"
#include "host/keystone.h"
#include <iostream>
#include <fstream>
#include <vector>
#include "host/aes.h"

extern "C" {
	#include <stdio.h>
}

using namespace Keystone;


void
load_encrypted_data(void* buffer);
void
save_encrypted_data(void* buffer);

#define OCALL_LOAD_ENCRYPTED_DATA 3
#define OCALL_SAVE_ENCRYPTED_DATA 4

#define SIZE_1GB 0x40000000
#define SIZE_2MB 0x200000
#define SIZE_4KB 0x1000
#define MMC_BLOCK_SIZE 512
#define MMC_BLOCK_MAX 8	// data buffer size is 512 * 8 = 4kb (per enclave)
#define CHAR_DOT 0x2E	// ASCII CODE OF DOT

static char block_buffer[SIZE_4KB] = {0,};

void print_block_data_buffer(){
	unsigned int print_block_length = 0;
	unsigned int num_block = MMC_BLOCK_MAX;
	unsigned int total_block_size = num_block * MMC_BLOCK_SIZE;
	unsigned char *tmp_print_buf = (unsigned char*)block_buffer;
	
	printf("\nTRUSTV: [host] Print Multi Block [num block : %d, size : 0x%x]\n", num_block, total_block_size);
	
	for (int i = 0; i < num_block; i++) {
		for (int j = 0; j < MMC_BLOCK_SIZE / 16; j++) {
			printf("TRUSTV: [host buffer] %08d: %08x %08x %08x %08x | %c%c%c%c%c%c%c%c%c%c%c%c%c%c%c%c\n", print_block_length,
				*(unsigned int *)(tmp_print_buf + 0x0), *(unsigned int *)(tmp_print_buf + 0x4),
				*(unsigned int *)(tmp_print_buf + 0x8), *(unsigned int *)(tmp_print_buf + 0xc),
				(0x1F < *(tmp_print_buf + 0x0) && *(tmp_print_buf + 0x0) < 0x7F) ? *(tmp_print_buf + 0x0) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x1) && *(tmp_print_buf + 0x1) < 0x7F) ? *(tmp_print_buf + 0x1) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x2) && *(tmp_print_buf + 0x2) < 0x7F) ? *(tmp_print_buf + 0x2) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x3) && *(tmp_print_buf + 0x3) < 0x7F) ? *(tmp_print_buf + 0x3) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x4) && *(tmp_print_buf + 0x4) < 0x7F) ? *(tmp_print_buf + 0x4) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x5) && *(tmp_print_buf + 0x5) < 0x7F) ? *(tmp_print_buf + 0x5) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x6) && *(tmp_print_buf + 0x6) < 0x7F) ? *(tmp_print_buf + 0x6) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x7) && *(tmp_print_buf + 0x7) < 0x7F) ? *(tmp_print_buf + 0x7) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x8) && *(tmp_print_buf + 0x8) < 0x7F) ? *(tmp_print_buf + 0x8) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0x9) && *(tmp_print_buf + 0x9) < 0x7F) ? *(tmp_print_buf + 0x9) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0xA) && *(tmp_print_buf + 0xA) < 0x7F) ? *(tmp_print_buf + 0xA) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0xB) && *(tmp_print_buf + 0xB) < 0x7F) ? *(tmp_print_buf + 0xB) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0xC) && *(tmp_print_buf + 0xC) < 0x7F) ? *(tmp_print_buf + 0xC) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0xD) && *(tmp_print_buf + 0xD) < 0x7F) ? *(tmp_print_buf + 0xD) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0xE) && *(tmp_print_buf + 0xE) < 0x7F) ? *(tmp_print_buf + 0xE) : CHAR_DOT,
				(0x1F < *(tmp_print_buf + 0xF) && *(tmp_print_buf + 0xF) < 0x7F) ? *(tmp_print_buf + 0xF) : CHAR_DOT);

			tmp_print_buf += 0x10;
			print_block_length += 0x10;
		}
	}
}


void
load_encrypted_data(void* buffer) {
  /* Parse and validate the incoming call data */
  struct edge_call* edge_call = (struct edge_call*)buffer;
  uintptr_t call_args;
  unsigned long ret_val;
  size_t arg_len;
  if (edge_call_args_ptr(edge_call, &call_args, &arg_len) != 0) {
    edge_call->return_data.call_status = CALL_STATUS_BAD_OFFSET;
    return;
  }
  
  std::ifstream file("/mnt/normal-storage/cipher.txt", std::ios::binary);
  if (!file.is_open()) {
  	printf("file open error [/mnt/normal-storage/cipher.txt]\n");
	memset(block_buffer, 0xEE, SIZE_4KB);
  }
  else{
  	file.read(block_buffer, SIZE_4KB);
  	file.close();
  }
  
  /* Setup return data from the ocall function */
  uintptr_t data_section = edge_call_data_ptr();
  memcpy((void*)data_section, block_buffer, SIZE_4KB);
  if (edge_call_setup_ret(
          edge_call, (void*)data_section, SIZE_4KB)) {
    edge_call->return_data.call_status = CALL_STATUS_BAD_PTR;
  } else {
    edge_call->return_data.call_status = CALL_STATUS_OK;
  }

  /* This will now eventually return control to the enclave */
  return;
}

void
save_encrypted_data(void* buffer) {
  /* Parse and validate the incoming call data */
  struct edge_call* edge_call = (struct edge_call*)buffer;
  uintptr_t call_args;
  unsigned long ret_val;
  size_t arg_len;
  if (edge_call_args_ptr(edge_call, &call_args, &arg_len) != 0) {
    edge_call->return_data.call_status = CALL_STATUS_BAD_OFFSET;
    return;
  }

  /* Setup return data from the ocall function */
  uintptr_t data_section = edge_call_data_ptr();
  memcpy(block_buffer, (void*)data_section, SIZE_4KB);
  
  std::ofstream file("/mnt/normal-storage/cipher.txt", std::ios::binary);
  if (!file.is_open()) {
  	printf("file open error [/mnt/normal-storage/cipher.txt]\n");
	memset(block_buffer, 0xEE, SIZE_4KB);
  }
  else{
  	file.write(block_buffer, SIZE_4KB);
  	file.close();
  	
	ret_val = 0;
  }
  
  memset(block_buffer, 0x0, SIZE_4KB);
  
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


int
main(int argc, char** argv) {
	Enclave enclave;
	Params params;

	params.setFreeMemSize(1024 * 1024);
	params.setUntrustedMem(DEFAULT_UNTRUSTED_PTR, 1024 * 1024);

	enclave.init(argv[1], argv[2], params);

	enclave.registerOcallDispatch(incoming_call_dispatch);
  
	register_call(OCALL_LOAD_ENCRYPTED_DATA, load_encrypted_data);
	register_call(OCALL_SAVE_ENCRYPTED_DATA, save_encrypted_data);
    	
	edge_call_init_internals(
		(uintptr_t)enclave.getSharedBuffer(), enclave.getSharedBufferSize());

	enclave.run();

	return 0;
}
