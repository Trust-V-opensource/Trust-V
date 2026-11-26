//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#include "edge/edge_call.h"
#include "host/keystone.h"
#include <fstream>

#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>

extern "C" {
	#include <stdio.h>
}

#define TRUSTV_IOC_MAGIC   'T'
#define TRUSTV_KV_LEN      4096

struct trustv_kv_req {
    uint64_t offset_bytes;   // KV_OFFSET_BYTES
    uint32_t len;            // 4096
    uint32_t is_write;       // 1=write, 0=read
    uint64_t user_ptr;       // (uint64_t)(uintptr_t)buf
};

#define TRUSTV_IOCTL_KV_RW  _IOWR(TRUSTV_IOC_MAGIC, 0x30, struct trustv_kv_req)


using namespace Keystone;

#define SIZE_1GB 0x40000000
#define SIZE_2MB 0x200000
#define SIZE_4KB 0x1000
#define MMC_BLOCK_SIZE 512
#define MMC_BLOCK_MAX 8	// data buffer size is 512 * 8 = 4kb (per enclave)
#define CHAR_DOT 0x2E	// ASCII CODE OF DOT

static char block_buffer[SIZE_4KB] = {0,};

#define OCALL_SAVE_ENCRYPTED_KV_STORE 2
#define OCALL_LOAD_ENCRYPTED_KV_STORE 3
#define OCALL_GET_KV_ENTRY_NUM        4
#define MAX_KV_ENTRIES                64

void
save_encrypted_kv_store(void* buffer);
void
load_encrypted_kv_store(void* buffer);
void
get_kv_entry_num(void* buffer);

/* Number of KV entries the enclave should exercise, taken from argv[3]. */
static unsigned long kv_entry_num = 1;

#define KV_BLOCK_DEV_PATH   "/dev/mmcblk0p6"
#define KV_OFFSET_BYTES     0

#ifdef CONFIG_TRUSTV_DEBUG
static void print_block_data_buffer(void)
{
    unsigned int offset = 0;

    printf("\nTRUSTV: [host] Print Multi Block [num block : %d, size : 0x%x]\n",
           MMC_BLOCK_MAX, MMC_BLOCK_MAX * MMC_BLOCK_SIZE);

    for (int i = 0; i < MMC_BLOCK_MAX * MMC_BLOCK_SIZE / 16; i++) {
        unsigned char* p = (unsigned char*)block_buffer + offset;

        printf("TRUSTV: [host buffer] %08d: %08x %08x %08x %08x\n", offset,
               *(unsigned int*)(p + 0x0), *(unsigned int*)(p + 0x4),
               *(unsigned int*)(p + 0x8), *(unsigned int*)(p + 0xc));

        offset += 0x10;
    }
}
#endif

static int trustv_kv_rw_ioctl(int is_write, void* buf_4k)
{
    int fd = open("/dev/trustV_test_mod", O_RDWR);
    if (fd < 0) {
        printf("trustv dev open error [/dev/trustV_test_mod]: %s\n", strerror(errno));
        return -1;
    }

    struct trustv_kv_req req;
    req.offset_bytes = (uint64_t)KV_OFFSET_BYTES;
    req.len = TRUSTV_KV_LEN;
    req.is_write = (uint32_t)is_write;
    req.user_ptr = (uint64_t)(uintptr_t)buf_4k;

    int rc = ioctl(fd, TRUSTV_IOCTL_KV_RW, &req);
    if (rc < 0) {
        printf("trustv ioctl error: %s\n", strerror(errno));
        close(fd);
        return -1;
    }

    close(fd);
    return 0;
}

static int write_all(int fd, const void* buf, size_t size) {
    const char* p = (const char*)buf;
    size_t written_total = 0;
    while (written_total < size) {
        ssize_t w = write(fd, p + written_total, size - written_total);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == 0)
            return -1;
        written_total += (size_t)w;
    }
    return 0;
}

static int read_all(int fd, void* buf, size_t size) {
    char* p = (char*)buf;
    size_t read_total = 0;
    while (read_total < size) {
        ssize_t r = read(fd, p + read_total, size - read_total);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0) {
            memset(p + read_total, 0, size - read_total);
            return 0;
        }
        read_total += (size_t)r;
    }
    return 0;
}

void
save_encrypted_kv_store(void* buffer) {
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
  #ifdef CONFIG_TRUSTV_DEBUG
  print_block_data_buffer();
  #endif
  
  /*
  std::ofstream file("/mnt/normal-storage/encrypted_kv_store.txt", std::ios::binary);
  if (!file.is_open()) {
  	printf("file open error [/mnt/normal-storage/encrypted_kv_store.txt]\n");
	memset(block_buffer, 0xEE, SIZE_4KB);
  }
  else{
  	file.write(block_buffer, SIZE_4KB);
  	file.close();
  	
	ret_val = 0;
  }
  
  memset(block_buffer, 0x0, SIZE_4KB);
  */
  
  if (trustv_kv_rw_ioctl(1, block_buffer) < 0) {
      memset(block_buffer, 0xEE, SIZE_4KB);
      ret_val = (unsigned long)-1;
  } else {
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

void
load_encrypted_kv_store(void* buffer) {
  /* Parse and validate the incoming call data */
  struct edge_call* edge_call = (struct edge_call*)buffer;
  uintptr_t call_args;
  unsigned long ret_val;
  size_t arg_len;
  if (edge_call_args_ptr(edge_call, &call_args, &arg_len) != 0) {
    edge_call->return_data.call_status = CALL_STATUS_BAD_OFFSET;
    return;
  }
  /*
  std::ifstream file("/mnt/normal-storage/encrypted_kv_store.txt", std::ios::binary);
  if (!file.is_open()) {
  	printf("file open error [/mnt/normal-storage/encrypted_kv_store.txt]\n");
	memset(block_buffer, 0xEE, SIZE_4KB);
  }
  else{
  	file.read(block_buffer, SIZE_4KB);
  	file.close();
  }
  */
  #ifdef CONFIG_TRUSTV_DEBUG
  print_block_data_buffer();
  #endif
  
  if (trustv_kv_rw_ioctl(0, block_buffer) < 0) {
      memset(block_buffer, 0xEE, SIZE_4KB);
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
get_kv_entry_num(void* buffer) {
  /* Parse and validate the incoming call data */
  struct edge_call* edge_call = (struct edge_call*)buffer;
  uintptr_t call_args;
  size_t arg_len;
  if (edge_call_args_ptr(edge_call, &call_args, &arg_len) != 0) {
    edge_call->return_data.call_status = CALL_STATUS_BAD_OFFSET;
    return;
  }

  /* Setup return data from the ocall function */
  uintptr_t data_section = edge_call_data_ptr();
  memcpy((void*)data_section, &kv_entry_num, sizeof(kv_entry_num));
  if (edge_call_setup_ret(
          edge_call, (void*)data_section, sizeof(kv_entry_num))) {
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

  if (argc < 4) {
    printf("Usage: %s <eapp> <runtime> <entries>\n", argv[0]);
    printf("  entries: number of key-value entries to exercise, 1..%d\n",
           MAX_KV_ENTRIES);
    return -1;
  }

  kv_entry_num = strtoul(argv[3], NULL, 10);
  if (kv_entry_num < 1 || kv_entry_num > MAX_KV_ENTRIES) {
    printf("entries must be between 1 and %d\n", MAX_KV_ENTRIES);
    return -1;
  }

  params.setFreeMemSize(1024 * 1024);
  params.setUntrustedMem(DEFAULT_UNTRUSTED_PTR, 1024 * 1024);

  enclave.init(argv[1], argv[2], params);

  enclave.registerOcallDispatch(incoming_call_dispatch);
  register_call(OCALL_SAVE_ENCRYPTED_KV_STORE, save_encrypted_kv_store);
  register_call(OCALL_LOAD_ENCRYPTED_KV_STORE, load_encrypted_kv_store);
  register_call(OCALL_GET_KV_ENTRY_NUM, get_kv_entry_num);
	
  edge_call_init_internals(
      (uintptr_t)enclave.getSharedBuffer(), enclave.getSharedBufferSize());

  enclave.run();

  return 0;
}
