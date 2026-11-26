// eapp_trustV_storage_kv.c
// Static-buffer key-value store for Trust-V / Keystone eapp
// No malloc / free / strdup / strlen / strcmp from libc

#include <stdio.h>
#include <stdint.h>
#include "eapp_utils.h"
#include "string.h"
#include "edge_call.h"
#include <syscall.h>
#include "trustV.h"
#include <stdlib.h>   // rand, srand
#include <time.h>

unsigned long proxy_call_get_block_num(void);

#define CHAR_DOT 0x2E	// ASCII CODE OF DOT
#define READ 0x1
#define WRITE 0x2

#define ENCLAVE_OWNS_TRUSTED_PARTITION       0  /* enclave already owns a trusted partition */
#define NEED_TO_UPDATE_SM_TRUSTED_PARTITION  1  /* enclave owns a trusted partition, but the SM mapping table must be updated */
#define TRUSTED_STORAGE_UNAVAILABLE          2  /* mapping table full */

unsigned long proxy_call_submit_secure_io(char* string);

unsigned long proxy_call_get_block_num(void){
	unsigned long retval = 0;
	char msg[] = "get block num";
	ocall(OCALL_GET_BLOCK_NUM, msg, sizeof(msg), &retval, sizeof(unsigned long));
	return retval;
}

static int requested_block_num = 0;

char *enclave_secure_io_buffer = NULL;

void debug_point(){
	__asm__ __volatile__ ("nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t");
}

int trustV_syscall_enclave_prepare_secure_io(unsigned long* sm_trusted_partition_update_flag){
	return SYSCALL_2(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_ENCLAVE_PREPARE_SECURE_IO, sm_trusted_partition_update_flag);
}

int trustV_syscall_enclave_finish_secure_io(){
	return SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_ENCLAVE_FINISH_SECURE_IO);
}

int trustV_syscall_mapping_secure_io_buffer_for_enclave(void* buffer_addr){
	return SYSCALL_2(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_MAPPING_SECURE_IO_BUFFER_FOR_ENCLAVE, buffer_addr);
}

int trustV_syscall_request_metadata_emulation(int ops_type, int ops_size){
	return SYSCALL_3(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_REQUEST_METADATA_EMUL, ops_type, ops_size);
}

int trustV_syscall_get_transfered_block_num(){
	return SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_GET_TRANSFERRED_BLOCK_NUM);
}

int trustV_syscall_unmapping_secure_io_buffer_for_enclave(){
	return SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_UNMAPPING_SECURE_IO_BUFFER_FOR_ENCLAVE);
}

int trustV_syscall_own_trusted_aprtition(){
	return SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_PREPARE_TRUSTED_STORAGE);
}

int mapping_secure_io_buffer_for_enclave(){
	unsigned long long ret = 0;

	// Security monitor will map physical address of reserved memory and return virtual address into pointer "enclave_secure_io_buffer".
	ret = trustV_syscall_mapping_secure_io_buffer_for_enclave(&enclave_secure_io_buffer);
	
	if(ret)
		return -1;

	return ret;
}


void print_buffer(unsigned char* buffer){
	unsigned int print_block_length = 0;
	unsigned int num_block = MMC_BLOCK_MAX;
	unsigned int total_block_size = num_block * MMC_BLOCK_SIZE;
	unsigned char *tmp_print_buf = buffer;
	
	printf("\nTRUSTV: [enclave] Print Multi Block [num block : %d, size : 0x%x]\n", num_block, total_block_size);
	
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

int trustV_syscall_sm_update_trusted_partition(){
	SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_SM_START_UPDATE_TRUSTED_PARTITION);
	
	proxy_call_submit_secure_io("update mapping table");
	
	SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_SM_FINISH_UPDATE_TRUSTED_PARTITION);
	
	return 0;
}

int trusted_storage_readblock(){
	unsigned long retval;
	unsigned long sm_trusted_partition_update_flag=0;
	
	retval = trustV_syscall_enclave_prepare_secure_io(&sm_trusted_partition_update_flag);
	
	switch (sm_trusted_partition_update_flag) {
		case ENCLAVE_OWNS_TRUSTED_PARTITION:
		{
		    printf("TRUSTV: enclave already owns a trusted partition\n");
		    
		    
		    break;
		}
		case NEED_TO_UPDATE_SM_TRUSTED_PARTITION:
		{
		    printf("TRUSTV: enclave owns a trusted partition, updating SM mapping table\n");
		    trustV_syscall_sm_update_trusted_partition();
		    
		    break;
		}
		case TRUSTED_STORAGE_UNAVAILABLE:
		{
		    printf("TRUSTV: trusted storage unavailable for enclave (mapping table full)\n");
		    
		    return -1;
		}
	}
	
	retval = trustV_syscall_request_metadata_emulation(READ, requested_block_num);

	retval = proxy_call_submit_secure_io("Hello World");
	
	retval = trustV_syscall_enclave_finish_secure_io();
	
	printf("TRUSTV: enclave: trusted_storage_readblock done\n");

	
	return retval;
}

int trusted_storage_writeblock(){
	unsigned long retval;
	unsigned long sm_trusted_partition_update_flag=0;
	
	retval = trustV_syscall_enclave_prepare_secure_io(&sm_trusted_partition_update_flag);
	
	switch (sm_trusted_partition_update_flag) {
		case ENCLAVE_OWNS_TRUSTED_PARTITION:
		{
		    printf("TRUSTV: enclave already owns a trusted partition\n");
		    
		    
		    break;
		}
		case NEED_TO_UPDATE_SM_TRUSTED_PARTITION:
		{
		    printf("TRUSTV: enclave owns a trusted partition, updating SM mapping table\n");
		    trustV_syscall_sm_update_trusted_partition();
		    
		    break;
		}
		case TRUSTED_STORAGE_UNAVAILABLE:
		{
		    printf("TRUSTV: trusted storage unavailable for enclave (mapping table full)\n");
		    
		    return -1;
		}
	}
	
	retval = trustV_syscall_request_metadata_emulation(WRITE, requested_block_num);
	
	retval = proxy_call_submit_secure_io("Hello World");
	
	retval = trustV_syscall_enclave_finish_secure_io();

	printf("TRUSTV: enclave: trusted_storage_writeblock done\n");
	
	return retval;
}

int unmapping_secure_io_buffer_for_enclave(){
	unsigned long retval;
	
	retval = trustV_syscall_unmapping_secure_io_buffer_for_enclave();

	return retval;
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
    size_t hexLen = strlen((char*)hexString);
    size_t index = 0;
    for (size_t i = 0; i < hexLen && index < byteArraySize; i += 2) {
        byteArray[index] = (hexCharToByte(hexString[i]) << 4) | hexCharToByte(hexString[i + 1]);
        index++;
    }
}







#define MAX_KEY_LEN      20
#define MAX_VALUE_LEN    43
#define MAX_KV_ENTRIES   64
#define NUM_RANDOM_KEYS  MAX_KV_ENTRIES
#define NUM_MAX_KEYS MAX_KV_ENTRIES 

char random_values[NUM_MAX_KEYS][MAX_VALUE_LEN];
char random_keys[NUM_RANDOM_KEYS][MAX_KEY_LEN];

typedef struct {
    char   used;
    char  key[MAX_KEY_LEN];
    char  value[MAX_VALUE_LEN];
} KVEntry;

static KVEntry g_kv[MAX_KV_ENTRIES];

static int is_all_zero(const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        if (p[i] != 0) {
            return 0;  // not all zero
        }
    }
    return 1;          // all zero
}


void save_kv_to_trusted_storage(){
    	// Baseline example app 1 : encrypt data and save on non-trusted storage 
	int ret=0;
	
	memcpy(enclave_secure_io_buffer, g_kv, 4096);
	
	ret = trusted_storage_writeblock();
	if(ret == -1)
		printf("ret val : %x in trusted_storage_writeblock", ret);
}



void load_kv_from_trusted_storage(){
    	// Baseline example app 1 : encrypt data and save on non-trusted storage 
	int ret=0;
	
    	ret = trusted_storage_readblock();
	if(ret == -1)
		printf("ret val : %x in trusted_storage_readblock", ret);;
		
	memcpy(g_kv, enclave_secure_io_buffer, 4096);
	
	if (is_all_zero(g_kv, SIZE_4KB)) {
		printf("[eapp] KV file is empty (all zero), skip decrypt.\n\n");
		return;
	}
}



static int kv_strcmp(const char *a, const char *b) {
    if (a == b) return 0;
    if (!a) return -1;
    if (!b) return 1;

    while (*a && (*a == *b)) {
        a++;
        b++;
    }
    return (int)((unsigned char)*a) - (int)((unsigned char)*b);
}

static void kv_strncpy(char *dst, const char *src, size_t max_len) {
    // max_len: including null terminator
    if (max_len == 0) return;
    size_t i = 0;
    while (i + 1 < max_len && src && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}




static void kv_init(void) {
    for (int i = 0; i < MAX_KV_ENTRIES; i++) {
        g_kv[i].used = 0;
        g_kv[i].key[0] = '\0';
        g_kv[i].value[0] = '\0';
    }
    
    	printf("########kv_init###########\n");
    	load_kv_from_trusted_storage();
	unsigned char* buf_ptr = (unsigned char*)g_kv;
	print_buffer(buf_ptr);
}

static int kv_find_index(const char *key) {
    for (int i = 0; i < MAX_KV_ENTRIES; i++) {
        if (g_kv[i].used && kv_strcmp(g_kv[i].key, key) == 0) {
            return i;
        }
    }
    return -1;
}

/* 0 on success, -1 on full/error */
static int kv_put(const char *key, const char *value) {
    if (!key || !value) return -1;

    int idx = kv_find_index(key);
    if (idx >= 0) {
        // update existing
        kv_strncpy(g_kv[idx].value, value, MAX_VALUE_LEN);
        save_kv_to_trusted_storage();
        return 0;
    }

    // find free slot
    for (int i = 0; i < MAX_KV_ENTRIES; i++) {
        if (!g_kv[i].used) {
            g_kv[i].used = 0xFF;
            kv_strncpy(g_kv[i].key,   key,   MAX_KEY_LEN);
            kv_strncpy(g_kv[i].value, value, MAX_VALUE_LEN);
            save_kv_to_trusted_storage();
            return 0;
        }
    }
    // no free slot
    printf("error: kv_put -> no free slot");
    return -1;
}

/* NULL if not found */
static const char* kv_get(const char *key) {
    load_kv_from_trusted_storage();

    if (!key) return NULL;
    int idx = kv_find_index(key);
    if (idx < 0) return NULL;
    return g_kv[idx].value;
}

/* 0: deleted, 1: not found */
static int kv_delete(const char *key) {
    if (!key) return 1;
    int idx = kv_find_index(key);
    if (idx < 0) return 1;

    /* Wipe the whole entry: clearing only the used flag leaves the key and
     * value readable in the trusted partition after the delete. */
    memset(&g_kv[idx], 0, sizeof(g_kv[idx]));
    save_kv_to_trusted_storage();

    return 0;
}

int trustV_syscall_enclave_start_release_trusted_partition(unsigned long* sm_trusted_partition_update_flag){
	return SYSCALL_2(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_ENCLAVE_START_RELEASE_TRUSTED_PARTITION, sm_trusted_partition_update_flag);
}

int trustV_syscall_enclave_ongoing_release_trusted_partition(){
	return SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_ENCLAVE_ONGOING_RELEASE_TRUSTED_PARTITION);
}

int trustV_syscall_enclave_finish_release_trusted_partition(){
	return SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_ENCLAVE_FINISH_RELEASE_TRUSTED_PARTITION);
}

/* Hand the trusted partition back. The monitor clears this enclave's mapping
 * table entry and zeroes the partition itself. */
int release_trusted_partition(void){
	unsigned long sm_trusted_partition_update_flag = 0;

	trustV_syscall_enclave_start_release_trusted_partition(&sm_trusted_partition_update_flag);
	if (sm_trusted_partition_update_flag == TRUSTED_STORAGE_UNAVAILABLE) {
		printf("TRUSTV: no trusted partition owned by this enclave\n");
		return -1;
	}

	/* Persist the updated mapping table into the SM trusted partition */
	trustV_syscall_sm_update_trusted_partition();

	/* Zero this enclave's trusted partition */
	trustV_syscall_enclave_ongoing_release_trusted_partition();
	proxy_call_submit_secure_io("release trusted partition");
	trustV_syscall_enclave_finish_release_trusted_partition();

	printf("TRUSTV: enclave: trusted partition released\n");

	return 0;
}

void do_kv_ops(int key_num){
    int i=0;
    int j = 0;

    int val_len = MAX_VALUE_LEN - 1;
    printf("[eapp] Inserting random all %d keys...\n", key_num);

    unsigned char* buf_ptr = (unsigned char*)g_kv;

    for (i = 0; i < key_num; i++) {
        // generate key name: "rk00", "rk01", ...
        snprintf(random_keys[i], MAX_KEY_LEN, "rk%02d", i);

        // generate random value for this key
        for (j = 0; j < val_len; j++) {
            random_values[i][j] = 'A' + (rand() % 26);
        }
        random_values[i][val_len] = '\0';
    }

    print_buffer(buf_ptr);

    for (i = 0; i < key_num; i++) {
        kv_put(random_keys[i], random_values[i]);
    }

    print_buffer(buf_ptr);

    printf("[eapp] Reading all %d keys...\n", key_num);

    for (i = 0; i < key_num; i++) {
        kv_get(random_keys[i]);
    }

    printf("[eapp] Deleting all %d keys...\n", key_num);

    for (i = 0; i < key_num; i++) {
        kv_delete(random_keys[i]);
    }

    print_buffer(buf_ptr);

    printf("==========================================================================\n");
}

int main(void) {
	int ret;
	unsigned long kv_num = proxy_call_get_block_num();

	/* 0: release the trusted partition, 1~MAX_KV_ENTRIES: run the kv test */
	if (kv_num > MAX_KV_ENTRIES) {
		printf("TRUSTV: invalid kv num %lu (0: release, 1~%d: kv test)\n",
		       kv_num, MAX_KV_ENTRIES);
		return -1;
	}

	printf("[eapp] Static KV Store Enclave Start\n");

	ret = mapping_secure_io_buffer_for_enclave();
	if (ret == -1)
		return -1;

	if (kv_num == 0) {
		release_trusted_partition();
	} else {
		/* Transfer only the blocks that hold the requested entries.
		 * Must be set before kv_init(), which reads the partition back. */
		requested_block_num = (kv_num * sizeof(KVEntry) + MMC_BLOCK_SIZE - 1)
				      / MMC_BLOCK_SIZE;

		kv_init();
		srand((unsigned)time(NULL));

		do_kv_ops(kv_num);
	}

	unmapping_secure_io_buffer_for_enclave();

	printf("\n[eapp] Static KV Store Enclave Done.\n");
	return 0;
}

unsigned long proxy_call_submit_secure_io(char* string){
	unsigned long retval;
	ocall(OCALL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE, string, strlen(string)+1, &retval ,sizeof(unsigned long));
	return retval;
}
