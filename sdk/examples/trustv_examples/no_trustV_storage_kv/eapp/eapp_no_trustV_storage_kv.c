#include <stdio.h>
#include <stdint.h>
#include "eapp_utils.h"
#include "string.h"
#include "edge_call.h"
#include <syscall.h>
#include "trustV.h"
#include <stdlib.h>   // rand, srand
#include <time.h>


#define CHAR_DOT 0x2E	// ASCII CODE OF DOT
#define READ 0x1
#define WRITE 0x2

static char host_block_data[4096] = {0,};

/* Fixed test key material: 0xDEADBEEF repeated, the same value the security
 * monitor provisions as its test DRK. A fixed value keeps a baseline run
 * reproducible and directly comparable with the Trust-V examples. */
static uint8_t enclave_key[32] = {0};
static uint8_t iv[16] = {0};

static void fill_test_pattern(uint8_t *buf, size_t len)
{
	static const uint8_t pattern[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
	size_t i;

	for (i = 0; i < len; i++)
		buf[i] = pattern[i % sizeof(pattern)];
}

/* The host passes the number of KV entries to exercise through this ocall.
 * Move the id next to the other OCALL_ definitions in trustV.h; it is kept
 * here as well so the example builds against an unmodified header. */
#ifndef OCALL_GET_KV_ENTRY_NUM
#define OCALL_GET_KV_ENTRY_NUM 4
#endif

void debug_point(){
	__asm__ __volatile__ ("nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t");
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

void print_hex(const char *label, const uint8_t *buf, unsigned len) {
    printf("%s", label);
    for (unsigned i = 0; i < len; i++) {
        printf("%02x", buf[i]);
    }
    printf("\n");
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


void encrypt_and_save_to_disk_kv(){
    	// Baseline example app 1 : encrypt data and save on non-trusted storage 
	int ret=0;
	
	memcpy(host_block_data, g_kv, SIZE_4KB);

	/* Seal the store with the enclave key before it leaves the enclave. This
	 * is the model existing TEEs use: the data is confidential, but it ends
	 * up in a partition the untrusted OS can delete or roll back. */
	SYSCALL_5(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_AES_ENCRYPT, host_block_data, SIZE_4KB, enclave_key, iv);

	ocall(OCALL_SAVE_ENCRYPTED_KV_STORE, host_block_data, SIZE_4KB, &ret ,sizeof(unsigned long));
}



void load_from_disk_and_decript_kv(){
    	// Baseline example app 1 : encrypt data and save on non-trusted storage 
	//int ret=0;
	
	ocall(OCALL_LOAD_ENCRYPTED_KV_STORE, 0x0, 0, g_kv, SIZE_4KB);
	
	if (is_all_zero(g_kv, SIZE_4KB)) {
		printf("[eapp] KV file is empty (all zero), skip decrypt.\n\n");
		return;
	}

	SYSCALL_5(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_AES_DECRYPT, g_kv, SIZE_4KB, enclave_key, iv);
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
    	load_from_disk_and_decript_kv();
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
        
        encrypt_and_save_to_disk_kv();
        return 0;
    }

    // find free slot
    for (int i = 0; i < MAX_KV_ENTRIES; i++) {
        if (!g_kv[i].used) {
            g_kv[i].used = 0xFF;
            kv_strncpy(g_kv[i].key,   key,   MAX_KEY_LEN);
            kv_strncpy(g_kv[i].value, value, MAX_VALUE_LEN);

            encrypt_and_save_to_disk_kv();
            return 0;
        }
    }
    // no free slot
    
    return -1;
}

/* NULL if not found */
static const char* kv_get(const char *key) {
    load_from_disk_and_decript_kv();
	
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
    g_kv[idx].used = 0;
    g_kv[idx].key[0] = '\0';
    g_kv[idx].value[0] = '\0';
    
    encrypt_and_save_to_disk_kv();
    
    return 0;
}

void do_kv_ops(int key_num){
    int i=0;
    int j = 0;

    int val_len = MAX_VALUE_LEN - 1;
    printf("[eapp] Inserting random all %d keys...\n", key_num);

    for (i = 0; i < key_num; i++) {
        // generate key name: "rk00", "rk01", ...
        snprintf(random_keys[i], MAX_KEY_LEN, "rk%02d", i);

        // generate random value for this key
        for (j = 0; j < val_len; j++) {
            random_values[i][j] = 'A' + (rand() % 26);
        }
        random_values[i][val_len] = '\0';
    }
    
    for (i = 0; i < key_num; i++) {
        kv_put(random_keys[i], random_values[i]);
    }

    

    printf("\n[eapp] Reading all %d keys...\n", key_num);

    //const char *v[key_num];

    for (i = 0; i < key_num; i++) {
        kv_get(random_keys[i]);
    }
       
    //for (i = 0; i < key_num; i++)
        //printf("[eapp][GET] key='%s' => value='%s'\n",
               //random_keys[i], v[i] ? v[i] : "(null)");
    
    printf("\n[eapp] Deleting all %d keys...\n", key_num);
    //int del_ret[key_num];

    for (i = 0; i < key_num; i++) {
        kv_delete(random_keys[i]);
    }
       
    //for (i = 0; i < key_num; i++)
        //printf("[eapp][DEL] key='%s' => ret=%d\n", random_keys[i], del_ret[i]);
        
    printf("==========================================================================\n");
    
}

int main(void) {
    unsigned long kv_entry_num = 0;

    printf("[eapp] Static KV Store Enclave Start\n");

    printf("=====================================\n");
    printf("[KV CONFIG]\n");
    printf("  MAX_KEY_LEN      = %d bytes\n", MAX_KEY_LEN);
    printf("  MAX_VALUE_LEN    = %d bytes\n", MAX_VALUE_LEN);
    printf("  MAX_KV_ENTRIES   = %d entries\n", MAX_KV_ENTRIES);
    printf("  ENTRY SIZE       = %u bytes\n", (unsigned)sizeof(KVEntry));
    printf("  TOTAL KV SIZE    = %u bytes\n", (unsigned)sizeof(g_kv));
    printf("=====================================\n\n");

    /* The host passes the number of entries given on its command line. */
    ocall(OCALL_GET_KV_ENTRY_NUM, 0x0, 0, &kv_entry_num, sizeof(kv_entry_num));

    if (kv_entry_num < 1 || kv_entry_num > MAX_KV_ENTRIES) {
        printf("[eapp] entry count %lu is out of range (1..%d)\n",
               kv_entry_num, MAX_KV_ENTRIES);
        return -1;
    }

    fill_test_pattern(enclave_key, sizeof(enclave_key));
    fill_test_pattern(iv, sizeof(iv));

    kv_init();

    /* Only the values are random; the key material is fixed. */
    srand((unsigned)time(NULL));

    do_kv_ops((int)kv_entry_num);

    printf("\n[eapp] Static KV Store Enclave Done.\n");
    return 0;
}
