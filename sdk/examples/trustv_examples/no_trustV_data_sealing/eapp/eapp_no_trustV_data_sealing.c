#include <stdio.h>
#include "eapp_utils.h"
#include "string.h"
#include "edge_call.h"
#include <syscall.h>
#include <sys/random.h>
#include <stdlib.h>
#include <time.h>

#define RUNTIME_SYSCALL_TRUSTV 1200
#define SIZE_4KB 0x1000
#define TRUSTV_SYSCALL_AES_ENCRYPT 3
#define TRUSTV_SYSCALL_AES_DECRYPT 4
#define OCALL_LOAD_ENCRYPTED_DATA 3
#define OCALL_SAVE_ENCRYPTED_DATA 4
#define CHAR_DOT 0x2E	// ASCII CODE OF DOT
unsigned long data_sealing(char* string);
unsigned long data_unsealing(char* string);

static uint8_t enclave_key[32] = {0};
static uint8_t iv[16] = {0};

static char enclave_block_data[4096] = {0,};

void debug_point(){
	__asm__ __volatile__ ("nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t");
}

void print_enclave_block_data_buffer(){
	unsigned int print_block_length = 0;
	unsigned int total_block_size = 4096;
	unsigned char *tmp_print_buf = (unsigned char*)enclave_block_data;
	
	printf("\nTRUSTV: [enclave] Print Multi Block [size : 0x%x]\n", total_block_size);
	
	for (int i = 0; i < 8; i++) {
		for (int j = 0; j < 512 / 16; j++) {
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

static void print_hex(const char *label, const uint8_t *buf, size_t len)
{
    printf("%s (%zu bytes):\n", label, len);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", buf[i]);
        if ((i + 1) % 16 == 0) printf("\n");
        else printf(" ");
    }
    if (len % 16 != 0) printf("\n");
}


int main(){
	int ret;

    srand((unsigned)time(NULL));


    for (size_t i = 0; i < sizeof(enclave_key); i++) {
        enclave_key[i] = (uint8_t)(rand() & 0xFF);
    }
    
    for (size_t i = 0; i < sizeof(iv); i++) {
        iv[i] = (uint8_t)(rand() & 0xFF);
    }
    
    print_hex("enclave_key", enclave_key, sizeof(enclave_key));
    print_hex("iv", iv, sizeof(iv));
    
    
    for (size_t i = 0; i < sizeof(enclave_block_data); i++) {
        enclave_block_data[i] = (uint8_t)(rand() & 0xFF);
    }

    printf("################################\n");
    printf("Random value: \n");
    print_enclave_block_data_buffer();

    
	ret = data_sealing("TRUSTV: enclave : data_sealing\n");
	if(ret == -1)
		return -1;

    printf("################################\n");
    printf("Encrypted value: \n");	
    print_enclave_block_data_buffer();
		
	ret = data_unsealing("TRUSTV: enclave : data_unsealing\n");
	if(ret == -1)
		return -1;

    printf("################################\n");
    printf("Decrypted value: \n");	
    print_enclave_block_data_buffer();
    
	return 0;
}

unsigned long data_sealing(char* string){
	unsigned long retval;

	//ocall(OCALL_REQUEST_ENCRYPTION, string, strlen(string)+1, enclave_block_data, SIZE_4KB);

	SYSCALL_5(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_AES_ENCRYPT, enclave_block_data, SIZE_4KB, enclave_key, iv);

	ocall(OCALL_SAVE_ENCRYPTED_DATA, enclave_block_data, SIZE_4KB, &retval ,sizeof(unsigned long));

	return retval;
}

unsigned long data_unsealing(char* string){
	unsigned long retval = 0;

	ocall(OCALL_LOAD_ENCRYPTED_DATA, string, strlen(string)+1, enclave_block_data, SIZE_4KB);

	SYSCALL_5(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_AES_DECRYPT, enclave_block_data, SIZE_4KB, enclave_key, iv);

	//ocall(OCALL_RETURN_TO_HOST_DECRYPTION, enclave_block_data, SIZE_4KB, &retval ,sizeof(unsigned long));

	return retval;
}
