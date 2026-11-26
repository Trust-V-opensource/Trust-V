#include <stdio.h>
#include "eapp_utils.h"
#include "string.h"
#include "edge_call.h"
#include <syscall.h>
#include "trustV.h"

#define CHAR_DOT 0x2E	// ASCII CODE OF DOT
#define READ 0x1
#define WRITE 0x2

#define ENCLAVE_OWNS_TRUSTED_PARTITION       0  /* enclave already owns a trusted partition */
#define NEED_TO_UPDATE_SM_TRUSTED_PARTITION  1  /* enclave owns a trusted partition, but the SM mapping table must be updated */
#define TRUSTED_STORAGE_UNAVAILABLE          2  /* mapping table full */

unsigned long proxy_call_get_block_num(void);

static int requested_block_num = 0;

char *enclave_secure_io_buffer = NULL;

void debug_point(){
	__asm__ __volatile__ ("nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t"
		"nop\n\t" "nop\n\t" "nop\n\t");
}

unsigned long proxy_call_submit_secure_io(char* string);

unsigned long proxy_call_get_block_num(void){
	unsigned long retval = 0;
	char msg[] = "get block num";
	ocall(OCALL_GET_BLOCK_NUM, msg, sizeof(msg), &retval, sizeof(unsigned long));
	return retval;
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

int trustV_syscall_unmapping_secure_io_buffer_for_enclave(){
	return SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_UNMAPPING_SECURE_IO_BUFFER_FOR_ENCLAVE);
}

int mapping_secure_io_buffer_for_enclave(){
	unsigned long long ret = 0;

	// Security monitor will map physical address of reserved memory and return virtual address into pointer "enclave_secure_io_buffer".
	ret = trustV_syscall_mapping_secure_io_buffer_for_enclave(&enclave_secure_io_buffer);
	
	if(ret)
		return -1;

	return ret;
}

void print_block_data_buffer(){
	unsigned int print_block_length = 0;
	unsigned int num_block = requested_block_num;
	unsigned int total_block_size = num_block * MMC_BLOCK_SIZE;
	unsigned char *tmp_print_buf = (unsigned char*)enclave_secure_io_buffer;
	
	printf("\nTRUSTV: [enclave] Print Multi Block [num block : %d, size : 0x%x]\n", num_block, total_block_size);
	
	for (int i = 0; i < num_block; i++) {
		for (int j = 0; j < MMC_BLOCK_SIZE / 16; j++) {
			printf("TRUSTV: [enclave buffer] %08d: %08x %08x %08x %08x | %c%c%c%c%c%c%c%c%c%c%c%c%c%c%c%c\n", print_block_length,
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
	
	print_block_data_buffer();
	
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

int trustV_syscall_enclave_start_release_trusted_partition(unsigned long* ret_val){
	SYSCALL_2(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_ENCLAVE_START_RELEASE_TRUSTED_PARTITION, ret_val);

	return 0;
}

int trustV_syscall_enclave_ongoing_release_trusted_partition(){
	SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_ENCLAVE_ONGOING_RELEASE_TRUSTED_PARTITION);

	return 0;
}

int trustV_syscall_enclave_finish_release_trusted_partition(){
	SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_ENCLAVE_FINISH_RELEASE_TRUSTED_PARTITION);

	return 0;
}

int trusted_storage_enclave_release_trusted_partition(){
	// Release ownership of the mapping table and reset the trusted partition to 0;
	// this requires issuing two secure I/O requests (one to update the mapping table and one to update the trusted partition).
	
	unsigned long retval = 0;
	
	trustV_syscall_enclave_start_release_trusted_partition(&retval);
	if(retval == TRUSTED_STORAGE_UNAVAILABLE){
		printf("TRUSTV: error: There is no trusted partition owned by the enclave\n");
		
		return -1;
	}
	
	/* Secure I/O #1: update the SM mapping table */
	trustV_syscall_sm_update_trusted_partition();
	
	/* Update the metadata for secure I/O #2 */
	trustV_syscall_enclave_ongoing_release_trusted_partition();	
	
	/* Secure I/O #2: reset the trusted partition to 0 */
	proxy_call_submit_secure_io("Reset the trusted partition to 0");
	
	trustV_syscall_enclave_finish_release_trusted_partition();
	
	return 0;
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

int main(){
	int ret;
	unsigned long block_num = proxy_call_get_block_num();

		/* 0: release the trusted partition, 1~MMC_BLOCK_MAX: read/write test */
	if(block_num > MMC_BLOCK_MAX){
		printf("TRUSTV: invalid block num %lu (0: release, 1~%d: read/write)\n", block_num, MMC_BLOCK_MAX);
		return -1;
	}

	ret = mapping_secure_io_buffer_for_enclave();
	if(ret == -1)
		return -1;

	if(block_num == 0){
		/* The monitor clears this enclave's mapping table entry and resets
		 * the trusted partition to 0 */
		ret = trusted_storage_enclave_release_trusted_partition();
	}
	else{
		requested_block_num = block_num;

		ret = trusted_storage_readblock();
		if(ret != -1){
			/* Increase the first byte by one and fill all requested blocks with it */
			memset(enclave_secure_io_buffer, ++(*enclave_secure_io_buffer), requested_block_num * MMC_BLOCK_SIZE);
			ret = trusted_storage_writeblock();
		}
		if(ret != -1)
			ret = trusted_storage_readblock();
	}

	unmapping_secure_io_buffer_for_enclave();	// Unmapping the secure io buffer and reset metadata

	return (ret == -1) ? -1 : 0;
}

unsigned long proxy_call_submit_secure_io(char* string){
	unsigned long retval;
	ocall(OCALL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE, string, strlen(string)+1, &retval ,sizeof(unsigned long));
	return retval;
}
