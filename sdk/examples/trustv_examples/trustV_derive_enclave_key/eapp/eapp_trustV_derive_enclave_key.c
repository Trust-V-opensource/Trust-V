#include <stdio.h>
#include "eapp_utils.h"
#include "string.h"
#include "edge_call.h"
#include <syscall.h>
#include "trustV.h"


static uint8_t enclave_key[32] = {0};
static uint8_t iv[16] = {0};

unsigned long proxy_call_submit_secure_io(char* string);

int trustV_syscall_sm_load_trusted_partition(){
	SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_SM_START_LOAD_TRUSTED_PARTITION);
	
	proxy_call_submit_secure_io("Example application 1 : get the enclave key");
	
	SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_SM_FINISH_LOAD_TRUSTED_PARTITION);
	
	return 0;
}

int trustV_syscall_get_enclave_Key(){
	SYSCALL_3(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_GET_ENCLAVE_KEY, enclave_key, iv);
	
	return 0;
}

int trusted_storage_get_enclave_key(){
	unsigned long retval;
	
	retval = trustV_syscall_sm_load_trusted_partition();

	retval = trustV_syscall_get_enclave_Key();

    	printf("TRUSTV: [Enclave] Key: ");
    	for (size_t i = 0; i < sizeof(enclave_key); i++) {
       	 printf("%02X", enclave_key[i]);
    	}
    	printf("\n");

    	printf("TRUSTV: [Enclave] IV: ");
    	for (size_t i = 0; i < sizeof(iv); i++) {
        	printf("%02X", iv[i]);
    	}
   	printf("\n");
   	
	return retval;
}



int main()
{
	int ret;
	
	// Example Trust-V enclave : get the enclave key
	
	ret = trusted_storage_get_enclave_key();
	if(ret == -1)
		return -1;
		
	return 0;
}

unsigned long proxy_call_submit_secure_io(char* string){
	unsigned long retval;
	ocall(OCALL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE, string, strlen(string)+1, &retval ,sizeof(unsigned long));
	return retval;
}
