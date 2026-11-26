#include <stdio.h>
#include "eapp_utils.h"
#include "string.h"
#include "edge_call.h"
#include <syscall.h>
#include "trustV.h"

unsigned long proxy_call_submit_secure_io(char* string);

unsigned long proxy_call_get_mapping_table_dump_flag(void)
{
	unsigned long retval = 0;
	char msg[] = "get mapping table dump flag";

	ocall(OCALL_GET_MAPPING_TABLE_DUMP_FLAG, msg, sizeof(msg),
	      &retval, sizeof(unsigned long));
	return retval;
}

int trustV_syscall_dump_mapping_table(void)
{
	return SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_DUMP_MAPPING_TABLE);
}

int main(){
	/* The host's argv[3] selects what this test enclave does:
	 * nonzero -> dump the SM mapping table, zero -> reset the trusted partition */
	if (proxy_call_get_mapping_table_dump_flag()) {
		trustV_syscall_dump_mapping_table();
		return 0;
	}

	/* Reset the SM trusted partition, mapping table included, and provision
	 * the built-in test device root key. The monitor handles START_RESET and
	 * START_UPDATE in the same case, so the write is closed with FINISH_UPDATE. */
	SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_SM_START_RESET_TRUSTED_PARTITION);

	proxy_call_submit_secure_io("reset mapping table for test");

	SYSCALL_1(RUNTIME_SYSCALL_TRUSTV, TRUSTV_SYSCALL_SM_FINISH_UPDATE_TRUSTED_PARTITION);

	return 0;
}

unsigned long proxy_call_submit_secure_io(char* string){
	unsigned long retval;
	ocall(OCALL_SUBMIT_SECURE_IO_TO_TRUSTED_STORAGE, string, strlen(string)+1, &retval ,sizeof(unsigned long));
	return retval;
}
