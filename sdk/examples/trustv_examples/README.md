# Trusted Storage secure I/O applications

This configuration uses 17 trusted partitions (0–16), each with a size of 8
sectors. The trusted partition owned by the security monitor is always fixed to
the first region (partition number 0), and partition numbers for enclaves start
from 1. The monitor stores the device root key (DRK) and the mapping table in
that partition and loads them into its own memory during boot. The mapping
table maps each trusted partition number for enclaves to the hash of its owner
enclave; a hash value of 0 in an entry indicates that the corresponding trusted
partition is unassigned.

* **Security monitor partition debugging**

The security monitor records the DRK and the mapping table in its own trusted
partition. Run the test enclave that resets that partition and provisions the
DRK.

```
# ./trustV_storage_test_enclave_reset_mapping_table.ke 0
```

To read the mapping table,

```
# ./trustV_storage_test_enclave_reset_mapping_table.ke 1
```

* **Trusted Storage block I/O**

This example exercises the secure I/O path between an enclave and its trusted
partition. The enclave maps the secure I/O buffer, reads the requested number
of blocks from its trusted partition, increments the first byte by one and
fills every requested block with that value, writes the blocks back, and reads
them once more. The buffer is printed after each read, so running the example
repeatedly shows the value increasing by one each time, which means the data
survived in Trusted Storage. If the enclave does not yet own a trusted
partition, the monitor assigns one and updates the mapping table.

The argument is the number of blocks to transfer.

```
# ./trustV_storage.ke <0-8>
```

Passing `0` releases the partition instead: the monitor clears this enclave's
mapping table entry and resets the trusted partition to 0.

* **Trusted Storage key-value store**

A key-value store kept in Trusted Storage. An entry is 64 bytes, a 1-byte state
flag with a 20-byte key and a 43-byte value, so eight entries fill one 4 KiB
block and 64 entries fill the store. The enclave loads the store from its
trusted partition, inserts the requested number of random keys, reads them all
back and deletes them all. Every insertion and deletion is written straight
through to Trusted Storage, and only the blocks that hold the requested entries
are transferred.

The argument is the number of entries to exercise.

```
# ./trustV_storage_kv.ke <0-64>
```

Passing `0` releases the partition instead, as above.

* **Enclave key derivation**

The security monitor loads its trusted partition, derives a key and an IV for
the calling enclave from the DRK, and returns them.

```
# ./trustV_derive_enclave_key.ke
```

* **Applications without Trust-V**

```
# mkdir /mnt/normal-storage
# mount /dev/mmcblk0p4 /mnt/normal-storage
```

```
# ./no_trustV_storage_kv.ke <1-64>
# ./no_trustV_data_sealing.ke
```
