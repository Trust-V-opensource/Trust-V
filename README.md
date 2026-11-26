This repository contains a proof-of-concept (PoC) implementation of Trust-V,
Trusted Storage for RISC-V: storage dedicated to a TEE that protects the
integrity and the confidentiality of TEE data. For a detailed design, refer to
the paper "Trust-V: Toward Secure and Reliable Storage for Trusted Execution
Environments," published at ASPLOS 2026(https://doi.org/10.1145/3779212.3790242).

- Host OS: Ubuntu 20.04.1 LTS (x86_64)
- Development board: SiFive HiFive Unleashed, U540-C000 SoC (four U54 cores and
  one S51 core), 8 GiB DRAM
- SD Card: Samsung 64 GB Evo Plus micro SD card (MB-MC64KA)
- Rich OS: Linux 5.10.186
- TEE software: Keystone v1.0.0

## Build and run

- Update packages:

```
$ sudo apt-get update
```

- Install packages to build Trust-V:

```
$ sudo apt-get install -y autoconf automake autotools-dev bc bison build-essential ca-certificates cmake curl device-tree-compiler expat flex gawk gcc gdisk git gperf libexpat1-dev libglib2.0-dev libgmp-dev libmpc-dev libmpfr-dev libpixman-1-dev libssl-dev libtool make makeself ninja-build patch patchutils picocom pkg-config python3 rsync screen texinfo tmux unzip wget xz-utils zlib1g-dev
```

## Download Trust-V

- Source code:

```
$ git clone https://github.com/Trust-V-opensource/Trust-V
$ cd Trust-V
```

## Build Trust-V

- Build:

```
$ ./fast-setup.sh
$ source ./source.sh
$ mkdir build
$ cd build
$ cmake .. -DLINUX_SIFIVE=y
$ make
$ make tests
$ find ./examples/ -name '*.ke' -exec cp \{\} ./overlay/root/ \;
$ cp sm.build/platform/generic/firmware/fw_payload.bin overlay/root/
$ make image
```

## SD card setup

- Find the SD card:

```
$ lsblk -o NAME,SIZE,TYPE,MOUNTPOINT,TRAN
```

Use the device name from the output, for example `/dev/sdb`, in place of
`/dev/sdX` below.

- Clear the card:

```
$ sudo umount /dev/sdX?* 2>/dev/null
$ sudo sgdisk --zap-all /dev/sdX
$ sudo wipefs -a /dev/sdX
$ sudo dd if=/dev/zero of=/dev/sdX bs=1M count=16 conv=fsync
$ sync
```

- Write the Trust-V images:

```
$ sudo ./move.sh /dev/sdX
```

`move.sh` lays the card out as follows.

```
p1   2048 - 921599     bootloader       
p3   921600 - 923647   siv-fsbl         
p2   923648 - 2666495  root             
p4   2666496 - 2854911 normal-storage(ext4)
p6   2854912 - 2871295 normal-storage2(raw)
```

Trusted Storage occupies sectors 2871296 to 2875391 and is not a GPT partition.
The range is defined in `mmc_blk_alloc_req()` in
`linux/drivers/mmc/core/block.c`.

## Run Trust-V

Insert the SD card into the board and boot. Open the console first.

```
$ ./picocom.sh
```

Log in as `root` with the password `sifive`.

The example packages are in `/root` on the board.

<img src="examples.png" alt="Trust-V example packages" width="480">

The example sources and the instructions for running them are in the
`sdk/examples/trustv_examples` directory.

## References

- Keystone Enclave: https://github.com/keystone-enclave/keystone
- OpenSBI: https://github.com/riscv-software-src/opensbi
- SiFive HiFive Unleashed: https://www.sifive.com/boards/hifive-unleashed
