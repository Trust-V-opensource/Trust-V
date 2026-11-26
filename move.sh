#!/bin/bash

set -e

# Relevant partition type codes
BBL=2E54B353-1271-4842-806F-E436D6AF6985
LINUX=0FC63DAF-8483-4772-8E79-3D69D8477DE4
FSBL=5B193300-FC78-40CD-8002-E86C45580B47
RESERVED=8DA63339-0007-60C0-C436-083AC8230908

# Resolve the repository root from this script's location
TRUSTV_ROOT="$(cd "$(dirname "$0")" && pwd)"

FW_PAYLOAD=$TRUSTV_ROOT/build/sm.build/platform/generic/firmware/fw_payload.bin
FSBL_BIN=$TRUSTV_ROOT/fsbl.bin

# Trusted Storage is not a GPT partition. The same range is hardcoded in
# mmc_blk_alloc_req() in linux/drivers/mmc/core/block.c and both must match.
NORMAL_STORAGE2_START_SECTOR=2854912
NORMAL_STORAGE2_SECTOR_COUNT=16384
SECURE_STORAGE_START_SECTOR=2871296
SECURE_STORAGE_SECTOR_COUNT=4096

MKE2FS=mke2fs
DISK=$1
echo "Operating on $DISK"
test -b $DISK

test -f $FW_PAYLOAD
test -f $FSBL_BIN

echo "$DISK exists, paritioning..."

# Configure the partitions on the disk.
# NOTE: The block ranges given here are for the 8GB card we are using
#       You may wish to use different partition sizes.
sgdisk --clear \
  --new=1:2048:921599        --change-name=1:bootloader      --typecode=1:$BBL \
  --new=2:923648:2666495     --change-name=2:root            --typecode=2:$LINUX \
  --new=3:921600:923647      --change-name=3:siv-fsbl         --typecode=3:$FSBL \
  --new=4:2666496:2854911    --change-name=4:normal-storage   --typecode=4:$RESERVED \
  --new=6:2854912:2871295    --change-name=6:normal-storage2  --typecode=6:$RESERVED \
  $DISK

sleep 1

PART_BBL=$DISK"1"
PART_LINUX=$DISK"2"
PART_FSBL=$DISK"3"
PART_NORMAL_STORAGE=$DISK"4"

echo "COPYING BBL to $PART_BBL"
dd if=$FW_PAYLOAD of=$PART_BBL bs=4096
echo "Copy done"

echo "COPYING FSBL to $PART_FSBL"
$MKE2FS -t ext3 -F $PART_FSBL
dd if=$FSBL_BIN of=$PART_FSBL bs=1024
echo "Copy done"

echo "FORMATTING $PART_NORMAL_STORAGE"
$MKE2FS -t ext4 -F $PART_NORMAL_STORAGE
echo "Format done"

echo "CLEARING normal-storage2"
dd if=/dev/zero of=$DISK bs=512 \
   seek=$NORMAL_STORAGE2_START_SECTOR count=$NORMAL_STORAGE2_SECTOR_COUNT conv=fsync
echo "Clear done"

echo "CLEARING Trusted Storage"
dd if=/dev/zero of=$DISK bs=512 \
   seek=$SECURE_STORAGE_START_SECTOR count=$SECURE_STORAGE_SECTOR_COUNT conv=fsync
echo "Clear done"

sync
echo "All done"
