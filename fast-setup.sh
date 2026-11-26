#!/bin/bash

set -e

if [ -z "$BITS" ]; then
  BITS=64
fi

echo "Fast Setup (RV$BITS)";

if [ "$BITS" != "64" ]; then
  echo "error: only RV64 is supported by this artifact" >&2
  exit 1
fi

# Prebuilt RISC-V toolchain: GCC 10.2.0, rv64gc / lp64d, built for Ubuntu
# 20.04. It is hosted as a release asset of this repository because the server
# upstream Keystone used has removed the file, and the Linux 5.10 tree here
# does not build with a much newer GCC.
TOOLCHAIN_ARCHIVE=riscv64-toolchain-rv64gc-lp64d-ubuntu20.04.tar.xz
TOOLCHAIN_URL=https://github.com/Trust-V-opensource/Trust-V/releases/download/toolchain-v1/$TOOLCHAIN_ARCHIVE
TOOLCHAIN_SHA256=30ead4a0d9ebf3e93376b4db87c0975129c9b111e01adb68c890a55b637580fb

echo "Starting..."
if ( $(command -v riscv$BITS-unknown-linux-gnu-gcc > /dev/null) &&
  $(command -v riscv$BITS-unknown-elf-gcc > /dev/null) )
then
  echo "RISCV tools are already installed"
else
  echo "Downloading Prebuilt RISC-V Toolchain... "

  export RISCV=$(pwd)/riscv$BITS
  export PATH=$PATH:$RISCV/bin

  wget -c -O $TOOLCHAIN_ARCHIVE $TOOLCHAIN_URL

  # Stop on a bad download. Without this the build carries on and fails much
  # later with "RISCV Toochain is not found", which points at the wrong thing.
  echo "Verifying prebuilt toolchain integrity..."
  if ! echo "$TOOLCHAIN_SHA256  $TOOLCHAIN_ARCHIVE" | sha256sum --check --strict; then
    echo "Toolchain binary download incomplete or corrupted. Try again." >&2
    rm -f $TOOLCHAIN_ARCHIVE
    exit 1
  fi

  echo "Extracting Toolchain"
  # The archive holds riscv64/ at its top level, so it is extracted here.
  tar -xJf $TOOLCHAIN_ARCHIVE

  echo "Toolchain has been installed in $RISCV"

  rm $TOOLCHAIN_ARCHIVE
fi

echo "Updating and cloning submodules, this may take a long time"
git config submodule.riscv-gnu-toolchain.update none

git submodule sync --recursive
git submodule update --init --recursive

# build SDK if not present
if [ ! -z $KEYSTONE_SDK_DIR ] && [ -e $KEYSTONE_SDK_DIR ]
then
  echo "KEYSTONE_SDK_DIR is set to $KEYSTONE_SDK_DIR and present. Skipping SDK installation."
else
  echo "KEYSTONE_SDK_DIR is not set or present. Installing from $(pwd)/sdk"
  export KEYSTONE_SDK_DIR=$(pwd)/sdk/build$BITS
  cd sdk
  mkdir -p build
  cd build
  cmake .. $SDK_FLAGS
  make
  make install
  cd ../..
fi

# update source.sh
GCC_PATH=$(which riscv$BITS-unknown-linux-gnu-gcc)
RISCV_DIR=$(dirname $(dirname $GCC_PATH))
echo "export RISCV=$RISCV_DIR" > ./source.sh
echo "export PATH=\$RISCV/bin:\$PATH" >> ./source.sh
echo "export KEYSTONE_SDK_DIR=$KEYSTONE_SDK_DIR" >> ./source.sh

echo "RISC-V toolchain and Keystone SDK have been fully setup"
echo ""
echo " * Notice: run the following command to update enviroment variables *"
echo ""
echo "           source ./source.sh"
echo ""
