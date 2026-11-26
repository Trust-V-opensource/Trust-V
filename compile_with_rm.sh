#!/bin/bash -e
cd build
sudo rm -r ./*
cmake .. -DLINUX_SIFIVE=y -DCMAKE_BUILD_TYPE=Debug
make -j4
make tests
find ./examples/ -name '*.ke' -exec cp \{\} ./overlay/root/ \;
cp sm.build/platform/generic/firmware/fw_payload.bin overlay/root/
make image;
