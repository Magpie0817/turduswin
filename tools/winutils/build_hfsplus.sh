#!/bin/bash
# Build hfsplus_win.exe (Windows-native HFS+ image editor) from the libhfsplus
# sources already included in idevicerestore.  Requires MSYS2 MINGW64 gcc + zlib.
set -e
cd "$(dirname "$0")"
HFS=../../idevicerestore/src/libhfsplus
SRC="hfsplus_win.c stub_asr.c \
  $HFS/common/abstractfile.c \
  $HFS/hfs/btree.c $HFS/hfs/catalog.c $HFS/hfs/extents.c $HFS/hfs/fastunicodecompare.c \
  $HFS/hfs/flatfile.c $HFS/hfs/hfs.c $HFS/hfs/hfscompress.c $HFS/hfs/hfslib.c \
  $HFS/hfs/rawfile.c $HFS/hfs/utility.c $HFS/hfs/volume.c $HFS/hfs/xattr.c"
export PATH="/mingw64/bin:$PATH"
gcc -O2 -w -I ../../idevicerestore/src -include hfs_win_compat.h -o hfsplus_win.exe $SRC -lz
echo "built: hfsplus_win.exe"
