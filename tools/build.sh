#!/bin/bash
# Build the tether-boot helpers with MSYS2 MINGW64 (run from tools/):
#   pacman -S mingw-w64-x86_64-gcc mingw-w64-x86_64-libzstd
# Needs libirecovery headers/libs built from ../libirecovery (or $IRECV_PREFIX).
set -e
cd "$(dirname "$0")"
export PATH="/mingw64/bin:$PATH"
: "${IRECV_PREFIX:=$(realpath ../libirecovery/src/.libs 2>/dev/null || echo /mingw64)}"
INC="-I../libirecovery/include"
LIB="-L$IRECV_PREFIX -lirecovery-1.0 -lws2_32"
LZ4="../idevicerestore/src/lz4/lz4.c ../idevicerestore/src/lz4/lz4hc.c"
gcc -O2 -o sendboot.exe    sendboot.c    $INC $LIB
gcc -O2 -o reccmd.exe      reccmd.c      $INC $LIB
gcc -O2 -o envtool.exe     envtool.c     $INC $LIB
gcc -O2 -o sendpongo.exe   sendpongo.c   $LZ4 $INC $LIB -lzstd -I../idevicerestore/src
gcc -O2 -o tetherpongo.exe tetherpongo.c $INC $LIB -lzstd
gcc -O2 -o turdusra1n.exe turdusra1n.c imagxhci_pwn.c $LZ4 $INC $LIB -lzstd -I../idevicerestore/src
echo "built: sendboot.exe reccmd.exe envtool.exe sendpongo.exe tetherpongo.exe turdusra1n.exe"
