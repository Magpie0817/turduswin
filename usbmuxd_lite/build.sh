#!/bin/bash
# Build usbmuxd_lite with MSYS2 MINGW64:
#   pacman -S mingw-w64-x86_64-gcc mingw-w64-x86_64-libplist
set -e
cd "$(dirname "$0")"
export PATH="/mingw64/bin:$PATH"
gcc -O2 -Wall -o usbmuxd_lite.exe usbmuxd_lite.c -lws2_32 -lplist-2.0 \
    -I/mingw64/include -I/mingw64/include/libplist-2.0
