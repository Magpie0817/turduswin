/* hfsplus_win.c - minimal Windows-native HFS+ image editor.
 *
 * Built on the libhfsplus code already in idevicerestore/src/libhfsplus
 * (dmg-hfsplus lineage).  Replacement for macOS/Linux `hfsplus` CLI on Windows.
 *
 * Usage:
 *   hfsplus_win <image> ls [path]
 *   hfsplus_win <image> cat <hfs_path> <local_out>
 *   hfsplus_win <image> add <local_in> <hfs_path>      (create or overwrite)
 *   hfsplus_win <image> grow <new_size_bytes>
 *   hfsplus_win <image> untar <tar_file> [dest_dir]
 *
 * Modified 2026-12-30 for Windows (imagxhci project).  GPL/upstream license applies.
 */
#define _FILE_OFFSET_BITS 64
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/types.h>

#include "libhfsplus/common/abstractfile.h"
#include "libhfsplus/hfs/hfsplus.h"
#include "libhfsplus/hfs/hfslib.h"

extern char endianness;

static void usage(const char* prog) {
    fprintf(stderr,
        "usage: %s <image> ls [path]\n"
        "       %s <image> cat <hfs_path> <local_out>\n"
        "       %s <image> add <local_in> <hfs_path>\n"
        "       %s <image> grow <new_size_bytes>\n"
        "       %s <image> untar <tar_file> [dest_dir]\n",
        prog, prog, prog, prog, prog);
}

int main(int argc, char** argv) {
    if (argc < 3) { usage(argv[0]); return 2; }
    /* libhfsplus keeps a global endianness flag; the library defaults to
     * IS_BIG_ENDIAN (0) until a caller initialises it (the original
     * libdmg-hfsplus CLI did this).  Set it before openVolume(). */
    endianness = 1; /* IS_LITTLE_ENDIAN */
    const char* image = argv[1];
    const char* cmd = argv[2];

    int write = (!strcmp(cmd, "add") || !strcmp(cmd, "grow") || !strcmp(cmd, "untar"));
    FILE* f = fopen(image, write ? "r+b" : "rb");
    if (!f) { fprintf(stderr, "cannot open image: %s\n", image); return 1; }

    AbstractFile* af = createAbstractFileFromFile(f);
    io_func* io = IOFuncFromAbstractFile(af);
    if (!io) { fprintf(stderr, "IOFuncFromAbstractFile failed\n"); fclose(f); return 1; }
    Volume* volume = openVolume(io);
    if (!volume) { fprintf(stderr, "openVolume failed (not HFS+?)\n"); CLOSE(io); return 1; }

    int rc = 0;
    if (!strcmp(cmd, "ls")) {
        hfs_ls(volume, argc > 3 ? argv[3] : "/");
    } else if (!strcmp(cmd, "cat")) {
        if (argc < 5) { usage(argv[0]); rc = 2; }
        else {
            FILE* out = fopen(argv[4], "wb");
            if (!out) { fprintf(stderr, "cannot write: %s\n", argv[4]); rc = 1; }
            else {
                AbstractFile* oa = createAbstractFileFromFile(out);
                get_hfs(volume, argv[3], oa);
                oa->close(oa);
            }
        }
    } else if (!strcmp(cmd, "add")) {
        if (argc < 5) { usage(argv[0]); rc = 2; }
        else {
            FILE* in = fopen(argv[3], "rb");
            if (!in) { fprintf(stderr, "cannot read: %s\n", argv[3]); rc = 1; }
            else {
                AbstractFile* ia = createAbstractFileFromFile(in);
                if (!add_hfs(volume, ia, argv[4])) {
                    fprintf(stderr, "add_hfs failed: %s\n", argv[4]);
                    rc = 1;
                }
                /* add_hfs closes ia (and thus FILE*) on success/failure */
            }
        }
    } else if (!strcmp(cmd, "grow")) {
        if (argc < 4) { usage(argv[0]); rc = 2; }
        else {
            uint64_t sz = strtoull(argv[3], NULL, 0);
            grow_hfs(volume, sz);
        }
    } else if (!strcmp(cmd, "untar")) {
        if (argc < 4) { usage(argv[0]); rc = 2; }
        else {
            FILE* tf = fopen(argv[3], "rb");
            if (!tf) { fprintf(stderr, "cannot read tar: %s\n", argv[3]); rc = 1; }
            else {
                AbstractFile* ta = createAbstractFileFromFile(tf);
                hfs_untar(volume, ta);
                ta->close(ta);
            }
        }
    } else {
        usage(argv[0]);
        rc = 2;
    }

    closeVolume(volume);
    CLOSE(io);
    return rc;
}
