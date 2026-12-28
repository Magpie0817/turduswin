/*
 * tetherpongo.exe - turdusra1n -t (A10 tether boot) 的 Pongo shell 阶段
 *
 * 设备必须已进入 PongoOS（PID 0x4141），即 sendpongo 之后。
 * 流程完全按 turdusra1n pongo_shell（-t / mode 0x84，无 -e/-V/-r）反汇编还原：
 *   1  send sep_racer (1211568)     2  msg "modload\n"
 *   3  send sepfw (signed-SEP.img4) 4  msg "sep sepfw\n"
 *   5  send sep (SEP.im4p)          6  msg "sep payload\n"
 *   7  msg "sep sep_flag 0x12\n"    8  msg "sep pwn\n"
 *   9  send kpf_tethered (92296)   10  msg "modload\n"
 *  11  msg "kpf-tethered\n"        12  msg "bootux\n"
 *
 * usage: tetherpongo.exe <signed-SEP.img4> <SEP.im4p>
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#define msleep(x) Sleep(x)
#else
#include <unistd.h>
#define msleep(x) usleep((x) * 1000)
#endif
#include "libirecovery.h"
#include <zstd.h>
#include "../idevicerestore/src/stuff/sep_racer_bin.c"
#include "../idevicerestore/src/stuff/kpf_bin.c"

static irecv_client_t g_client = NULL;

static unsigned char *read_file(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen"); return NULL; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *buf = (unsigned char *)malloc((size_t)sz);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { fclose(f); free(buf); return NULL; }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static unsigned char *zdecomp(const unsigned char *src, unsigned int srclen, size_t *out_len)
{
    unsigned long long cap = ZSTD_getFrameContentSize(src, srclen);
    if (cap == ZSTD_CONTENTSIZE_ERROR || cap == ZSTD_CONTENTSIZE_UNKNOWN) {
        fprintf(stderr, "zstd frame size error\n");
        return NULL;
    }
    unsigned char *raw = (unsigned char *)malloc((size_t)cap);
    if (!raw) return NULL;
    size_t n = ZSTD_decompress(raw, (size_t)cap, src, srclen);
    if (ZSTD_isError(n)) {
        fprintf(stderr, "zstd decompress: %s\n", ZSTD_getErrorName(n));
        free(raw);
        return NULL;
    }
    *out_len = n;
    return raw;
}

static void drain_console(void)
{
    uint8_t in_progress = 1;
    uint32_t r32 = 0;
    char buf[0x2100];
    int outpos = 0;

    while (in_progress) {
        int rv = irecv_usb_control_transfer_no_timeout_retval(g_client, 0xa1, 2, 0, 0,
                                                              (unsigned char *)&in_progress, 1, &r32);
        if (rv != IRECV_E_SUCCESS) {
            printf("   [console] poll rv=%d\n", rv);
            return;
        }
        if (in_progress) {
            rv = irecv_usb_control_transfer_no_timeout_retval(g_client, 0xa1, 1, 0, 0,
                                                              (unsigned char *)(buf + outpos), 0x1000, &r32);
            if (rv != IRECV_E_SUCCESS) {
                printf("   [console] read rv=%d\n", rv);
                return;
            }
            if (r32 > 0) {
                uint32_t n = r32;
                if (outpos + (int)n > (int)sizeof(buf) - 1) n = (uint32_t)((int)sizeof(buf) - 1 - outpos);
                /* 打印设备侧输出（Pongo 控制台） */
                fwrite("   [pongo] ", 1, 11, stdout);
                fwrite(buf + outpos, 1, n, stdout);
                if (n == 0 || buf[outpos + n - 1] != '\n') printf("\n");
                fflush(stdout);
                outpos += (int)n;
                if (outpos > 0x1000) {
                    memmove(buf, buf + outpos - 0x1000, 0x1000);
                    outpos = 0x1000;
                }
            }
        }
    }
    r32 = 0;
    int rv = irecv_usb_control_transfer_no_timeout_retval(g_client, 0x21, 4, 0xffff, 0, NULL, 0, &r32);
    if (rv != IRECV_E_SUCCESS) printf("   [console] ack rv=%d\n", rv);
}

static int pongo_msg(const char *msg)
{
    uint32_t r32 = 0;
    drain_console();
    int rv = irecv_usb_control_transfer_no_timeout_retval(g_client, 0x21, 3, 0, 0,
                                                          (unsigned char *)msg,
                                                          (uint32_t)strlen(msg), &r32);
    printf("send msg %s", msg);
    if (msg[strlen(msg) - 1] != '\n') printf("\n");
    if (rv != IRECV_E_SUCCESS) {
        printf("   FAILED msg '%s' rv=%d\n", msg, rv);
        return -1;
    }
    return 0;
}

static int pongo_send(const unsigned char *buf, size_t size, const char *name)
{
    uint32_t r32 = 0;
    size_t sz = size;
    drain_console();
    printf("send %s (%u bytes)\n", name, (unsigned)size);
    fflush(stdout);
    int rv = irecv_usb_control_transfer_no_timeout_retval(g_client, 0x21, 1, 0, 0,
                                                          (unsigned char *)&sz, 4, &r32);
    if (rv != IRECV_E_SUCCESS) {
        printf("   FAILED setup %s rv=%d\n", name, rv);
        return -1;
    }
    rv = irecv_pongo_send_buffer(g_client, (unsigned char *)buf, (int)size, &r32);
    if (rv != IRECV_E_SUCCESS) {
        printf("   FAILED bulk %s rv=%d\n", name, rv);
        return -1;
    }
    return 0;
}

static void usage(const char *p)
{
    fprintf(stderr,
            "usage: %s [--jailbreak] [--manual-kpf] [--safemode] [--verbose] [--extra ARGS]\n"
            "       <signed-SEP.img4> <SEP.im4p> [checkra1n_kpf.bin] [checkra1n_ramdisk.dmg]\n"
            "  --jailbreak  turdusra1n -r path: kpf_tethered -> checkra1n_kpf ->\n"
            "               checkra1n_ramdisk -> kpf_flags -> xargs rootdev=md0 -> bootx\n"
            "  --manual-kpf jailbreak: send `kpf` (read console), then `bootux` instead of `bootx`\n",
            p);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int jailbreak = 0, manual_kpf = 0, safemode = 0, verbose = 0;
    const char *extra = NULL;
    const char *pos[8];
    int npos = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--jailbreak") == 0) jailbreak = 1;
        else if (strcmp(argv[i], "--manual-kpf") == 0) manual_kpf = 1;
        else if (strcmp(argv[i], "--safemode") == 0) safemode = 1;
        else if (strcmp(argv[i], "--verbose") == 0) verbose = 1;
        else if (strcmp(argv[i], "--extra") == 0 && i + 1 < argc) extra = argv[++i];
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) { usage(argv[0]); return 0; }
        else if (argv[i][0] == '-') { usage(argv[0]); return 1; }
        else if (npos < 8) pos[npos++] = argv[i];
    }
    const char *sepfw_path = npos > 0 ? pos[0] : "sepfw.bin";
    const char *sep_path   = npos > 1 ? pos[1] : "sep.im4p";
    const char *ckpf_path  = npos > 2 ? pos[2] : "checkra1n_kpf.bin";
    const char *cram_path  = npos > 3 ? pos[3] : "checkra1n_ramdisk.dmg";

    size_t sepfw_len = 0, sep_len = 0;
    unsigned char *sepfw = read_file(sepfw_path, &sepfw_len);
    unsigned char *sep = read_file(sep_path, &sep_len);
    if (!sepfw || !sep) {
        fprintf(stderr, "cannot read sepfw/sep files\n");
        return 1;
    }

    size_t racer_len = 0, kpf_len = 0, ckpf_len = 0, cram_len = 0;
    unsigned char *racer = zdecomp(sep_racer_bin, sep_racer_bin_len, &racer_len);
    unsigned char *kpf = zdecomp(kpf_bin, kpf_bin_len, &kpf_len);
    if (!racer || !kpf) return 1;
    unsigned char *ckpf = NULL, *cram = NULL;
    if (jailbreak) {
        ckpf = read_file(ckpf_path, &ckpf_len);
        cram = read_file(cram_path, &cram_len);
        if (!ckpf || !cram) {
            fprintf(stderr, "cannot read checkra1n blobs (%s / %s)\n", ckpf_path, cram_path);
            return 1;
        }
    }
    printf("modules: sep_racer=%u kpf_tethered=%u sepfw=%u sep=%u%s%u%s%u\n",
           (unsigned)racer_len, (unsigned)kpf_len, (unsigned)sepfw_len, (unsigned)sep_len,
           jailbreak ? " checkra1n_kpf=" : "", jailbreak ? (unsigned)ckpf_len : 0,
           jailbreak ? " checkra1n_ramdisk=" : "", jailbreak ? (unsigned)cram_len : 0);

    irecv_error_t err = irecv_open_with_ecid(&g_client, 0);
    if (err != IRECV_E_SUCCESS) {
        fprintf(stderr, "open failed: %s\n", irecv_strerror(err));
        return 2;
    }
    const struct irecv_device_info *info = irecv_get_device_info(g_client);
    if (info) {
        printf("dev: cpid=%04x ecid=%016llx pid=%d serial=%s\n", info->cpid,
               (unsigned long long)info->ecid, info->pid,
               info->serial_string ? info->serial_string : "(null)");
    }

    if (pongo_send(racer, racer_len, "sep_racer") != 0) return 3;
    if (pongo_msg("modload\n") != 0) return 3;

    if (pongo_send(sepfw, sepfw_len, "sepfw") != 0) return 4;
    if (pongo_msg("sep sepfw\n") != 0) return 4;

    if (pongo_send(sep, sep_len, "sep") != 0) return 5;
    if (pongo_msg("sep payload\n") != 0) return 5;

    if (pongo_msg("sep sep_flag 0x12\n") != 0) return 6;
    if (pongo_msg("sep pwn\n") != 0) return 7;

    if (pongo_send(kpf, kpf_len, "kpf_tethered") != 0) return 8;
    if (pongo_msg("modload\n") != 0) return 8;
    if (pongo_msg("kpf-tethered\n") != 0) return 9;

    if (!jailbreak) {
        if (pongo_msg("bootux\n") != 0) return 10;
        drain_console();
        printf("tetherpongo: done\n");
        irecv_close(g_client);
        return 0;
    }

    /* turdusra1n -r: stages 0xf..0x16 */
    if (pongo_send(ckpf, ckpf_len, "checkra1n_kpf") != 0) return 10;
    if (pongo_msg("modload\n") != 0) return 10;
    if (pongo_send(cram, cram_len, "checkra1n_ramdisk") != 0) return 11;
    if (pongo_msg("ramdisk\n") != 0) return 11;

    {
        unsigned flags = 0;
        char msg[320];
        if (verbose) flags |= 2;   /* mode & 0x400 (-V) */
        if (safemode) flags |= 1;  /* mode & 0x1000 (-s) */
        snprintf(msg, sizeof(msg), "kpf_flags 0x%08x\n", flags);
        if (pongo_msg(msg) != 0) return 12;

        snprintf(msg, sizeof(msg), "rootdev=md0");
        if (extra && extra[0]) {
            strncat(msg, " ", sizeof(msg) - strlen(msg) - 1);
            strncat(msg, extra, sizeof(msg) - strlen(msg) - 1);
        }
        if (verbose) strncat(msg, " -v", sizeof(msg) - strlen(msg) - 1);
        {
            char xm[360];
            snprintf(xm, sizeof(xm), "xargs %s\n", msg);
            if (pongo_msg(xm) != 0) return 13;
        }
    }
    if (verbose && pongo_msg("xfb\n") != 0) return 14;

    if (manual_kpf) {
        /* checkra1n kpf: `kpf` 手跑 patchset（可在此看到 Found ramdisk 等 console 输出），
           然后 `bootux`（BOOT_FLAG_HARD，不再触发 preboot hook） */
        if (pongo_msg("kpf\n") != 0) return 15;
        for (int k = 0; k < 10; k++) { msleep(500); drain_console(); }
        if (pongo_msg("bootux\n") != 0) return 15;
        drain_console();
        printf("Stage3 done (manual kpf + bootux)\n");
    } else {
        if (pongo_msg("bootx\n") != 0) return 15;
        drain_console();
        printf("Stage3 done\n");
    }
    printf("Finally, you need to execute the original checkra1n with CLI and submit the bootstrap.\n");
    printf("eta s0n\n");
    printf("tetherpongo: done\n");
    irecv_close(g_client);
    return 0;
}
