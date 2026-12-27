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

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *sepfw_path = argc > 1 ? argv[1] : "sepfw.bin";
    const char *sep_path   = argc > 2 ? argv[2] : "sep.im4p";

    size_t sepfw_len = 0, sep_len = 0;
    unsigned char *sepfw = read_file(sepfw_path, &sepfw_len);
    unsigned char *sep = read_file(sep_path, &sep_len);
    if (!sepfw || !sep) {
        fprintf(stderr, "cannot read sepfw/sep files\n");
        return 1;
    }

    size_t racer_len = 0, kpf_len = 0;
    unsigned char *racer = zdecomp(sep_racer_bin, sep_racer_bin_len, &racer_len);
    unsigned char *kpf = zdecomp(kpf_bin, kpf_bin_len, &kpf_len);
    if (!racer || !kpf) return 1;
    printf("modules: sep_racer=%u kpf_tethered=%u sepfw=%u sep=%u\n",
           (unsigned)racer_len, (unsigned)kpf_len, (unsigned)sepfw_len, (unsigned)sep_len);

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

    if (pongo_msg("bootux\n") != 0) return 10;

    drain_console();
    printf("tetherpongo: done\n");
    irecv_close(g_client);
    return 0;
}
