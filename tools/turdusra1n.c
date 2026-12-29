/*
 * turdusra1n.c - Windows unified entry for turduswin (A10 first).
 *
 * Modes (mirrors turdusra1n):
 *   -D, --dfu-boot               pwn DFU (A10 checkm8, PWND:[yolo]) and exit
 *   -t, --tethered-boot-a10 PATH tethered boot A10: pwn -> iBoot -> Pongo -> SEP/KPF -> boot
 *   -r, --checkra1n              with -t: checkra1n jailbreak path + submit bootstrap
 *
 * Options:
 *   -i, --sep-img4 PATH          signed SEP img4 (required for -t; no bundled default)
 *   -p, --sep-im4p PATH          SEP.im4p (required for -t; no bundled default)
 *   -V, --verbose-boot           verbose boot (kpf_flags 2, xargs -v, xfb)
 *   -e, --extra-bootargs ARGS    extra xargs args
 *   -s, --safemode               safemode flag (kpf_flags 1)
 *   --port N                     imagxhci port (default 1)
 *   --bootstrap PATH             checkra1n bootstrap dmg (default: checkra1n.dmg)
 *   --no-bootstrap               do not auto-submit bootstrap after bootx
 *   --ckpf PATH                  checkra1n kpf (default: checkra1n_kpf.bin)
 *   --cramdisk PATH              checkra1n ramdisk (default: checkra1n_ramdisk.dmg)
 *   --skip-pwn                   device already pwned (skip pwn stage)
 *
 * Our own pwn code lives in imagxhci_pwn.c (extracted from imagxhci/tool/xtest.c).
 * Modified 2026-12-29: new unified CLI for turduswin.
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "imagxhci_pwn.h"
#include "libirecovery.h"
#include "pongo_shc.h"
#include "../idevicerestore/src/lz4/lz4.h"
#include "../idevicerestore/src/lz4/lz4hc.h"
#include "../idevicerestore/src/stuff/Pongo_bin.c"
#include "../idevicerestore/src/stuff/sep_racer_bin.c"
#include "../idevicerestore/src/stuff/kpf_bin.c"
#include <zstd.h>

#define VERSION "turduswin 1.0.1 (A10)"
#define PONGO_MAGIC_VALUE 0x1337cafebabe4100ULL
#define IPF_NONE 0
#define IPF_SIG_CHECK_PATCH (1 << 0)

static void msleep(unsigned int ms) { Sleep(ms); }

static irecv_client_t g_client = NULL;

/* ---------------- paths ---------------- */
static char g_exe_dir[MAX_PATH];

static void init_exe_dir(void)
{
    DWORD m = GetModuleFileNameA(NULL, g_exe_dir, MAX_PATH);
    if (m == 0 || m >= MAX_PATH) { g_exe_dir[0] = 0; return; }
    char *slash = strrchr(g_exe_dir, '\\');
    if (slash) slash[1] = 0; else g_exe_dir[0] = 0;
}

/* Resolve a file: explicit path > <exe dir>/<name> > ./<name>. Caller frees. */
static char *resolve_file(const char *explicit_path, const char *name)
{
    if (explicit_path && explicit_path[0]) {
        FILE *f = fopen(explicit_path, "rb");
        if (f) { fclose(f); return _strdup(explicit_path); }
        fprintf(stderr, "file not found: %s\n", explicit_path);
        return NULL;
    }
    if (!name || !name[0]) return NULL;
    char buf[MAX_PATH * 2];
    if (g_exe_dir[0]) {
        snprintf(buf, sizeof(buf), "%s%s", g_exe_dir, name);
        FILE *f = fopen(buf, "rb");
        if (f) { fclose(f); return _strdup(buf); }
    }
    FILE *f = fopen(name, "rb");
    if (f) { fclose(f); return _strdup(name); }
    fprintf(stderr, "file not found: %s (searched exe dir and cwd)\n", name);
    return NULL;
}

static unsigned char *read_file(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen"); return NULL; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return NULL; }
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

/* ---------------- send iBoot (from sendboot.c) ---------------- */
static uint32_t crc_table[256];

static void crc32_init(void)
{
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        crc_table[i] = c;
    }
}

static uint32_t crc32_step_buf(uint32_t crc, const unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        crc = crc_table[(crc & 0xFF) ^ p[i]] ^ (crc >> 8);
    return crc;
}

static int do_sendboot(const char *path)
{
    size_t flen = 0;
    unsigned char *file = read_file(path, &flen);
    if (!file) { fprintf(stderr, "read %s failed\n", path); return 1; }

    static const unsigned char dfu_xbuf[12] = {
        0xff, 0xff, 0xff, 0xff, 0xac, 0x05, 0x00, 0x01, 0x55, 0x46, 0x44, 0x10
    };
    size_t total = flen + 12 + 4;
    unsigned char *buf = (unsigned char *)calloc(1, total);
    if (!buf) { free(file); return 1; }
    memcpy(buf, file, flen);
    memcpy(buf + flen, dfu_xbuf, 12);
    uint32_t crc = crc32_step_buf(0xFFFFFFFFu, buf, flen + 12);
    buf[flen + 12] = crc & 0xFF;
    buf[flen + 13] = (crc >> 8) & 0xFF;
    buf[flen + 14] = (crc >> 16) & 0xFF;
    buf[flen + 15] = (crc >> 24) & 0xFF;
    free(file);

    irecv_client_t client = NULL;
    irecv_error_t err = irecv_open_with_ecid(&client, 0);
    if (err != IRECV_E_SUCCESS) {
        fprintf(stderr, "open failed: %s\n", irecv_strerror(err));
        free(buf);
        return 2;
    }
    const struct irecv_device_info *info = irecv_get_device_info(client);
    if (info) {
        printf("dev: cpid=%04x ecid=%016llx serial=%s\n", info->cpid,
               (unsigned long long)info->ecid,
               info->serial_string ? info->serial_string : "(null)");
    }

    unsigned char st = 0;
    int r = irecv_usb_control_transfer(client, 0xa1, 5, 0, 0, &st, 1, 1000);
    printf("GETSTATE r=%d state=%u\n", r, st);
    if (r != 1 || st != 2) {
        irecv_usb_control_transfer(client, 0x21, 4, 0, 0, NULL, 0, 1000);
        msleep(100);
        r = irecv_usb_control_transfer(client, 0xa1, 5, 0, 0, &st, 1, 1000);
        printf("GETSTATE retry r=%d state=%u\n", r, st);
        if (r != 1 || st != 2) {
            fprintf(stderr, "not DFU idle\n");
            irecv_close(client);
            free(buf);
            return 3;
        }
    }

    size_t off = 0;
    uint16_t index = 0;
    while (off < total) {
        size_t n = total - off;
        if (n > 0x800) n = 0x800;
        r = irecv_usb_control_transfer(client, 0x21, 1, index, 0, buf + off, (uint16_t)n, 1000);
        if (r != (int)n) {
            fprintf(stderr, "DNLOAD chunk %u failed r=%d (want %u)\n", index, r, (unsigned)n);
            irecv_close(client);
            free(buf);
            return 4;
        }
        off += n;
        index++;
        if ((index & 63) == 0) printf("sent %u chunks (%u/%u)\n", index, (unsigned)off, (unsigned)total);
    }
    printf("sent %u chunks (%u bytes), sending ZLP wValue=%u\n", index, (unsigned)off, index);
    r = irecv_usb_control_transfer(client, 0x21, 1, index, 0, buf, 0, 1000);
    printf("ZLP r=%d\n", r);

    int last_state = -1, ok = 0;
    for (int i = 0; i < 300; i++) {
        unsigned char s[6] = {0};
        r = irecv_usb_control_transfer(client, 0xa1, 3, 0, 0, s, 6, 1000);
        if (r != 6) {
            printf("GETSTATUS r=%d\n", r);
            msleep(50);
            continue;
        }
        int state = s[4];
        if (state != last_state) {
            printf("GETSTATUS status=%u state=%d (try %d)\n", s[0], state, i);
            last_state = state;
        }
        if (state == 8) { ok = 1; break; }
        if (state == 10) { printf("DFU error state\n"); break; }
        msleep(20);
    }
    if (ok) {
        printf("device reached state 8 (manifest wait reset) - image executed\n");
        msleep(1000);
    } else {
        printf("did not reach state 8 (last=%d)\n", last_state);
    }
    irecv_close(client);
    free(buf);
    return ok ? 0 : 5;
}

/* ---------------- Pongo send (from sendpongo.c) ---------------- */
static uint64_t rd64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (8 * i);
    return v;
}

static void wr64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static void wr32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static int patch_pongo(uint8_t *pongo, size_t sz, int sigcheckPatch)
{
    uint64_t ipf_flag = IPF_NONE;
    if (sigcheckPatch) ipf_flag |= IPF_SIG_CHECK_PATCH;
    uint8_t *cur = pongo;
    const uint8_t *end = pongo + sz - sizeof(uint64_t);
    while (cur <= end) {
        if (rd64(cur) == PONGO_MAGIC_VALUE) {
            wr64(cur, ipf_flag);
            return 0;
        }
        cur += sizeof(uint64_t);
    }
    return -1;
}

static int lz4_compress_and_add_shc(const void *inbuf, size_t insize, void **outbuf, size_t *outsize)
{
    if (insize > LZ4_MAX_INPUT_SIZE) return -1;
    size_t tmpsize = LZ4_COMPRESSBOUND(insize);
    void *tmpbuf = malloc(tmpsize);
    if (!tmpbuf) return -2;
    int outlen = LZ4_compress_HC(inbuf, tmpbuf, (int)insize, (int)tmpsize, LZ4HC_CLEVEL_MAX);
    if (!outlen) { free(tmpbuf); return -3; }
    if ((outlen + lz4dec_bin_len) > 0x80000) { free(tmpbuf); return -4; }
    unsigned char *buffer = (unsigned char *)malloc(outlen + lz4dec_bin_len);
    if (!buffer) { free(tmpbuf); return -5; }
    memcpy(buffer, lz4dec_bin, lz4dec_bin_len);
    memcpy(buffer + lz4dec_bin_len, tmpbuf, outlen);
    free(tmpbuf);
    wr32(buffer + (lz4dec_bin_len - 4), (uint32_t)outlen);
    *outbuf = buffer;
    *outsize = outlen + 0x200;
    return 0;
}

static int do_sendpongo(void)
{
    unsigned long long dstcap = ZSTD_getFrameContentSize(Pongo_bin, Pongo_bin_len);
    if (dstcap == ZSTD_CONTENTSIZE_ERROR || dstcap == ZSTD_CONTENTSIZE_UNKNOWN) {
        fprintf(stderr, "zstd frame size unknown/error\n");
        return 1;
    }
    uint8_t *raw = (uint8_t *)malloc((size_t)dstcap);
    if (!raw) return 1;
    size_t rawlen = ZSTD_decompress(raw, (size_t)dstcap, Pongo_bin, Pongo_bin_len);
    if (ZSTD_isError(rawlen)) {
        fprintf(stderr, "zstd decompress failed: %s\n", ZSTD_getErrorName(rawlen));
        free(raw);
        return 1;
    }
    printf("pongo raw: %u bytes\n", (unsigned)rawlen);
    if (patch_pongo(raw, rawlen, 1) != 0) {
        fprintf(stderr, "pongo magic not found\n");
        free(raw);
        return 1;
    }
    void *pimg = NULL;
    size_t psize = 0;
    if (lz4_compress_and_add_shc(raw, rawlen, &pimg, &psize) != 0) {
        fprintf(stderr, "lz4 compress failed\n");
        free(raw);
        return 1;
    }
    printf("pongo compressed: %u bytes\n", (unsigned)psize);
    free(raw);

    irecv_client_t client = NULL;
    irecv_error_t err = IRECV_E_UNKNOWN_ERROR;
    for (int tries = 0; tries < 40; tries++) {
        err = irecv_open_with_ecid(&client, 0);
        if (err == IRECV_E_SUCCESS) break;
        msleep(500);
    }
    if (err != IRECV_E_SUCCESS) {
        fprintf(stderr, "open failed: %s\n", irecv_strerror(err));
        free(pimg);
        return 2;
    }
    const struct irecv_device_info *info = irecv_get_device_info(client);
    if (info) {
        printf("dev: cpid=%04x ecid=%016llx yolo=%d serial=%s\n", info->cpid,
               (unsigned long long)info->ecid, info->yolo,
               info->serial_string ? info->serial_string : "(null)");
    }
    if (!info || !info->yolo) {
        fprintf(stderr, "device is not in YOLO:checkra1n download mode\n");
        irecv_close(client);
        free(pimg);
        return 3;
    }
    printf("sending pongo via irecv_send_pongo (%u bytes)...\n", (unsigned)psize);
    err = irecv_send_pongo(client, (unsigned char *)pimg, (unsigned long)psize);
    printf("irecv_send_pongo -> %d (%s)\n", (int)err, irecv_strerror(err));
    irecv_close(client);
    free(pimg);
    return err == IRECV_E_SUCCESS ? 0 : 4;
}

/* ---------------- Pongo shell (from tetherpongo.c) ---------------- */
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

static int do_pongo_shell(const unsigned char *sepfw, size_t sepfw_len,
                          const unsigned char *sep, size_t sep_len,
                          int jailbreak, int verbose, int safemode, const char *extra,
                          const char *ckpf_path, const char *cram_path,
                          const char *bootstrap_path, int no_bootstrap)
{
    size_t racer_len = 0, kpf_len = 0;
    unsigned char *racer = zdecomp(sep_racer_bin, sep_racer_bin_len, &racer_len);
    unsigned char *kpf = zdecomp(kpf_bin, kpf_bin_len, &kpf_len);
    if (!racer || !kpf) return 1;

    unsigned char *ckpf = NULL, *cram = NULL;
    size_t ckpf_len = 0, cram_len = 0;
    if (jailbreak) {
        char *p1 = resolve_file(ckpf_path, "checkra1n_kpf.bin");
        char *p2 = resolve_file(cram_path, "checkra1n_ramdisk.dmg");
        if (!p1 || !p2) { fprintf(stderr, "cannot find checkra1n blobs\n"); return 1; }
        ckpf = read_file(p1, &ckpf_len);
        cram = read_file(p2, &cram_len);
        free(p1); free(p2);
        if (!ckpf || !cram) { fprintf(stderr, "cannot read checkra1n blobs\n"); return 1; }
    }

    printf("modules: sep_racer=%u kpf_tethered=%u sepfw=%u sep=%u%s%u%s%u\n",
           (unsigned)racer_len, (unsigned)kpf_len, (unsigned)sepfw_len, (unsigned)sep_len,
           jailbreak ? " checkra1n_kpf=" : "", jailbreak ? (unsigned)ckpf_len : 0,
           jailbreak ? " checkra1n_ramdisk=" : "", jailbreak ? (unsigned)cram_len : 0);

    irecv_error_t err = IRECV_E_UNKNOWN_ERROR;
    for (int tries = 0; tries < 40; tries++) {
        err = irecv_open_with_ecid(&g_client, 0);
        if (err == IRECV_E_SUCCESS) break;
        g_client = NULL;
        msleep(500);
    }
    if (err != IRECV_E_SUCCESS || !g_client) {
        fprintf(stderr, "open failed: %s\n", irecv_strerror(err));
        return 2;
    }
    const struct irecv_device_info *info = irecv_get_device_info(g_client);
    if (info) {
        printf("dev: cpid=%04x ecid=%016llx pid=%d serial=%s\n", info->cpid,
               (unsigned long long)info->ecid, info->pid,
               info->serial_string ? info->serial_string : "(null)");
    }

    int rc = 0;
    if (pongo_send(racer, racer_len, "sep_racer") != 0) { rc = 3; goto out; }
    if (pongo_msg("modload\n") != 0) { rc = 3; goto out; }
    if (pongo_send(sepfw, sepfw_len, "sepfw") != 0) { rc = 4; goto out; }
    if (pongo_msg("sep sepfw\n") != 0) { rc = 4; goto out; }
    if (pongo_send(sep, sep_len, "sep") != 0) { rc = 5; goto out; }
    if (pongo_msg("sep payload\n") != 0) { rc = 5; goto out; }
    if (pongo_msg("sep sep_flag 0x12\n") != 0) { rc = 6; goto out; }
    if (pongo_msg("sep pwn\n") != 0) { rc = 7; goto out; }
    if (pongo_send(kpf, kpf_len, "kpf_tethered") != 0) { rc = 8; goto out; }
    if (pongo_msg("modload\n") != 0) { rc = 8; goto out; }
    if (pongo_msg("kpf-tethered\n") != 0) { rc = 9; goto out; }

    if (!jailbreak) {
        if (pongo_msg("bootux\n") != 0) { rc = 10; goto out; }
        drain_console();
        printf("tether boot: done (bootux sent)\n");
        goto out;
    }

    if (pongo_send(ckpf, ckpf_len, "checkra1n_kpf") != 0) { rc = 10; goto out; }
    if (pongo_msg("modload\n") != 0) { rc = 10; goto out; }
    if (pongo_send(cram, cram_len, "checkra1n_ramdisk") != 0) { rc = 11; goto out; }
    if (pongo_msg("ramdisk\n") != 0) { rc = 11; goto out; }

    {
        unsigned flags = 0;
        char msg[320];
        if (verbose) flags |= 2;
        if (safemode) flags |= 1;
        snprintf(msg, sizeof(msg), "kpf_flags 0x%08x\n", flags);
        if (pongo_msg(msg) != 0) { rc = 12; goto out; }

        snprintf(msg, sizeof(msg), "rootdev=md0");
        if (extra && extra[0]) {
            strncat(msg, " ", sizeof(msg) - strlen(msg) - 1);
            strncat(msg, extra, sizeof(msg) - strlen(msg) - 1);
        }
        if (verbose) strncat(msg, " -v", sizeof(msg) - strlen(msg) - 1);
        {
            char xm[360];
            snprintf(xm, sizeof(xm), "xargs %s\n", msg);
            if (pongo_msg(xm) != 0) { rc = 13; goto out; }
        }
    }
    if (verbose && pongo_msg("xfb\n") != 0) { rc = 14; goto out; }
    if (pongo_msg("bootx\n") != 0) { rc = 15; goto out; }
    drain_console();
    printf("Stage3 done (checkra1n bootx sent)\n");
    irecv_close(g_client);
    g_client = NULL;

    if (no_bootstrap) {
        printf("checkra1n bootstrap upload skipped (--no-bootstrap)\n");
        goto out;
    }
    {
        extern int imagxhci_bootstrap_upload(const char *dmg_path, int wait_seconds);
        char *bp = resolve_file(bootstrap_path, "checkra1n.dmg");
        if (!bp) {
            printf("checkra1n.dmg not found; run checkra1n CLI or provide --bootstrap PATH\n");
        } else {
            printf("submitting checkra1n bootstrap: %s\n", bp);
            int br = imagxhci_bootstrap_upload(bp, 120);
            printf("bootstrap upload rc=%d\n", br);
            free(bp);
        }
    }

out:
    if (g_client) { irecv_close(g_client); g_client = NULL; }
    free(racer); free(kpf); free(ckpf); free(cram);
    return rc;
}

/* ---------------- checkra1n bootstrap upload (C port of cr_upload.py) ---------------- */
static int sock_send_all(SOCKET s, const char *buf, int len)
{
    int off = 0;
    while (off < len) {
        int n = send(s, buf + off, len - off, 0);
        if (n <= 0) return -1;
        off += n;
    }
    return 0;
}

static int sock_recv_all(SOCKET s, char *buf, int len)
{
    int off = 0;
    while (off < len) {
        int n = recv(s, buf + off, len - off, 0);
        if (n <= 0) return -1;
        off += n;
    }
    return 0;
}

static SOCKET tcp_connect_local(int port, int timeout_ms)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    DWORD tv = (DWORD)timeout_ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

/* plist mux request; returns malloc'd response body (NUL terminated) or NULL */
static char *mux_plist_request(SOCKET s, const char *xml, unsigned int tag)
{
    unsigned int len = 16 + (unsigned int)strlen(xml);
    unsigned int hdr[4];
    hdr[0] = len; hdr[1] = 1; hdr[2] = 8; hdr[3] = tag;
    if (sock_send_all(s, (const char *)hdr, 16) != 0) return NULL;
    if (sock_send_all(s, xml, (int)strlen(xml)) != 0) return NULL;
    unsigned int rh[4];
    if (sock_recv_all(s, (char *)rh, 16) != 0) return NULL;
    unsigned int rlen = rh[0];
    if (rlen < 16 || rlen > 1024 * 1024) return NULL;
    char *body = (char *)malloc(rlen - 16 + 1);
    if (!body) return NULL;
    if (rlen > 16 && sock_recv_all(s, body, (int)(rlen - 16)) != 0) { free(body); return NULL; }
    body[rlen - 16] = 0;
    return body;
}

static int xml_get_int(const char *xml, const char *key, int *out)
{
    char pat[128];
    snprintf(pat, sizeof(pat), "<key>%s</key>", key);
    const char *p = strstr(xml, pat);
    if (!p) return -1;
    p += strlen(pat);
    const char *q = strstr(p, "<integer>");
    if (!q) return -1;
    q += 9;
    *out = atoi(q);
    return 0;
}

static void ensure_usbmuxd(void)
{
    SOCKET s = tcp_connect_local(27016, 300);
    if (s != INVALID_SOCKET) { closesocket(s); return; }
    char path[MAX_PATH * 2];
    if (g_exe_dir[0]) {
        snprintf(path, sizeof(path), "%susbmuxd_lite.exe", g_exe_dir);
        FILE *f = fopen(path, "rb");
        if (!f) {
            snprintf(path, sizeof(path), "%s", "usbmuxd_lite.exe");
        } else {
            fclose(f);
        }
    } else {
        snprintf(path, sizeof(path), "%s", "usbmuxd_lite.exe");
    }
    char cmd[MAX_PATH * 2 + 32];
    snprintf(cmd, sizeof(cmd), "\"%s\" 27016", path);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    memset(&pi, 0, sizeof(pi));
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        printf("started usbmuxd_lite (pid %lu)\n", (unsigned long)pi.dwProcessId);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        msleep(800);
    } else {
        printf("could not start usbmuxd_lite.exe (err=%lu)\n", (unsigned long)GetLastError());
    }
}

int imagxhci_bootstrap_upload(const char *dmg_path, int wait_seconds)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;

    ensure_usbmuxd();
    FILE *f = fopen(dmg_path, "rb");
    if (!f) { fprintf(stderr, "cannot open %s\n", dmg_path); WSACleanup(); return -1; }
    fseek(f, 0, SEEK_END);
    long dlen = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *dmg = (unsigned char *)malloc((size_t)dlen);
    if (!dmg || fread(dmg, 1, (size_t)dlen, f) != (size_t)dlen) {
        fclose(f); free(dmg); WSACleanup(); return -1;
    }
    fclose(f);

    DWORD t0 = GetTickCount();
    int devid = -1;
    SOCKET pipe_s = INVALID_SOCKET;
    while ((int)(GetTickCount() - t0) < wait_seconds * 1000) {
        /* list devices */
        SOCKET s = tcp_connect_local(27016, 500);
        if (s != INVALID_SOCKET) {
            char *resp = mux_plist_request(s,
                "<plist version=\"1.0\"><dict><key>MessageType</key><string>ListDevices</string></dict></plist>", 1);
            closesocket(s);
            if (resp) {
                int did = -1;
                if (xml_get_int(resp, "DeviceID", &did) == 0) devid = did;
                free(resp);
            }
        }
        if (devid >= 0) {
            SOCKET cs = tcp_connect_local(27016, 500);
            if (cs != INVALID_SOCKET) {
                unsigned short pnum = (unsigned short)((1337 >> 8) | ((1337 & 0xFF) << 8));
                char xml[512];
                snprintf(xml, sizeof(xml),
                         "<plist version=\"1.0\"><dict><key>MessageType</key><string>Connect</string>"
                         "<key>DeviceID</key><integer>%d</integer><key>PortNumber</key><integer>%u</integer></dict></plist>",
                         devid, (unsigned)pnum);
                char *resp = mux_plist_request(cs, xml, 2);
                if (resp) {
                    int num = -1;
                    if (xml_get_int(resp, "Number", &num) == 0 && num == 0) {
                        pipe_s = cs;
                        cs = INVALID_SOCKET;
                    }
                    free(resp);
                }
                if (cs != INVALID_SOCKET) closesocket(cs);
            }
        }
        if (pipe_s != INVALID_SOCKET) break;
        msleep(500);
    }
    if (pipe_s == INVALID_SOCKET) {
        printf("no device on usbmux port 27016 within %ds\n", wait_seconds);
        free(dmg);
        WSACleanup();
        return -2;
    }

    int rc = 0;
    unsigned char banner = 0;
    if (sock_recv_all(pipe_s, (char *)&banner, 1) != 0) {
        printf("read banner failed\n");
        rc = -3;
        goto done;
    }
    unsigned char ecid[8] = {0};
    if (sock_recv_all(pipe_s, (char *)ecid, 8) != 0) {
        printf("read ecid failed\n");
        rc = -3;
        goto done;
    }
    printf("bootstrap port: banner=%c ecid=0x%llx\n", banner,
           (unsigned long long)(ecid[0] | ((unsigned long long)ecid[1] << 8) |
           ((unsigned long long)ecid[2] << 16) | ((unsigned long long)ecid[3] << 24) |
           ((unsigned long long)ecid[4] << 32) | ((unsigned long long)ecid[5] << 40) |
           ((unsigned long long)ecid[6] << 48) | ((unsigned long long)ecid[7] << 56)));
    if (banner == 'A') {
        printf("bootstrap already installed on device (banner A), nothing to upload\n");
    } else if (banner == 'B') {
        long sent = 0;
        DWORD ts = GetTickCount();
        while (sent < dlen) {
            int n = send(pipe_s, (const char *)dmg + sent, (int)((dlen - sent) > 32768 ? 32768 : (dlen - sent)), 0);
            if (n <= 0) { printf("upload failed at %ld\n", sent); rc = -4; break; }
            sent += n;
        }
        if (rc == 0) {
            shutdown(pipe_s, SD_SEND);
            printf("uploaded checkra1n.dmg (%ld bytes) in %.1fs\n", dlen, (GetTickCount() - ts) / 1000.0);
            char tmp[64];
            int n = recv(pipe_s, tmp, sizeof(tmp), 0);
            printf("device said: %d bytes\n", n);
        }
    } else {
        printf("unexpected banner 0x%02x\n", banner);
        rc = -5;
    }
done:
    closesocket(pipe_s);
    free(dmg);
    WSACleanup();
    return rc;
}

/* ---------------- CLI ---------------- */
static void usage(const char *p)
{
    printf("Usage: %s [MODES] [OPTIONS]\n", p);
    printf("Windows unified turdusra1n (imagxhci) - A10 first.\n\n");
    printf("Modes:\n");
    printf("  -D, --dfu-boot                 Pwn DFU (A10 checkm8, PWND:[yolo]) and exit\n");
    printf("  -t, --tethered-boot-a10 PATH   Tethered boot A10 (pwn + iBoot + Pongo + SEP + KPF)\n");
    printf("  -r, --checkra1n                With -t: checkra1n jailbreak + submit bootstrap\n");
    printf("Options:\n");
    printf("  -i, --sep-img4 PATH            signed SEP img4 (REQUIRED for -t, no default)\n");
    printf("  -p, --sep-im4p PATH            SEP.im4p (REQUIRED for -t, no default)\n");
    printf("  -V, --verbose-boot             verbose boot\n");
    printf("  -e, --extra-bootargs ARGS      extra boot args\n");
    printf("  -s, --safemode                 boot safemode (checkra1n flag)\n");
    printf("      --port N                   imagxhci port (default 1)\n");
    printf("      --bootstrap PATH           checkra1n bootstrap dmg (default: checkra1n.dmg)\n");
    printf("      --no-bootstrap             skip automatic bootstrap upload\n");
    printf("      --ckpf PATH                checkra1n kpf (default: checkra1n_kpf.bin)\n");
    printf("      --cramdisk PATH            checkra1n ramdisk (default: checkra1n_ramdisk.dmg)\n");
    printf("      --skip-pwn                 skip the pwn stage (device already pwned)\n");
    printf("  -h, --help                     this help\n");
    printf("      --version                  version\n");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    SetConsoleOutputCP(65001);
    init_exe_dir();

    int mode_dfu = 0, mode_boot = 0, jailbreak = 0;
    const char *iboot = NULL, *sep_img4 = NULL, *sep_im4p = NULL;
    const char *extra = NULL, *bootstrap = NULL, *ckpf = NULL, *cram = NULL;
    int verbose = 0, safemode = 0, port = 1, no_bootstrap = 0, skip_pwn = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-D") || !strcmp(a, "--dfu-boot")) mode_dfu = 1;
        else if ((!strcmp(a, "-t") || !strcmp(a, "--tethered-boot-a10")) && i + 1 < argc) mode_boot = 1, iboot = argv[++i];
        else if (!strcmp(a, "-r") || !strcmp(a, "--checkra1n")) jailbreak = 1;
        else if ((!strcmp(a, "-i") || !strcmp(a, "--sep-img4")) && i + 1 < argc) sep_img4 = argv[++i];
        else if ((!strcmp(a, "-p") || !strcmp(a, "--sep-im4p")) && i + 1 < argc) sep_im4p = argv[++i];
        else if (!strcmp(a, "-V") || !strcmp(a, "--verbose-boot")) verbose = 1;
        else if ((!strcmp(a, "-e") || !strcmp(a, "--extra-bootargs")) && i + 1 < argc) extra = argv[++i];
        else if (!strcmp(a, "-s") || !strcmp(a, "--safemode")) safemode = 1;
        else if (!strcmp(a, "--port") && i + 1 < argc) port = atoi(argv[++i]);
        else if (!strcmp(a, "--bootstrap") && i + 1 < argc) bootstrap = argv[++i];
        else if (!strcmp(a, "--no-bootstrap")) no_bootstrap = 1;
        else if (!strcmp(a, "--ckpf") && i + 1 < argc) ckpf = argv[++i];
        else if (!strcmp(a, "--cramdisk") && i + 1 < argc) cram = argv[++i];
        else if (!strcmp(a, "--skip-pwn")) skip_pwn = 1;
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(argv[0]); return 0; }
        else if (!strcmp(a, "--version")) { printf("%s\n", VERSION); return 0; }
        else if (!strcmp(a, "-T") || !strcmp(a, "--tethered-boot-a9") ||
                 !strcmp(a, "-g") || !strcmp(a, "--get-blobs") ||
                 !strcmp(a, "-x") || !strcmp(a, "--pongo") ||
                 !strcmp(a, "-X") || !strcmp(a, "--sep") ||
                 !strcmp(a, "-k") || !strcmp(a, "--override-pongo") ||
                 !strcmp(a, "-K") || !strcmp(a, "--override-kpf") ||
                 !strcmp(a, "-R") || !strcmp(a, "--override-sep-racer") ||
                 !strcmp(a, "-b") || !strcmp(a, "--boot-nonce") ||
                 !strcmp(a, "-c") || !strcmp(a, "--cache") ||
                 !strcmp(a, "-P") || !strcmp(a, "-C") ||
                 !strcmp(a, "--show-hash")) {
            fprintf(stderr, "not implemented in this build: %s\n", a);
            fprintf(stderr, "this build only supports A10 (-D, -t, -r); A9/A9X and extra options are coming later.\n");
            return 2;
        }
        else { fprintf(stderr, "unknown option: %s\n", a); usage(argv[0]); return 1; }
    }

    imagxhci_banner();
    printf("turdusra1n (Windows) %s\n", VERSION);

    if (!mode_dfu && !mode_boot) {
        usage(argv[0]);
        return 1;
    }

    if (mode_dfu && mode_boot) {
        fprintf(stderr, "choose one mode: -D or -t\n");
        return 1;
    }

    if (mode_dfu) {
        if (!skip_pwn) {
            int rc = imagxhci_pwn_a10(port, 0);
            if (rc) { fprintf(stderr, "pwn failed rc=%d\n", rc); return 2; }
        }
        printf("DFU pwn done: device should report PWND:[yolo]\n");
        if (jailbreak) printf("note: -r only applies with -t (tethered boot)\n");
        return 0;
    }

    /* -t tethered boot */
    if (!iboot) { fprintf(stderr, "-t requires <iBoot.img4>\n"); return 1; }
    if (!sep_img4 || !sep_im4p) {
        fprintf(stderr, "error: -t requires explicit -i <signed-SEP.img4> and -p <SEP.im4p>\n");
        fprintf(stderr, "       bundled 12.0 SEP defaults are no longer used; pass the files\n");
        fprintf(stderr, "       generated for this device/version by the tether restore.\n");
        return 1;
    }
    if (!skip_pwn) {
        printf("\n=== [1/4] pwn DFU (A10 checkm8, tether variant) ===\n");
        int rc = imagxhci_pwn_a10(port, 1);
        if (rc) { fprintf(stderr, "pwn failed rc=%d\n", rc); return 2; }
    } else {
        printf("\n=== [1/4] pwn skipped (--skip-pwn) ===\n");
    }
    printf("\n=== [2/4] send iBoot: %s ===\n", iboot);
    crc32_init();
    {
        int rc = do_sendboot(iboot);
        if (rc) { fprintf(stderr, "sendboot failed rc=%d\n", rc); return 3; }
    }
    printf("\n=== [3/4] send PongoOS ===\n");
    {
        int rc = do_sendpongo();
        if (rc) { fprintf(stderr, "sendpongo failed rc=%d\n", rc); return 4; }
    }
    printf("\n=== [4/4] Pongo shell (SEP exploit + KPF%s) ===\n", jailbreak ? " + checkra1n" : "");
    char *p_sepfw = resolve_file(sep_img4, NULL);
    char *p_sep = resolve_file(sep_im4p, NULL);
    if (!p_sepfw || !p_sep) { fprintf(stderr, "cannot find SEP files (-i/-p)\n"); return 5; }
    size_t sepfw_len = 0, sep_len = 0;
    unsigned char *sepfw = read_file(p_sepfw, &sepfw_len);
    unsigned char *sep = read_file(p_sep, &sep_len);
    free(p_sepfw); free(p_sep);
    if (!sepfw || !sep) { fprintf(stderr, "cannot read SEP files\n"); return 5; }
    {
        int rc = do_pongo_shell(sepfw, sepfw_len, sep, sep_len, jailbreak, verbose, safemode, extra,
                                ckpf, cram, bootstrap, no_bootstrap);
        free(sepfw); free(sep);
        if (rc) { fprintf(stderr, "pongo shell failed rc=%d\n", rc); return 6; }
    }
    printf("\nDone. Powered by imagxhci\n");
    return 0;
}
