/*
 * sendpongo.exe - 给 YOLO:checkra1n "download mode" DFU 设备发送 PongoOS
 *   (A10 tether boot 第二步；等价 turdusra1n "Found download mode device" -> 发送 pongo)
 *
 * 镜像准备与 turdus_merula 的 send_pongo_image 相同：
 *   zstd 解压内嵌 Pongo_bin -> patch_pongo(sigcheck=1) -> LZ4_HC + lz4dec shc
 * 发送走 libirecovery 的 irecv_send_pongo（0x21/1 分块 0x800，wValue=0，最后 CLRSTATUS）
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "libirecovery.h"
#include "pongo_shc.h"
#include "../idevicerestore/src/lz4/lz4.h"
#include "../idevicerestore/src/lz4/lz4hc.h"
#include <zstd.h>

#include "../idevicerestore/src/stuff/Pongo_bin.c"

#define PONGO_MAGIC_VALUE 0x1337cafebabe4100ULL
#define IPF_NONE 0
#define IPF_SIG_CHECK_PATCH (1 << 0)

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
    unsigned char *buffer = malloc(outlen + lz4dec_bin_len);
    if (!buffer) { free(tmpbuf); return -5; }
    memcpy(buffer, lz4dec_bin, lz4dec_bin_len);
    memcpy(buffer + lz4dec_bin_len, tmpbuf, outlen);
    free(tmpbuf);
    wr32(buffer + (lz4dec_bin_len - 4), (uint32_t)outlen);
    *outbuf = buffer;
    *outsize = outlen + 0x200;
    return 0;
}

int main(int argc, char **argv)
{
    (void)argc; (void)argv;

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
        return 1;
    }
    printf("pongo raw: %u bytes\n", (unsigned)rawlen);

    if (patch_pongo(raw, rawlen, 1) != 0) {
        fprintf(stderr, "pongo magic not found\n");
        return 1;
    }

    void *pimg = NULL;
    size_t psize = 0;
    if (lz4_compress_and_add_shc(raw, rawlen, &pimg, &psize) != 0) {
        fprintf(stderr, "lz4 compress failed\n");
        return 1;
    }
    printf("pongo compressed: %u bytes\n", (unsigned)psize);

    irecv_client_t client = NULL;
    irecv_error_t err = irecv_open_with_ecid(&client, 0);
    if (err != IRECV_E_SUCCESS) {
        fprintf(stderr, "open failed: %s\n", irecv_strerror(err));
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
        return 3;
    }

    printf("sending pongo via irecv_send_pongo (%u bytes)...\n", (unsigned)psize);
    err = irecv_send_pongo(client, (unsigned char *)pimg, (unsigned long)psize);
    printf("irecv_send_pongo -> %d (%s)\n", (int)err, irecv_strerror(err));
    irecv_close(client);
    return err == IRECV_E_SUCCESS ? 0 : 4;
}
