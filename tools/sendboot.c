/*
 * sendboot.exe - 按 turdusra1n 的 "Sending boot image" 方式向 pwned DFU 发送镜像
 *   (A10 tether boot 第一步：把 12.0 个性化 iBoot.img4 发给 PWND:[yolo] DFU)
 *
 * 与 irecovery -f 的差别：
 *   - 按 0x800 分块、wValue=块序号，最后发 0 长度 DNLOAD (wValue=块数)
 *   - 之后轮询 GETSTATUS，等设备走完 6(manifest-sync) -> 7(manifest) -> 8(wait-reset)
 *   - 绝不调用 irecv_reset（那会把端口强制复位，打断 iBoot 执行）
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

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <image>\n", argv[0]);
        return 1;
    }
    crc32_init();

    size_t flen = 0;
    unsigned char *file = read_file(argv[1], &flen);
    if (!file) { fprintf(stderr, "read %s failed\n", argv[1]); return 1; }

    static const unsigned char dfu_xbuf[12] = {
        0xff, 0xff, 0xff, 0xff, 0xac, 0x05, 0x00, 0x01, 0x55, 0x46, 0x44, 0x10
    };
    size_t total = flen + 12 + 4;
    unsigned char *buf = (unsigned char *)calloc(1, total);
    if (!buf) return 1;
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
        /* CLRSTATUS 后重试 */
        irecv_usb_control_transfer(client, 0x21, 4, 0, 0, NULL, 0, 1000);
        msleep(100);
        r = irecv_usb_control_transfer(client, 0xa1, 5, 0, 0, &st, 1, 1000);
        printf("GETSTATE retry r=%d state=%u\n", r, st);
        if (r != 1 || st != 2) {
            fprintf(stderr, "not DFU idle\n");
            irecv_close(client);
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
            return 4;
        }
        off += n;
        index++;
        if ((index & 63) == 0) printf("sent %u chunks (%u/%u)\n", index, (unsigned)off, (unsigned)total);
    }
    printf("sent %u chunks (%u bytes), sending ZLP wValue=%u\n", index, (unsigned)off, index);
    r = irecv_usb_control_transfer(client, 0x21, 1, index, 0, buf, 0, 1000);
    printf("ZLP r=%d\n", r);

    /* 轮询 GETSTATUS，等 6 -> 7 -> 8 */
    int last_state = -1;
    int ok = 0;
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
