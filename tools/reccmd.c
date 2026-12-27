#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "libirecovery.h"

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s <cmd> [breq]\n", argv[0]); return 1; }
    irecv_client_t client = NULL;
    irecv_error_t err = irecv_open_with_ecid(&client, 0);
    if (err != IRECV_E_SUCCESS) { fprintf(stderr, "open failed: %s\n", irecv_strerror(err)); return 2; }
    uint8_t breq = (argc > 2) ? (uint8_t)atoi(argv[2]) : 0;
    uint32_t rv = 0;
    unsigned char zero = 0;
    int r = irecv_usb_control_transfer_retval(client, 0x40, breq, 0, 0, (unsigned char*)argv[1], (uint16_t)(strlen(argv[1]) + 1), 2000, &rv);
    printf("send '%s' breq=%u -> r=%d rv=0x%x\n", argv[1], breq, r, rv);
    if (r >= 0) {
        unsigned char resp[256];
        memset(resp, 0, sizeof(resp));
        int n = irecv_usb_control_transfer(client, 0xC0, 0, 0, 0, resp, 255, 2000);
        printf("resp n=%d text=\"%s\"\n", n, resp);
    }
    irecv_close(client);
    (void)zero;
    return 0;
}
