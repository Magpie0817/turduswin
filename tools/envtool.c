#include <stdio.h>
#include <stdlib.h>
#include "libirecovery.h"

int main(int argc, char **argv)
{
    irecv_client_t client = NULL;
    irecv_error_t err = irecv_open_with_ecid(&client, 0);
    if (err != IRECV_E_SUCCESS) {
        fprintf(stderr, "open failed: %s\n", irecv_strerror(err));
        return 2;
    }
    const struct irecv_device_info *info = irecv_get_device_info(client);
    if (info) {
        printf("dev: cpid=%04x ecid=%016llx\n", info->cpid, (unsigned long long)info->ecid);
    }
    const char *vars[] = {"auto-boot", "boot-args", "boot-command", "boot-partition", "dpkg", NULL};
    for (int i = 0; vars[i]; i++) {
        char *val = NULL;
        err = irecv_getenv(client, vars[i], &val);
        printf("%s = %s (err=%d)\n", vars[i], val ? val : "(null)", (int)err);
        if (val) free(val);
    }
    if (argc >= 3) {
        printf("setenv %s %s\n", argv[1], argv[2]);
        err = irecv_setenv(client, argv[1], argv[2]);
        printf("setenv err=%d\n", (int)err);
        err = irecv_saveenv(client);
        printf("saveenv err=%d\n", (int)err);
    }
    irecv_close(client);
    return 0;
}
