#include <stdint.h>
#include <stddef.h>
/* asr_patch.c depends on macOS CommonCrypto/mach-o headers; not needed for
 * hfsplus file operations.  Provide a stub so hfs.c links. */
int patch_asr(uint8_t* data, size_t length) { (void)data; (void)length; return -1; }
