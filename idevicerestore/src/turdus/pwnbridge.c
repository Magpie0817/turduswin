/* pwnbridge.c - pulls our imagxhci pwn module into turdus_merula.
 * Modified 2026-12-29: new bridge so merula can run checkm8 itself
 * (source of truth: ../../../tools/imagxhci_pwn.c, GPL-3.0). */
#include <windows.h>
#include "../../../tools/imagxhci_pwn.c"

int turdus_pwn_a10(int port, int tether)
{
    return imagxhci_pwn_a10(port, tether);
}

int turdus_dfu_is_pwned(int port)
{
    return imagxhci_dfu_is_pwned(port);
}
