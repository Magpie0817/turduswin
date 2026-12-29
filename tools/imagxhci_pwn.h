#ifndef IMAGXHCI_PWN_H
#define IMAGXHCI_PWN_H

/* imagxhci_pwn - our own checkm8 pwn module (A10; A9 later).
 * Requires the imagxhci kernel driver (\\.\ImagXhci). */

#ifdef __cplusplus
extern "C" {
#endif

void imagxhci_banner(void);
int  imagxhci_pwn_open(void);
void imagxhci_pwn_close(void);

/* Run A10 checkm8 via the imagxhci driver on port (usually 1).
 * tether=0: restore mode (PWND:[yolo], -D equivalent).
 * tether=1: tether-boot stage1 patches (ForceDFU + pf flag 0xD), needed before iBoot upload.
 * Returns 0 on success, nonzero on failure. */
int  imagxhci_pwn_a10(int port, int tether);

/* 1 = device serial has PWND:[...] / YOLO:checkra1n, 0 = not pwned, -1 = no device/driver */
int  imagxhci_dfu_is_pwned(int port);

#ifdef __cplusplus
}
#endif
#endif
