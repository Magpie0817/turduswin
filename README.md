# turduswin

Windows port of **turdus_merula** — the checkra1n-style downgrade / restore
tool built from the [`turdus-m3rula/idevicerestore_fork`](https://github.com/turdus-m3rula/idevicerestore_fork)
`new` branch — running on top of the [imagxhci](https://github.com/Magpie0817/imagxhci)
xHCI driver instead of Apple's USB driver.

The port has three pieces:

* **libirecovery** (Windows backend on imagxhci) — control / bulk transfers,
  DFU and recovery-mode device discovery done by scanning imagxhci ports.
* **idevicerestore fork** — the turdus `new` branch, minimally patched for
  mingw and for the `PWND:[checkm8]` serial written by the gaster payload
  (`xtest apwn`).
* **usbmuxd_lite** — a small usbmuxd-compatible daemon that speaks the USB mux
  protocol over imagxhci's bulk endpoints, so `libimobiledevice` tools
  (`idevice_id`, `ideviceinfo`, …) work without `AppleMobileDeviceService`.

Status is **work in progress**. See "Verified so far" below.

## Layout

```
idevicerestore/          turdus-m3rula/idevicerestore_fork @ new (LGPL-3.0) + port patches
libirecovery/            turdus-m3rula/libirecovery @ sephaxx (LGPL-2.1) + imagxhci backend
usbmuxd_lite/            usbmuxd-compatible daemon (own code, GPL-3.0)
  usbmuxd_lite.c
  build.sh
```

## What was changed

### libirecovery (imagxhci backend)

* `src/imagxhci_backend.inc` (new): opens `\\.\ImagXhci`, addresses the selected
  port (`IMAG_XHCI_PORT`), runs control transfers (`IMAG_XHCI_CTRL`), bulk
  IN/OUT (`IMAG_XHCI_BULK`, IN via `h[1]=0xFFFFFFFE`), port reset and
  `SET_CONFIGURATION`, and reads descriptors / serial strings. Requires
  imagxhci **1.0.0.80** or newer (bulk IN endpoint support).
* `src/libirecovery.c`: the Win32 branches call the backend instead of the
  SetupDi / `DeviceIoControl(0x2200A0)` path; the Windows event thread is
  replaced by a 500 ms imagxhci port scan (`_irecv_imag_scan`,
  `_irecv_handle_device_add_imag`) because the original event source is
  invisible once imagxhci owns the controller. Device PIDs are filtered so the
  scanner only follows Apple DFU / recovery / restore / normal devices it can
  handle.

### idevicerestore fork

* `src/turdus/merula.c`: `dfu_get_pwned_dfu()` accepts `PWND:[checkm8]` in
  addition to `PWND:[yolo]`, so a device pwned by gaster / `xtest apwn` is
  accepted as pwned DFU.
* `src/win_compat.h` (new) + `#ifdef _WIN32` includes: `posix_memalign()` shim
  for mingw (the callers only need 8-byte alignment and free with `free()`).
* `src/libDER/oids.h`: define `__unused` for `_WIN32` / `__MINGW32__`.
* `src/stuff/extract_blobs.py` (new): regenerates the embedded `*_bin.c` arrays
  from the official turdus_merula binary. The generated blobs are **not**
  committed (they are `.gitignore`d upstream as well).

### usbmuxd_lite

* Client side: usbmuxd plist protocol v1 (`ListDevices`, `Listen`, `Connect`,
  `ReadBUID`, `ReadPairRecord`, `SavePairRecord`, `DeletePairRecord`) plus the
  binary v0 `Connect` / `Listen` / `Result` messages.
* Device side: finds the USB mux interface (class `ff/fe/02`, endpoint pair
  0x04 / 0x85), runs the mux version handshake (2.0), sends `SETUP`, and
  carries TCP-like SYN / SYNACK / ACK connections (sequence/ack numbers,
  49116-byte max payload) with a 15 ms bulk-IN polling thread.
* Listens on `127.0.0.1:27015` by default (pass a port as the first argument,
  e.g. `27016`, when `AppleMobileDeviceService` already owns 27015) and
  honours `USBMUXD_LITE_PORT`. Clients select it with
  `USBMUXD_SOCKET_ADDRESS=127.0.0.1:27016`.
* Probing is DFU-safe: already-addressed ports are never reset, and an Apple
  device in DFU / recovery mode (`0x1227`, `0x1222`, `0x1280`–`0x1283`,
  `0x1338`) puts the scanner to sleep for 15 s.

## Verified so far (2026-12-26)

| Piece | Test | Result |
|---|---|---|
| libirecovery backend | `irecovery -q` on iPhone 8 Plus (iPhone10,2 / d21ap, 8015) in DFU | ✅ reads CPID/ECID/Nonce/PRODUCT/MODE |
| usbmuxd_lite | `idevice_id -l` on iPhone 8 Plus (normal mode) | ✅ lists the UDID |
| usbmuxd_lite | `ideviceinfo` through mux to lockdownd (port 62078) | ✅ connects, stops at the trust prompt (pairing dialog pending on screen) |
| idevicerestore fork | builds `turdus_merula.exe` (v1.3r3), `--show-hash` | ✅ blob SHA-384 matches the official release |
| idevicerestore fork | full downgrade / restore flow | ⏳ not run on hardware yet (needs A9/A10 in pwned DFU) |

The upstream fork supports A9/A9X and A10/A10X recovery/downgrade; A11+ is not
supported by turdus_merula.

## Build (MSYS2 MINGW64)

Packages:

```bash
pacman -S gcc make pkgconf autoconf automake libtool git python \
          mingw-w64-x86_64-libplist mingw-w64-x86_64-libimobiledevice \
          mingw-w64-x86_64-libusbmuxd mingw-w64-x86_64-libimobiledevice-glue \
          mingw-w64-x86_64-libzip mingw-w64-x86_64-openssl \
          mingw-w64-x86_64-zlib mingw-w64-x86_64-libcurl mingw-w64-x86_64-libzstd
```

Use one install prefix (here `$PREFIX`):

1. **Blobs** — extract from the official turdus_merula v1.3r3 binary:

   ```bash
   pip install zstandard
   python idevicerestore/src/stuff/extract_blobs.py /path/to/official/turdus_merula
   ```

2. **libirecovery** (this repo):

   ```bash
   cd libirecovery
   ./autogen.sh
   ./configure --prefix="$PREFIX"
   make -j4 && make install
   ```

3. **libfragmentzip** — the turdus fork
   (`turdus-m3rula/libfragmentzip`), installed into the same prefix:

   ```bash
   ./autogen.sh && ./configure --prefix="$PREFIX" && make -j4 && make install
   ```

4. **idevicerestore fork** (this repo):

   ```bash
   cd idevicerestore
   ./autogen.sh
   PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig" \
     ./configure --prefix="$PREFIX" --with-turdusmerula
   make -j4
   # → src/turdus_merula.exe
   ```

   If `configure` complains about a missing version, create
   `.tarball-version` containing `1.3r3` in `idevicerestore/`.

5. **usbmuxd_lite**:

   ```bash
   cd usbmuxd_lite && ./build.sh
   ```

## Usage

* The **imagxhci** driver must be installed and running (device
  `\\.\ImagXhci`); build/installation scripts live in the imagxhci repo.
* Pwn DFU with the driver's `xtest apwn <port>` (gaster checkm8 flow, writes
  `PWND:[checkm8]`). libirecovery and turdus_merula then see the device
  automatically.
* `irecovery.exe -q` queries the DFU device; `turdus_merula.exe -w <ipsw>` /
  `--load-shsh` etc. follow the upstream CLI (see `--help`).
* Start `usbmuxd_lite.exe 27016` for normal-mode tools:

  ```bash
  export USBMUXD_SOCKET_ADDRESS=127.0.0.1:27016
  idevice_id -l
  ```

## Known limitations / TODO

* **The full turdus_merula flow has not been verified on hardware yet.** After
  uploading iBSS, the fork waits for the device to re-enumerate in "yolo
  (checkra1n) DFU mode" with `YOLO:checkra1n` in the serial string
  (`dfu_get_yolo_checkra1n`); only the initial `PWND:[checkm8]` check has been
  relaxed so far. What the device reports after iBSS with our gaster payload
  still has to be observed on a real A9/A10.
* **Do not run `usbmuxd_lite` while `xtest apwn` is in progress** — both use
  EP0 on the same controller; the 400 ms mux probe can collide with the
  timing-sensitive SETUP stage. Start usbmuxd_lite after pwn (or during
  restore once the device is in normal mode).
* Pairing with `idevicepair` needs the "Trust This Computer?" tap on the
  device; restore does not go through lockdownd pairing.
* `AppleMobileDeviceService` usually owns 127.0.0.1:27015; pick another port
  via the argument / `USBMUXD_LITE_PORT` and point clients at it with
  `USBMUXD_SOCKET_ADDRESS`.

## Credits and license

* `idevicerestore/` — [turdus-m3rula/idevicerestore_fork](https://github.com/turdus-m3rula/idevicerestore_fork)
  (`new` branch, commit a73b9de), GNU LGPL-3.0 (`idevicerestore/COPYING`).
* `libirecovery/` — [turdus-m3rula/libirecovery](https://github.com/turdus-m3rula/libirecovery)
  (`sephaxx` branch, commit 9372472), GNU LGPL-2.1 (`libirecovery/COPYING`).
* The embedded images (`Pongo`, `sep_racer`, `cpf`, `kpf`, overlay / union
  ramdisks) belong to the turdus_merula distribution and are not included in
  this repository; `extract_blobs.py` only copies them out of a copy of the
  official binary you already have.
* `usbmuxd_lite/` — original code for this project, GPL-3.0.
* [imagxhci](https://github.com/Magpie0817/imagxhci) — GPL-3.0 kernel driver
  this port depends on.
