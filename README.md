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
tools/                   small standalone helpers used for the A10 tether boot
  turdusra1n.c           unified Windows entry (-D pwn / -t tether boot / -r jailbreak + bootstrap)
  imagxhci_menu.py       interactive Python menu (driver setup, pwn, tether/SHSH restore, IPSW download, boot/jailbreak)
  imagxhci_pwn.c         our A10 checkm8 module (extracted from imagxhci/tool/xtest.c, shared with merula)
  sendboot.c             send iBoot.img4 to PWND:[yolo] DFU (turdusra1n's DFU upload, no reset)
  sendpongo.c            send PongoOS to YOLO:checkra1n download mode
  tetherpongo.c          Pongo shell: sep_racer -> SEP -> kpf_tethered -> bootux
                         (--jailbreak: checkra1n_kpf + ramdisk + bootx)
  cr_upload.py           host side of checkra1n's "submit bootstrap": connect
                         device port 1337 via usbmuxd_lite and send checkra1n.dmg
  sshx.py                run commands on the jailbroken device (dropbear on usbmux port 44)
  reccmd.c / envtool.c   raw recovery-mode command / NVRAM helper
  pongo_shc.h            lz4-decode bootstrap blob (shared by the pongo senders)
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
  handle. Recovery-mode commands log their control-transfer result (visible
  with `-dd`).

### idevicerestore fork

* `src/turdus/merula.c`: `dfu_get_pwned_dfu()` accepts `PWND:[checkm8]` in
  addition to `PWND:[yolo]`, so a device pwned by gaster / `xtest apwn` is
  accepted as pwned DFU.
* `src/win_compat.h` (new) + `#ifdef _WIN32` includes: `posix_memalign()` shim
  for mingw (the callers only need 8-byte alignment and free with `free()`).
* `src/libDER/oids.h`: define `__unused` for `_WIN32` / `__MINGW32__`.
* `src/common.c`: initialise the progress mutex through `thread_once` before
  every lock. On Windows an uninitialised `CRITICAL_SECTION` crashes once the
  filesystem is already cached (no earlier `register_progress` call).
* `src/idevicerestore.c`: report the `libfragmentzip` error code when a base
  component cannot be downloaded.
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
* Recovery-mode / normal-mode USB mux is a **byte stream**: one 16 KB bulk IN
  packet may hold a whole 36-byte ACK frame followed by the next frame (or
  the head of a larger one), and a frame may span several packets. The RX
  path is now a 256 KB stream buffer sliced by `header.length` (multi-frame
  and split-frame safe, bad headers logged with hex). Previously
  "one transfer = one frame" dropped such packets, which stalled restore
  right after NORData.
* Device→host TCP data must advance `tx_ack` by the delivered payload length
  (otherwise the ACK number never moves and the device stops sending).
* ASR connect race: the device pushes the ASR `Initiate` plist within ~1 ms of
  the TCP handshake, before our `RESULT_OK` is written to the client socket.
  Each `muxconn` now has a `ready/pre` buffer; device data arriving before
  `RESULT_OK` is queued and flushed after it (libimobiledevice otherwise
  reads the plist as the connect result and fails, retrying forever).
* RX bulk-IN timeout lowered to 10 ms so `raw_pipe` (usbmux client writes)
  can grab EP0 between RX polls; frame payload raised to 48 KB. Throughput in
  restore went from ~140 KB/s to ~3.2 MB/s (3.05 GB filesystem in 16 min).

### tools (A10 tether boot helpers)

These replicate the Windows-side equivalents of `turdusra1n -D` / `-t`
(no Linux needed). Sequence on an iPhone 7 (A10, CPID 0x8010) with the
device in normal DFU:

1. `A10_TETHER=1 A10_PFFLAG_D=1 xtest.exe apwn13L 1` (imagxhci repo) ->
   `PWND:[yolo]` DFU. The two env vars apply the `turdusra1n -t` stage1
   patches (ForceDFU at 0xe2c/0xe30, patchfinder flags 0x5 -> 0xD).
2. `sendboot.exe <personalized iBoot.img4>` — DFU upload in 0x800 chunks with
   `wValue = chunk index`, trailing `dfu_xbuf` + CRC32, ZLP, then poll
   GETSTATUS until 6 -> 7 -> 8. **No USB reset** (a port reset here aborts
   iBoot and drops the device back to Recovery). Device re-enumerates as
   `YOLO:checkra1n` (PID 0x1227, iBoot "download mode").
3. `sendpongo.exe` — decompress the embedded zstd `Pongo_bin`, apply
   `patch_pongo(sigcheck=1)` + LZ4_HC with the `lz4dec` shc bootstrap, then
   `irecv_send_pongo` (0x21/1 chunks, wValue 0, CLRSTATUS). Device becomes
   PongoOS (PID 0x4141).
4. `tetherpongo.exe <signed-SEP.img4> <SEP.im4p>` — Pongo shell state machine
   reconstructed from the official `turdusra1n -t` binary (mode 0x84):
   `sep_racer`(1211568) + `modload`, `sepfw` + `sep sepfw`, `sep` payload +
   `sep payload`, `sep sep_flag 0x12`, `sep pwn`, `kpf_tethered`(92296) +
   `modload`, `kpf-tethered`, `bootux`. The device then reboots and boots the
   installed iOS (KPF applies its patchset to the 12.0 kernelcache).

Note the differences from the restore-time Pongo shell: sep_flag is `0x12`
(restore uses `7`), and the final command is `bootux` (unpatched-XNU path
with the KPF hooks active); `bootx` is only used by the `-r checkra1n`
jailbreak path.

### Jailbreak path (`turdusra1n -r` equivalent)

`tetherpongo.exe --jailbreak --verbose <signed-SEP.img4> <SEP.im4p>` replaces
the tail of the sequence with the `-r` branch: `checkra1n_kpf` + `modload`,
`checkra1n_ramdisk` + `ramdisk`, `kpf_flags 0x2`, `xargs rootdev=md0 -v`,
`xfb`, `bootx`.  Do **not** add `rd=md0`: iOS `launchd` scans `kern.bootargs`
for the literal `rd=md0` and then boots in **Restore environment** mode
(skips mount-phase/usbmuxd etc., so no USB and `/private/var/tmp/.req` is
missing).  With `rootdev=md0` only, the ramdisk payload patches the kernel,
switches to the NAND rootfs and boots normally; while booting, the
checkra1n payload listens on device `127.0.0.1:1337`.

Host side (the part the original checkra1n CLI does): start `usbmuxd_lite`
on the PC, then

    python tools/cr_upload.py 27016 checkra1n.dmg

It asks usbmuxd_lite for the device, `Connect`s to device port 1337, reads
the banner (`'B'` + 8-byte ECID; `'A'` means a valid bootstrap is already
installed) and streams the dmg (the device writes
`/private/var/tmp/checkra1n.dmg`, verifies the signature and reboots into the
loaderd stage).  `checkra1n.dmg` is the bootstrap embedded in the official
checkra1n CLI (UDIF, ~5.2 MB): in the Linux CLI ELF find the trailing `koly`
trailer, read `xmlOffset` at +216 (BE u64), locate the XML plist ending at
the trailer and cut `[xml_start - xmlOffset, koly_end)`, or just run
`python tools/extract_checkra1n_dmg.py <checkra1n-linux-cli> checkra1n.dmg`.

## Verified so far (2026-12-27)

| Piece | Test | Result |
|---|---|---|
| libirecovery backend | `irecovery -q` on iPhone 8 Plus (iPhone10,2 / d21ap, 8015) in DFU | ✅ reads CPID/ECID/Nonce/PRODUCT/MODE |
| usbmuxd_lite | `idevice_id -l` on iPhone 8 Plus (normal mode) | ✅ lists the UDID |
| usbmuxd_lite | `ideviceinfo` through mux to lockdownd (port 62078) | ✅ connects, stops at the trust prompt (pairing dialog pending on screen) |
| idevicerestore fork | builds `turdus_merula.exe` (v1.3r3), `--show-hash` | ✅ blob SHA-384 matches the official release |
| idevicerestore fork | full restore: A10 iPhone 7 (iPhone9,1) tethered **iOS 12.0 (16A366)**, pwn `apwn13L` -> `PWND:[yolo]` -> iBSS -> recovery -> yolo DFU -> PongoOS (sep_racer, SEPROM exploit, ApImg4Ticket, RestoreSEP, SEP, kpf, overlay, bootux) -> restore mode -> **3.05 GB filesystem (3.2 MB/s)**, baseband, SE firmware, all checkpoints -> `Restore Finished` / `DONE` | ✅ |
| tether boot (Windows) | A10 iPhone 7 reboot from restored iOS 12.0: `A10_TETHER=1 A10_PFFLAG_D=1 xtest apwn13L` -> `sendboot iBoot.img4` -> `YOLO:checkra1n` -> `sendpongo` -> `tetherpongo` (SEP exploit, KPF `Applied patchset in 94 ms`, `bootux`) -> device reboots into iOS 12.0 **Hello setup screen** | ✅ |
| driver 1.0.0.84 | bulk IN/OUT completion events matched to their own TRB (`EvtWaitTransferMatch`) | ✅ no more spurious 16 KB all-zero packets after multi-MB writes |
| jailbreak (Windows) | A10 iPhone 7 on the restored iOS 12.0: `apwn13L` -> `sendboot` -> `sendpongo` -> `tetherpongo --jailbreak --verbose` -> `cr_upload.py` (5.2 MB bootstrap in 1.7 s) -> device reboots -> `SSH-2.0-dropbear_2020.81` on usbmux port 44, `root/alpine` login, `/var/binpack/{loaderd_hook,Applications/loader.app}` present | ✅ |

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
   (`turdus-m3rula/libfragmentzip`), installed into the same prefix. Apply
   `patches/libfragmentzip-windows-pack.patch` first: its Windows header pushes
   `#pragma pack(1)` and never pops it, which gives `z_stream` (and any struct
   defined after the include) the wrong layout on mingw:

   ```bash
   patch -p1 < ../patches/libfragmentzip-windows-pack.patch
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
* **Unified entry (A10, new 2026-12-29)**: `turdusra1n.exe` replaces the
  manual `xtest apwn13L` -> `sendboot` -> `sendpongo` -> `tetherpongo` chain:
  * `turdusra1n.exe -D` - pwn DFU only (`PWND:[yolo]`, imagxhci pwn module,
    prints the `imagxhci` ASCII banner).
  * `turdusra1n.exe -t <iBoot.img4> -i <signed-SEP.img4> -p <SEP.im4p>` - pwn
    (tether variant: ForceDFU + sigcheck flag) -> iBoot -> Pongo ->
    SEP/kpf_tethered -> bootux. `-i` and `-p` are required; the old bundled
    12.0 `sepfw.bin`/`sep.im4p` defaults were removed.
  * `turdusra1n.exe -t <iBoot.img4> -i ... -p ... -r [-V]` - checkra1n jailbreak branch and
    automatic bootstrap upload (auto-starts `usbmuxd_lite.exe 27016`, sends
    `checkra1n.dmg` on port 1337 when the device appears).
  * A9 / other upstream options are not implemented and print
    `not implemented in this build`.
  * `turdus_merula.exe` runs the same pwn module automatically when it finds a
    plain A10 DFU device (`plain DFU detected: running imagxhci checkm8`), so
    `-o` / `-w` no longer need a manual `xtest` step; `TURDUS_NO_AUTO_PWN=1`
    disables it. It prints `Powered by imagxhci` at startup (libirecovery's
    imagxhci backend prints the same line once to stderr).
* `tools/imagxhci_menu.py` (Python 3.8+, stdlib only) wraps everything in an
  interactive console: install/uninstall/status driver, pwn, tether restore and
  SHSH restore (`-w --load-shsh`) with a numbered version list per device
  (ipsw.me IPSW download, no forced 12.0 default), device selection for the A10
  family (iPhone9,1/9,3/9,2/9,4, iPod9,1, iPad7,5/7,6), tethered boot and
  checkra1n boot. It streams all raw output and logs to `logs/`, snapshots
  per-version iBoot/signed-SEP/SEP.im4p assets from `cache/image4` into
  `boots/<ECID>/<version>/`, and refuses to boot when any of the three is
  missing instead of falling back to bundled files.
* The old standalone flow is still available: `xtest apwn13L <port>` from
  imagxhci. The older gaster `xtest apwn` (`PWND:[checkm8]`) reaches recovery
  but its iBoot still STALLs the image commands. libirecovery and
  turdus_merula see the device automatically.
* `irecovery.exe -q` queries the DFU device; `turdus_merula.exe -w <ipsw>` /
  `--load-shsh` etc. follow the upstream CLI (see `--help`).
* Start `usbmuxd_lite.exe 27016` for normal-mode tools:

  ```bash
  export USBMUXD_SOCKET_ADDRESS=127.0.0.1:27016
  idevice_id -l
  ```

## Known limitations / TODO

* A10 tethered restore to iOS 12.0 is working end to end (see table above);
  iOS 11.x tethered boot on A10 was unreliable in testing (6 attempts, 1
  success), so iOS 12+ is recommended. Upstream-flaky spots still apply: the
  SEPROM exploit and the `bootux` hand-off occasionally fail/park in PongoOS
  or fall back to recovery - reboot to DFU and retry.
* The jailbreak path stops after the checkra1n bootstrap is installed
  (dropbear SSH + `loader.app`); installing Cydia itself is done from the
  loader app on the device as usual.
* Fixed Windows-port issues found along the way: libfragmentzip's leaked
  `#pragma pack(1)` (see patches/), `prog_mutex` not initialised in
  `finalize_progress`, libirecovery event scanner and usbmuxd_lite fighting
  over EP0 (mux-active event + no EP0 polling of Pongo ports + 60 s single
  wait for no-timeout control transfers), and a re-address that cleared the
  bulk endpoint setup during restore.
* A pwned DFU device can report state 8 (`dfuMANIFEST-WAIT-RESET`) instead of
  state 2 after `xtest apwn`; `irecv_send_buffer` then aborts with "Unexpected
  state 8". One port reset / driver reopen returns it to state 2.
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

(`tools/` needs the generated blobs first: run
`python idevicerestore/src/stuff/extract_blobs.py /path/to/official/turdus_merula`
so `stuff/*_bin.c` exist; then `bash tools/build.sh`.)
