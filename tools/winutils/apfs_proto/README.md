# APFS prototype (2026-12-30)

Research prototypes behind `iMag/docs/custom/APFS-WIN.md` (APFS read/write analysis
for Windows-native custom rootfs work).  They are probes, not production tools.

## Layout

- `proto/` — Go module (`module apfsproto`, Go 1.27.5):
  - `main.go` — synthetic-image test: format 64 MiB, create file/dir/xattr,
    overwrite 64 KiB, commit, Grow 64→120 MiB, reopen and verify.
  - `cmd/realprobe` — reads the real iOS 12.0 rootfs straight out of the IPSW:
    a UDIF on-demand backend (zlib chunks decompressed via `ReadAt`) feeds
    `go-filesystems/apfs` `OpenContainerFromBackend`; lists 206,509 inodes,
    reads plain files / xattr streams, and decodes decmpfs type-4 with the
    corrected parser in `type4.go`.
  - `cmd/spaceprobe` — parses NX SB → checkpoint map → spaceman → CIB →
    chunk_info bitmaps; prints free blocks per chunk (35 chunks, 378.4 MiB free).
  - `cmd/mutprobe` — writes `/imagxhci_probe.txt` into the real 4.6 GB rootfs
    with the Go library.  The library re-reads its own result, but rustyAPFS
    rejects the image (`object at block 12209 has type 0x2, expected 0x3`):
    real-image write/commit is not safe yet (single-chunk allocator).
- `udif/` — Python helpers (stdlib only):
  - `make_chunklist.py` — dump the Apple_APFS `blkx` chunk table of
    `Firmware/048-09162-232.dmg` (iOS 12.0) to `apfs12_chunks.json`.
  - `extract_apfs_raw.py` — stream-extract the 4.6 GB APFS partition to a raw file.
  - `udif_head.py`, `udif_info.py`, `an_cc_rsrc.py` — inspection / decmpfs rsrc analysis.

## Build / run

```bash
# Go 1.27.5 (D:/Dev/tools/go in the authoring environment)
export GOROOT=D:/Dev/tools/go GOPATH=D:/Dev/gopath GOFLAGS=-mod=mod GOPROXY=off
cd proto
# the checked-in go.mod has: replace github.com/go-filesystems/apfs => ../mod_apfs/...
# remove/adjust it for your checkout:
#   go mod edit -dropreplace github.com/go-filesystems/apfs && go mod tidy
go build -o realprobe.exe ./cmd/realprobe
./realprobe.exe
```

Paths in `main.go` (`D:/Dev/ipsw/...`, `D:/Dev/apfs_research/...`) are the
authoring-machine paths; edit the constants at the top of `main()`.

## Findings (short)

- Real iOS 12.0 rootfs: 4,603,252,736 B APFS container, 4096 B blocks, 35 chunks,
  one volume `Peace16A366.D10D101D20D201OS`, unencrypted, case-sensitive
  (incompat = 0), no snapshots, 206,509 inodes, 378.4 MiB free
  (chunk 0: 9.4 MiB, chunk 1: 62.7 MiB, chunk 27: 98.8 MiB).
- decmpfs type 4 (zlib in resource fork) real layout:
  `0x100` u32 BE data length; `0x104` u32 LE numBlocks; `0x108` pairs of
  (u32 LE offset, u32 LE len) relative to `0x104`; a block starting with `0xFF`
  is stored raw (marker + bytes).  `go-filesystems/apfs` assumes a different
  layout and fails on real files; `type4.go` decodes launchd (310,992 B) and
  CommCenter (26,111,456 B) to arm64 Mach-O.
- rustyAPFS v1.0.1 reads the real image fine (info/ls/cat, 26 MB CommCenter)
  but refuses writes on case-sensitive volumes ("pre-release (beta) format
  volumes are read-only"); it also keeps snapshot/sealed volumes read-only and
  has no container resize.
