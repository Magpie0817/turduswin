package main

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"sync"
	"time"

	apfs "github.com/go-filesystems/apfs"
)

type chunkEntry struct {
	Type   uint32 `json:"ctype"`
	Sector uint64 `json:"sector"`
	Count  uint64 `json:"count"`
	Off    uint64 `json:"coff"`
	Len    uint64 `json:"clen"`
}

type chunkMap struct {
	DmgEntry      string       `json:"dmg_entry"`
	DmgSize       int64        `json:"dmg_size"`
	DmgDataOffset int64        `json:"dmg_data_offset"`
	DataForkOff   int64        `json:"datafork_off"`
	FirstSector   uint64       `json:"first_sector"`
	SectorCount   uint64       `json:"sector_count"`
	PartitionSize int64        `json:"partition_bytes"`
	Chunks        []chunkEntry `json:"chunks"`
}

// udifBackend serves the raw APFS partition bytes by decompressing UDIF chunks
// on demand straight out of the IPSW zip (entry is stored uncompressed).
type udifBackend struct {
	f          *os.File
	cm         chunkMap
	cache      map[int][]byte
	order      []int
	maxCache   int
	mu         sync.Mutex
	zippedRead int64
	zReads     int64
	zMiss      int64
}

func newUDIFBackend(ipsw string, cm chunkMap) (*udifBackend, error) {
	zr, err := zip.OpenReader(ipsw)
	if err != nil {
		return nil, err
	}
	var entry *zip.File
	for _, f := range zr.File {
		if f.Name == cm.DmgEntry {
			entry = f
			break
		}
	}
	if entry == nil {
		return nil, fmt.Errorf("entry %s not found", cm.DmgEntry)
	}
	off, err := entry.DataOffset()
	if err != nil {
		return nil, err
	}
	zr.Close()
	base := off - cm.DmgDataOffset
	_ = base
	raw, err := os.Open(ipsw)
	if err != nil {
		return nil, err
	}
	return &udifBackend{f: raw, cm: cm, cache: make(map[int][]byte), maxCache: 384, zReads: 0, zMiss: 0}, nil
}

func (b *udifBackend) chunkIndexFor(off int64) int {
	// find last chunk with sector*512 <= off
	sec := off / 512
	lo, hi := 0, len(b.cm.Chunks)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if b.cm.Chunks[mid].Sector <= uint64(sec) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo
}

func (b *udifBackend) loadChunk(i int) ([]byte, error) {
	ce := b.cm.Chunks[i]
	rawLen := ce.Count * 512
	if ce.Type == 0xffffffff {
		return nil, io.EOF
	}
	if ce.Type == 2 {
		return make([]byte, rawLen), nil
	}
	fileOff := b.cm.DmgDataOffset + b.cm.DataForkOff + int64(ce.Off)
	comp := make([]byte, ce.Len)
	if _, err := b.f.ReadAt(comp, fileOff); err != nil {
		return nil, fmt.Errorf("read chunk %d at %d: %w", i, fileOff, err)
	}
	switch ce.Type {
	case 1:
		if int64(len(comp)) != int64(rawLen) {
			return nil, fmt.Errorf("raw chunk size mismatch")
		}
		return comp, nil
	case 0x80000005:
		zr, err := zlib.NewReader(bytes.NewReader(comp))
		if err != nil {
			return nil, err
		}
		out := make([]byte, rawLen)
		_, err = io.ReadFull(zr, out)
		zr.Close()
		if err != nil {
			return nil, err
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported chunk type 0x%x", ce.Type)
	}
}

func (b *udifBackend) ReadAt(p []byte, off int64) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	total := 0
	for total < len(p) {
		cur := off + int64(total)
		if cur >= b.cm.PartitionSize {
			return total, io.EOF
		}
		ci := b.chunkIndexFor(cur)
		ce := b.cm.Chunks[ci]
		chunkStart := int64(ce.Sector * 512)
		chunkLen := int64(ce.Count * 512)
		data, ok := b.cache[ci]
		if !ok {
			var err error
			data, err = b.loadChunk(ci)
			if err != nil {
				return total, err
			}
			b.zMiss++
			b.cache[ci] = data
			b.order = append(b.order, ci)
			if len(b.order) > b.maxCache {
				old := b.order[0]
				b.order = b.order[1:]
				delete(b.cache, old)
			}
		}
		b.zReads++
		inChunk := cur - chunkStart
		if inChunk >= chunkLen {
			return total, fmt.Errorf("offset %d beyond chunk %d (len %d)", cur, ci, chunkLen)
		}
		n := copy(p[total:], data[inChunk:])
		if int64(n) == 0 {
			return total, fmt.Errorf("zero copy at %d chunk %d inChunk %d len %d", cur, ci, inChunk, chunkLen)
		}
		total += n
	}
	return total, nil
}

func main() {
	ipsw := `D:/Dev/ipsw/iPhone_7_12.0_16A366_Restore.ipsw`
	cmPath := `D:/Dev/apfs_research/apfs12_chunks.json`
	raw, err := os.ReadFile(cmPath)
	if err != nil {
		panic(err)
	}
	var cm chunkMap
	if err := json.Unmarshal(raw, &cm); err != nil {
		panic(err)
	}
	sort.Slice(cm.Chunks, func(i, j int) bool { return cm.Chunks[i].Sector < cm.Chunks[j].Sector })
	be, err := newUDIFBackend(ipsw, cm)
	if err != nil {
		panic(err)
	}
	t0 := time.Now()
	c, err := apfs.OpenContainerFromBackend(be)
	if err != nil {
		fmt.Println("OpenContainerFromBackend ERR:", err)
		return
	}
	fmt.Printf("[open] ok in %v; volumes=%+v chunksRead=%d cached=%d\n", time.Since(t0), c.Volumes(), be.zReads, len(be.cache))
	v, err := c.OpenVolume(0)
	if err != nil {
		fmt.Println("OpenVolume ERR:", err)
		return
	}
	fmt.Printf("[volume] name=%q (%v)\n", v.Name(), time.Since(t0))
	snaps, err := v.ListSnapshots()
	fmt.Printf("[snapshots] n=%d err=%v\n", len(snaps), err)

	t1 := time.Now()
	inodes, err := v.ListInodes()
	if err != nil {
		fmt.Println("ListInodes ERR:", err)
	} else {
		fmt.Printf("[inodes] count=%d in %v (chunksRead=%d zMiss=%d cache=%d)\n", len(inodes), time.Since(t1), be.zReads, be.zMissing(), len(be.cache))
		dirs, files := 0, 0
		byParent := map[uint64][]apfs.Inode{}
		for _, in := range inodes {
			if in.IsDir {
				dirs++
			} else {
				files++
			}
			byParent[in.ParentID] = append(byParent[in.ParentID], in)
		}
		fmt.Printf("[inodes] dirs=%d files=%d rootChildren=%d\n", dirs, files, len(byParent[1]))
		// top-level names
		for _, in := range byParent[1] {
			fmt.Printf("   /%s dir=%v size=%d id=%d\n", in.Name, in.IsDir, in.Size, in.ID)
		}
		targets := map[string]bool{
			"SystemVersion.plist": true,
			"CommCenter":          true,
			"launchd":             true,
			"SpringBoard":         true,
			"Mav16":               true,
		}
		seen := map[string]bool{}
		for _, in := range inodes {
			if targets[in.Name] && !seen[in.Name] {
				seen[in.Name] = true
				fmt.Printf("[found] id=%d parent=%d name=%s dir=%v mode=%o size=%d\n", in.ID, in.ParentID, in.Name, in.IsDir, in.Mode, in.Size)
				attrs, aerr := v.ListXAttrs(in)
				fmt.Printf("   xattrs: n=%d err=%v\n", len(attrs), aerr)
				for _, a := range attrs {
					vl := len(a.EmbeddedValue)
					if a.StreamSize > 0 {
						vl = int(a.StreamSize)
					}
					fmt.Printf("     xattr %q len=%d stream=%v\n", a.Name, vl, a.StreamSize > 0)
					if a.Name == "com.apple.decmpfs" && len(a.EmbeddedValue) >= 16 {
						b := a.EmbeddedValue
						ct := uint32(b[4]) | uint32(b[5])<<8 | uint32(b[6])<<16 | uint32(b[7])<<24
						sz := uint64(0)
						for i := 0; i < 8; i++ {
							sz |= uint64(b[8+i]) << (8 * i)
						}
						fmt.Printf("     decmpfs magic=%q type=%d usize=%d raw=%x\n", string(b[:4]), ct, sz, b)
					}
					if a.Name == "com.apple.ResourceFork" && a.StreamSize > 0 && (in.Name == "CommCenter" || in.Name == "launchd") {
						st, serr := v.ReadXAttrStream(a)
						fmt.Printf("     ResourceFork stream len=%d err=%v\n", len(st), serr)
						if serr == nil && len(st) > 0x140 {
							n := 0x140
							if len(st) < n {
								n = len(st)
							}
							fmt.Printf("     head00=%x\n", st[:32])
							fmt.Printf("     head100=%x\n", st[0x100:n])
							if out, derr := decodeType4(st); derr == nil {
								pre := out
								if len(pre) > 8 {
									pre = pre[:8]
								}
								fmt.Printf("     manual type4 decode: len=%d head=%x\n", len(out), pre)
							} else {
								fmt.Printf("     manual type4 decode err: %v\n", derr)
							}
							if in.Name == "CommCenter" {
								_ = os.WriteFile(`D:/Dev/tmp/cc_rsrc.bin`, st, 0644)
							}
						}
					}
				}
				data, rerr := v.ReadFile(in)
				fmt.Printf("   ReadFile: len=%d err=%v\n", len(data), rerr)
				t2 := time.Now()
				d2, e2 := v.ReadFileTransparent(in)
				fmt.Printf("   ReadFileTransparent: len=%d err=%v (%v)\n", len(d2), e2, time.Since(t2))
				if e2 == nil && len(d2) > 16 {
					fmt.Printf("   head=%q\n", string(d2[:16]))
				}
			}
		}
	}
	fmt.Printf("[stats] zlibChunkLoads=%d totalChunks=%d\n", be.zMissing(), len(cm.Chunks))
}

func (b *udifBackend) zMissing() int { return int(b.zMiss) }
