package main

// spaceprobe: reads spaceman / CIB / chunk bitmaps straight out of the iOS 12
// rootfs image (through the same UDIF on-demand backend as realprobe) to show
// how the 4.6 GB container's free space is distributed across its 36 chunks.

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"sync"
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
	DmgDataOffset int64        `json:"dmg_data_offset"`
	DataForkOff   int64        `json:"datafork_off"`
	PartitionSize int64        `json:"partition_bytes"`
	Chunks        []chunkEntry `json:"chunks"`
}

type udifBackend struct {
	f        *os.File
	cm       chunkMap
	cache    map[int][]byte
	order    []int
	maxCache int
	mu       sync.Mutex
}

func newUDIFBackend(ipsw string, cm chunkMap) (*udifBackend, error) {
	zr, err := zip.OpenReader(ipsw)
	if err != nil {
		return nil, err
	}
	var off int64
	found := false
	for _, f := range zr.File {
		if f.Name == cm.DmgEntry {
			off, err = f.DataOffset()
			if err != nil {
				return nil, err
			}
			found = true
			break
		}
	}
	zr.Close()
	if !found {
		return nil, fmt.Errorf("entry not found")
	}
	_ = off
	raw, err := os.Open(ipsw)
	if err != nil {
		return nil, err
	}
	return &udifBackend{f: raw, cm: cm, cache: map[int][]byte{}, maxCache: 384}, nil
}

func (b *udifBackend) idxFor(off int64) int {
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
	if ce.Type == 2 {
		return make([]byte, rawLen), nil
	}
	fileOff := b.cm.DmgDataOffset + b.cm.DataForkOff + int64(ce.Off)
	comp := make([]byte, ce.Len)
	if _, err := b.f.ReadAt(comp, fileOff); err != nil {
		return nil, err
	}
	if ce.Type == 1 {
		return comp, nil
	}
	zr, err := zlib.NewReader(bytes.NewReader(comp))
	if err != nil {
		return nil, err
	}
	out := make([]byte, rawLen)
	_, err = io.ReadFull(zr, out)
	zr.Close()
	return out, err
}

func (b *udifBackend) ReadAt(p []byte, off int64) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	total := 0
	for total < len(p) {
		cur := off + int64(total)
		ci := b.idxFor(cur)
		ce := b.cm.Chunks[ci]
		data, ok := b.cache[ci]
		if !ok {
			var err error
			data, err = b.loadChunk(ci)
			if err != nil {
				return total, err
			}
			b.cache[ci] = data
			b.order = append(b.order, ci)
			if len(b.order) > b.maxCache {
				delete(b.cache, b.order[0])
				b.order = b.order[1:]
			}
		}
		inChunk := cur - int64(ce.Sector*512)
		n := copy(p[total:], data[inChunk:])
		total += n
	}
	return total, nil
}

func readBlock(b *udifBackend, paddr uint64, bs uint64) []byte {
	buf := make([]byte, bs)
	if _, err := b.ReadAt(buf, int64(paddr*bs)); err != nil {
		panic(err)
	}
	return buf
}

func main() {
	raw, _ := os.ReadFile(`D:/Dev/apfs_research/apfs12_chunks.json`)
	var cm chunkMap
	_ = json.Unmarshal(raw, &cm)
	sort.Slice(cm.Chunks, func(i, j int) bool { return cm.Chunks[i].Sector < cm.Chunks[j].Sector })
	be, err := newUDIFBackend(`D:/Dev/ipsw/iPhone_7_12.0_16A366_Restore.ipsw`, cm)
	if err != nil {
		panic(err)
	}
	sb := readBlock(be, 0, 4096)
	bs := uint64(binary.LittleEndian.Uint32(sb[36:40]))
	bc := binary.LittleEndian.Uint64(sb[40:48])
	xpDescBase := binary.LittleEndian.Uint64(sb[112:120])
	xpDescIndex := binary.LittleEndian.Uint32(sb[136:140])
	xpDescLen := binary.LittleEndian.Uint32(sb[140:144])
	smOID := binary.LittleEndian.Uint64(sb[152:160])
	fmt.Printf("NXSB bs=%d blocks=%d descBase=%d descIndex=%d descLen=%d spacemanOID=%d\n", bs, bc, xpDescBase, xpDescIndex, xpDescLen, smOID)

	cpm := readBlock(be, xpDescBase+uint64(xpDescIndex), bs)
	cnt := binary.LittleEndian.Uint32(cpm[36:40])
	var smPaddr uint64
	for i := uint32(0); i < cnt; i++ {
		e := 40 + int(i)*40
		oid := binary.LittleEndian.Uint64(cpm[e+24 : e+32])
		paddr := binary.LittleEndian.Uint64(cpm[e+32 : e+40])
		if oid == smOID {
			smPaddr = paddr
		}
	}
	fmt.Printf("CPM entries=%d spaceman paddr=%d\n", cnt, smPaddr)
	sm := readBlock(be, smPaddr, bs)
	u32 := func(o int) uint32 { return binary.LittleEndian.Uint32(sm[o : o+4]) }
	u64 := func(o int) uint64 { return binary.LittleEndian.Uint64(sm[o : o+8]) }
	fmt.Printf("spaceman: block_size=%d blocks_per_chunk=%d chunks_per_cib=%d cibs_per_cab=%d\n", u32(0x20), u32(0x24), u32(0x28), u32(0x2c))
	blkCount := u64(0x30)
	chunkCount := u64(0x38)
	cibCount := u32(0x40)
	cabCount := u32(0x44)
	freeCount := u64(0x48)
	addrOff := u32(0x50)
	fmt.Printf("dev0: block_count=%d chunk_count=%d cib_count=%d cab_count=%d free_count=%d addr_offset=0x%x\n",
		blkCount, chunkCount, cibCount, cabCount, freeCount, addrOff)
	cibs := make([]uint64, 0, cibCount)
	for i := uint32(0); i < cibCount; i++ {
		o := int(addrOff) + int(i)*8
		cibs = append(cibs, binary.LittleEndian.Uint64(sm[o:o+8]))
	}
	fmt.Println("CIB paddrs:", cibs)
	type ci struct {
		addr   uint64
		blocks uint32
		free   uint32
		bitmap uint64
	}
	var infos []ci
	for _, cp := range cibs {
		cb := readBlock(be, cp, bs)
		fmt.Printf("CIB paddr=%d oid=%d type=0x%x\n", cp, binary.LittleEndian.Uint64(cb[8:16]), binary.LittleEndian.Uint32(cb[24:28]))
		for off := 40; off+32 <= len(cb); off += 32 {
			ca := binary.LittleEndian.Uint64(cb[off+8 : off+16])
			cbk := binary.LittleEndian.Uint32(cb[off+16 : off+20])
			if cbk == 0 {
				break
			}
			infos = append(infos, ci{ca, cbk, binary.LittleEndian.Uint32(cb[off+20 : off+24]), binary.LittleEndian.Uint64(cb[off+24 : off+32])})
		}
	}
	fmt.Printf("chunk_info entries=%d\n", len(infos))
	var totalFree, totalBlocks uint64
	for i, in := range infos {
		bm := readBlock(be, in.bitmap, bs)
		used := 0
		for bit := 0; bit < int(in.blocks); bit++ {
			if bm[bit/8]&(1<<(uint(bit)%8)) != 0 {
				used++
			}
		}
		free := int(in.blocks) - used
		totalFree += uint64(free)
		totalBlocks += uint64(in.blocks)
		if i < 5 || i >= len(infos)-3 || free > 20000 {
			fmt.Printf(" chunk %2d addr=%8d blocks=%5d ci_free=%5d bitmapUsed=%5d realFree=%5d bitmapPaddr=%d\n", i, in.addr, in.blocks, in.free, used, free, in.bitmap)
		}
	}
	fmt.Printf("TOTAL chunks=%d blocks=%d free=%d (%.1f MiB)\n", len(infos), totalBlocks, totalFree, float64(totalFree)*float64(bs)/1048576.0)
}
