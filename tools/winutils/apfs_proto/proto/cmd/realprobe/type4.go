package main

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
)

// decodeType4 decodes a real Apple type-4 (zlib in resource fork) payload:
//
//	0x100: u32 BE total compressed data length (relative to dataOffset+4)
//	0x104: u32 LE numBlocks
//	0x108: numBlocks * (u32 LE offset, u32 LE length); offsets relative to dataOffset+4
//	blocks: standard zlib streams
func decodeType4(rsrc []byte) ([]byte, error) {
	const dataOffset = 0x100
	if len(rsrc) < dataOffset+8 {
		return nil, fmt.Errorf("short rsrc")
	}
	if rsrc[0] != 0 || rsrc[1] != 0 || rsrc[2] != 1 || rsrc[3] != 0 {
		return nil, fmt.Errorf("no 0x100 header")
	}
	le := func(b []byte) uint32 {
		return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
	}
	n := int(le(rsrc[dataOffset+4 : dataOffset+8]))
	if n <= 0 || dataOffset+8+n*8 > len(rsrc) {
		return nil, fmt.Errorf("bad block count %d", n)
	}
	var out []byte
	for i := 0; i < n; i++ {
		d := dataOffset + 8 + i*8
		off := int(le(rsrc[d : d+4]))
		ln := int(le(rsrc[d+4 : d+8]))
		start := dataOffset + 4 + off
		end := start + ln
		if start < 0 || end > len(rsrc) {
			return nil, fmt.Errorf("block %d range out of fork", i)
		}
		chunk := rsrc[start:end]
		if len(chunk) > 0 && chunk[0] == 0xFF {
			// raw (uncompressed) block: 0xFF marker followed by verbatim bytes
			out = append(out, chunk[1:]...)
			continue
		}
		zr, err := zlib.NewReader(bytes.NewReader(rsrc[start:end]))
		if err != nil {
			return nil, fmt.Errorf("block %d: %w", i, err)
		}
		dec, err := io.ReadAll(zr)
		zr.Close()
		if err != nil {
			return nil, fmt.Errorf("block %d: %w", i, err)
		}
		out = append(out, dec...)
	}
	return out, nil
}
