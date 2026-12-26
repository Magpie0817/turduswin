#!/usr/bin/env python3
"""Regenerate the embedded blob C arrays from the official turdus_merula binary.

Upstream ships only the `*_bin.h` declarations; the byte arrays are linked into
the official Linux release as zstd frames in .data. This script extracts those
frames and writes the `*_bin.c` files next to this script (they are ignored by
.gitignore).

Requires:  pip install zstandard

Usage:
    python extract_blobs.py /path/to/official/bin/turdus_merula [out_dir]

The offsets below are for turdus_merula v1.3r3 (the version this port was
developed against). `turdus_merula --show-hash` of the built binary prints the
decompressed SHA-384 of each blob and can be compared with the official
release.
"""
import os
import sys

MAP = [
    ("cpf_bin", 0x6801a0),
    ("kpf_bin", 0x680ee0),
    ("overlay_iphoneos_bin", 0x686b40),
    ("overlay_tvos_bin", 0x68b7c0),
    ("Pongo_bin", 0x690440),
    ("sep_racer_bin", 0x6a87e0),
    ("union_iphoneos_bin", 0x6ee060),
    ("union_tvos_bin", 0x6f3740),
]


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    binary = sys.argv[1]
    out_dir = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(os.path.abspath(__file__))
    try:
        import zstandard
    except ImportError:
        sys.exit("missing module: pip install zstandard")

    data = open(binary, "rb").read()
    total = 0
    for name, off in MAP:
        dctx = zstandard.ZstdDecompressor()
        obj = dctx.decompressobj()
        chunk = data[off:off + 2 * 1024 * 1024]
        raw = obj.decompress(chunk)
        assert obj.eof, name
        clen = len(chunk) - len(obj.unused_data)
        comp = data[off:off + clen]
        # round-trip check: the extracted frame must decompress to the same bytes
        assert zstandard.ZstdDecompressor().decompress(comp) == raw, name
        total += clen
        print("%-22s off=%#x clen=%d rawlen=%d" % (name, off, clen, len(raw)))
        path = os.path.join(out_dir, name + ".c")
        with open(path, "w", encoding="ascii", newline="\n") as f:
            f.write("#include <stddef.h>\n")
            f.write("unsigned char %s[] = {\n" % name)
            for i in range(0, len(comp), 24):
                row = comp[i:i + 24]
                f.write("  " + ",".join("0x%02x" % b for b in row) + ",\n")
            f.write("};\n")
            f.write("unsigned int %s_len = %d;\n" % (name, len(comp)))
    print("total compressed:", total)


if __name__ == "__main__":
    main()
