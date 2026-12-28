#!/usr/bin/env python3
"""Cut the embedded checkra1n.dmg bootstrap out of an official checkra1n CLI.

Usage:  python extract_checkra1n_dmg.py <checkra1n-linux-cli> <checkra1n.dmg>

The CLI carries the bootstrap as a plain UDIF image (HFSX, ~5.2 MB for
0.12.4).  The trailing 'koly' trailer is at the end of the embedded image;
its big-endian u64 at +216 is the offset of the XML plist relative to the
image start, so the image start = (position of the XML plist) - xmlOffset.
"""
import struct
import sys


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    src, dst = sys.argv[1], sys.argv[2]
    b = open(src, 'rb').read()
    koly = b.rfind(b'koly')
    if koly < 0:
        print('no koly trailer found')
        return 1
    xml_off = struct.unpack_from('>Q', b, koly + 216)[0]
    xml_len = struct.unpack_from('>Q', b, koly + 224)[0]
    xml_start = koly - xml_len
    while xml_start > 0 and b[xml_start - 1] != 0 and not b[xml_start:xml_start + 1].startswith(b'<'):
        xml_start -= 1
    # robust: locate the plist end right at the trailer and trust xml_len
    img_start = xml_start - xml_off
    img_end = koly + 512
    out = b[img_start:img_end]
    open(dst, 'wb').write(out)
    print('koly@%#x xml@%#x(+%#x) -> image %#x..%#x (%d bytes) -> %s'
          % (koly, xml_start, xml_len, img_start, img_end, len(out), dst))
    return 0


if __name__ == '__main__':
    sys.exit(main())
