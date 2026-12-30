import struct, zlib

d = open('D:/Dev/tmp/cc_rsrc.bin', 'rb').read()
n = struct.unpack_from('<I', d, 0x104)[0]
print('len', len(d), 'total_be', hex(struct.unpack_from('>I', d, 0x100)[0]), 'nblocks', n)
base = 0x104
bad = []
tot = 0
for i in range(n):
    off, ln = struct.unpack_from('<II', d, 0x108 + i * 8)
    start = base + off
    chunk = d[start:start + ln]
    ok = len(chunk) >= 2 and chunk[0] == 0x78
    if not ok:
        bad.append((i, off, ln, chunk[:8].hex()))
    else:
        try:
            out = zlib.decompress(chunk)
            tot += len(out)
        except Exception as e:
            bad.append((i, off, ln, 'zliberr ' + str(e), chunk[:8].hex()))
print('bad count', len(bad), 'out total', tot)
for b in bad[:10]:
    print(' bad', b)
for i in range(n - 5, n):
    off, ln = struct.unpack_from('<II', d, 0x108 + i * 8)
    print('desc', i, 'off', off, 'len', ln, 'end', off + ln, 'head', d[base + off:base + off + 8].hex())
print('trailing area: data end', base + struct.unpack_from('<II', d, 0x108 + (n - 1) * 8)[0] + struct.unpack_from('<II', d, 0x108 + (n - 1) * 8)[1], 'fork len', len(d))
