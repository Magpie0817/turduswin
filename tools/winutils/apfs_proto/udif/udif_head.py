import zipfile, struct, plistlib, zlib, sys

IPSW = 'D:/Dev/ipsw/iPhone_7_12.0_16A366_Restore.ipsw'
NAME = '048-09162-232.dmg'
OUT = 'D:/Dev/tmp/apfs_head.bin'
MAX_BYTES = 256 * 1024 * 1024  # decompress the first 256 MiB of the APFS partition

z = zipfile.ZipFile(IPSW)
zi = z.getinfo(NAME)
f = z.open(NAME)
f.seek(-65536, 2)
tail = f.read()
i = tail.rfind(b'koly')
k = tail[i:i + 512]
xmloff, xmllen = struct.unpack('>QQ', k[216:232])
f.seek(xmloff, 0)
pl = plistlib.loads(f.read(xmllen))
blkx = pl['resource-fork']['blkx']

# find Apple_APFS entry
apfs = None
for e in blkx:
    if 'Apple_APFS' in e.get('Name', ''):
        apfs = e
        break
assert apfs is not None
data = apfs['Data']
magic, ver, firstsect, sectcount, datastart, datacount, compoff, complen = struct.unpack('>4sIQQQQQQ', data[:56])
# mish header is 204 bytes; check field layout: DataOffset at 0x18? our earlier parse worked for chunk at 204
nchunks = (len(data) - 204) // 40
chunks = []
for c in range(nchunks):
    off = 204 + c * 40
    ctype, comment, sector, count, coff, clen = struct.unpack('>IIQQQQ', data[off:off + 40])
    chunks.append((ctype, sector, count, coff, clen))

# data offset: UDIF DataForkOffset in koly at 24? read koly fields: dataForkOffset at offset 24 (8 bytes)
datafork_off = struct.unpack('>Q', k[24:32])[0]
print('apfs partition first sector', firstsect, 'sectors', sectcount, 'datafork_off', datafork_off)
print('first chunks:', chunks[:3])

out = open(OUT, 'wb')
pos = 0
written = 0
for (ctype, sector, count, coff, clen) in chunks:
    if ctype == 0xffffffff:
        break
    raw_len = count * 512
    if written >= MAX_BYTES:
        break
    if ctype == 0x7ffffffe or ctype == 0x80000004:  # comment
        continue
    if ctype == 2 or raw_len == 0:
        buf = b'\0' * raw_len
    else:
        f.seek(datafork_off + datastart + coff, 0)
        comp = f.read(clen)
        if ctype == 1:
            buf = comp
        elif ctype == 0x80000005:
            buf = zlib.decompress(comp)
        elif ctype == 0x80000006:
            import bz2
            buf = bz2.decompress(comp)
        else:
            raise Exception('chunk type %x at sector %d' % (ctype, sector))
    assert len(buf) == raw_len, (len(buf), raw_len, hex(ctype))
    # chunks are contiguous from partition start in mish (sector relative to firstsect)
    if sector * 512 != pos:
        # fill gap with zeros
        print('gap at', pos, '->', sector * 512)
        out.write(b'\0' * (sector * 512 - pos))
        pos = sector * 512
    out.write(buf)
    pos += len(buf)
    written = pos
out.close()
print('wrote', written, 'bytes to', OUT)
