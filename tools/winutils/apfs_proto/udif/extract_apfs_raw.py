import json, struct, zipfile, zlib, time, os, sys

IPSW = 'D:/Dev/ipsw/iPhone_7_12.0_16A366_Restore.ipsw'
OUT = 'D:/Dev/apfs_research/rootfs12_apfs.bin'
d = json.load(open('D:/Dev/apfs_research/apfs12_chunks.json'))
chunks = d['chunks']
dmg_data_off = d['dmg_data_offset']
datafork = d['datafork_off']

zf = open(IPSW, 'rb')
out = open(OUT, 'wb')
pos = 0
t0 = time.time()
for i, c in enumerate(chunks):
    ctype, sector, count, coff, clen = c['ctype'], c['sector'], c['count'], c['coff'], c['clen']
    if ctype == 0xffffffff or count == 0:
        continue
    raw_len = count * 512
    want = sector * 512
    if want != pos:
        if want > pos:
            out.write(b'\0' * (want - pos))
            pos = want
        else:
            raise SystemExit('overlap at chunk %d' % i)
    if ctype == 2:
        out.write(b'\0' * raw_len)
    else:
        zf.seek(dmg_data_off + datafork + coff)
        comp = zf.read(clen)
        if ctype == 1:
            buf = comp
        elif ctype == 0x80000005:
            buf = zlib.decompress(comp)
        else:
            raise SystemExit('chunk type %x' % ctype)
        if len(buf) != raw_len:
            raise SystemExit('chunk %d len %d != %d' % (i, len(buf), raw_len))
        out.write(buf)
    pos += raw_len
    if i % 500 == 0:
        print('chunk', i, 'pos', pos, '%.1fs' % (time.time() - t0), flush=True)
out.close()
zf.close()
print('done', pos, 'expected', d['partition_bytes'], 'elapsed %.1fs' % (time.time() - t0))
head = open(OUT, 'rb').read(64)
print('head', head[:16].hex(), head[32:36])
