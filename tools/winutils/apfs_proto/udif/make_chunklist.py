import zipfile, struct, plistlib, json

IPSW = 'D:/Dev/ipsw/iPhone_7_12.0_16A366_Restore.ipsw'
NAME = '048-09162-232.dmg'
OUT = 'D:/Dev/apfs_research/apfs12_chunks.json'

z = zipfile.ZipFile(IPSW)
f = z.open(NAME)
f.seek(-65536, 2)
tail = f.read()
i = tail.rfind(b'koly')
k = tail[i:i + 512]
xmloff, xmllen = struct.unpack('>QQ', k[216:232])
datafork_off = struct.unpack('>Q', k[24:32])[0]
f.seek(xmloff, 0)
pl = plistlib.loads(f.read(xmllen))
blkx = pl['resource-fork']['blkx']
apfs = [e for e in blkx if 'Apple_APFS' in e.get('Name', '')][0]
data = apfs['Data']
firstsect, sectcount = struct.unpack('>QQ', data[8:24])
nchunks = (len(data) - 204) // 40
chunks = []
for c in range(nchunks):
    off = 204 + c * 40
    ctype, comment, sector, count, coff, clen = struct.unpack('>IIQQQQ', data[off:off + 40])
    chunks.append([ctype, sector, count, coff, clen])
zi = z.getinfo(NAME)
# data offset of the stored DMG inside the IPSW zip:
zf = open(IPSW, 'rb')
zf.seek(zi.header_offset + 26)
nlen, elen = struct.unpack('<HH', zf.read(4))
data_offset = zi.header_offset + 30 + nlen + elen
zf.close()
out = {
    'dmg_entry': NAME,
    'dmg_size': zi.file_size,
    'dmg_data_offset': data_offset,
    'datafork_off': datafork_off,
    'first_sector': firstsect,
    'sector_count': sectcount,
    'partition_bytes': sectcount * 512,
    'chunks': chunks,
}
json.dump(out, open(OUT, 'w'))
print('chunks', len(chunks), 'partition_bytes', sectcount * 512, 'dmg_data_offset', data_offset, 'datafork_off', datafork_off)
