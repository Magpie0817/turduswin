import zipfile, struct, plistlib, sys, base64

IPSW = 'D:/Dev/ipsw/iPhone_7_12.0_16A366_Restore.ipsw'
NAME = '048-09162-232.dmg'

z = zipfile.ZipFile(IPSW)
zi = z.getinfo(NAME)
f = z.open(NAME)
f.seek(-65536, 2)
tail = f.read()
i = tail.rfind(b'koly')
k = tail[i:i + 512]
xmloff, xmllen = struct.unpack('>QQ', k[216:232])
sectornum = struct.unpack('>Q', k[492:500])[0]
f.seek(xmloff, 0)
xml = f.read(xmllen)
pl = plistlib.loads(xml)
print('plist keys:', list(pl.keys()))
for key, val in pl.items():
    if isinstance(val, dict) and 'blkx' in val:
        print('=== blkx list:', len(val['blkx']))
        for idx, e in enumerate(val['blkx']):
            name = e.get('Name', '')
            data = e['Data']
            print('entry', idx, repr(name), 'data len', len(data), 'attrs', e.get('Attributes'))
            # mish header: 0x4d495348 ('mish'), version, startSector, sectorCount, dataStart, dataCount, ...
            if data[:4] == b'mish':
                magic, ver, firstsect, sectcount, datastart, datacount, compoff, complen = struct.unpack('>4sIQQQQQQ', data[:56])
                nchunks = (len(data) - 204) // 40
                print('  mish ver', ver, 'firstSector', firstsect, 'sectors', sectcount, 'dataStart', datastart, 'dataCount', datacount,
                      'compoff', compoff, 'complen', complen, 'nchunks', nchunks)
                types = {}
                total_raw = total_comp = 0
                for c in range(min(nchunks, 6)):
                    off = 204 + c * 40
                    ctype, comment, sector, count, compoff_c, complen_c = struct.unpack('>IIQQQQ', data[off:off + 40])
                    print('   chunk', c, 'type', hex(ctype), 'sector', sector, 'count', count, 'complen', complen_c)
                # aggregate types/sizes
                for c in range(nchunks):
                    ctype, comment, sector, count, compoff_c, complen_c = struct.unpack('>IIQQQQ', data[204 + c * 40:204 + c * 40 + 40])
                    types[ctype] = types.get(ctype, 0) + 1
                    total_raw += count * 512
                    total_comp += complen_c
                print('  chunk types:', {hex(kk): vv for kk, vv in types.items()}, 'raw total', total_raw, 'compressed total', total_comp)
print('sector count from koly', sectornum)
