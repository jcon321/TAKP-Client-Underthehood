"""Prepare inputs from ../kevr-eqmac/ida (github.com/kevrgithub/eqmac):
  mac.bin        flat memory image of the Intel Mac EverQuest client, rebuilt from EverQuest.idb (IDA 6 id1 section)
  mac_names.tsv  function names from EverQuest.BinExport
  eqgame_names.tsv  kevr's eqgame names (used for the IAT import names)
  mac_syms.pkl   full Mach-O symbol table (vtables etc.)"""
import os, struct, pickle, sys
HERE = os.path.dirname(os.path.abspath(__file__))
W = os.environ.get('MACMATCH_WORK', os.path.join(HERE, 'work')) + '/'
IDA = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '../../../kevr-eqmac/ida')
os.makedirs(W, exist_ok=True)
sys.path.insert(0, HERE)
import binexp

for src, dst in (('EverQuest.BinExport', 'mac_names.tsv'), ('eqgame.BinExport', 'eqgame_names.tsv')):
    d = binexp.scan(os.path.join(IDA, src))
    with open(W + dst, 'w') as o:
        for a in sorted(d): o.write('%08x\t%s\t%s\t%s\n' % (a, d[a][0], d[a][1], d[a][2]))
    print(dst, len(d))

# IDA 6 .idb: header -> id1 section offset at 0x0e; section = flag(1) len(8) data;
# data = 'VA*\0', ver, nseg, pagesize, npages, (start,end)*nseg, then from +0x2000 one u32 flag word per byte (low 8 bits = value)
b = open(os.path.join(IDA, 'EverQuest.idb'), 'rb').read()
id1 = struct.unpack_from('<Q', b, 0x0e)[0]; d = id1 + 9
assert b[d:d + 4] == b'VA*\0'
nseg = struct.unpack_from('<I', b, d + 8)[0]
segs = [struct.unpack_from('<II', b, d + 20 + 8 * i) for i in range(nseg)]
img = bytearray(segs[-1][1]); p = d + 0x2000
for s, e in segs:
    n = e - s
    img[s:e] = bytes(f & 0xff for f in struct.unpack_from('<%dI' % n, b, p)); p += 4 * n
open(W + 'mac.bin', 'wb').write(img)
print('mac.bin', len(img))

# Mach-O symbol table (LINKEDIT fileoff 0x528000 is mapped at 0x19ef000)
base = 0x1000
ncmds = struct.unpack_from('<I', img, base + 16)[0]; p = base + 28
for i in range(ncmds):
    cmd, cs = struct.unpack_from('<II', img, p)
    if cmd == 2: symoff, nsyms, stroff, strsize = struct.unpack_from('<4I', img, p + 8)
    p += cs
f2v = lambda o: o - 0x528000 + 0x19ef000
syms = []
for i in range(nsyms):
    sx, ty, sc, de, va = struct.unpack_from('<IBBHI', img, f2v(symoff) + 12 * i)
    s0 = f2v(stroff) + sx
    syms.append((va, ty, img[s0:img.index(b'\0', s0)].decode('latin1')))
pickle.dump({'syms': syms}, open(W + 'mac_syms.pkl', 'wb'))
print('mac symbols', len(syms))
