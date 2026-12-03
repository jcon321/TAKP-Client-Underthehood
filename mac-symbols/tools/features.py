"""Extract per-function features from objdump output of eqgame.exe (PC) and the Mac EverQuest image.
Writes feats_pc.pkl / feats_mac.pkl: {start: {'n','strs','calls','imps','consts','floats','globals'}}"""
import re, bisect, struct, pickle, sys

import os as _os; W = _os.environ.get('MACMATCH_WORK', _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), 'work')) + '/'
_ROOT = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), '..', '..') + '/'
LIBC = set('''sprintf snprintf vsprintf _vsnprintf vsnprintf strcpy strncpy strcat strncat strlen strcmp strncmp stricmp strcasecmp
strnicmp strncasecmp memcpy memmove memset memcmp malloc free calloc realloc atoi atol atof strtol strtoul strtod sscanf
fopen fclose fread fwrite fprintf fgets fputs fseek ftell feof rand srand time localtime gmtime strftime mktime qsort strstr
strchr strrchr strtok toupper tolower isalpha isdigit isspace isalnum isupper islower sqrt sin cos tan atan atan2 acos asin
floor ceil fmod pow exp log abs labs fabs operator_new operator_delete printf puts getenv remove rename unlink stat
_ftol ftol itoa _itoa strupr _strupr strlwr _strlwr strdup _strdup sin cos'''.split())
ALIAS = {'strcasecmp': 'stricmp', 'strncasecmp': 'strnicmp', '_znwm': 'operator_new', '_znam': 'operator_new',
         '_zdlpv': 'operator_delete', '_zdapv': 'operator_delete', 'vsnprintf': '_vsnprintf', '_strupr': 'strupr',
         '_strlwr': 'strlwr', '_strdup': 'strdup', '_itoa': 'itoa', 'operator new': 'operator_new', 'operator delete': 'operator_delete'}

def normimp(n):
    n = n.split('(')[0].strip()
    n = n.lstrip('_').lower()
    if n.startswith('imp_'): n = n[4:]
    n = n.split('@')[0]
    n = ALIAS.get(n, n)
    n = ALIAS.get('_' + n, n)
    return n

LINE = re.compile(r'^\s*([0-9a-f]+):\t(\S+)\s*(.*)$')
HEX = re.compile(r'0x([0-9a-f]+)')

def build(asm, img_read, starts, text, strdata, data, impmap, crtnames):
    """img_read(addr,n)->bytes or None. starts: sorted function starts. impmap: addr->import name (IAT slot or stub).
    crtnames: function start -> normalized libc name (statically linked CRT on PC)."""
    feats = {s: {'n': 0, 'strs': [], 'calls': [], 'imps': [], 'consts': [], 'floats': [], 'globals': []} for s in starts}
    sset = set(starts)
    def in_any(v, rngs): return any(a <= v < b for a, b in rngs)
    def cstr(v):
        b = img_read(v, 200)
        if not b: return None
        e = b.find(b'\0')
        if e < 3: return None
        s = b[:e]
        if all(32 <= c < 127 or c in (9, 10, 13) for c in s):
            # require that it starts a string (previous byte is NUL) or is longish
            prev = img_read(v - 1, 1)
            if prev == b'\0' or e >= 6: return s.decode()
        return None
    cur = None; f = None
    for line in open(asm):
        m = LINE.match(line)
        if not m: continue
        a = int(m.group(1), 16); mn = m.group(2); ops = m.group(3)
        if a in sset:
            cur = a; f = feats[a]
        elif cur is None: continue
        f['n'] += 1
        if mn == 'call' or mn == 'jmp':
            mm = re.fullmatch(r'0x([0-9a-f]+)', ops.strip())
            if mm:
                t = int(mm.group(1), 16)
                if t in impmap: f['imps'].append(impmap[t])
                elif t in crtnames: f['imps'].append(crtnames[t])
                elif mn == 'call' and t in sset: f['calls'].append(t)
                continue
            mm = re.search(r'ds:0x([0-9a-f]+)\]?$', ops)
            if mm and int(mm.group(1), 16) in impmap:
                f['imps'].append(impmap[int(mm.group(1), 16)]); continue
        if mn.startswith('j') or mn == 'call': continue
        for h in HEX.finditer(ops):
            v = int(h.group(1), 16)
            pre = ops[:h.start()]
            inbr = pre.count('[') > pre.count(']')
            if in_any(v, strdata) or in_any(v, data):
                s = cstr(v) if in_any(v, strdata) and 'PTR' not in ops.split(',')[-1][:0] else None
                if s is not None and not ('PTR' in pre[pre.rfind(',') + 1:] and mn[0] == 'f'):
                    f['strs'].append(s); continue
                # float constant loads
                if 'PTR' in ops and (mn[0] == 'f' or mn.endswith(('ss', 'sd')) or mn.startswith('cvt')):
                    if 'QWORD' in ops:
                        b = img_read(v, 8)
                        if b: f['floats'].append(round(struct.unpack('<d', b)[0], 5))
                    elif 'DWORD' in ops:
                        b = img_read(v, 4)
                        if b: f['floats'].append(round(struct.unpack('<f', b)[0], 5))
                    continue
                f['globals'].append(v)
            elif not inbr and not in_any(v, text):
                if 0x100 <= v < 0xffff0000 and v not in (0xffff, 0xffffff, 0x7fffffff):
                    f['consts'].append(v)
    return feats

if __name__ == '__main__':
    which = sys.argv[1]
    if which == 'mac':
        img = open(W + 'mac.bin', 'rb').read()
        rd = lambda a, n: img[a:a + n] if 0 < a < len(img) else None
        names = {}
        for l in open(W + 'mac_names.tsv', encoding='latin1'):
            a, mg, d, _ = l.rstrip('\n').split('\t'); names[int(a, 16)] = (mg, d)
        starts = sorted(a for a in names if 0x1e70 <= a < 0x4174b0)
        impmap = {a: normimp(mg) for a, (mg, d) in names.items() if 0x434d38 <= a < 0x435a10}
        feats = build(W + 'mac.asm', rd, starts, [(0x1000, 0x4174b0)],
                      [(0x4174b0, 0x418420), (0x418420, 0x434d38), (0x47c2a0, 0x528658)],
                      [(0x47b000, 0x47c2a0), (0x528658, 0x19ef000)], impmap, {})
        pickle.dump(feats, open(W + 'feats_mac.pkl', 'wb'))
    else:
        pe = open(_ROOT + 'eqgame.exe', 'rb').read()
        secs = [(0x401000, 0x1000, 0x1e13ca), (0x5e3000, 0x1e3000, 0x17cde), (0x5fb000, 0x1fb000, 0x35000)]
        def rd(a, n):
            for va, fo, sz in secs:
                if va <= a < va + sz: return pe[fo + a - va: fo + a - va + n]
            return None
        rows = [l.rstrip('\n').split('\t') for l in list(open(_ROOT + 'decomp/eqgame.exe/index.tsv'))[1:]]
        starts = sorted(int(r[0], 16) for r in rows)
        impmap = {}
        for l in open(W + 'eqgame_names.tsv', encoding='latin1'):
            a, mg, d, _ = l.rstrip('\n').split('\t'); a = int(a, 16)
            if 0x5e3000 <= a < 0x5e3400: impmap[a] = normimp(mg)
        crt = {}
        for r in rows:
            a = int(r[0], 16); n = normimp(r[1])
            if a >= 0x5c5f00 and n in LIBC: crt[a] = n
        crt[0x5c675d] = 'operator_new'
        feats = build(W + 'pc.asm', rd, starts, [(0x401000, 0x5e3000)], [(0x5e3000, 0x5fb000), (0x5fb000, 0x630000)],
                      [(0x630000, 0x80d000)], impmap, crt)
        pickle.dump(feats, open(W + 'feats_pc.pkl', 'wb'))
    tot = {k: sum(len(v[k]) for v in feats.values()) for k in ('strs', 'calls', 'imps', 'consts', 'floats', 'globals')}
    print(which, len(feats), tot, sum(1 for v in feats.values() if v['strs']), 'funcs with strings')
