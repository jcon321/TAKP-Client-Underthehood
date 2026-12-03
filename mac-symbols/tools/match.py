"""Match eqgame.exe functions to Mac EverQuest functions.
Phase 1: anchors from rare shared strings / constants / floats (idf-weighted, mutual best + margin).
Phase 2: call-graph propagation (callee/caller neighbourhoods of matched pairs), iterated.
Output: matches.tsv (pc_addr, mac_addr, phase, score, evidence)."""
import pickle, collections, math, re

import os as _os; W = _os.environ.get('MACMATCH_WORK', _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), 'work')) + '/'
_ROOT = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), '..', '..') + '/'
P = pickle.load(open(W + 'feats_pc.pkl', 'rb'))
M = pickle.load(open(W + 'feats_mac.pkl', 'rb'))

def fix(fs):
    for v in fs.values():
        v['imps'] = [i.split('$')[0] for i in v['imps']]
        v['calls_u'] = list(dict.fromkeys(v['calls']))
fix(P); fix(M)

def callers(fs):
    c = collections.defaultdict(set)
    for a, v in fs.items():
        for t in v['calls_u']: c[t].add(a)
    return c
PC_CALLERS, MAC_CALLERS = callers(P), callers(M)

KINDS = {'strs': 3.0, 'consts': 1.0, 'floats': 0.5}
def keyed(v):
    out = set()
    for k in KINDS:
        for x in v[k]: out.add((k, x))
    return out
PK = {a: keyed(v) for a, v in P.items()}
MK = {a: keyed(v) for a, v in M.items()}
dfP = collections.Counter(f for s in PK.values() for f in s)
dfM = collections.Counter(f for s in MK.values() for f in s)

def fweight(f):
    dp, dm = dfP[f], dfM[f]
    if dp == 0 or dm == 0: return 0.0
    base = KINDS[f[0]]
    if f[0] == 'consts' and f[1] < 0x400: base *= 0.3
    if f[0] == 'strs' and len(f[1]) < 6: base *= 0.5
    return base / (dp * dm) ** 0.75

def imp_sim(a, b):
    ca, cb = collections.Counter(P[a]['imps']), collections.Counter(M[b]['imps'])
    inter = sum((ca & cb).values()); uni = sum((ca | cb).values())
    return inter / uni if uni else 0.5

def size_sim(a, b):
    na, nb = P[a]['n'], M[b]['n']
    return min(na, nb) / max(na, nb, 1)

def feat_score(a, b):
    sh = PK[a] & MK[b]
    return sum(fweight(f) for f in sh), sh

matched_p, matched_m, ev = {}, {}, {}

def accept(a, b, phase, score, why):
    matched_p[a] = b; matched_m[b] = a; ev[a] = (phase, score, why)

# ---------- phase 0: seeds = our names that are exact unique Mac symbols ----------
import sys
FOLD = int(sys.argv[1]) if len(sys.argv) > 1 else -1   # -1: all seeds; 0/1: half the seeds (cross-validation)
OUT = sys.argv[2] if len(sys.argv) > 2 else 'matches.tsv'
_n = lambda s: re.sub(r'[^a-z0-9]', '', s.split('(')[0].lower())
_mac = {}
for l in open(W + 'mac_names.tsv', encoding='latin1'):
    a, mg, d, _ = l.rstrip('\n').split('\t'); _mac[int(a, 16)] = d or mg
_byname = collections.defaultdict(list)
for a, v in _mac.items():
    if a in M: _byname[_n(v)].append(a)
for l in list(open(_ROOT + 'decomp/eqgame.exe/index.tsv'))[1:]:
    a, o = l.split('\t')[:2]; a = int(a, 16)
    if '::' not in o or a not in P: continue
    c = _byname.get(_n(o), [])
    if len(c) == 1 and c[0] not in matched_m and (FOLD < 0 or (a * 2654435761 >> 7) % 2 == FOLD):
        if size_sim(a, c[0]) >= 0.25: accept(a, c[0], 'seed', 9.99, 'name')
print('seeds', len(matched_p))

# ---------- phase 1: anchors ----------
inv = collections.defaultdict(list)
for b, s in MK.items():
    for f in s:
        if dfM[f] <= 6: inv[f].append(b)
cand = collections.defaultdict(float)
for a, s in PK.items():
    for f in s:
        if dfP[f] <= 6 and f in inv:
            w = fweight(f)
            for b in inv[f]: cand[(a, b)] += w
best_p = collections.defaultdict(list); best_m = collections.defaultdict(list)
for (a, b), sc in cand.items():
    sc *= (0.5 + 0.5 * size_sim(a, b)) * (0.6 + 0.4 * imp_sim(a, b))
    cand[(a, b)] = sc
    best_p[a].append((sc, b)); best_m[b].append((sc, a))
for d in (best_p, best_m):
    for k in d: d[k].sort(reverse=True)
def strong_anchor(a, b, sc, thr):
    if sc < thr: return False
    bp, bm = best_p[a], best_m[b]
    if bp[0][1] != b or bm[0][1] != a: return False
    s2 = max(bp[1][0] if len(bp) > 1 else 0, bm[1][0] if len(bm) > 1 else 0)
    return sc >= 1.5 * s2 + 0.2
for (a, b), sc in sorted(cand.items(), key=lambda x: -x[1]):
    if a in matched_p or b in matched_m: continue
    if (best_p[a][0][1] in matched_m) or (best_m[b][0][1] in matched_p): pass
    if strong_anchor(a, b, sc, 1.0):
        _, sh = feat_score(a, b)
        why = '; '.join(sorted((repr(x[1])[:40] if x[0] == 'strs' else (hex(x[1]) if x[0] == 'consts' else 'f%s' % x[1]))
                               for x in sh)[:4])
        accept(a, b, 'anchor', sc, why)
print('anchors', len(matched_p))

# ---------- phase 2: propagation ----------
def struct_sim(a, b):
    """similarity of an unmatched pair using everything we know"""
    fs, _ = feat_score(a, b)
    s = 0.35 * size_sim(a, b) + 0.25 * imp_sim(a, b)
    # callees already matched
    ca, cb = P[a]['calls_u'], M[b]['calls_u']
    mc = sum(1 for x in ca if x in matched_p and matched_p[x] in cb)
    bad = sum(1 for x in ca if x in matched_p and matched_p[x] not in cb and len(cb) > 0)
    nc = min(len(ca), len(cb)) / max(len(ca), len(cb), 1)
    s += 0.15 * nc + 0.25 * (mc / max(len(ca), len(cb), 1))
    s += min(fs, 2.0) * 0.4
    # callers already matched
    pa, pb = PC_CALLERS.get(a, ()), MAC_CALLERS.get(b, ())
    mcl = sum(1 for x in pa if x in matched_p and matched_p[x] in pb)
    s += 0.2 * mcl / max(len(pa), len(pb), 1)
    s -= 0.1 * bad
    return s

def neighbour_pairs(a, b):
    """candidate (pc, mac) pairs from the callee lists (order-aligned) and caller sets of a matched pair"""
    out = []
    ca = [x for x in P[a]['calls_u']]; cb = [x for x in M[b]['calls_u']]
    # split by matched anchors in order
    gp, gm = [], []
    gaps = []
    i = j = 0
    posb = {x: k for k, x in enumerate(cb)}
    anchors = [(k, posb[matched_p[x]]) for k, x in enumerate(ca) if x in matched_p and matched_p[x] in posb]
    # keep increasing subsequence of anchors
    lis = []
    for k, l in anchors:
        if not lis or l > lis[-1][1]: lis.append((k, l))
    prev = (-1, -1)
    for k, l in lis + [(len(ca), len(cb))]:
        gaps.append(([x for x in ca[prev[0] + 1:k] if x not in matched_p], [y for y in cb[prev[1] + 1:l] if y not in matched_m]))
        prev = (k, l)
    for xs, ys in gaps:
        for x in xs:
            for y in ys: out.append((x, y, 'callee', len(xs) == 1 and len(ys) == 1))
    pa = [x for x in PC_CALLERS.get(a, ()) if x not in matched_p]
    pb = [y for y in MAC_CALLERS.get(b, ()) if y not in matched_m]
    if len(pa) <= 12 and len(pb) <= 12:
        for x in pa:
            for y in pb: out.append((x, y, 'caller', len(pa) == 1 and len(pb) == 1))
    return out

def propagate():
    rnd = 0
    while True:
        rnd += 1
        scores = {}
        for a, b in list(matched_p.items()):
            for x, y, kind, single in neighbour_pairs(a, b):
                if P[x]['n'] < 4 or M[y]['n'] < 4: continue
                s = struct_sim(x, y) + (0.15 if single else 0)
                k = (x, y)
                if k not in scores or scores[k][0] < s: scores[k] = (s, kind, a)
        bp = collections.defaultdict(list); bm = collections.defaultdict(list)
        for (x, y), (s, kind, a) in scores.items():
            bp[x].append((s, y)); bm[y].append((s, x))
        for d in (bp, bm):
            for k in d: d[k].sort(reverse=True)
        added = 0
        for (x, y), (s, kind, a) in sorted(scores.items(), key=lambda t: -t[1][0]):
            if x in matched_p or y in matched_m: continue
            if bp[x][0][1] != y or bm[y][0][1] != x: continue
            s2 = max(bp[x][1][0] if len(bp[x]) > 1 else 0, bm[y][1][0] if len(bm[y]) > 1 else 0)
            if s >= 0.62 and s - s2 >= 0.08:
                accept(x, y, 'prop-' + kind, s, 'via %06x' % a); added += 1
        print('round', rnd, 'added', added, 'total', len(matched_p))
        if added == 0 or rnd > 30: break

    return rnd


# ---------- vtables ----------
import struct as _st
_img = open(W + 'mac.bin', 'rb').read()
_syms = pickle.load(open(W + 'mac_syms.pkl', 'rb'))['syms']
_symaddrs = sorted(set(v for v, t, nm in _syms if v))
import bisect as _bs
_pure = {a for a, (v) in _mac.items() if 'pure_virtual' in v}
def _mac_vt(addr):
    nxt = _symaddrs[_bs.bisect_right(_symaddrs, addr)] if _bs.bisect_right(_symaddrs, addr) < len(_symaddrs) else addr + 4000
    out = []; p = addr + 8
    while p < nxt:
        v = _st.unpack_from('<I', _img, p)[0]
        if 0x1e70 <= v < 0x4174b0 or v in _pure: out.append(v if v in M else None); p += 4
        else: break
    return out
MAC_VT = {nm: _mac_vt(v) for v, t, nm in _syms if nm.startswith('__ZTV') and v}
MAC_VT = {k: v for k, v in MAC_VT.items() if len(v) >= 2}
_pe = open(_ROOT + 'eqgame.exe', 'rb').read()
def _pc_rd(a):
    for va, fo, sz in ((0x5e3000, 0x1e3000, 0x17cde), (0x5fb000, 0x1fb000, 0x35000)):
        if va <= a < va + sz - 4: return _st.unpack_from('<I', _pe, fo + a - va)[0]
    return None
_vt_starts = set()
for line in open(W + 'pc.asm'):
    mm = re.search(r'mov\s+DWORD PTR \[e[a-z]{2}\],0x(5[ef][0-9a-f]{4})$', line)
    if mm: _vt_starts.add(int(mm.group(1), 16))
PC_VT = {}
PC_VT_RAW = {}
PC_VT_MISSING = set()
for a in _vt_starts:
    out = []; p = a
    while True:
        v = _pc_rd(p)
        if v is None or not (0x401000 <= v < 0x5e3000) or (p != a and p in _vt_starts): break
        out.append(v if v in P else None); p += 4
        if v not in P: PC_VT_MISSING.add(v)
    if len(out) >= 2:
        PC_VT[a] = out
        PC_VT_RAW[a] = [_pc_rd(a + 4 * i) for i in range(len(out))]
print('vtables: pc', len(PC_VT), 'mac', len(MAC_VT), 'pc vtable targets missing from index', len(PC_VT_MISSING))
open(W + 'pc_vt_missing.txt', 'w').write('\n'.join('%08x' % x for x in sorted(PC_VT_MISSING)))

def _dedup_dtor(lst):
    """GCC emits two destructor slots (complete + deleting); MSVC one. Drop the first of an adjacent D1/D0 pair."""
    out = []
    for i, x in enumerate(lst):
        if x is not None and i + 1 < len(lst) and lst[i + 1] is not None and '~' in _mac.get(x, '') and '~' in _mac.get(lst[i + 1], ''):
            continue
        out.append(x)
    return out
MAC_VT = {k: _dedup_dtor(v) for k, v in MAC_VT.items()}

MISSING_VOTES = collections.defaultdict(collections.Counter)
MISSING_CLS = collections.defaultdict(set)
def vtable_phase():
    MISSING_VOTES.clear(); MISSING_CLS.clear()
    votes = collections.defaultdict(collections.Counter)
    # pair vtables: share many matched slots at the same index
    pairs = {}
    for pa, pl in PC_VT.items():
        best = (0, None)
        for mn, ml in MAC_VT.items():
            if abs(len(ml) - len(pl)) > max(8, len(pl) // 3): continue
            sc = sum(1 for k, x in enumerate(pl) if x is not None and x in matched_p and matched_p[x] in ml)
            same_idx = sum(1 for k, x in enumerate(pl) if k < len(ml) and x is not None and x in matched_p and matched_p[x] == ml[k])
            # prefer slots unique to the class (overrides) – they identify the class
            sc = sc + same_idx
            if sc > best[0]: best = (sc, mn)
        if best[0] >= 4: pairs[pa] = best[1]
    for pa, mn in pairs.items():
        pl, ml = PC_VT[pa], MAC_VT[mn]
        posm = {}
        for k, y in enumerate(ml):
            if y is not None: posm.setdefault(y, k)
        anchors = [(k, posm[matched_p[x]]) for k, x in enumerate(pl) if x is not None and x in matched_p and matched_p[x] in posm]
        lis = []
        for k, l in anchors:
            if not lis or (l > lis[-1][1] and k > lis[-1][0]): lis.append((k, l))
        prev = (-1, -1)
        raw = PC_VT_RAW[pa]
        for k, l in lis + [(len(pl), len(ml))]:
            g1, g2 = pl[prev[0] + 1:k], ml[prev[1] + 1:l]
            if len(g1) == len(g2):
                for r, y in zip(raw[prev[0] + 1:k], g2):
                    if y is not None and r in PC_VT_MISSING: MISSING_VOTES[r][y] += 1; MISSING_CLS[r].add(mn)
                for x, y in zip(g1, g2):
                    if y is not None and x is not None: votes[x][y] += 1
                    elif x is None and y is not None: pass
            prev = (k, l)
    added = 0
    for x, c in votes.items():
        if x in matched_p: continue
        (y, v), *rest = c.most_common()
        if rest or y in matched_m: continue        # every vtable must agree
        if P[x]['n'] <= 3 and M[y]['n'] <= 3: continue   # trivial stubs: skip
        if size_sim(x, y) < 0.2: continue
        accept(x, y, 'vtable', float(v), 'slot votes'); added += 1
    print('vtable pairs', len(pairs), 'added', added)
    return added

while True:
    propagate()
    if vtable_phase() == 0: break

with open(W + OUT, 'w') as o:
    for a in sorted(matched_p):
        ph, sc, why = ev[a]
        o.write('%08x\t%08x\t%s\t%.2f\t%s\n' % (a, matched_p[a], ph, sc, why))
with open(W + 'missing_named.tsv', 'w') as o:
    for r, c in sorted(MISSING_VOTES.items()):
        (y, v), *rest = c.most_common()
        if not rest:
            cls = sorted(set(re.sub(r'^__ZTV\d+', '', c) for c in MISSING_CLS[r]))
            o.write('%08x\t%08x\t%d\t%s\t%s\n' % (r, y, v, _mac[y], ','.join(cls)))
