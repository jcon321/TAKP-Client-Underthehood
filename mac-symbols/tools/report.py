"""Turn matches.tsv + missing_named.tsv into the rename proposal list."""
import re, collections, os, sys
import os as _os; W = _os.environ.get('MACMATCH_WORK', _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), 'work')) + '/'
_ROOT = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), '..', '..') + '/'
OUT = sys.argv[1]
n = lambda s: re.sub(r'[^a-z0-9]', '', s.split('(')[0].lower())
mac = {}
for l in open(W + 'mac_names.tsv', encoding='latin1'):
    a, mg, d, _ = l.rstrip('\n').split('\t'); mac[int(a, 16)] = d or mg
macnames = collections.Counter(n(v) for v in mac.values())
rows = [l.rstrip('\n').split('\t') for l in list(open(_ROOT + 'decomp/eqgame.exe/index.tsv'))[1:]]
ours = {int(r[0], 16): r[1] for r in rows}
used = collections.defaultdict(list)
for a, o in ours.items(): used[n(o)].append(a)

def pretty(m):
    """Mac demangled -> (name for our list, signature)"""
    base = m.split('(')[0]
    if base.startswith('_') and '::' not in base and not base.startswith('__'): base = base[1:]
    return base, m

def tier(ph, sc):
    if ph == 'anchor': return 'high' if sc >= 2.0 else 'medium'
    if ph.startswith('prop'): return 'high' if sc >= 0.85 else 'medium'
    if ph == 'vtable': return 'medium'
    return 'seed'

renames, disagree = [], []
for l in open(W + 'matches.tsv'):
    a, b, ph, sc, why = l.rstrip('\n').split('\t'); a, b, sc = int(a, 16), int(b, 16), float(sc)
    if ph == 'seed': continue
    o = ours.get(a, '?'); m = mac[b]
    if m.startswith('sub_'): continue
    nm, sig = pretty(m)
    if n(o) == n(nm): continue
    t = tier(ph, sc)
    note = []
    if '::' in o and macnames.get(n(o)) == 1:
        disagree.append((a, o, nm, sig, t, ph, sc, why)); continue
    if used.get(n(nm)): note.append('name already on %s' % ','.join('%06x' % x for x in used[n(nm)]))
    if '::' in o and '::' in nm and o.split('::')[0] != nm.split('::')[0]: note.append('class differs')
    if nm.startswith(('__static_initialization', '_GLOBAL__', '__GLOBAL')): note.append('compiler-generated')
    renames.append((a, o, nm, sig, t, ph, sc, why, '; '.join(note)))

missing = []
for l in open(W + 'missing_named.tsv'):
    r, y, v, m, vcls = l.rstrip('\n').split('\t')
    nm, sig = pretty(m)
    vcls = vcls.split(',')
    # A Mac slot holding a base-class method, filled on the PC by a function used by a single class's vtable,
    # is that class's own override in the PC build: name it after the vtable's class.
    if '::' in nm and len(vcls) == 1 and nm.split('::')[0] != vcls[0] and vcls[0].isidentifier():
        meth = nm.split('::', 1)[1]
        nm = vcls[0] + '::' + meth; sig = vcls[0] + '::' + sig.split('::', 1)[1]
    missing.append((int(r, 16), nm, sig, 'medium' if int(v) == 1 else 'high', int(v)))

os.makedirs(OUT, exist_ok=True)
with open(OUT + '/renames.tsv', 'w') as o:
    o.write('address\tcurrent_name\tproposed_name\tmac_signature\tconfidence\tmethod\tscore\tevidence\tnotes\n')
    order = {'high': 0, 'medium': 1}
    for r in sorted(renames, key=lambda r: (order[r[4]], r[0])):
        o.write('%08x\t%s\t%s\t%s\t%s\t%s\t%.2f\t%s\t%s\n' % r)
with open(OUT + '/new_functions.tsv', 'w') as o:
    o.write('address\tproposed_name\tmac_signature\tconfidence\tvtable_votes\n')
    for r in missing: o.write('%08x\t%s\t%s\t%s\t%d\n' % r)
with open(OUT + '/disagreements.tsv', 'w') as o:
    o.write('address\tcurrent_name(real Mac symbol)\tmatcher_says\tmac_signature\tconfidence\tmethod\tscore\tevidence\n')
    for r in disagree: o.write('%08x\t%s\t%s\t%s\t%s\t%s\t%.2f\t%s\n' % r)
c = collections.Counter((r[4], 'clean' if not r[8] else 'flagged') for r in renames)
print('renames', len(renames), dict(c))
print('new functions', len(missing), collections.Counter(r[3] for r in missing))
print('disagreements', len(disagree))
