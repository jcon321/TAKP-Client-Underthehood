import re, collections, sys
import os as _os; W = _os.environ.get('MACMATCH_WORK', _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), 'work')) + '/'
_ROOT = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), '..', '..') + '/'
n=lambda s: re.sub(r'[^a-z0-9]','',s.split('(')[0].lower())
mac={}
for l in open(W+'mac_names.tsv',encoding='latin1'):
    a,mg,d,_=l.rstrip('\n').split('\t'); mac[int(a,16)]=d or mg
macnames=collections.Counter(n(v) for v in mac.values())
ours={int(l.split('\t')[0],16):l.split('\t')[1] for l in list(open(_ROOT + 'decomp/eqgame.exe/index.tsv'))[1:]}
real={a:o for a,o in ours.items() if '::' in o and macnames.get(n(o))==1}  # our name is a real, unique Mac symbol
print('our names that are real unique Mac symbols:',len(real))
st=collections.defaultdict(collections.Counter); bad=[]
for l in open(W+sys.argv[1]):
    p=l.rstrip('\n').split('\t'); a,b=int(p[0],16),int(p[1],16); ph=p[2].split('-')[0]; sc=float(p[3])
    if a in real:
        ok=n(real[a])==n(mac[b]); st[ph]['ok' if ok else 'bad']+=1
        if not ok: bad.append((a,b,p[2],sc,real[a],mac[b]))
for ph,c in st.items(): print(ph,dict(c),'precision %.1f%%'%(100*c['ok']/(c['ok']+c['bad'])))
if '-v' in sys.argv:
    for r in bad: print('%08x %08x %-12s %6.2f %-40s %s'%r)
