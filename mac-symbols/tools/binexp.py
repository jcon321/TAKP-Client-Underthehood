import sys
def varint(b,i):
    r=s=0
    while True:
        c=b[i]; i+=1; r|=(c&0x7f)<<s; s+=7
        if c<0x80: return r,i
def parse(b,i,end):
    f={}
    while i<end:
        k,i=varint(b,i); fn,wt=k>>3,k&7
        if wt==0: v,i=varint(b,i)
        elif wt==2:
            l,i=varint(b,i); v=b[i:i+l]; i+=l
        else: return None
        f[fn]=v
    return f if i==end else None
def scan(path):
    b=open(path,'rb').read(); out={}
    i=0; n=len(b)
    while True:
        i=b.find(b'\x0a',i)
        if i<0 or i>n-4: break
        try:
            L,j=varint(b,i+1)
            if b[j]==0x08 and L<2000 and j+L<=n:
                f=parse(b,j,j+L)
                if f and 1 in f and 5 in f and isinstance(f[5],bytes):
                    out[f[1]]=(f[5].decode('latin1'), f.get(6,b'').decode('latin1'), f.get(3))
                    i=j+L; continue
        except IndexError: pass
        i+=1
    return out
if __name__=='__main__':
    import json
    d=scan(sys.argv[1])
    with open(sys.argv[2],'w') as o:
        for a in sorted(d): o.write('%08x\t%s\t%s\t%s\n'%(a,d[a][0],d[a][1],d[a][2]))
    print(len(d))
