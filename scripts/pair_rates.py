"""How often each risky pair was reached in the measurement runs runs/det_none_* and runs/det_csr_*."""
import json,glob,collections,statistics as st,sys
sys.path.insert(0,'/home/kieran/trigcombo/fuzzer'); sys.dont_write_bytecode=True
import detectors
R='/home/kieran/trigcombo/fuzzer/runs/'
def load(k): return [[json.loads(l) for l in open(f)] for f in sorted(glob.glob(R+f'det_{k}_*/results.jsonl'))]
D={k:load(k) for k in('none','csr')}
for k,v in D.items(): print(k,[len(x) for x in v],'errors',sum(bool(t['error']) for x in v for t in x),'model wrong',sum(bool(t.get('model')) for x in v for t in x), 'tests with 0 pairs',sum(not t.get('combos') for x in v for t in x),'mean pairs',st.mean(len(t.get('combos',{})) for x in v for t in x))
print('pair | none: tests/1000 (each seed) first-hit | median dist, % within 5 | csr per 1000')
rows=[]
for p in detectors.NAMES:
    a=[sum(str(p) in t.get('combos',{}) for t in x) for x in D['none']]; c=[sum(str(p) in t.get('combos',{}) for t in x) for x in D['csr']]
    f=[next((t['n'] for t in x if str(p) in t.get('combos',{})),None) for x in D['none']]
    d=[y for x in D['none'] for t in x for y in t.get('combos',{}).get(str(p),[])]
    rows.append((sum(a),p,a,f,d,c))
for s,p,a,f,d,c in sorted(rows): print(p,detectors.NAMES[p],'|',round(s/3,1),a,f,'|',st.median(d) if d else '-',max(d) if d else '-',round(100*sum(y<=5 for y in d)/len(d)) if d else '-','|',round(sum(c)/3,1),c)
