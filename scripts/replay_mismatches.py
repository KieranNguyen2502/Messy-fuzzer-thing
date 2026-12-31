"""Re-run the kept mismatches of fuzzer runs on another simulator. Usage: replay_mismatches.py "RUN_GLOB" [SIM]"""
import sys,json,glob,subprocess,os,re,tempfile
sys.dont_write_bytecode=True; sys.path.insert(0,__import__('os').environ.get('FUZZER', '/home/kieran/trigcombo/fuzzer')); import fuzz
V2=hasattr(fuzz,'HERE')         # FUZZER=~/trigcombo/fuzzer_v2 selects the second version and its runs
from concurrent.futures import ThreadPoolExecutor
def go(r):
    T=r['dir']; run=T.split('/')[-2]
    sym={n:int(v,16) for v,n in re.findall(r'^(\w+) \w (\w+)$',subprocess.run(['nm',T+'/fuzz'],capture_output=True,text=True).stdout,re.M)}
    if 'tohost' not in sym: return run,r['n'],'NO FILE (original error: %s)'%r['error'],None
    with tempfile.TemporaryDirectory() as d:
        err=''
        try: subprocess.run([f'{fuzz.ROOT}/sims/'+(sys.argv[2] if len(sys.argv)>2 else 'stock')+f'','--seed','1','+debug_disable=1',T+'/fuzz','+tb_performance_mode',f'+elf_file={T}/fuzz','+core_name=cv64a6',f'+tohost_addr={sym["tohost"]:x}'],cwd=d,stdout=open(d+'/l','w'),stderr=subprocess.STDOUT,timeout=40)
        except subprocess.TimeoutExpired: err='TIMEOUT'
        s=fuzz.events(T+'/spike.log',fuzz.SPIKE_EXC,'spike'); c=fuzz.events(d+'/trace_rvfi_hart_00.dasm',fuzz.CVA6_EXC,'cva6')
        host=sym.get('host_code',0); lo=sym['fuzz_begin']; hd=host-(lo&~0xfff) if host else 0
        m=fuzz.compare(s,c,fuzz.fp_modified(T+'/spike.log',sym['vs_handler'] if V2 else (lo+hd,sym['fuzz_end']+hd) if host else (0,0)))
    return run,r['n'],err,m
J=[r for f in glob.glob(os.path.dirname(os.path.abspath(fuzz.__file__))+'/runs/'+sys.argv[1]+'/results.jsonl') for r in map(json.loads,open(f)) if r['mismatch'] or r['error']]
with ThreadPoolExecutor(12) as p: R=list(p.map(go,J))
gone=[x for x in R if x[2].startswith('NO FILE')]; bad=[x for x in R if (x[3] or x[2]) and x not in gone]; print(len(R)-len(gone),'replayed;',len(bad),'still differ;',len(gone),'not replayed (files not kept)'); [print(x) for x in bad]
