from pathlib import Path
from statistics import median
import json
import sys

root=Path(__file__).resolve().parent
sys.path.insert(0,str(root.parents[4]/'tools/benchmark'))
import host_control as h
from receipts import check
path = Path(sys.argv[1]) if len(sys.argv) == 2 else root / "results.json"
data = json.loads(path.read_text(encoding="utf-8"))
check(data["baseline"], data["candidate"], data["c_build"])
if len({json.dumps(row["raw"], sort_keys=True, allow_nan=False)
        for row in data["observations"]}) != 48:
    raise ValueError("missing or repeated window")
if data['client_sha256'] != data['baseline']['binaries']['client']['sha256']:
    raise ValueError('client identity')
for arm,build in [('A','baseline'),('B','candidate')]:
    if data['hashes'][arm]!=data[build]['binaries']['server']['sha256']:
        raise ValueError('server identity')
if data['hashes']['C'] != data['c_build']['sha256'] or len(set(data['hashes'].values()))!=3:
    raise ValueError('control identity')
expected=[dict(arm=arm,order=order,bytes=size,security=sec,exchange=shape,server='libcoap' if arm=='C' else 'coaptic-async') for order in ('ABCCBA','BCAACB') for size in (4096,64) for sec,shape in h.PROFILES for arm in order]
if data['plan'] != expected:
    raise ValueError('wrong rotation')
if len(data['observations'])!=48 or len(data['plan'])!=48:
    raise ValueError('incomplete trial')
for row,spec in zip(data['observations'],data['plan']):
    if row['status']!='PASS' or any(row[k]!=v for k,v in spec.items()):
        raise ValueError('failed trial')
    raw=row['raw']
    if raw['client_sha256']!=data['client_sha256'] or raw['server_sha256']!=data['hashes'][row['arm']]:
        raise ValueError('identity mismatch')
    if row['summary']!=h.summarize(raw,spec):raise ValueError('summary')
for n in [4096,64]:
    for sec in ['unprotected','oscore']:
        arms={}
        for arm in 'ABC':
            group=[r for r in data['observations'] if r['arm']==arm and r['bytes']==n and r['security']==sec]
            if len(group)!=4: raise ValueError('repeat count')
            cycles=[r['raw']['windows_process_cycles']['cost']['server']['cycles_per_verified_operation'] for r in group]
            cpu=[r['summary']['server_cpu_ns'] for r in group]
            p99=[r['summary']['p99_ns'] for r in group]
            missed=sum(r['summary']['missed_starts'] for r in group)
            over=sum(r['summary']['service_over_period'] for r in group)
            arms[arm]=cycles
            print(n,sec,arm,'cycles',*[round(v) for v in (min(cycles),median(cycles),max(cycles))],'CPU ns',round(median(cpu)),'p99 ns',round(median(p99)),'missed',missed,'over',over)
        print('trial delta %',round(100*(median(arms['B'])/median(arms['A'])-1),2))
