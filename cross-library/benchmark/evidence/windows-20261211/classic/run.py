import sys,json
from pathlib import Path
import argparse
parser = argparse.ArgumentParser()
parser.add_argument("--suite-root", required=True, type=Path, help="validation checkout at df28d98")
parser.add_argument("--receipt", type=Path, default=Path(__file__).with_name("results.json"))
args = parser.parse_args()
root = args.suite_root.resolve() / "cross-library/target"
sys.path.insert(0,str(root.parents[1]/'tools/benchmark'))
import host_control as h
from development_suite import verify_prepared
from native_diagnostic import measure,digest

baseline,paths=verify_prepared(root/'prepared-3')
candidate,current=verify_prepared(root/'prepared-classic')
from receipts import check
receipt = args.receipt
stock = json.loads(receipt.read_text(encoding="utf-8"))["c_build"]
check(baseline, candidate, stock)
client=Path(paths['client'])
servers={'A':Path(paths['server']),'B':Path(current['server']),'C':root/'stock-security/Release/bench-libcoap.exe'}
hashes={k:digest(v) for k,v in servers.items()}
if not __debug__: raise RuntimeError('run without -O')
assert hashes['A']==baseline['binaries']['server']['sha256']
assert hashes['B']==candidate['binaries']['server']['sha256']
assert hashes['A']!=hashes['B']
if hashes["C"] != stock["sha256"]:
    raise ValueError("unverified stock binary")
out=root/'classic-trial'
out.mkdir()
plan=[dict(arm=arm,order=order,bytes=size,security=sec,exchange=shape,server='libcoap' if arm=='C' else 'coaptic-async') for order in ('ABCCBA','BCAACB') for size in (4096,64) for sec,shape in h.PROFILES for arm in order]
record=dict(c_build=stock,baseline=baseline,candidate=candidate,hashes=hashes,client_sha256=digest(client),plan=plan,observations=[],policy='All verified. Retain only if candidate 4096 unprotected median cycles improve beyond the baseline repeat range, no other median outside worse repeat range and no new deadline failures. Semantics and controls fixed. Otherwise reject.')
(out/'plan.json').write_text(json.dumps(record))
for i,spec in enumerate(plan):
    arm=spec['arm']
    row=dict(spec)
    try:
        raw=measure(servers[arm],client,spec['bytes'],h.OPS,h.WARMUP,1000,'spin',spec['security'],server_kind=spec['server'],rate=h.RATE,cpu_gated=True,phase_timeout_seconds=30,windows_process_cycles=True,expect_exchange=spec['exchange'],sample_idle=True)
        row['raw']=raw
        assert raw['client_sha256']==record['client_sha256'] and raw['server_sha256']==hashes[arm]
        row.update(summary=h.summarize(raw,spec),status='PASS')
    except Exception as e:
        row.update(status='FAIL',error=str(e),diagnostic=getattr(e,'diagnostic',None))
    print(i,arm,row['status'],row.get('error',''),flush=True)
    (out/f'window-{i}.json').write_text(json.dumps(row))
    record['observations'].append(row)
(out/'results.json').write_text(json.dumps(record))

if any(row["status"] != "PASS" for row in record["observations"]):
    raise SystemExit(1)
