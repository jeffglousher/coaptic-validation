"""Local readout of the two frozen PC-to-ESP32 trials. No acquisition."""
from hashlib import sha256
import json
from statistics import median

import check_ethernet
import check_lan_client
from replay import require
from review_lan import EXPECTED


def deliveries(ops, direct):
    paths = ("test","large") if direct else ("identity","test","large")
    modes = ("piggyback","separate-con") if direct else ("piggyback",)
    for path in paths:
        for mode in modes:
            rows = [o for o in ops if o["path"] == path and (not direct or o["exchange"] == mode)]
            sizes = {o["verified_bytes" if direct else "bytes"] for o in rows}
            expected = {"identity":32,"test":7,"large":2000}[path]
            require(len(rows) == 24 and sizes == {expected},
                    "LAN size or mode drift")
            ns = sorted(o["elapsed_ns"] for o in rows)
            require(all(type(v) is int and v > 0 for v in ns),"LAN duration")
            # Nearest-rank p95. Keep the median of the two central samples.
            p95 = ns[(95*len(ns)+99)//100-1]
            yield dict(path=path, mode=mode, count=len(ns), body=sizes.pop(),
                       median_ms=round(median(ns)/1e6,3), p95_ms=round(p95/1e6,3),
                       max_ms=round(ns[-1]/1e6,3))


def resources(capture):
    _, _, ready, _, end, terminal = (e[2] for e in capture["events"])
    values = dict(heap_ready=ready["heap_ready_bytes"], heap_min=end["min_b"],
                  stack_reserved=ready["stack_reserved_bytes"], stack_free=end["stack_free_b"])
    require(all(type(v) is int and v > 0 for v in values.values())
            and values["heap_min"] <= values["heap_ready"]
            and values["stack_free"] < values["stack_reserved"] == end["stack_b"]
            and type(terminal["refused"]) is int and terminal["refused"] == 0,
            "LAN device resources or refusal")
    return dict(values,refused=terminal["refused"])


def monitoring(capture, summaries):
    during = capture["health"]["during"]
    for index,label in enumerate("ABC"):
        # Each scanner snapshot reports the same three proxies in A/B/C order.
        scans = [sample[index] for _,sample in during["scanner"]]
        require(all(on is True and delta == 0 and same is True and 0 <= age <= 10
                    for on,mode,age,delta,same in scans),"scanner continuity")
        readings = during["samples"][label]
        # A probe that straddles readiness does not belong to either population.
        end = 30_000_000_000
        within = [(t,r) for t,r in readings if t-r >= 0 and t <= end]
        outside_service = sum(t < 0 or t-r > end for t,r in readings)
        crossing = len(readings) - len(within) - outside_service
        gaps = [b[0]-a[0] for a,b in zip(readings,readings[1:])]
        snapshots = sum(0 <= t <= end for t,_ in during["scanner"])
        transitions = {}
        for phase in ("deploy","restore"):
            samples = capture["transitions"][phase][index]
            transitions[phase] = [sum(v == "TimeoutError" for _,v in samples),len(samples)]
        observation = dict(proxy=label, scans=len(scans), max_age_s=round(max(s[2] for s in scans),3),
                           probes=len(readings), transitions=transitions, in_service=len(within),
                           service_scans=snapshots, outside_service=outside_service, crossing=crossing,
                           spacing_ms=round(median(gaps)/1e6,3),
                           during_ms=round(median(r for _,r in readings)/1e6,3))
        if summaries is not None:
            active,inside,other,outside,worst = summaries[label]
            require(active == 6 and other == 994 and active+other == len(readings),
                    "incomplete burst separation")
            windows = [(g["start"]+g["trace"][0][0], g["start"]+g["trace"][-1][0])
                       for g in capture["groups"]]
            require(all(0 <= lo < hi <= end for lo,hi in windows),"burst outside service")
            background = [r for t,r in within if all(t < lo or t-r > hi for lo,hi in windows)]
            require(active+len(background)==len(within),"probe overlaps burst boundary")
            observation.update(inside=active,inside_ms=inside,outside=other,outside_ms=outside,
                               background=len(background),background_ms=round(median(background)/1e6,3),
                               max_ms=worst)
        yield observation


def results(base):
    # Enforce the same two archive identities as the private aggregate reviewer.
    # Never copy arbitrary log fields, device identifiers, packets or timestamps.
    for key,digest in EXPECTED.items():
        data = json.dumps(base[key],sort_keys=True,allow_nan=False).encode()
        require(sha256(data).hexdigest()==digest,"unreviewed LAN section")
    first,second = base["ethernet_trial"],base["lan_client"]
    direct = check_ethernet.verify(first["capture"])
    relayed,probe_rows = check_lan_client.verify(second,first["capture"]["events"][3][2]["run_id"])
    probes = {label:values for label,*values in probe_rows}
    require(len(probe_rows)==3 and set(probes)==set("ABC"),"missing proxy")
    for key,ops,client in (("ethernet_trial",direct,"Python socket + aiocoap codec"),
                           ("lan_client",relayed,"Coaptic via UDP relay")):
        run = base[key]
        old = key == "ethernet_trial"
        capture = run["capture"]
        rows = list(deliveries(ops,old))
        require(sum(r["count"] for r in rows) == len(ops) == (96 if old else 72),"LAN totals")
        yield dict(id=run["id"], status=run["status"], expected=run["expected"], limits=run["limits"],
                   evidence="../results.json#/"+key, client=client,
                   source=first["client_source"] if old else second["runner"],
                   core=None if old else second["stage"]["core"]["commit"],
                   server_source=first["server_source"], timing=run["timing"], reads=rows,
                   monitoring=list(monitoring(capture,None if old else probes)),
                   proxy_status="NOT TESTED" if old else second["proxy_performance"],
                   resources=resources(capture))


def markdown(items):
    lines = ["","## Physical LAN evidence","",
             "Unprotected Ethernet on one LAN. The Windows PC used two different client paths. "
             "Only proxy C hosted ESP32 libcoap. Report the 24 relayed identity reads separately. "
             "Direct reads exclude the bracketing identity checks. The direct large replies include ETag. The relayed replies omit it. No cross-run ranking.","",
             "| Client | Path | Reply | Body B | Verified | Median ms | p95 ms | Max ms |",
             "|---|---|---|---:|---:|---:|---:|---:|"]
    for item in items:
        for r in item["reads"]:
            lines.append(f"| {item['client']} | {r['path']} | {r['mode']} | {r['body']} | {r['count']} | "
                         f"{r['median_ms']} | {r['p95_ms']} | {r['max_ms']} |")
    lines += ["","Proxy management RTT uses a separate encrypted channel. Medians cover the monitoring "
              "full monitoring interval or probes wholly inside or outside the relayed bursts. "
              "The 30 s service window starts at readiness. Of 994 outside-burst probes, only 468 "
              "are wholly inside this window. The service-only analysis is descriptive. Direct sampling "
              "cannot isolate bursts. Spacing is the median gap between probe completions. "
              "Deploy and restore show timeouts per 40 separately sampled probes across each reboot. "
              "The separate deployment identity failure is excluded from those counts.","",
              "| Trial | Proxy | Service scanner snapshots / total | Max detection age s | Service probes / total | "
              "Crossing | Spacing ms | Full monitor RTT median ms | Burst n / ms | "
              "Service outside bursts n / ms | All outside bursts n / ms | Deploy | Restore |",
              "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for item in items:
        for r in item["monitoring"]:
            split = [f"{r[k]} / {r[k+'_ms']}" if k in r else "n/a" for k in ("inside","background","outside")]
            lines.append(f"| {item['id']} | {r['proxy']} | {r['service_scans']} / {r['scans']} | "
                         f"{r['max_age_s']} | {r['in_service']} / {r['probes']} | {r['crossing']} | "
                         f"{r['spacing_ms']} | {r['during_ms']} | {split[0]} | {split[1]} | {split[2]} | "
                         f"{r['transitions']['deploy'][0]} | {r['transitions']['restore'][0]} |")
    lines += ["","No Bluetooth throughput, causal, routed, cloud or candidate qualification claim. "
              "Proxy C returned to proxy-only service after each test. Each reboot also interrupted "
              "monitoring. Reported free memory and stack figures are separate device readings. "
              "They cannot be summed or attributed to the CoAP library.",""]
    for item in items:
        v = item["resources"]
        lines += [f"* {item['id']} {item['status']}. Proxy burst performance {item['proxy_status']}. "
                  f"{item['timing']} Device 8-bit heap free at readiness {v['heap_ready']} B, minimum reported at cleanup "
                  f"{v['heap_min']} B. Task stack reserved {v['stack_reserved']} B, minimum free "
                  f"{v['stack_free']} B. Refusals {v['refused']}. See {item['evidence']}."]
    return lines+[""]
