"""Unranked adapter-only latency and idle counters. No attribution to the protocol core."""
from html import escape
import wait_archive as ev

LABEL="Adapter wait"
ROOT="#/adapter_wait/windows/"
FILES=("wait-windows.csv","wait-reads.csv","wait-frames.csv","wait-order.csv")
MODES={"A":"Fixed sleep","B":"Socket readiness"}
METHOD=("One Windows IPv4 loopback Coaptic server adapter, one Python reference client, unprotected UDP. "
        "One debug executable in eight fresh server processes, ordered ABBA then BAAB. The requested "
        "mode was a 2 ms sleep after polling (A) or waiting for socket readiness or the next timer (B). "
        "No socket ownership receipt or server-side mode acknowledgement was captured. Each window has two warmups, about one second "
        "idle and twelve measured 1,024 B reads. Each read has 16 sequential CON exchanges with 64 B blocks.")
TIMES=("The client time covers construction, transport, logging and verification. Nearest-rank p95 is the "
       "slowest of twelve. First is the first measured read after idle. The frozen rule required all "
       "reads to be correct, the highest B p95 below the lowest A p95 and no increase in median idle CPU "
       "fraction. These checks passed. No practical margin or confidence interval was specified.")
CPU=("Median reported idle CPU fraction was zero in each arm. Only one A interval showed an increment, "
     "15.625 ms. This is the observed unit, without an independent clock calibration. "
     "User plus system CPU samples also bracket a memory query and timer calls. "
     "The original ratio uses sleep duration. No idle CPU savings can be resolved. Private bytes, RSS and lifetime peak working "
     "set overlap. They were sampled before and after idle only. Active CPU and client costs are absent.")
SOURCES=("The adapter hash matches the recorded checkout. Cargo marked the server artifact "
         "fresh, indicating reuse. This receipt does not prove a new compilation. The recorded wire.py "
         "digest matches the Git source with 61 LF and 105 CRLF endings. Independent byte checks cover the "
         "retained messages. No library ranking or qualification follows.")
REPEAT=("The deterministic fixture repeats the same 14 wire sequences across eight distinct socket pairs. "
        "All eight timing series differ. Each of the 112 retained reads points to the 16 request and "
        "response pairs for its position. The frame export lists those 224 pairs once, with their use "
        "count. The archive has no packet timestamps or independent signatures.")
HEAD=["Window","Requested mode","First ms","Median ms","p95 ms","Timed sleep ms","Server CPU units"]


def trials(data,entry):
    for r in data["windows"]:
        i=r["index"]
        outcome=(f'12 measured reads verified. Slowest {r["p95_ns"]/1e6:.4f} ms. '
                 f'Idle {r["idle_ns"]/1e6:.4f} ms, {r["idle_ticks"]} server CPU unit{"" if r["idle_ticks"]==1 else "s"}.')
        yield entry(LABEL,"WAIT-UDP-BLOCK2","server","coaptic","reference",MODES[r["arm"]],
                    "UNRANKED",outcome,ROOT+str(i),suite=ev.RUNNER,core=ev.CORE,refs=["7959/2.4","7252/5.8.1"],
                    obligation=METHOD,expected=data["policy"]["rule"],oracle="wait_archive.verify_frames and wait_control.grade",
                    sample=f'Window {i} · arm {r["arm"]} · fixed pattern, no random seed',
                    evidence=f'evidence/windows-20261211/results.json#/wait_control/windows/{i} · canonical window SHA-256 {r["receipt"]}',
                    limits=CPU+" "+SOURCES,images={"coaptic":f"{ev.IMAGE} · adapter {ev.ADAPTER}"})


def reads(data):
    for r in data["windows"]:
        for j,elapsed in enumerate(r["reads_ns"]):
            yield dict(window=r["index"],phase="warmup" if j<2 else "measured",position=j,
                       first_after_idle=j==2,elapsed_ns=elapsed,verified_bytes=1024,datagrams=32,
                       frame_pointer=f"#/adapter_wait/templates/{j}",
                       pointer=f'{ROOT}{r["index"]}/reads_ns/{j}')


def frames(data):
    for j,group in enumerate(data["templates"]):
        for item in group:
            yield dict(position=j,**item,occurrences=len(data["windows"]),
                       pointer=f'#/adapter_wait/templates/{j}/{item["block"]}')


def windows(data):
    for r in data["windows"]:
        yield dict(**{k:v for k,v in r.items() if k not in ("reads_ns","receipt")},
                   canonical_window_sha256=r["receipt"],unit_ns=ev.TICK_NS,
                   reported_idle_cpu_fraction=r["idle_ticks"]*ev.TICK_NS/r["idle_ns"],
                   image=data["image"],checkout=data["core"],runner=data["runner"],cargo_fresh=data["cargo_fresh"],
                   adapter=data["adapter"],oracle_capture=data["inputs"]["wire.py"],oracle_git_lf=data["scripts"]["wire.py"],
                   comparison_verdict="UNRANKED",pointer=ROOT+str(r["index"]))


def exports(data,csv_text):
    series=(windows(data),reads(data),frames(data),ev.adjacent(data))
    return {file:csv_text(list(items)) for file,items in zip(FILES,series,strict=True)}


def panel(data):
    for r in data["windows"]:
        yield [str(r["index"]),MODES[r["arm"]],*[f'{r[k]/1e6:,.4f}' for k in
               ("first_ns","p50_ns","p95_ns","idle_ns")],str(r["idle_ticks"])]


def paired(data):
    values=[r["change_percent"] for r in ev.adjacent(data) if r["metric"]=="p95_ns"]
    return ("Adjacent changes in window p95, B relative to A in order, were "
            +", ".join(f"{n:+.2f}%" for n in values)+". These describe the adapter workload only.")


def render(data,table):
    links=" · ".join(f'<a href="{f}">{f}</a>' for f in FILES)
    return ('<section id="adapter-wait"><h2>Server adapter wait strategy</h2><p>'+links+'</p>'
            f'<p>{escape(METHOD)}</p><p>{escape(TIMES)}</p>'
            +table(HEAD,list(panel(data)),"1,024 B Block2 reads · measured windows in execution order")
            +"".join(f"<p>{escape(text)}</p>" for text in (paired(data),CPU,REPEAT,SOURCES))+"</section>")


def markdown(data):
    yield from ["","## Server adapter wait strategy",""," · ".join(f"[{f}]({f})" for f in FILES),
                "",METHOD,"",TIMES,"","| "+" | ".join(HEAD)+" |","|"+"---|"*len(HEAD)]
    for row in panel(data):
        yield "| "+" | ".join(row)+" |"
    yield from ["",paired(data),"",CPU,"",REPEAT,"",SOURCES,""]
