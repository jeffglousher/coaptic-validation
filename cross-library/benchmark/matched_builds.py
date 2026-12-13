"""Pair protocol counts and workload measurements only across identical builds."""
from collections import Counter

import blocks_view
import common_replay
from blocks_view import normalized
from scope_gate import population
from server_workloads import label
from common_refresh import STACKS
from replay import require


SCOPE=("These two campaigns used the same five Windows endpoint images. "
       "Each protocol column counts passing cells over scheduled cells in the fresh common run. "
       "The counts include offline C.1 vectors where available. The aiocoap image hash identifies Python. "
       "Pair outcomes follow the initiating client. An early sender error gives no server verdict. "
       "The separate 1 KiB Block2 campaign used two driver sockets and 64-byte blocks at 127 pairs/s.")
LIMITS=("Timing and CPU cover complete windows only. Values show medians and ranges across windows. "
        "CPU is microseconds per verified download on the server or the independent driver. "
        "The driver verifies bodies independently. The repeat has the same Coaptic binary. "
        "A lower CPU result refers to Coaptic against the named peer. "
        "Process costs include adapters. Service guarantees and retained storage differ. No ranking.")


def join(common,blocks):
    left,right=common["inputs"],blocks["inputs"]
    require(len(common["rows"])==370 and len(blocks["rows"])==6
            and {r["status"] for r in common["rows"]}=={"PASS","FAIL","BLOCKED","NOT TESTED"},
            "wrong comparison population")
    require([(r["case"],r["role"],r["actor"],r["server"]) for r in common["rows"]]==
            [slot[:4] for slot in population() if slot[-1]],"changed common schedule")
    require(left["suite"]==common["source"]==common_replay.SUITE and right["suite"]==blocks_view.SUITE
            and normalized(left)==normalized(dict(right,suite=common["source"]))
            and right["hashes"]["repeat"]==right["hashes"]["coaptic"]
            and set(right["versions"])==set(STACKS)
            and len({right["hashes"][k] for k in STACKS})==5,"mismatched common and timed images")
    rows=[]
    for actor in (*STACKS,"repeat"):
        timing,=[r for r in blocks["rows"] if r["actor"]==actor]
        require(timing["label"]==label(actor,right["versions"],right["core"])
                and all(type(timing[k]) is int and timing[k]>=0 for k in
                        ("complete","planned","verified","partial_prefix","unverified","late","prefix_late"))
                and timing["planned"]==6*3048 and timing["verified"]==timing["complete"]*3048
                and timing["verified"]+timing["partial_prefix"]+timing["unverified"]==timing["planned"]
                and 0<=timing["late"]<=timing["verified"] and 0<=timing["prefix_late"]<=timing["partial_prefix"],
                "inconsistent timing population")
        counts={}
        if actor!="repeat":
            for role,n in (("client",17),("server",17),("pair",40)):
                selection=[r for r in common["rows"] if (r["role"],r["actor"])==(role,actor)]
                require(len(selection)==n==len({(r["case"],r["server"]) for r in selection}),
                        "incomplete common role")
                counts[role]=dict(Counter(r["status"] for r in selection))
        rows.append(dict(actor=actor,sha256=left["hashes"][actor],counts=counts))
    return dict(scope=SCOPE,limits=LIMITS,rows=rows)


def markdown(doc):
    table,common,blocks=(doc[k] for k in ("comparison","refresh","current_blocks"))
    lines=["# Protocol and cost on the same five builds","",table["scope"],"",table["limits"],"",
           f"[Common run](COMMON-392.md) at {common['source']}. "
           f"[Block2 run](CURRENT-BLOCK2.md) at {blocks['inputs']['suite']}. "
           "[Detailed records](progress.json) include all attempted windows and the original failed controls. "
           "The Python interpreter, package, worker script and driver are checked separately. "
           "The two blocked aiocoap derivations passed in a separate environment. "
           "Five Go trials stopped before injection in this run. Separate controls reached the drop.","",
           "The protocol cells list passes, failures, blocked and untested in that order. "
           "The repeat only ran in the timing campaign. Prefix is verified work before interruption. "
           "Unverified includes unsent operations.","",
           "| Build | Client | Server | Pairs | Full / 6 | Verified | Late | Prefix (late) | Unverified | Scheduled p99 ms | Server µs | Driver µs | Coaptic server CPU vs peer |",
           "|---|---|---|---|---:|---:|---:|---|---:|---|---|---|---|"]
    for r in table["rows"]:
        t,=[t for t in blocks["rows"] if t["actor"]==r["actor"]]
        def cell(role):
            if not r["counts"]:
                return "—"
            return " / ".join(str(r["counts"][role].get(s,0)) for s in ("PASS","FAIL","BLOCKED","NOT TESTED"))
        def span(k,scale=1):
            return "{:.2f} [{:.2f}, {:.2f}]".format(*(v/scale for v in t[k]))
        lines.append(f"| {t['label']} | {cell('client')} | {cell('server')} | {cell('pair')} | "
                     f"{t['complete']} | {t['verified']} | {t['late']} | {t['partial_prefix']} ({t['prefix_late']}) | "
                     f"{t['unverified']} | {span('scheduled',1e6)} | {span('cpu')} | {span('driver')} | {t['direction']} |")
    return "\n".join(lines)+"\n"
