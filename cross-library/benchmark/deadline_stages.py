"""Exploratory deadline decomposition using verified timestamps from each paced run."""
from hashlib import sha256
from html import escape
import json
import struct

import pace_replay as replay
import pace_stats
from replay import require

PACED_PIN = "0cfc39556d20ca4a0aa0813086830d1299316f4aaecb84629a08246bf1a29cf8"
LABEL = "Quiet interval and resumption"
DETAIL = ("This follow-up asks where the next planned group boundary first fell at or before a recorded timestamp. "
          "Each late reply enters exactly one column. At dispatch means the send timestamp was already late. "
          "By receive means the first late timestamp followed the client's receive call. By verification covers the "
          "remaining late replies. These stages include scheduling and client work. They cannot identify a server, "
          "network or host cause.")
LIMITS = ("Groups wait for all outstanding replies, so an earlier delay can affect later dispatches. "
          "The table includes replayed paced prefixes. If a quiet-interval window is interrupted, its prefix stays unverified. Missing scheduled replies stay separate. "
          "Counts describe the recorded runs. Different exposure, order and service guarantees rule out a ranking.")


class Stages:
    def __init__(self):
        self.dispatch = self.receive = self.verify = self.on_time = 0
        self.groups = self.late_groups = self.streaks = self.longest = self.current = 0

    def add(self,group,deadline):
        late = False
        for _,sent,received,checked,*_ in group:
            require(0 <= sent < received <= checked,"reversed reply observations")
            if sent >= deadline:
                self.dispatch += 1
            elif received >= deadline:
                self.receive += 1
            elif checked >= deadline:
                self.verify += 1
            else:
                self.on_time += 1
                continue
            late = True
        self.groups += 1
        self.late_groups += late
        self.streaks += late and not self.current
        self.current = self.current+1 if late else 0
        self.longest = max(self.longest,self.current)

    def result(self,useful,late,late_groups,groups):
        require(self.dispatch+self.receive+self.verify == late and self.on_time+late == useful
                and self.late_groups == late_groups and self.groups == groups, "deadline count mismatch")
        return dict(on_time=self.on_time,dispatch=self.dispatch,receive=self.receive,verify=self.verify,
                    streaks=self.streaks,longest=self.longest)


def classify(raw,row,shifted):
    spec = row["observation"]["spec"]
    obs = row["observation"]
    traffic = row["traffic"]
    width = spec["width"]
    packets = replay.packets(raw,spec["index"],obs["server_port"],shifted,obs.get("reason") == "group overrun")
    require(traffic["primed"] == 64 and traffic["useful"]%width == 0, "unreviewed partial group")
    timing,active = sha256(),sha256()
    warm = sorted(next(packets) for _ in range(64))
    for lane,record in enumerate(warm):
        require(record[0] == lane,"warm packet in measured traffic")
        timing.update(struct.pack("<QQQ",*record[1:4]))
    tracker = Stages()
    for i in range(0,traffic["useful"],width):
        group = [next(packets) for _ in range(width)]
        require(sorted(r[0] for r in group)==list(range(64+i,64+i+width)), "wrong timed group")
        for record in sorted(group):
            clock = struct.pack("<QQQ",*record[1:4])
            timing.update(clock)
            active.update(clock)
        tracker.add(group,replay.release(i+width,width,shifted))
    require(next(packets,None) is None,"extra deadline evidence")
    result = tracker.result(*(traffic[k] for k in ("useful","late","late_groups","groups")))
    return dict(result,timing=timing.hexdigest(),active=active.hexdigest())


def fingerprint(values):
    return sha256(json.dumps(values,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def collect(folder,campaigns):
    return [[classify(replay.read_trace(root/f"{i:03}.zlib",row["observation"]),row,bool(j))
             for i,row in enumerate(campaign["windows"])]
            for j,(root,campaign) in enumerate(zip([folder,folder/"shifted"],campaigns,strict=True))]


def record(label,actor,width,trial,wave,arm,state,traffic,stages,ref,trace):
    count = traffic["groups"]*width
    require(stages["dispatch"]+stages["receive"]+stages["verify"] == traffic["late"]
            and stages["on_time"]+traffic["late"] == count
            and 0 <= stages["longest"] <= traffic["late_groups"] <= traffic["groups"]
            and 0 <= stages["streaks"] <= traffic["late_groups"],"changed deadline assignment")
    return dict(campaign=label,server=actor,sockets=width,trial=trial,window=wave,arm=arm,state=state,
                planned=16384,observed=count,unverified=0,unobserved=16384-count,late=traffic["late"],
                groups=traffic["groups"],late_groups=traffic["late_groups"],**stages,pointer=ref,wire_sha256=trace)


def verify_histories(doc):
    # Time-only series omit payload and token identity. Identical complete
    # arrays need investigation even with distinct wire receipts.
    streams = [v for campaign in doc["deadline_stages"] for v in campaign]
    if "retention" in doc:
        streams.extend(w["traffic"] for r in doc["retention"]["runs"] for w in r["windows"])
    for key in ("timing","active"):
        require(len({s[key] for s in streams}) == len(streams),"copied timing history")
    for campaign in doc["paced"]:
        for entry in campaign["windows"]:
            obs = entry["observation"]
            shots = [obs["idle_start"],obs["idle_end"],obs["before"],*obs["samples"]]
            if "after" in obs:
                shots.append(obs["after"])
            require(all(s["at"] < s["end"] and s["server"] != s["driver"] for s in shots)
                    and any(s["server"]["cycles"] != s["driver"]["cycles"] for s in shots[2:])
                    and any(s["server"][k] != s["driver"][k] for s in shots for k in ("private","rss","peak")),
                    "ambiguous prior process history")
            if len(shots)>3:
                require(all(shots[-1][k]["cycles"] > shots[2][k]["cycles"] for k in ("driver","server")),
                        "stalled prior active counter")


def export(doc):
    verify_histories(doc)
    data = doc["deadline_stages"]
    require(fingerprint(data) == PACED_PIN,"changed prior deadline analysis")
    for n,(label,campaign,results) in enumerate(zip(pace_stats.LABELS,doc["paced"],data,strict=True)):
        for i,(r,stages) in enumerate(zip(campaign["windows"],results,strict=True)):
            obs = r["observation"]
            spec = obs["spec"]
            yield record(label,spec["actor"],spec["width"],i,1,spec["arm"],obs["status"],r["traffic"],
                         stages,f"#/paced/{n}/windows/{i}",obs["trace"])
    if "retention" in doc:
        for i,run in enumerate(doc["retention"]["runs"]):
            obs = run["observation"]
            spec = obs["spec"]
            for slot in run.get("open",[]):
                number = slot["window"]
                missing = slot["unobserved"]
                require(0 <= missing <= 16384,"invalid open count")
                yield dict(campaign=LABEL,server=spec["actor"],sockets=4,trial=i,window=number,
                           arm="interior" if spec["sampled"] else "boundaries",state=slot["state"],
                           planned=16384,observed=0,unverified=16384-missing,unobserved=missing,
                           late=None,groups=None,late_groups=None,on_time=None,dispatch=None,receive=None,
                           verify=None,streaks=None,longest=None,timing=None,active=None,pointer=f"#/retention/runs/{i}/open/{number-1}",
                           wire_sha256=obs["traces"][number-1]["sha256"])
            for n,window in enumerate(run["windows"]):
                t = window["traffic"]
                yield record(LABEL,spec["actor"],4,i,n+1,"interior" if spec["sampled"] else "boundaries",
                             obs["status"],t,dict(t["stages"],timing=t["timing"],active=t["active"]),f"#/retention/runs/{i}/windows/{n}",
                             obs["traces"][n]["sha256"])


def evidence(part,caption):
    detail = []
    for r in part:
        title = f'Trial {r["trial"]} · window {r["window"]} · arm {r["arm"]} · {r["state"]}'
        observed = (f'{r["observed"]:,} verified · {r["unverified"]:,} unverified · '
                    f'{r["unobserved"]:,} unobserved')
        if r["late"] is None:
            missed = "No deadline credit"
        else:
            missed = (f'{r["late"]:,} late replies · {r["dispatch"]:,} at dispatch · '
                      f'{r["receive"]:,} by receive · {r["verify"]:,} by verification. '
                      f'{r["late_groups"]:,} of {r["groups"]:,} groups late · '
                      f'{r["streaks"]:,} streaks · longest {r["longest"]:,}.')
        detail.append(f'<li><strong>{escape(title)}</strong><br>{observed}<br>{missed}<br>'
                      f'{escape(r["pointer"])}<br>Trace SHA-256 {escape(r["wire_sha256"])}</li>')
    return ('<details class="deadline-evidence"><summary>'+escape(caption)+
            ' · '+str(len(part))+' windows</summary><ol>'+"".join(detail)+'</ol></details>')


def groups(rows,details=False):
    for label in (*pace_stats.LABELS,LABEL):
        for width in (1,4):
            chosen = [r for r in rows if r["campaign"] == label and r["sockets"] == width]
            if not chosen:
                continue
            for actor in replay.rules.PEERS:
                part = [r for r in chosen if r["server"] == actor]
                require(len(part) == (4 if label == LABEL else 10), "missing or extra windows")
                usable = [r for r in part if r["late"] is not None]
                title = label+f" · {width} socket"+("s" if width>1 else "")
                yield [evidence(part,title+" · "+actor) if details else title,actor,
                       *[f'{sum(r[k] for r in part):,}' for k in
                         ("observed","unverified","unobserved")],
                       *[f'{sum(r[k] for r in usable):,}' if usable else "Open" for k in
                         ("late","dispatch","receive","verify")],
                       f'{max(r["longest"] for r in usable):,}' if usable else "Open"]


HEADERS = ["Schedule","Server","Verified","Unverified","Unobserved","Late","At dispatch","By receive","By verification",
           "Longest run of late groups"]


def render(doc,table):
    return ('<section id="deadlines"><h2>Where deadlines were missed</h2>'
            f'<p>{DETAIL}</p><p>{LIMITS}</p><p><a href="deadlines.csv">Each window and streak count</a>. '
            'Expand a schedule to inspect each window and evidence pointer. The longest run counts consecutive late groups within one window. Totals across arms '
            'show exposure only. Open the CSV for both arms, each interruption and each separate window.</p>'+
            table(HEADERS,groups(list(export(doc)),details=True),"Exploratory timing audit · first late timestamp per reply")+
            '</section>')


def markdown(doc):
    yield from ["","## Where deadlines were missed","",DETAIL,"",LIMITS,"",
                "The longest run counts consecutive late groups within one window. See deadlines.csv for each arm and window.",
                "","| "+" | ".join(HEADERS)+" |","|---|---|"+"---:|"*8]
    for row in groups(list(export(doc))):
        yield "| "+" | ".join(row)+" |"
    yield ""
