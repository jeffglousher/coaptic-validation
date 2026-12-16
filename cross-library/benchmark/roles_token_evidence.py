"""Join the two token campaigns after replay, then remove ephemeral loopback ports."""
from replay import require
import roles_token_directions as runtime
from roles_token_directions import pairs,base
from roles_view import BUILD,fingerprint
import rs_length_audit

CLIENT_BUILD = "629e544d1f1046e8e42bffe76e5bfdbf42da0f6c146b0cb6a6e953cb0ac84f30"
DIRECTIONS = "502bceab4514523073bde621c69a59ba5f7545234dfe393bf7449e2c385650d8"
OBSERVER = "b0890611c4669a74373c89ad6bb9522b33b9347d"
SANITIZED = "dbafd592938267d2f617bd8db398a8aad2e07a92eca2ace1dc80e47a417fab42"
MATRIX = "Token directions"
BOUNDARY = "Token boundaries"
CLIENT = "Length client build"
LINKS = {CLIENT:CLIENT_BUILD,BOUNDARY:base.SEALED,MATRIX:DIRECTIONS}


def diagnostics(row):
    if row["output"]["stdout"]=="RESULT 69 "+b"wrong".hex()+"\n":
        require(row["server"]=="reference" and any(
            e["wrong"] and e["at"]<=row["output"]["first"] for e in row["events"]),
            "output attributed to missing or late wrong-token stimulus")
    if row["client"]=="coap-rs" and row["output"]["stdout"]=="TIMEOUT\n":
        require(row["output"]["first"]>=3*pairs.NS-15_625_000,"impossibly early Tokio timeout")


def aliases(windows):
    mapping = {}
    for w in windows:
        ports = w["ports"]
        for k in sorted(ports):
            ports[k]=[mapping.setdefault(p,len(mapping)+1) if p is not None else None for p in ports[k]]


def sanitize(data):
    for row in data["boundary"]["servers"]:
        aliases(e["window"] for e in row["events"])
    for row in data["boundary"]["clients"]:
        row["port"] = 1
        for e in row["events"]:
            e["peer"] = 2
    for row in data["directions"]["rows"]:
        aliases([row["window"]])
    return data


def load(stage,roles,more,previous):
    plan,_,_,prior = runtime.inputs(stage,roles,BUILD,more,CLIENT_BUILD,previous,OBSERVER)
    live = runtime.verify(more/"pairs-1",plan,DIRECTIONS,prior)
    proof = rs_length_audit.reviewed(stage,more/"matched",CLIENT_BUILD)
    data = sanitize(dict(build=proof,boundary=prior,directions=live))
    check(data)
    return data


def check(data):
    proof,prior,live = (data[k] for k in ("build","boundary","directions"))
    a,b = prior["plan"],live["plan"]
    require(a["observer"]==base.ACQUIRED and b["observer"]==OBSERVER and a["build"]==b["build"]==BUILD
            and b["previous"]==base.SEALED and b["client_build"]==CLIENT_BUILD
            and proof["revision"]==b["client_source"] and proof["files"]==b["client_files"]
            and proof["image"]==b["client"]["coap-rs"] and a["proof"]==b["proof"]
            and b["common"]==a["proof"]["images"] and a["policy"]==base.POLICY,"wrong token inputs")
    require([(r["actor"],r["profile"]) for r in prior["servers"]]==base.server.SERVERS and
            [(r["client"],r["length"]) for r in prior["clients"]]==base.CLIENTS,"boundary schedule")
    for row in prior["servers"]:
        require(base.service(row)==row["result"],"server replay")
    for row in prior["clients"]:
        # Ports participate in these ten original challenge digests. Check
        # derivation before redaction and the sealed reply/receipt again here.
        if row["result"]["status"]=="PASS":
            require(row["events"] and row["exit"]==0 and not row["killed"],"missing native completion")
            tx,rx = (bytes.fromhex(row["events"][0][k]) for k in ("tx","rx"))
            require(rx==base.boundary.reflect(tx,rx[-16:]) and
                    row["stdout"]=="RESULT 69 "+rx[-16:].hex()+"\n","client replay")
    runtime.check(live,prior["clients"]+base.original("token-1")["rows"],redacted=True)
    for row in live["rows"]:
        diagnostics(row)
    require(fingerprint(data)==SANITIZED,"changed sanitized token evidence")
