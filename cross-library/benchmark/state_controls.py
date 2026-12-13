"""Cross-check the remaining native client and volatile replay trials."""
import observe_capacity
import observe_go
import tagged_client
import tag_overlap
import observe_more
import replay_effects
from replay import require
import watch_client
import watch_rs

PINS = {
    "tag-pairs-1": ("a0da646725b02b6741995e9bdae4fd38ed25c7facc52e82d0bd1cb930c2343a2",
                    "5f195dad656ec1e5db03a007c9aab4ca4b22d56c"),
    "go-observe-1": ("dd208de611f4b651f2cec007d2a7fc7ebe7f8e73fdd77e7d63eddd69a6e16008",
                     "e3372b4c7237d185bb53fbd8aef7f36dc5fdb380"),
    "rs-watch-1": ("c1a172db1497302ddc3045924e3a3bcdfed321c3b0eaf7b587c2f429d34bea94",
                   "a257c0cc900f8b9776e0a3cc4363ccba28089fa4"),
    "capacity-1": ("77e2eb8f911f673f725eed59449184512e44326d4ade3feb21dbeeb29255d866",
                   "eacc78b2c6ba0054652a37addc13d72c78db7c88"),
    "tagged-1": ("7627450f5636d791677c84e5d74577f61a82bf655d0c2859f5b629eb64cb8746",
                 "1e83f48afcceffccc0feec3b8b2a3e7e9f230899"),
    "observe-more-1": ("cd9afd1a455ce714878e9d0bc360229ea9950bb443f7eac29fec4202007b605c",
                       "9ee48a5e60409f923f518e5143a05275ca89029d"),
    "observe-watch-1": ("7c56a17adac5dbae8d51a3b0f056a481eb49abfe416daf2a03e121f9dba0b4c0",
                        "17292eb02cbaf9db2de512f235081f3e867054ad"),
    "effects-1": ("f4010e3a60173f249d5b14cf7bb841723e39f9ad874556cce74bd8b531353205",
                  "17292eb02cbaf9db2de512f235081f3e867054ad"),
    "effects-2": ("5152d687c02b3061cbbed4aeb4bedc8f280e334e42613cda0092588429f5d1d2",
                  "0fe1cbbfafa58ee8bbfd5f041e0555f7cb767128"),
}
FAILED = "libcoap->coaptic"
FIRST = "expected four-byte fixture Request-Tag"


def check_effects(old, new):
    replay_effects.verify(new, suite=PINS["effects-2"][1])
    sources = dict(new["sources"])
    sources["cross-library/benchmark/process_audit.py"] = (
        "dbe4c148952d547c97a02cd2ef356933431c6b0306c65691ac0b4cf70818b03f")
    require(old["sources"] == sources and old["suite"] == PINS["effects-1"][1]
            and old["diagnostic"] is False and old["finished"] < new["finished"], "previous acquisition")
    for field in ("schema","policy","core","build","lock","hashes","aiocoap_sha256","packages","python_sha256"):
        require(old[field] == new[field], "unmatched original replay evidence")
    require(old["details"][FAILED] == dict(status="FAIL",reason=FIRST), "erased harness rejection")
    trace = old["rows"][FAILED]["steps"]["initial_read"]["trace"]
    request, _ = replay_effects.request_plain(bytes.fromhex(trace[0]["hex"]))
    options = list(request.opt.option_list())
    require(int(options[-1].number) == 292 and len(options[-1].encode()) == 3, "different tag trigger")
    current = replay_effects.outcomes(old["rows"])
    for name, row in old["rows"].items():
        require(row["steps"]["baseline"]["start_ns"] !=
                new["rows"][name]["steps"]["baseline"]["start_ns"], "reused acquisition")
        require(old["grades"][name] == old["details"][name]["status"] and
                (name == FAILED or old["details"][name] == current["details"][name]), "changed verdict")
    require(current["grades"][FAILED]=="PASS", "tag correction did not explain rejection")
    return current


def verify(docs):
    observe_more.verify(docs["observe-more-1"],suite=PINS["observe-more-1"][1])
    watch_client.verify(docs["observe-watch-1"],PINS["observe-watch-1"][1])
    return check_effects(docs["effects-1"],docs["effects-2"])


def removals(row, grade):
    # The sealed collector recorded successful Observe=1 receipts under
    # cancelled, including requests for previously declined relations.
    quiet = [s for s in row["steps"] if s["action"] == "quiet"]
    removed = noops = 0
    for step, wave in zip(quiet, grade["waves"], strict=True):
        reply, = step["events"]
        require(reply["who"] == "writer" and step["end"]-reply["time"] >= observe_capacity.BUDGET,
                "quiet interval after counter confirmation too short")
        removed += len(set(wave["admitted"]) & set(wave["cancelled"]))
        noops += len(set(wave["declined"]) & set(wave["cancelled"]))
    return removed, noops


def observe(docs, hit, cell):
    current = verify(docs)
    pairs = tag_overlap.verify(docs["tag-pairs-1"], PINS["tag-pairs-1"][1])
    for name, outcome in pairs.items():
        actor = tag_overlap.TRIALS[name]
        config = {"default":"Go, operation limits 1", "pair":"Go, operation limits 2"}.get(name,actor)
        detail = f"{outcome['reason']}. {outcome['requests']} valid PUTs and {len(outcome['receipts'])} receipts."
        if outcome["status"]=="FAIL":
            detail += " Tag A intact. The separate-response exchange failed."
        yield hit(cell("P-REQUEST-TAG","client",actor), "tag-pairs-1","rows/"+name,
                  outcome["status"], "Application tags, "+config, detail)
    go = observe_go.verify(docs["go-observe-1"], PINS["go-observe-1"][1])
    for mode, outcomes in go.items():
        label = "Go application, " + observe_go.POLICY["profiles"][mode]
        report = outcomes["server"]
        cap = outcomes["capacity"]
        yield hit(cell("P-OBSERVE","server","go-coap"), "go-observe-1", "rows/"+mode+"/server",
                  report["status"], label, report["reason"]+". Explicit cancellation and Reset checked separately.")
        yield hit(cell("R-CAPACITY","server","go-coap"), "go-observe-1", "rows/"+mode+"/capacity",
                  cap["status"], label, f"Two application slots, {cap['demonstrated']} notified in each wave. "
                  "Third registration declined, both slots reused. No library capacity inference.")
    results = watch_rs.verify(docs["rs-watch-1"], PINS["rs-watch-1"][1])
    for mode, result in results.items():
        description = "Callbacks " + ", ".join(result["delivered"])
        if result["status"] == "FAIL":
            description += ". Older serial reached the callback before wrap"
        yield hit(cell("P-OBSERVE","client","coap-rs"), "rs-watch-1", "rows/"+mode,
                  result["status"], "Native callback, "+mode,
                  description + ". Wire deregistration, readback " + result["final"] + ".")
        yield hit(cell("P-OBSERVE-RESET","client","coap-rs"), "rs-watch-1", "rows/"+mode+"/verdict/post_cancel",
                  result["reset"], "After explicit cancellation, "+mode, ", ".join(result["post_cancel"]))
    observe_capacity.verify(docs["capacity-1"],suite=PINS["capacity-1"][1])
    for actor,grade in docs["capacity-1"]["details"].items():
        removed, noops = removals(docs["capacity-1"]["rows"][actor],grade)
        reason = (f"Observed {grade['demonstrated']} subscribers in each wave. "
                  f"{removed} removals and {noops} no-op cancellations. ")
        if grade["declared"] is None:
            reason += "No declared ceiling. "
        else:
            reason += "Third GET declined Observe. Both slots reused. "
        if grade["missing_ack_mids"]:
            reason += f"{len(grade['missing_ack_mids'])} missing ACKs. Capacity {grade['capacity_status']}."
        yield hit(cell("R-CAPACITY","server",actor),"capacity-1","rows/"+actor,grade["status"],
                  "Observe relations, two waves",reason.strip())
    result = tagged_client.verify(docs["tagged-1"],PINS["tagged-1"][1])
    yield hit(cell("R-CAPACITY","client","coaptic"),"tagged-1","row/result",result["status"],
              "Two Calls and two TX bodies", "Two saturations, no leaks in monitored pools. Same run as tagged PUT.")
    yield hit(cell("P-REQUEST-TAG","client","coaptic"),"tagged-1","row/trace",result["status"],
              "Two simultaneous tagged PUTs", "64 blocks, four receipts, duplicate A refused twice, both tags reused.")
    for i,row in enumerate(docs["observe-more-1"]["rows"]):
        mode, client, grade = row["mode"], row["client"], row["verdict"]
        if mode == "command":
            continue
        reason = grade["reason"] + ". Delivered " + grade["delivered"]
        if mode == "pair" and client == "coaptic":
            reason += ". The retained CLI supports observe-cancel only with protection. See rows/6."
        yield hit(cell("P-OBSERVE","client",client),"observe-more-1",f"rows/{i}",grade["status"],
                  "Process client and callback, "+mode, reason)
    result = docs["observe-watch-1"]["row"]["verdict"]
    yield hit(cell("P-OBSERVE","client","coaptic"), "observe-watch-1","row",result["status"],
              "App explicit cancellation", result["reason"])
    yield hit(cell("P-OBSERVE-RESET","client","coaptic"), "observe-watch-1","row/verdict/post_cancel",
              result["immediate_reset"], "After explicit cancellation", ", ".join(result["post_cancel"]))
    for name, results in (("effects-1", current),("effects-2",docs["effects-2"])):
        for direction, grade in results["details"].items():
            reason = grade.get("reason") or (
                f"Duplicate {grade['duplicate']}, replay {grade['replay']}. Counter {grade['counters']}.")
            if name=="effects-1" and direction==FAILED:
                reason += " Original harness FAIL on a valid 3-byte tag. Corrected offline before rerun."
            yield hit(cell("S-OSCORE-REPLAY","pair",*direction.split("->")), name,
                      "rows/"+direction, grade["status"], "Regraded original" if name=="effects-1" else "Fresh run",
                      reason)
