"""Build one searchable record of observed profiles without rewriting prior trials."""
import argparse
from collections import Counter
from hashlib import sha256
import json

from audit_release import CAPTURE
from check_receiver import load_release
import check_long
import check_clients
import client_results
import go_block_loss
import source_limit
import provider_vectors
import provider_results
import errata_review
import aiocoap_token
import q_ext
import q1_server
import q1_small
import candidate_host
import supplement_host
import block1_slot_view
import block1_phase_view
import block1_pace_view
import block1_repeat_view
import block1_field_view
import block1_meta_field_view
import block1_rest_view
import block1_reclaim_view
import block1_four_view
import block1_meta_view
import block1_size_view
import metadata_checks
import rs_direct_view
import first_put_view
import block1_hold_view
import block1_depth_view
import block1_q_view
import block1_window_view
import block1_marked_view
import block1_axis_view
import block1_order_view
import inline_body
import q_wall
import q2_server
import discovery_roles
import block1_retry
import long_view
import secure_view
import two_peer_view
import five_native_view
import server_path_view
import plgd_report
import plgd_ack_view
import plgd_python_report
import plgd_role_report
import plgd_loss_report
import blocks_view
import profile_history
import benchmark_archive
import benchmark_oct23
import common_replay
import matched_builds
import development_replay
import pin_comparison
import plug_report
import plug_recovery_view
import plug_q_view
import plug_window_view
import plug_meta_view
import plug_observe_view
import plgd_window_view
import plgd_meta_view
import q64_view
import q64_get_view
import go_limits
import coaptic_limit
import aiocoap_limit
import libcoap_limit
import rs_limit
import token_clients
import coverage_views
import edhoc_current
import edhoc_aiocoap
import extended_profile as wide
import observe_peer
import observe_native
import qblock_campaign
import state_controls
import protected_pairs
import performance_view
import server_workloads
import scope_gate
import existing
import check_replay_plug
import progress_view
import readiness
from replay import require
import retained_cases
import upload_campaign
import upload_closure
import upload_matrix
import vector_cases


ROOT = CAPTURE / "extended"
# SHA-256 after newline normalization and the commit of each collecting program.
PINS = {
    "body-layout-1": ("300281b0ac3304cdd46215934a04dc8180733a3de9f236dcf43d077a9ce6b710",
                      "728654886809f3b80a7518fde9dc779c6fe8cc65"),
    "esphome-recheck-1": ("b510c9561377adcfc62b63cb5dd3906d77e55e900cd2d61c8f99b323e8a43364",
                           candidate_host.SUITE),
    candidate_host.KEY: ("991fa5716f6b6a9f8bbe72518688b717cfb6230e51cbf5ce3a81734db931177b",
                         candidate_host.SUITE),
    "q1-small-1": ("05efbece367055cc736cf00205c7fdfb8a34388091cecd84868fc609b91ef242",
                   "034e23676e9cfee4477d553c03614db12c75a5e7"),
    "q1-server-1": ("406030b39df7275194523c7778328926ea4e072f6a01ae67755a6683d62bb7f2",
                    "d9f65b6feed12fefbfc8cd3374bb33a4f01c0377"),
    "q2-server-1": ("8feb1a2dda3eee9e39200f6973d284d2b1d5123ae85d8085c14f3d59166a5c4a",
                    "d9f65b6feed12fefbfc8cd3374bb33a4f01c0377"),
    "block1-retry-1": ("4e91240251b80fb34699f8226a8e4fa1267bdc89ed81a8a5cb2a32a86490b82a","8de8152a987d0fc2aa1cae6588d93cf7b2e8c144"),
    "discovery-queries-1": ("374aa6a1f5a17505d515610407d366fe0cf2bc0a63db542433266eed9e4100c6","8116fba7dd783ccc78a6f3dfce52f1df18ff4f98"),
    "discovery-roles-1": ("1624f40934b196af09feede3b35622dd6dbe961947f28bdb4b75d8a5e30ee1fd","00f549e4f681ca0a06bb74d4b1988ad652200d02"),
    "py-agreement-1": ("67e3cffd496892f24d8620458f02a6075a8d84acc93bbaf9edef2cf9aab9f590","a143bfd34ca45e4f6ddd2522b6bdfbf176bdc122"),
    "py-agreement-c-1": ("d8678a44d2115610e75c64aa4d81e7f22cdd382b136a13cafddc049f19de74cb","a143bfd34ca45e4f6ddd2522b6bdfbf176bdc122"),
    "rs-edhoc-1": ("b5870fc8bc6fd87ce162541f23f562ba3f84432bfadd82af6ce4df1d24b3c5be","62ce22f943418b8c84ebe116973aeebbb9355d94"),
    "ack-recheck-1": ("9efff77c5638fac8264fd7446bd391d24f6d3299017c4b58668e74ed4f523821","62ce22f943418b8c84ebe116973aeebbb9355d94"),
    "reverse-abort-1": ("ce36d222a60dc319d17d3b6ab48e51c580c2ed625ac2a9e4a6106f16ff15dec0","cb5f45fe79ac23a238a800b60cfd528bbdd544cc"),
    "cgo-stdio-1": ("9cbf6812313a53d98c75c355dd9d632d848fb3fff8ca8c10f513a989864a00aa","843b5402809badcb725fa2a32e641a798907920d"),
    "cgo-udp-1": ("9ae41869387ddbb6eeb0b8a2ddd08da2bfe6c6b163f4edccbc6452ea31cba00d","843b5402809badcb725fa2a32e641a798907920d"),
    **state_controls.PINS,
    "q-critical-1": ("249acb28cfbb3c4c1858ac2f97f4580ce610a15a904eff61579c89238893bfbf",
                "1be23771e16f343fed8d6df69f43280c295cdbb8"),
    "python-token-1": ("217b01a59ca83dfab19bf4738eabd56dd9860757243af90d05f61cfdd118fc13",
                "d87a5a04d3043af908d9ca0174f55362979ad68a"),
    "handshake-1": ("9e5406fffcdb06424b2862e58dea1637e91bfd56fcf675054f11f955011edcba",
                "2d88ff0a2934aeef8da2df7f70a1867e827cc82d"),
    "provider-oscore-1": ("b0a76f7ce104c5007d43a3e72de71845c31e8da66385803ea6e72fe241f21fa8",
                "2d88ff0a2934aeef8da2df7f70a1867e827cc82d"),
    "libcoap-source-1": ("ce0a1d41856f56ecb5e980158ce3b48c6062831a6a478a79ef8810307dab6552",
                "a0b19a5efb641f3f7a10fb2ed6321879d953e903"),
    "providers-1": ("b79dc9d321718027aa77b0a344836314749d7cfd83d12d2da886a56466b2e25e",
                "a0b19a5efb641f3f7a10fb2ed6321879d953e903"),
    "aiocoap-limit-1": ("990c67de0b7dc3f979a4ba9352c5ae9d741fe54e7745c0114ac0de1cf3b1a366",
                "ce4c97295348e4039a1a4edd302e48244c3cfc8c"),
    "libcoap-limit-1": ("ee02e86e39d003eb1532b39137c6054994bf2840835df2f52863f849586fef6c",
                "ce4c97295348e4039a1a4edd302e48244c3cfc8c"),
    "rs-limit-1": ("325c47af0fe2a34bdf8b4094516785d6fcb1f470bb71a18a7f241631449beb4a",
                "ce4c97295348e4039a1a4edd302e48244c3cfc8c"),
    "coaptic-limit-1": ("173742315421ef32291ab3a8d3dc761c42920161b1db250ca642ee9dff366803",
                "ce4c97295348e4039a1a4edd302e48244c3cfc8c"),
    "queue-1": ("3f1498b57a07267583981e7bab1415a67ded8cb34eb0db31eb4d88a3f0cab312",
                "bc4c7270ee87176664ab7a9b50ea2713ce3a19f7"),
    "go-loss-1": ("5f290585d04f049fc047f2e5766268c322b1121183748e2dedc06fafeaae0709",
                "bc4c7270ee87176664ab7a9b50ea2713ce3a19f7"),
    "token-1": ("2df2e63a03c262d2875303f636c85030619fc909572e4418f91f5dc7acd25399",
                "bc4c7270ee87176664ab7a9b50ea2713ce3a19f7"),
    "clients-2": ("e1a958b8fcca7bb608a3bdd14bc5ed26be646589ea08c0afd57fb2ed2ed69c33",
                  check_clients.RUNNER),
    "clients-1": ("a0de3ac57ed9891c735028d9bd19b0466d5068f1dc9716973eab69cb2c26a3d0",
                  check_clients.PREVIOUS),
    "mapping-1": ("3d4476897cc51460e6c6d03764e9e8bb4e3e16ab2399161ca00e7abc070e88b1",
                  "51ff0a24e88c6e0e0167a6db9dddec85ab28cec3"),
    "edhoc-current": ("d45c1efd05d8b2034431f99de0c546374a29e649730504df4a6c305ecb55fcd0",
                      edhoc_current.SUITE),
    "qblock-1": ("31e4e81d94b04e0403114b524df3a7d9bd32740069693ea3c6548771e28c0bdf",
                 "d812fe975d5b55f0bf314a8be03de965409d0dee"),
    "retained-gap-1": ("18f97e762de6fe009870514124830c153eeed912ef8288a2b09a5f4abdff7c6b",
                       "f67bb67e0186a7211fc02ae3de10156eda5c13c1"),
    "upload-1": ("8caf22ba1b854c97e54788533fac5d5a467ac3544a8c6d22aa93f2e17abac5be",
                 "2958ab1d41afe1f7e3ff84993ab58f7b26dcc6df"),
    "observe-python": ("22eee9386332e7a24f0276f810f95eddaadfcfd7fe686be71fd7146b09bb7966",
                       "2958ab1d41afe1f7e3ff84993ab58f7b26dcc6df"),
    "wide-1": ("46f4fc47e46f509af0c5287cd6df97318e2c763539592bcb9d39945edbb62f3e",
               "2481db450d65932d72e2b5e6338a5312cb4acac9"),
    "vectors-1": ("63a02cef18e6ff2187c8d30e21701609891cf4af2fcbb58ce946214641fb4fe3",
                  "fa27c7d7310f7ca19dbede10b5859955966aea93"),
    "upload-closure": ("519b2212bea21b47eb0097bd36e0b6cfa6342aec6673da54ac4a9008423a3384",
                       "a1dea5dbd08706a4136bb8e064d30d78075f2240"),
    "protected-1": ("eda036d14d5830f5d261038ff74f731cb27507f9d543e29235759ced43c752fc",
                    "1fbcbe5e6e9546517328fbd3a0ea1b76ba8da091"),
    "observe-native": ("f0452d7a16572b702a4e607e584d156929969e831b1f0a8c3e7999dbd23d3999", "eac58f0e85623ead3d07d38be91717f9902b4a14"),
}


def pinned(name, raw):
    digest, revision = PINS[name]
    require(sha256(raw.replace(b"\r\n", b"\n")).hexdigest() == digest, "unknown evidence " + name)
    doc = json.loads(raw)
    origin = {"observe-python":"identity", "mapping-1":"source"}.get(name)
    require((doc[origin] if origin else doc)["suite"] == revision,
            "wrong collecting revision")
    return doc


def distinct(record):
    signals = record["interruption"]["rows"]
    for signatures in (
        [tuple(e["ns"] for e in r["events"]) for r in record["tokens"].values()],
        [tuple(r["client"]["discard_ns"]) for r in signals.values()],
        [(r["server"]["gap_ns"], r["server"]["recovery_ns"]) for r in signals.values()],
    ):
        require(len(set(signatures)) == len(readiness.STACKS), "reused timing evidence")


def separate_tag_reply(event):
    wire = upload_matrix.wire
    tx = bytes.fromhex(event["tx"])
    msg = wire.decode(bytes.fromhex(event["rx"]), block1_response=True)
    con = msg.type == wire.CON
    fields = {"tx","empty","rx","ns"} | ({"ack"} if con else set())
    require(set(event) == fields and type(event["ns"]) is int
            and 0 < event["ns"] <= upload_matrix.POLICY["deadline_ms"] * 1_000_000
            and event["empty"] == "6000" + tx[2:4].hex()
            and (con or msg.type == wire.NON) and msg.token == tx[4:4+(tx[0] & 15)]
            and (not con or event["ack"] == "6000" + msg.mid.hex()),
            "unverified separate reply")
    formats = (b"", b"\x01\x01") if msg.code >= 128 else (b"",)
    require(all(n == 27 or (n == 12 and v in formats) for n,v in msg.options),
            "unexpected separate response option")
    return msg


def tag_control(events, *, allow_separate=False):
    # Constrain this archived schedule. All PUTs requesting the final segment
    # use NUM=15, M=0, SZX=2. No server sent a separate response in this run.
    for i, event in enumerate(events):
        if event["rx"] is None:
            require(i == 16 and set(event) == {"ns", "tx", "rx", "empty"}
                    and event["ns"] >= upload_matrix.POLICY["deadline_ms"] * 1_000_000,
                    "premature or unrecorded timeout")
            continue
        if allow_separate and i == 16 and "empty" in event:
            reply = separate_tag_reply(event)
        else:
            require(set(event) == {"tx", "rx", "ns"}, "unexplained reply")
            reply = upload_matrix.reply(event, bytes.fromhex(event["tx"]))
        block = [v for k, v in reply.options if k == 27]
        if i in (0, 17, 19, 36):
            require(not block, "Block1 on counter reply")
        elif i in (16, 18, 35):
            require(block in ([], [b"\xf2"]), "wrong final option")


def partial_control(row):
    if row["status"] == "PARTIAL":
        require(row["client"] == "libcoap" and row["server"] == "reference"
                and row["stop"] == "incomplete exchange" and row["exit"] == 1 and row["stdout"] == ""
                and row["ns"] >= 2_000_000_000, "wrong incomplete control")
        # Replay even when the collector could not obtain a receipt.
        status, reason = wide.result(dict(row, stop="complete"))
        require((status, reason) == ("FAIL", "receipt or deadline"), "bad control transcript")


def check_get_ids(row):
    mids = [e["tx"][4:8] for e in row["events"]]
    require(len(set(mids)) == len(mids), "reused discovery MID")


def verify_fresh_c(doc):
    # This digest comes from the build stage, independently of the trial file.
    raw=(json.dumps(doc["receipt"],sort_keys=True,indent=2)+"\n").encode()
    require(sha256(raw).hexdigest()=="0e7eb765b251d11e4eca8ca445b59369d41f2b60355ad67cdcbe86a6eb92080d",
            "substituted native build receipt")
    source_limit.verify(doc,PINS["libcoap-source-1"][1])


def verify(base, docs):
    block1_retry.verify(docs["block1-retry-1"],PINS["block1-retry-1"][1])
    discovery_roles.verify_queries(docs["discovery-queries-1"],PINS["discovery-queries-1"][1],base)
    discovery_roles.verify(docs["discovery-roles-1"],PINS["discovery-roles-1"][1],base)
    candidate_host.verify(docs[candidate_host.KEY],base)
    candidate_host.verify_retry(docs["esphome-recheck-1"],docs[candidate_host.KEY])
    provider_results.verify(docs, PINS)
    aiocoap_token.verify(docs["python-token-1"],PINS["python-token-1"][1])
    verify_fresh_c(docs["libcoap-source-1"])
    provider_vectors.verify(docs["providers-1"],PINS["providers-1"][1])
    edhoc_current.verify(docs["edhoc-current"])
    edhoc_aiocoap.verify(docs["mapping-1"])
    go_block_loss.verify(docs["go-loss-1"], PINS["go-loss-1"][1], base)
    go_limits.verify(docs["queue-1"], PINS["queue-1"][1])
    for key, module in (("aiocoap-limit-1",aiocoap_limit), ("libcoap-limit-1",libcoap_limit),
                        ("rs-limit-1",rs_limit), ("coaptic-limit-1",coaptic_limit)):
        module.verify(docs[key], PINS[key][1])
    token_clients.verify(docs["token-1"], PINS["token-1"][1])
    g, u, o, w, v, f, s, n = (docs[key] for key in (
        "retained-gap-1","upload-1","observe-python","wide-1","vectors-1",
        "upload-closure","protected-1","observe-native"))
    q1_small.verify(docs["q1-small-1"], PINS["q1-small-1"][1])
    for key in ("q1-server-1","q2-server-1"):
        q_wall.verify(docs[key])
    q1_server.verify(docs["q1-server-1"], PINS["q1-server-1"][1])
    q2_server.verify(docs["q2-server-1"], PINS["q2-server-1"][1])
    q_ext.verify(docs["q-critical-1"], PINS["q-critical-1"][1])
    qblock_campaign.verify(docs["qblock-1"], suite=PINS["qblock-1"][1])
    retained_cases.verify(g, base)
    distinct(g)
    upload_campaign.verify(u)
    for server in u["isolation"].values():
        for row in server.values():
            tag_control(row["events"])
    observe_peer.verify(o, suite=PINS["observe-python"][1])
    wide.verify(w)
    for row in w["rows"]:
        partial_control(row)
    vector_cases.verify(v, base)
    for row in v["gets"]:
        check_get_ids(row)
    require(v["client_hashes"] == w["hashes"] and u["hashes"] == f["hashes"]
            and f["original"]["record_sha256"] == PINS["upload-1"][0], "different binaries")
    upload_closure.verify(f, suite=PINS["upload-closure"][1])
    upload_closure.controls(f)
    protected_pairs.verify(s, base)
    observe_native.verify(n, suite=PINS["observe-native"][1])


def cell(case, role, actor, other=""):
    return (case, role, actor, other)


def body_layout(doc):
    """Report nested sizes from the paired runs once per build and security mode."""
    key = "body-layout-1"
    sizes = inline_body.verify(doc,PINS[key][1])
    signatures = {b[k] for b in doc["builds"].values() for k in ("lock","archive","library","image")}
    require(len(signatures)==7 and not signatures.intersection({"0"*64,sha256(b"").hexdigest()}),
            "reused or empty artifact digest")
    rows = []
    for arm in inline_body.REVS:
        for mode in inline_body.MODES:
            trials = [r for r in doc["rows"] if r["arm"]==arm and r["mode"]==mode]
            work = [r["observation"] for r in trials]
            def total(*keys):
                return sum(t[name][k] for t in work for name in ("recovered","reuse") for k in keys)
            rows.append(dict(core=doc["builds"][arm]["revision"],arm=arm,mode=mode,status="PASS",
                             bytes=sizes[arm],bodies=sum(t["verified_bodies"] for t in work),
                             useful_bytes=sum(t["useful_bytes"] for t in work),
                             datagrams=sum(t["datagrams"] for t in work),
                             coap_bytes=total("request_bytes","response_bytes"),
                             protected=total("oscore_requests","oscore_responses"),
                             evidence=[f"{key}.json#/rows/{r['index']}" for r in trials]))
    return dict(rows=rows,policy=doc["policy"],suite=doc["suite"],
                saved=sizes["before"]["client_app"]-sizes["candidate"]["client_app"])


def layout_lines(layout):
    items = ["## SmallDevice Block2 on Windows x64", "",
             "Client and server App sizes include the adapter and its scratch. "
             "The scoped sum adds each App, one 2,001-byte backing object and one 2,000-byte output. "
             "Both builds reserve one security context per App in both modes.", "",
             "| Revision | Security | Client App B | Server App B | Scoped sum B | Verified bodies | "
             "Transmitted datagrams | CoAP bytes |",
             "|---|---|---:|---:|---:|---:|---:|---:|"]
    for r in layout["rows"]:
        b=r["bytes"]
        items.append(f"| [{r['core'][:9]}]({r['evidence'][0].split('#')[0]}) | {r['mode']} | "
                     f"{b['client_app']} | {b['server_app']} | {b['scoped_total']} | {r['bodies']} | "
                     f"{r['datagrams']} | {r['coap_bytes']} |")
    return items+["",layout["policy"]["limits"],""]


def directed_blocks(docs):
    """Keep option handling, useful work and the ordinary control distinct."""
    def code(c):
        return "absent" if c is None else f"{c//32}.{c%32:02d}"

    for actor, pair in docs["q1-server-1"]["rows"].items():
        result = pair["result"]
        classic = result["classic"]
        note = (f"First Q1 reply {code(result['first_code'])}. Effects {result['counts']}. "
                f"Classic offer {classic['offered_bytes']} B. {result['reason']}.")
        yield dict(case=q1_server.POLICY["case"], actor=actor, status=result["status"],
                   profile="Q1 PUT /sink, 512 B blocks", ordinary=classic["status"],
                   transfer=result["full_transfer"], reason=note,
                   record="q1-server-1", pointer=f"rows/{actor}")
    result = docs["q1-small-1"]["rows"][q1_small.NAME]["result"]
    yield dict(case=q1_small.POLICY["case"], actor=q1_small.NAME, status=result["status"],
               profile="Q1 PUT /sink, 64 B blocks", ordinary=result["classic"]["status"],
               transfer=result["full_transfer"],
               reason=(f"Q1 effects {result['counts']}. Classic effects {result['classic']['counts']}. "
                       f"{result['reason']}."),
               record="q1-small-1", pointer="rows/"+q1_small.NAME)
    for i, row in enumerate(docs["q2-server-1"]["rows"]):
        a = row["actual"]
        ordinary = [r["outcome"] for r in a["ordinary"]]
        replies = ", ".join(r["outcome"] for r in a["attempts"]) or "none"
        note = (f"Q2 outcomes {replies}. {a['useful_bytes']} B verified. "
                f"Ordinary bodies completed {ordinary.count('complete')}/2.")
        yield dict(case=q2_server.POLICY["case"], actor=row["peer"], status=row["status"],
                   profile="Q2 GET /large, 64 B blocks", transfer=a["transfer"], reason=note,
                   ordinary="PASS" if ordinary==["complete"]*2 else "PARTIAL",
                   record="q2-server-1", pointer=f"rows/{i}")


def observe(docs):
    g, u, o, w, v, f, s, n = (docs[key] for key in (
        "retained-gap-1","upload-1","observe-python","wide-1","vectors-1",
        "upload-closure","protected-1","observe-native"))
    def hit(key, name, path, status, profile, reason=""):
        core = docs[name].get("core", docs[name].get("identity", {}).get("core"))
        if name == "py-agreement-1":
            core=docs[name]["native"]["core"]
        if name == "mapping-1":
            core = docs[name]["source"]["fixture"]["core"]
        if name == "vectors-1" and path.startswith("gets/"):
            core = w["core"]
        if name == "upload-closure":
            core = f["original"]["core"]
        return key, dict(evidence=name+".json#/"+path, status=status, profile=profile, reason=reason,
                         suite=PINS[name][1], coaptic_core=core if "coaptic" in key[2:] else None)

    yield from state_controls.observe(docs, hit, cell)
    for name, row in docs["go-loss-1"]["rows"].items():
        key = (cell("R-BLOCK2-LOSS","client","go-coap") if name=="reference" else
               cell("I-BLOCK2-LOSS","pair","go-coap",name))
        grade = go_block_loss.replay(name,row)
        require(grade == row["verdict"] and grade["drop"]==1 and grade["m_set"]==[1]
                and grade["retry_ns"] is None, "unexpected follow-up result")
        key, trial = hit(key,"go-loss-1","rows/"+name,grade["status"],
                         "Original binaries, continue through M error",
                         "Dropped second request with M set. No retry in 12.5 s. "
                         "Context deadline expired. Only block zero was served.")
        yield key, dict(trial, loss_injected="yes", metrics=grade)
    result = go_limits.verify(docs["queue-1"],PINS["queue-1"][1])
    waits = result["deadline_us"]
    yield hit(cell("R-CAPACITY","client","go-coap"), "queue-1","row", result["status"],
              "Go native per-path and connection limits of two",
              f"Two outstanding after Empty ACKs. Queued deadlines at {waits['endpoint']} and "
              f"{waits['client']} µs. No immediate refusal. Five verified, three after reuse.")
    for actor in ("aiocoap","libcoap"):
        name = actor+"-limit-1"
        grade = docs[name]["result"]
        holds = " and ".join(f"{n/1e6:.2f}" for n in grade["hold_ns"])
        key, trial = hit(cell("R-CAPACITY","client",actor), name,"row", grade["status"],
                         "NSTART 1, two CON GETs per cycle",
                         f"ACK holds of {holds} ms. {grade['queued']} queued, "
                         f"{grade['immediate_refusals']} immediately refused. "
                         f"{grade['completions']} verified, {grade['reused']} in the second cycle. "
                         "Queue depth unknown.")
        yield key, dict(trial, metrics=grade)
    name = "libcoap-source-1"
    grade = docs[name]["result"]
    key, trial = hit(cell("R-CAPACITY","client","libcoap"),name,"row",grade["status"],
                     "NSTART 1, fresh CMake archive",
                     f"{grade['completions']} verified, {grade['queued']} queued, "
                     f"{grade['immediate_refusals']} immediately refused, {grade['reused']} reused. "
                     "Stock source 851533c, serial event loop. Queue depth unknown.")
    yield key, dict(trial,metrics=grade,observations=name+".json#/receipt")
    name = "rs-limit-1"
    grade = docs[name]["result"]
    for part, label, values, note in (
        ("tx", "TX 1,279 / 1,280 / 1,281 B", grade["outcomes"][:4], "One small control."),
        ("rx", "RX 1,499 / 1,500 / 1,501 B", grade["outcomes"][4:],
         f"{grade['recovered']} of two small controls recovered. A stored socket error can recur.")):
        key, trial = hit(cell("R-CAPACITY","client","coap-rs"),name,"result/"+part,grade[part],
                         label, ", ".join(values)+". "+note)
        yield key, dict(trial, observations=name+".json#/row/steps", metrics=dict(outcomes=values))
    name = "coaptic-limit-1"
    grade = docs[name]["result"]
    key, trial = hit(cell("R-CAPACITY","client","coaptic"),name,"row",grade["status"],
                     "Constrained RX 1,152 B with one guard byte",
                     f"{grade['useful']} verified. {grade['refused']} refusals at 1,153, 1,154 and 1,501 B. "
                     f"{grade['recovered']} recovered on the same Call. Two more small GETs completed. "
                     "Every sampled Call and datagram slot returned to idle.")
    yield key, dict(trial, coaptic_core=docs[name]["compiled"],metrics=grade)
    boundary = docs["token-1"]
    token_clients.verify(boundary,PINS["token-1"][1])
    for i, row in enumerate(boundary["rows"]):
        case = "P-TOKEN-CONTROL" if row["control"] else "P-EXT-TOKEN"
        name = (str(row["length"])+" B" if row["length"] else "Context managed")
        yield hit(cell(case,"client",row["client"]), "token-1",f"rows/{i}",row["result"]["status"],
                  f"Client token boundary, {name}", row["result"]["reason"]+
                  f". {len(row['events'])} requests observed. No discovery claim.")
    for i, row in enumerate(docs["python-token-1"]["rows"]):
        result = row["result"]
        actual = result["actual_length"]
        if row["client"] == aiocoap_token.ADAPTED:
            case, label = "P-EXT-TOKEN-ADAPTED", "Forced selector"
        elif result["scheduled"]:
            case, label = "P-EXT-TOKEN", "Stock managed client"
        else:
            case, label = "P-TOKEN-CONTROL", "Ordinary managed GET"
        profile = f"{label}, initialized {row['length']} B"
        detail = result["reason"] + (f" Observed token {actual} B." if actual is not None else "")
        yield hit(cell(case,"client","aiocoap"),"python-token-1",f"rows/{i}",result["status"],profile,detail)
    for index, row in enumerate(docs["py-agreement-1"]["rows"]):
        client,server=row["direction"].split("->")
        # A shared EDHOC implementation can expose a disagreement. Even
        # matching keys do not satisfy the independent-engine requirement.
        status="FAIL" if row["status"]=="FAIL" else "PARTIAL"
        why=("All four messages completed. Reciprocal IDs, both keys and the IV matched. Independent engine coverage remains open." if row["status"]=="PASS" else
             "Unequal material." if status=="FAIL" else "Incomplete comparison.")
        yield hit(cell("S-EDHOC","pair",client,server),"py-agreement-1",f"rows/{index}",
                  status,"Bare messages, method 3 suite 2. Shared Lakers, pure Python cbor2 5.8.0.",why)
    for direction, row in docs["mapping-1"]["rows"].items():
        client, server = direction.split("->")
        yield hit(cell("S-EDHOC-COAP","pair",client,server), "mapping-1", "rows/"+direction,
                  row["status"], "Sequential method 3, suite 2. Shared Lakers",
                  row["reason"]+". Mapping only. No independent handshake or protected delivery credit.")
    for row in directed_blocks(docs):
        reason = row["reason"] + " Transfer " + row["transfer"] + ". Ordinary control " + row["ordinary"] + "."
        yield hit(cell(row["case"],"server",row["actor"]), row["record"], row["pointer"],
                  row["status"], row["profile"], reason)
    for label, row in docs["q-critical-1"]["rows"].items():
        actor, role = label.split("/")
        result = row["result"]
        if role == "server":
            case, profile = "Q1-INCOMPLETE-EFFECT", "First 1024 of 2000 B, M=1"
            code = result["q1_code"]
            reason = (f"Response {code//32}.{code%32:02d}. Effect counts before, after fragment "
                      f"and after ordinary complete PUT {result['counts']}.")
        else:
            case, profile = "Q2-UNSOLICITED-PREFIX", "Unsolicited first 16 of 32 B, M=1"
            reason = ("Full-body adapter delivered 2.05 with the exact incomplete prefix."
                      if result["delivered_prefix"] else
                      "Full-body adapter receipt "+result["observed"]+".")
        yield hit(cell(case,role,actor),"q-critical-1","rows/"+label.replace("/","~1"),
                  result["status"],profile,reason+" No complete Q transfer grade.")
    for direction, status in docs["qblock-1"]["grades"].items():
        client, server = direction.split("->")
        for role, key, field in (("client", client, "rows"), ("server", server, "details")):
            yield hit(cell("P-QBLOCK", role, key), "qblock-1", field+"/"+direction, status,
                      direction.replace("->", " → "), "Shared exchange. Both Q1 and Q2, 1024 + 976 B, one effect.")
    for actor, row in g["interruption"]["rows"].items():
        for role, verdict in row["grades"].items():
            yield hit(cell("R-INTERRUPTION", role, actor), "retained-gap-1",
                      f"interruption/rows/{actor}/{role}", verdict["status"],
                      "Fresh client process after outage" if role == "client" else "16 s gap, then continuation",
                      verdict.get("reason", "Body verified"))
        result = g["tokens"][actor]["result"]
        yield hit(cell("P-EXT-TOKEN", "server", actor), "retained-gap-1", "tokens/"+actor,
                  result["status"], "Default configuration", ", ".join(result["observations"]))
    for i, row in enumerate(u["uploads"]):
        a, b = row["client"], row["server"]
        if a == "reference":
            key = cell("P-BLOCK1", "server", b)
        elif b == "reference":
            key = cell("P-BLOCK1", "client", a)
        else:
            key = cell("I-BLOCK1", "pair", a, b)
        yield hit(key, "upload-1", f"uploads/{i}", row["result"]["status"],
                  "Atomic PUT, 16 × 64 B", row["result"]["reason"])
    for actor, modes in u["isolation"].items():
        for mode, trial in modes.items():
            result = trial["result"]
            yield hit(cell("P-REQUEST-TAG", "server", actor), "upload-1", f"isolation/{actor}/{mode}",
                      result["status"], f"Distinct tags, {mode} tokens",
                      "Effects " + ", ".join(bytes.fromhex(x).decode() for x in result["counts_hex"])
                      + "".join(f". {name} {reason}" for _, name, reason in result["issues"]))
    for role, row in o["rows"].items():
        result = row["verdict"]
        yield hit(cell("P-OBSERVE", role, "aiocoap"), "observe-python", "rows/"+role,
                  result["status"], "Passive client cancellation" if role == "client" else "Explicit and RST",
                  result.get("reason", "Two quiet windows"))
    for actor, row in n["rows"].items():
        result = row["verdict"]
        yield hit(cell("P-OBSERVE", row["role"], actor), "observe-native", "rows/"+actor,
                  result["status"], "Explicit client cancellation" if actor == "go-coap" else "Explicit and RST",
                  result.get("reason", str(result)))
    for name, actor, path, verdict in (
        ("observe-native", "go-coap", "rows/go-coap/verdict", n["rows"]["go-coap"]["verdict"]),
        ("observe-python", "aiocoap", "rows/client/verdict", o["rows"]["client"]["verdict"]),
    ):
        yield hit(cell("P-OBSERVE-RESET", "client", actor), name, path+"/post_cancel",
                  verdict.get("immediate_reset", verdict["status"]),
                  "After explicit cancellation" if actor == "go-coap" else "After passive cancellation",
                  ", ".join(verdict["post_cancel"]))
    for actor, row in w["servers"].items():
        yield hit(cell("P-EXT-TOKEN", "server", actor), "wide-1", "servers/"+actor,
                  row["result"]["status"], "32-byte configuration", ", ".join(row["result"]["observations"]))
    for i, row in enumerate(w["rows"]):
        a, b = row["client"], row["server"]
        key = (cell("P-EXT-TOKEN-SUFFIX", "client", a) if b == "reference"
               else cell("I-EXT-TOKEN", "pair", a, b))
        yield hit(key, "wide-1", f"rows/{i}", row["status"], f"Wide, {row['length']} B", row["reason"])
    for i, row in enumerate(v["gets"]):
        yield hit(cell("P-EXT-TOKEN", "client", row["client"]), "vectors-1", f"gets/{i}",
                  row["status"], f"Wide, clean GET, {row['length']} B",
                  "Matching response accepted with the exact requested token." if row["status"]=="PASS"
                  else "Client did not accept the matching response.")
    for i, row in enumerate(v["kat"]):
        yield hit(cell("S-OSCORE-KAT", row["role"], row["key"]), "vectors-1", f"kat/{i}",
                  row["status"], "RFC 8613 C.1 keys and IV",
                  "Sender key, recipient key and common IV matched Appendix C.1." if row["status"]=="PASS"
                  else "Key or IV derivation disagreed with Appendix C.1.")
    for i, row in enumerate(f["rows"]):
        yield hit(cell("P-BLOCK1-FINAL-ECHO", "client", row["client"]), "upload-closure",
                  f"rows/{i}", row["result"]["status"],
                  ("A, echoed" if row["arm"] == "A" else "B, omitted")
                  + (" with stored" if row["round"] == 0 else " with digest"),
                  row["result"]["reason"] + (" " + row["receipt"]["diagnostic"] if row["receipt"]["exit"] else ""))
    for direction, verdict in s["grades"].items():
        yield hit(cell("S-OSCORE-INTEROP", "pair", *direction.split("->")), "protected-1",
                  "rows/"+direction, verdict, "Established context, volatile protected PUT and GET",
                  "Authenticated readbacks after wrong-key and unprotected writes")

    # These are additional discovery controls. The original common
    # server-only cells and their evidence remain unchanged.
    retry=docs["block1-retry-1"]
    for index,item in enumerate(retry["rows"]):
        trial,v=item["trial"],item["verdict"]
        actor,arm=trial["name"],trial["arm"]
        case="R-BLOCK1-RETRY" if arm.startswith("block1") else "R-PUT-RETRY"
        label="Block1" if case=="R-BLOCK1-RETRY" else "Ordinary PUT"
        probes="No intervening GET" if arm.endswith("-alone") else "Intervening GET"
        counts=[v["counts"].get(s) for s in block1_retry.PLANS[arm] if s in block1_retry.COUNTS]
        fresh="One fresh write" if v["recovered"] else "Fresh write unconfirmed"
        reason=(f"{v['duplicate_reply']}. Effect readings {counts}. {fresh}. "
                f"{len(v['continue_m_clear'])} Continue replies with M clear. "+v["reason"])
        yield cell(case,"server",actor),dict(
            status=v["status"],profile=label+" / "+probes,suite=retry["suite"],
            coaptic_core=retry["inputs"]["core"] if actor=="coaptic" else None,
            adapter_suite=retry["inputs"]["server_suite"],reason=reason,
            result=v,arm=arm,readings=counts,evidence=f"block1-retry-1.json#/rows/{index}")
    for name in ("discovery-roles-1","discovery-queries-1"):
        yield from directory_trials(name,docs[name])


def directory_trials(name,discovery):
    for index, row in enumerate(discovery["rows"]):
        sender,server,query=row["spec"]
        verdict=row["verdict"]
        if sender=="reference":
            key=cell("P-DISCOVERY-FILTER","server",server)
            profile="Baseline, exact href, wildcard, shorter non-match, baseline"
        else:
            key=cell("I-DISCOVERY-QUERY" if query else "I-DISCOVERY","pair",sender,server)
            profile="Native GET /.well-known/core"+("?"+query if query else "")
        if sender=="coaptic":
            core=discovery["client_build"]["core"]
        elif server=="coaptic":
            core=discovery["original"]["core"]
        else:
            core=None
        mode=verdict.get("mode")
        if mode:
            detail={"ignored":"Query ignored, complete directory",
                    "filtered":"Filter applied","full":"Unfiltered directory"}[mode]
            reason=detail+f". Body bytes {verdict['bytes']}."
            if sender!="reference":
                reason+=" Client delivered the exact payload."
        else:
            reason=verdict["reason"]
        yield key,dict(profile=profile,evidence=f"{name}.json#/rows/{index}",
                       suite=discovery["suite"],coaptic_core=core,status=verdict["status"],
                       reason=reason,mode=mode,body_bytes=verdict.get("bytes"))


EXTRA = {
    "R-PUT-RETRY": ("server","R-DUPLICATE"),
    "R-BLOCK1-RETRY": ("server","P-BLOCK1"),
    "P-DISCOVERY-FILTER": ("server","P-DISCOVERY"),
    "I-DISCOVERY": ("pair","P-DISCOVERY"),
    "I-DISCOVERY-QUERY": ("pair","P-DISCOVERY"),
    q1_small.POLICY["case"]: ("server","P-QBLOCK"),
    q1_server.POLICY["case"]: ("server","P-QBLOCK"),
    q2_server.POLICY["case"]: ("server","P-QBLOCK"),
    "Q1-INCOMPLETE-EFFECT": ("server", "P-QBLOCK"),
    "Q2-UNSOLICITED-PREFIX": ("client", "P-QBLOCK"),
    "P-EXT-TOKEN-ADAPTED": ("client", "P-EXT-TOKEN"),
    "P-TOKEN-CONTROL": ("client", "P-EXT-TOKEN"),
    "S-OSCORE-REPLAY": ("pair", "S-OSCORE-INTEROP"),
    "P-OBSERVE-RESET": ("client", "P-OBSERVE"),
    "I-BLOCK1": ("pair", "P-BLOCK1"),
    "I-EXT-TOKEN": ("pair", "P-EXT-TOKEN"),
    "P-EXT-TOKEN-SUFFIX": ("client", "P-EXT-TOKEN"),
    "P-BLOCK1-FINAL-ECHO": ("client", "P-BLOCK1"),
}


def record_builds(doc):
    if doc.get("schema")=="block1-ack/1":
        return dict(core=doc["inputs"]["core"],adapter_suite=doc["inputs"]["server_suite"])
    if doc.get("schema") in ("discovery-roles/1","discovery-queries/1"):
        builds = dict(core=None, original_suite=doc["original"]["original"],
                      server_core=doc["original"]["core"], client_core=doc["client_build"]["core"],
                      client_suite=doc["client_build"]["suite"])
        if "query_build" in doc:
            builds["query_suite"] = doc["query_build"]["suite"]
            builds["query_clients"] = sorted(doc["query_build"]["images"])
        return builds
    return dict(core=record_core(doc))


def record_core(doc):
    if doc.get("schema")=="py-agreement/1":
        return doc["native"].get("core")
    if doc.get("schema") in ("provider-handshake/1","reverse-edhoc/2"):
        return doc["build"]["core"]
    if "server_control" in doc and "client_control" in doc:
        return doc["manifest"]["core"]
    if "compiled" in doc and doc.get("policy",{}).get("actor")=="coaptic":
        return doc["compiled"]
    if "core" in doc:
        return doc["core"]
    if "source" in doc and isinstance(doc["source"],dict):
        return doc["source"].get("fixture",{}).get("core")
    return doc.get("identity",doc.get("original",{})).get("core")


def build(base, docs):
    common = base["candidate_common"]
    cells = {}
    cases = {c["id"]: c for c in common["cases"]}
    for old in readiness.index(common, base["five_server"]):
        if old["scope"] != readiness.SCOPE[0]:
            continue
        key = cell(old["case"], old["role"], old["actor"], old["server_if_pair"])
        require(key not in cells, "duplicate obligation")
        cells[key] = [dict(profile="Common archive", reason=old["reason"], status=old["status"],
                           loss_injected=old["loss_injected"],
                           evidence="../results.json#"+old["result_pointer"])]
    require(len(cells) == 370, "common schedule drift")
    client_results.add(cells, cell, docs)
    soak = check_long.verify(base["candidate_soak"], common)
    for actor,result in soak.items():
        cells[cell("R-SOAK","server",actor)].append(dict(
            status=result["status"], suite=check_long.RUNNER, coaptic_core=check_long.CORE if actor=="coaptic" else None,
            profile="R-SERVER-1800, 30 min. Older candidate", metrics=result,
            reason=f"{result['verified']} verified, {result['failures']} failed, peak private growth "
                   f"{result['peak_private_growth']} B. No client or long-term guarantee.",
            evidence="../results.json#/candidate_soak/plan/hashes/"+actor,
            observations="../results.json#/candidate_soak/epochs", oracle="check_long.verify"))
    process = base["candidate_process"]["capture"]
    for index, a, b in ((124,"coaptic","libcoap"),(125,"libcoap","coaptic"),(126,"coaptic","coap-rs")):
        record = process["cases"][index]
        require(record["name"] == f"observe-client:{a}->{b}" and record["passed"] is True
                and record["evidence"]["bodies"] == "0,1,2", "wrong prior notifications")
        cells[cell("P-OBSERVE","client",a)].append(dict(
            status="PARTIAL", suite=process["suite_source"], coaptic_core=process["source"],
            profile="Prior delivery from "+b, reason="0, 1, 2. No replayable cancellation trace.",
            evidence=f"../results.json#/candidate_process/capture/cases/{index}"))
    for key, trial in observe(docs):
        if key[0] in EXTRA:
            require(EXTRA[key[0]][0] == key[1], "wrong role")
            cells.setdefault(key, [])
        cells[key].append(trial)
    rows = []
    for (case, role, actor, other), trials in cells.items():
        origin = cases[EXTRA[case][1] if case in EXTRA else case]
        if case in ("P-DISCOVERY-FILTER","I-DISCOVERY","I-DISCOVERY-QUERY"):
            policy=(discovery_roles.POLICY if case=="I-DISCOVERY" else discovery_roles.QUERY_POLICY)
            origin=dict(rfc=policy["rfc"],level=policy["obligation"],
                        expect=policy["expected"]+" "+policy["limits"])
        if case in block1_retry.POLICY["cases"]:
            policy=block1_retry.POLICY
            refs=policy["rfc"]
            if case=="R-PUT-RETRY":
                refs=[r for r in refs if not r.startswith("7959#")]
            expected=("Identical piggybacked ACK and one handler call. A new PUT adds one. "
                      "Compare with and without an intervening counter GET. ")
            origin=dict(rfc=refs,level=policy["obligation"],expect=expected+policy["limits"])
        if case == "P-REQUEST-TAG":
            origin = dict(origin,rfc=["9175#section-3.4","9175#section-3.5.2","7959#section-2.5","7252#section-4.2",
                              "7252#section-5.1","7252#section-5.2.2"] if role == "client"
                          else ["9175#section-3.3","7959#section-2.5"])
        for policy in (q1_server.POLICY,q1_small.POLICY,q2_server.POLICY):
            if case == policy["case"]:
                origin = dict(rfc=policy["rfc"],level="Conditional server control",
                              expect=policy["expected"]+" "+policy["limits"])
        if case in q_ext.POLICY["cases"]:
            origin = dict(rfc=q_ext.POLICY["rfc"],level=q_ext.POLICY["obligation"],
                          expect=q_ext.POLICY[role]+" "+q_ext.POLICY["expected"])
        if case == "P-QBLOCK":
            origin = dict(origin,rfc=qblock_campaign.POLICY["rfc"],expect=qblock_campaign.POLICY["requirement"])
        if case == "P-BLOCK1-FINAL-ECHO":
            origin = dict(rfc=upload_closure.POLICY["rfc"], level="Differential client control",
                          expect=upload_closure.POLICY["requirement"])
        if case=="P-EXT-TOKEN-ADAPTED":
            origin = dict(rfc=aiocoap_token.POLICY["rfc"], level="Forced selector diagnostic",
                          expect="Test native encoding and delivery after overriding token selection. No stock credit.")
        if case == "P-EXT-TOKEN-SUFFIX":
            origin = dict(rfc=wide.POLICY["rfc"], level="Token matching control",
                          expect="Ignore the wrong suffix and complete only with the correct response.")
        if case == "P-TOKEN-CONTROL":
            origin = dict(rfc=["7252#section-5.3.1","7252#section-5.3.2"],
                          level="Ordinary token control",expect="Verify a non-extended GET and receipt.")
        if case == "P-EXT-TOKEN" and role == "client":
            policy = aiocoap_token.POLICY if actor=="aiocoap" else token_clients.POLICY
            origin = dict(origin,rfc=policy["rfc"])
        if case in ("I-BLOCK2-LOSS","R-BLOCK2-LOSS"):
            origin = dict(origin,rfc=go_block_loss.POLICY["rfc"])
        if case == "R-CAPACITY" and role == "client":
            module = {"aiocoap":aiocoap_limit, "libcoap":libcoap_limit, "coap-rs":rs_limit,
                      "go-coap":go_limits}.get(actor)
            if module:
                origin = dict(origin, rfc=module.POLICY["rfc"])
            if actor=="coaptic":
                origin = dict(origin, rfc=coaptic_limit.POLICY["rfc"]+
                              ["7959#section-2.5","9175#section-3.4"])
        if case == "R-SOAK" and role == "client":
            origin = dict(origin, rfc=check_clients.POLICY["rfc"])
        if case == "S-EDHOC" and {actor,other}=={"coaptic","aiocoap"}:
            origin = dict(origin, rfc=docs["py-agreement-1"]["policy"]["rfc"])
        if case == "S-EDHOC-COAP":
            origin = dict(origin, rfc=edhoc_aiocoap.POLICY["rfc"])
        if case == "S-OSCORE-REPLAY":
            origin = dict(rfc=["8613#section-7.4","8613#section-8.2","9175#section-3.2.1"],
                          level="Established OSCORE counter",expect="No repeated effect, fresh update and read succeed.")
        if case == "P-OBSERVE-RESET":
            origin = dict(rfc="7641#section-3.6", level="Strict fixture diagnostic",
                          expect="Reset both post-cancellation CON probes. Cancellation modes differ.")
        if case == "P-OBSERVE":
            refs = (["7641#section-3.4", "7641#section-3.5", "7641#section-3.6"] if role == "client"
                    else ["7641#section-4","7252#section-5.2.2","7252#section-5.2.3"])
            origin = dict(origin, rfc=refs)
        rows.append(dict(case=case, role=role, actor=actor, server=other,
                         scheduled=case not in EXTRA, rfc=origin["rfc"], obligation=origin["level"],
                         requirement=origin["expect"], status=scope_gate.summarize(trials), trials=trials))
    legacy = {name: dict(evidence="../results.json#/"+name, cases=len(section["jobs"]))
              for name in ("existing","replay_plug") for section in (base[name],)}
    legacy["process"] = dict(evidence="../results.json#/candidate_process/capture/cases",
                             cases=len(process["cases"]), core=process["source"])
    vectors=docs["providers-1"]
    providers=[dict(case,provider="aquilliam/"+case["id"].split("/")[0],
                    version=vectors["policy"]["version"],suite=vectors["suite"],
                    evidence="providers-1.json#/cases/"+str(i),
                    events="providers-1.json#/jobs/"+case["id"].split("/")[0]+"/events")
               for i,case in enumerate(vectors["cases"])]
    return dict(errata=errata_review.load(ROOT),
                security_peers=provider_results.summary(docs),
                candidate=candidate_host.view(docs[candidate_host.KEY],base),
                recheck=candidate_host.verify_retry(docs["esphome-recheck-1"],docs[candidate_host.KEY]),
                layout=body_layout(docs["body-layout-1"]),
                directed_blocks=list(directed_blocks(docs)),
                providers=providers,provider_limits=vectors["policy"]["limits"],existing=legacy, host_jobs=existing.summary(base["existing"])["jobs"],
                plugtest=dict(pairs=existing.PAIRS, rows=existing.td_matrix(base["replay_plug"]),
                              core=base["replay_plug"]["core"], counts=check_replay_plug.verify(base)),
                schema="progress/2", qualification=base["coaptic_qualification"],
                archive="../results.json", archive_suite=common["suite_checkout"]["commit"],
                archive_core=common["coaptic_checkout"]["candidate_commit"],
                versions={k: common["implementations"][k]["version"] for k in readiness.STACKS},
                files={key+".json":dict(sha256=digest, suite=revision,
                       **record_builds(docs[key]))
                       for key, (digest, revision) in PINS.items()}, rows=rows)


def retry_lines(doc):
    out=["## Duplicate PUT and final Block1 ACK","",
         "Earlier upload servers. Compare each pair of observations with and without an intervening "
         "counter GET. Matched ACK bytes alone do not establish one effect. Repeated calls to the "
         "idempotent PUT handler fail this fixture. RFC 7252 section 4.5 permits relaxed duplicate "
         "handling. An Empty ACK is valid but does not deliver the required stored response. "
         "The final column counts intermediate M-bit observations separately from the retry verdict. "
         "See [policy](../../../BLOCK1-RETRY.md).","",
         "| Server | Profile | Result | Retry reply | Same ACK | Effect counts | Fresh write | Continue M=0 |",
         "|---|---|---|---|---|---|---|---:|"]
    for row in doc["rows"]:
        if row["case"] in block1_retry.POLICY["cases"]:
            for t in row["trials"]:
                v=t["result"]
                out.append(f"| {row['actor']} | {t['profile']} | {t['status']} | {v['duplicate_reply']} | "
                           f"{v['same_ack']} | {t['readings']} | {v['recovered']} | {len(v['continue_m_clear'])} |")
    return out+[""]


def render(doc):
    rows = doc["rows"]
    actors = doc["versions"]
    totals = Counter(r["status"] for r in rows if r["scheduled"])
    lines = ["# Release coverage across five endpoint stacks", "",
             "Suite **"+doc["readiness"]+"**. Coaptic qualification **"+doc["qualification"]+"**. "
             "These are observations across pinned profiles and revisions. "
             "No single candidate has run all of them. "
             "See [all trial pointers and revisions](progress.json), [same builds](SAME-BUILDS.md), [fresh common run](COMMON-392.md), [five-server controls](SERVERS.md), [October 22](OCTOBER.md), [October 23](OCTOBER23.md), [current fixed profiles](FIXED-PROFILES.md), [withheld memory experiment](TABLE-PINS.md), [extended rotations](SUSTAINED.md), [protected CPU and timers](SECURE.md), [Block2 timing](TIMING.md), "
             "[Plugtest and original cells](../release-gaps.md), [reproduction and limits](../../../BATCH.md).", "",
             "Of the 370 original obligations, " + ", ".join(f"{totals[k]} {k}" for k in
             ("PASS","FAIL","PARTIAL","NOT TESTED","NOT IMPLEMENTED","BLOCKED") if totals[k]) + ". A failure remains in view if any trial failed. "
             "Mixed incomplete and passing configurations stay partial. "
             "A dash means no trial for that configuration. Pair counts belong to the initiating client.", "",
             "Observe client modes differ. The explicit App and Go clients both deregistered. "
             "The older Coaptic peer CLI exited without cancelling. The combined cell stays partial. "
             "aiocoap used passive cancellation and missed its immediate reset target. Go, coap-rs and aiocoap missed the extra "
             "two-reset control. This does not establish a general RFC violation.", "",
             "The first five Go Block2 failures stopped before the drop. The same binaries reached all five losses on replay with a live relay. No retry arrived. "
             "Server soak rows use the archived 09e8357 core and its 1,800 s policy. "
             "Server samples are under /candidate_soak/epochs. Client rows link to separate runs.", ""]
    for planned in (True, False):
        subset = [r for r in rows if r["scheduled"] == planned]
        if not planned:
            lines += ["Unicast discovery permits ignoring queries. Only filtered responses demonstrate "
                      "filter support. Each client now has three queries against each of the four other servers. "
                      "The second run repeated the Coaptic queries. C, Go and coap-rs used dedicated "
                      "query clients at 20eb568. The observer parsed the directory. The earlier server timing "
                      "campaign used different builds. See [discovery limits](../../../DISCOVERY.md).",""]
        lines += ["## " + ("Original schedule" if planned else "Additional directed trials and controls"), "",
                  "| Case | Role | " + " | ".join(f"{k} {v}" for k,v in actors.items()) + " |",
                  "|---|---|" + "---|"*len(actors)]
        for case, role in dict.fromkeys((r["case"], r["role"]) for r in subset):
            cells = []
            for k in actors:
                counts = Counter(r["status"] for r in subset if (r["case"],r["role"],r["actor"]) == (case,role,k))
                cells.append(" · ".join((str(n)+" " if role=="pair" else "")+
                             ("—" if status=="NOT TESTED" else status) for status,n in counts.items()) or "—")
                if case == "P-DISCOVERY-FILTER":
                    mode = next(r["trials"][0]["mode"] for r in subset
                                if r["case"] == case and r["actor"] == k)
                    cells[-1] += " (" + (mode or "unresolved") + ")"
            lines.append(f"| {case} | {role} | " + " | ".join(cells) + " |")
        lines.append("")
    lines += ["## Supplemental Go security provider tests","",doc["provider_limits"],"",
              "| Case | Reference | Provider | Status | Events |","|---|---|---|---|---|"]
    for case in doc["providers"]:
        lines.append(f"| [{case['id']}]({case['evidence']}) | RFC {case['rfc']} | "
                     f"{case['provider']} {case['version']} | {case['status']} | [events]({case['events']}) |")
    lines.append("")
    lines += provider_results.markdown(doc["security_peers"])
    lines += plgd_report.markdown(doc["plgd"])
    lines += plgd_ack_view.markdown(doc["plgd_receipt"])
    lines += plgd_window_view.markdown(doc["plgd_window"])
    lines += plgd_meta_view.markdown(doc["plgd_meta"])
    lines += q64_view.markdown(doc["q64"])
    lines += q64_get_view.markdown(doc["q64_get"])
    lines += plgd_role_report.markdown(doc["plgd_roles"])
    lines += plgd_python_report.markdown(doc["plgd_python"])
    lines += plgd_loss_report.markdown(doc["plgd_loss"])
    lines += profile_history.markdown(doc["profile_history"])
    lines += blocks_view.summary(doc["current_blocks"])
    lines += client_results.markdown(doc)
    lines += retry_lines(doc)
    lines += coverage_views.sections(doc)
    lines += ["## Standards review","",
              f"Checked {len(doc['errata']['scope'])} RFCs on {doc['errata']['checked'][:10]} UTC. "
              f"See the [source metadata]({doc['errata']['evidence']}) and "
              "[applicability notes](../../../standards.md). "
              "The status refers to the correction. It gives no implementation credit.","",
              "| Standard | Section | Erratum | Status | Effect in this suite |",
              "|---|---|---|---|---|"]
    for item in doc["errata"]["items"]:
        lines.append(f"| {item['doc-id']} | {item['section']} | [{item['errata_id']}]({item['url']}) | "
                     f"{item['errata_status_code']} | {item['effect']} |")
    lines.append("")
    lines += layout_lines(doc["layout"])
    lines += first_put_view.markdown(doc["first_put"])
    lines += rs_direct_view.markdown(doc["direct"])
    lines += plug_q_view.markdown(doc["plug_q"])
    lines += plug_window_view.markdown(doc["plug_window"])
    lines += plug_meta_view.markdown(doc["plug_meta"])
    lines += plug_observe_view.markdown(doc["plug_observe"])
    lines += plug_recovery_view.markdown(doc["plug_recovery"])
    lines += plug_report.markdown(doc["plug_current"])
    lines += candidate_host.lines(doc["candidate"],doc["recheck"])
    lines += supplement_host.lines(doc["supplement_host"])
    lines += ["## Directed Q-Block controls", "",
              "A handling pass may be a refusal. Only a transfer pass credits a whole body.", "",
              "| Server | Fixture | Ordinary | Handling | Transfer | Observation |",
              "|---|---|---|---|---|---|"]
    for r in doc["directed_blocks"]:
        lines.append(f"| {r['actor']} | [{r['profile']}]({r['record']}.json) | {r['ordinary']} | "
                     f"{r['status']} | {r['transfer']} | {r['reason']} |")
    lines.append("")
    lines += scope_gate.lines(doc['gate'])
    lines += ["## Native transfer support from pinned source", "",
              "These are source findings. The corresponding unmeasured transfer cells stay open. "
              "See [source paths, build features and limits](../../../BATCH.md).", "",
              "Columns identify the original endpoint builds. CoAP#4 uses a separate coap-rs 0.28.1 App. "
              "See the Go 3.9.2 trials above for observed RFC 9177 and RFC 8613 exchanges.","",
              "| Profile | "+" | ".join(k+" "+v for k,v in doc["versions"].items())+" |","|---|---|---|---|---|---|",
              *["| "+name+" | "+" | ".join(items.values())+" |" for name,items in doc["build_notes"].items()],
              "", "## Supplementary trials by configuration", "",
              "Paths after # are JSON Pointers. Read the configuration before comparing results. "
              "The separate suffix and final-option controls do not change a clean exchange grade.", "",
              "| Case | Actor | Profile | Result | Observation | Evidence |", "|---|---|---|---|---|---|"]
    for r in rows:
        for t in r["trials"]:
            if t["profile"] == "Common archive":
                continue
            who = r["actor"]+(" → "+r["server"] if r["server"] else " "+r["role"])
            path, ptr = t["evidence"].split("#")
            reason = t["reason"].replace("|", "/").replace("\n", " ")
            lines.append(f"| {r['case']} | {who} | {t['profile']} | {t['status']} | {reason} | [{ptr}]({path}) |")
    return "\n".join(lines)+"\n"


def publish(path, text, write):
    if write:
        path.write_text(text, encoding="utf8", newline="\n")
    else:
        require(path.read_text(encoding="utf8") == text, "stale view " + path.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    base = load_release()
    docs = {k: pinned(k, (ROOT/(k+".json")).read_bytes()) for k in PINS}
    verify(base, docs)
    doc = build(base, docs)
    coverage_views.supplement(doc, base, docs["edhoc-current"]["campaigns"])
    doc["timing"] = [performance_view.comparison(ROOT, base, archive) for archive in (True,False)]
    doc["servers"] = server_workloads.summarize(base,doc)
    doc["sustained"] = long_view.load(ROOT,base)
    older=doc["sustained"]
    blocks_view.account(ROOT/long_view.FOLDER,older["windows"],long_view.PIN,older["rows"])
    doc["current_blocks"] = blocks_view.load(ROOT,base,doc["sustained"])
    doc["refresh"] = common_replay.load(ROOT,doc["current_blocks"]["inputs"])
    doc["comparison"] = matched_builds.join(doc["refresh"],doc["current_blocks"])
    doc["protected_cpu"] = secure_view.load(ROOT)
    doc["two_clients"] = two_peer_view.load(ROOT)
    doc["five_native"] = five_native_view.load(ROOT)
    doc["server_path"] = server_path_view.load(ROOT)
    doc["server_rate"] = server_path_view.load(ROOT, 400)
    doc["plug_current"] = plug_report.verify(*plug_report.receipts(ROOT),doc["candidate"])
    doc["plug_recovery"] = plug_recovery_view.load(ROOT, doc["plug_current"])
    doc["plgd"] = plgd_report.load(ROOT)
    doc["plgd_roles"] = plgd_role_report.load(ROOT)
    doc["plgd_loss"] = plgd_loss_report.load(ROOT,base)
    doc["plgd_python"] = plgd_python_report.load(ROOT)
    doc["profile_history"] = profile_history.load()
    doc["benchmark_archive"] = benchmark_archive.load()
    doc["oct23"] = benchmark_oct23.load()
    doc["development"] = development_replay.load(ROOT)
    doc["pins"] = pin_comparison.load(ROOT)
    doc["gate"] = scope_gate.evaluate(doc)
    doc["readiness"] = doc["gate"]["status"]
    doc["supplement_host"] = supplement_host.load(ROOT)
    doc["uploads"] = block1_slot_view.load(ROOT)
    doc["phase"] = block1_phase_view.load(ROOT)
    doc["hold"] = block1_hold_view.load(ROOT)
    doc["depth"] = block1_depth_view.load(ROOT)
    doc["pace"] = block1_pace_view.load(ROOT)
    doc["repeat"] = block1_repeat_view.load(ROOT)
    doc["field"] = block1_field_view.load(ROOT)
    doc["meta_field"] = block1_meta_field_view.load(ROOT)
    doc["rest"] = block1_rest_view.load(ROOT)
    doc["reclaim"] = block1_reclaim_view.load(ROOT)
    doc["four"] = block1_four_view.load(ROOT)
    doc["metadata"] = block1_meta_view.load(ROOT)
    doc["size1"] = block1_size_view.load(ROOT)
    doc["metadata_checks"] = metadata_checks.load(ROOT)
    doc["direct"] = rs_direct_view.load(ROOT)
    doc["first_put"] = first_put_view.load(ROOT)
    doc["compact"] = block1_q_view.load(ROOT)
    doc["window"] = block1_window_view.load(ROOT)
    doc["plgd_receipt"] = plgd_ack_view.load(ROOT)
    doc["plug_q"] = plug_q_view.load(ROOT, doc["plug_current"], doc["plug_recovery"])
    doc["plug_observe"] = plug_observe_view.load(ROOT)
    doc["plgd_window"] = plgd_window_view.load(ROOT)
    doc["plgd_meta"] = plgd_meta_view.load(ROOT)
    doc["q64"] = q64_view.load(ROOT)
    doc["q64_get"] = q64_get_view.load(ROOT)
    doc["plug_window"] = plug_window_view.load(ROOT)
    doc["plug_meta"] = plug_meta_view.load(ROOT)
    doc["marked"] = block1_marked_view.load(ROOT)
    doc["axes"] = block1_axis_view.load(ROOT)
    doc["ordering"] = block1_order_view.load(ROOT,doc["axes"][0])
    publish(ROOT/"BLOCK1.md","\n".join([
        block1_slot_view.markdown(doc["uploads"]), block1_phase_view.markdown(doc["phase"]),
        block1_hold_view.markdown(doc["hold"]), block1_depth_view.markdown(doc["depth"]),
        block1_pace_view.markdown(doc["pace"]), block1_repeat_view.markdown(doc["repeat"]),
        block1_field_view.markdown(doc["field"]), block1_meta_field_view.markdown(doc["meta_field"]), block1_rest_view.markdown(doc["rest"]),
        block1_reclaim_view.markdown(doc["reclaim"]), block1_four_view.markdown(doc["four"]),
        block1_meta_view.markdown(doc["metadata"]), block1_size_view.markdown(doc["size1"]),
        metadata_checks.markdown(doc["metadata_checks"]),
        block1_q_view.markdown(doc["compact"]),
        block1_window_view.markdown(doc["window"]),
        block1_marked_view.markdown(doc["marked"]),
        block1_axis_view.markdown(doc["axes"]),
        block1_order_view.markdown(doc["ordering"],doc["axes"][0])]), args.write)
    publish(ROOT/"SECURE.md",secure_view.markdown(doc["protected_cpu"]),args.write)
    publish(ROOT/"TWO-PEER.md",two_peer_view.markdown(doc["two_clients"]),args.write)
    publish(ROOT/"FIVE-NATIVE.md",five_native_view.markdown(doc["five_native"]),args.write)
    publish(ROOT/"NATIVE-PATH.md",server_path_view.markdown(doc["server_path"]),args.write)
    publish(ROOT/"NATIVE-RATE.md",server_path_view.markdown(doc["server_rate"]),args.write)
    publish(ROOT/"TABLE-PINS.md",pin_comparison.markdown(doc["pins"]),args.write)
    publish(ROOT/"FIXED-PROFILES.md",development_replay.markdown(doc["development"]),args.write)
    publish(ROOT/"SAME-BUILDS.md",matched_builds.markdown(doc),args.write)
    publish(ROOT/"COMMON-392.md",common_replay.markdown(doc["refresh"]),args.write)
    publish(ROOT/"OCTOBER23.md",benchmark_oct23.markdown(doc["oct23"]),args.write)
    publish(ROOT/"OCTOBER.md",benchmark_archive.markdown(doc["benchmark_archive"]),args.write)
    publish(ROOT/"CURRENT-BLOCK2.md",blocks_view.markdown(doc["current_blocks"]),args.write)
    publish(ROOT/"SUSTAINED.md",long_view.markdown(older)+"\n"+blocks_view.prefix_table(older),args.write)
    publish(ROOT/"SERVERS.md", server_workloads.markdown(doc["servers"]), args.write)
    publish(ROOT/"index.html", progress_view.render(doc), args.write)
    publish(ROOT/"TIMING.md", performance_view.render(doc["timing"]), args.write)
    publish(ROOT/"progress.json", json.dumps(doc, indent=2, ensure_ascii=False)+"\n", args.write)
    publish(ROOT/"PROGRESS.md", render(doc), args.write)
    print("Original obligations", dict(Counter(r["status"] for r in doc["rows"] if r["scheduled"])))
    print("Protected CPU windows", {x["name"]:len(x["windows"]) for x in doc["protected_cpu"]["campaigns"]})
    print("Supplemental security peers",dict(Counter(r["status"] for r in doc["security_peers"]["rows"])))
    print("Additional profiles", dict(Counter(r["status"] for r in doc["rows"] if not r["scheduled"])))


if __name__ == "__main__":
    main()
