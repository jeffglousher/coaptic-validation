"""Independent, fixture-specific check of three CoAP#4 Observe capture pairs."""
from datetime import datetime
import json
from hashlib import sha256
import struct

from block1_phase import read
from replay import require

FILE = "plug-observe.json.gz"
PACKED = "8aad0465292b8070535f733a6d8b31fd256a441955dca8e789715e45f49ba53b"
CASES = {
    "01": (6,"confirmable_observe_notifications_reach_each_client_backend"),
    "02": (4,"non_observe_notifications_reach_each_client_backend"),
    "09": (14,"observed_resource_updates_are_delivered_and_read_back"),
}
POLICY = dict(
    id="PLUG-OBS-CAPTURE",rfc=["7641#section-3.1","7641#section-3.2","7641#section-3.4",
        "7641#section-4.2","7252#section-4.2","7252#section-4.3"],
    scope="Retrospective cross-check of Windows loopback Plugtest App captures. "
          "Coaptic server. Coaptic and coap-rs 0.28.1 clients. No reverse or device credit.",
    procedure="Validate the synthetic IPv4/UDP packet framing and roles. Compare both endpoint "
              "copies in self tests before counting one exchange. The coap-rs test records only "
              "the Coaptic side. Reconstruct the exact GET, Observe, 2.05, payload and ACK bytes.",
    expected="Observe 0 then two notifications. OBS_01 requires CON and empty matching ACKs. "
             "OBS_02 uses NON. OBS_09 also requires Observe 3 and 4 with two fresh GETs reading "
             "back the updated bodies. The fixture sets these exact sequence values.",
    limits="The server log alone cannot prove delivery to a coap-rs NON client. "
           "Recording times must fit the campaign after excluding the Engine duration. "
           "That interval includes setup and teardown. The archived job hashes, "
           "recording windows and file names link these later-collected copies to each run. "
           "The original harness did not record their hashes. These dedicated capture tests "
           "run separately from the grouped TD checks. The hashes are pinned at import. "
           "No CPU, retransmission, network "
           "latency or general RFC verdict follows.",
    oracle="plug_observe_view.inspect")


def packets(raw,start,end):
    require(24<len(raw)<=4096 and raw[:24]==bytes.fromhex(
        "d4c3b2a1020004000000000000000000ffff000065000000"),"not the fixture PCAP")
    i = 24
    result = []
    while i<len(raw):
        require(i+16<=len(raw),"truncated record header")
        sec,micros,size,saved = struct.unpack_from("<IIII",raw,i)
        i += 16
        stamp = sec*10**6+micros
        require(micros<10**6 and start<=stamp<=end and saved==size>=32
                and i+size<=len(raw),"truncated datagram or time outside job")
        data = bytes(raw[i:i+size])
        i += size
        checksum = sum(struct.unpack("!10H",data[:20]))
        require(data[:2]==b"\x45\x00" and data[2:4]==size.to_bytes(2,"big")
                and data[4:10]==bytes.fromhex("000000004011") and checksum%65535==0
                and data[12:20]==bytes([127,0,0,1])*2,"unexpected IP envelope")
        src,dst,length,check = struct.unpack_from("!HHHH",data,20)
        require(src and dst and src!=dst and length==size-20 and not check,"unexpected UDP envelope")
        result.append((stamp,src,dst,data[28:]))
    return result


def inspect(raw,case,client,start,end):
    require(client in ("coaptic","coap-rs") and case in CASES,"different case")
    records = packets(raw,start,end)
    n = CASES[case][0]
    copies = 2 if client=="coaptic" else 1
    require(len(records)==n*copies,"missing or extra observation")
    wire = [p[1:] for p in records[:n]]
    for offset in range(0,len(records),n):
        block = records[offset:offset+n]
        require([p[1:] for p in block]==wire and
                all(a[0]<=b[0] for a,b in zip(block,block[1:])),"capture views disagree")
    src,dst,_ = wire[0]
    if copies==2:
        # The fixture appends the server log after the client log. Check
        # ownership per packet without treating either log as a second send.
        require(records[:n]!=records[n:],"repeated endpoint log")
        for local,remote in zip(records[:n],records[n:],strict=True):
            sent,received = (local,remote) if local[1]==src else (remote,local)
            require(sent[0]<=received[0],"receive predates send")
    non = case=="02"
    mids = {src:set(),dst:set()}
    tokens = set()
    index = 0

    def take(sender,head,code,mid=None,token=None):
        nonlocal index
        a,b,data = wire[index]
        index += 1
        size = head & 15
        require((a,b)==((src,dst) if sender==src else (dst,src)) and len(data)>=4+size
                and data[:2]==bytes([head,code]),"direction, type, token length or code")
        ident,value = data[2:4],data[4:4+size]
        if mid is None:
            require(ident not in mids[a],"reused MID")
            mids[a].add(ident)
        else:
            require(ident==mid,"wrong acknowledgement")
        if token is None:
            require(value not in tokens,"reused request token")
            tokens.add(value)
        else:
            require(value==token,"wrong token")
        return ident,value,data[4+size:]

    def get(observe):
        mid,token,tail = take(src,0x58 if non else 0x48,1)
        # coap-rs includes a Uri-Host containing the local server port.
        host = f"127.0.0.1:{dst}".encode()
        external = client=="coap-rs"
        expected = bytes([0x3d,len(host)-13])+host if external else b""
        if observe:
            expected += bytes([0x30 if external else 0x60])
            expected += b"\x57obs-non" if non else b"\x53obs"
        else:
            expected += b"\x83obs" if external else b"\xb3obs"
        require(tail==expected,"GET options")
        _,_,content = take(dst,0x58 if non else 0x68,69,None if non else mid,token)
        return token,content

    relation,registration = get(True)
    require(registration==b"\x60\x60\x21\x05\xffobs-0","initial Observe response")
    last = 4 if case=="09" else 2
    for seq in range(1,last+1):
        mid,_,tail = take(dst,0x58 if non else 0x48,69,token=relation)
        body = f"obs-{seq%2}".encode()
        require(tail==bytes([0x61,seq,0x60,0xff])+body,"notification sequence or content")
        if not non:
            require(not take(src,0x60,0,mid,b"")[2],"nonempty ACK")
        if seq>=3:
            require(get(False)[1]==b"\xc0\x21\x05\xff"+body,"wrong readback")
    require(index==n,"extra datagrams")
    return dict(records=len(records),datagrams=n,notifications=last,acks=0 if non else last,
                readbacks=2 if case=="09" else 0,sha256=sha256(raw).hexdigest())


def verify(data,receipts):
    rows = []
    seen = set()
    require(len(data)==len(receipts)==3,"wrong number of campaigns")
    for campaign,(item,(seal,receipt)) in enumerate(zip(data,receipts,strict=True)):
        run = receipt["run"]
        require(item["receipt"]==seal and item["core"]==run["core"],"wrong Plugtest build")
        finish = int(datetime.fromisoformat(run["finished"]).timestamp()*10**6)
        start = int(datetime.fromisoformat(run["started"]).timestamp()*10**6)
        # Jobs execute serially. Exclude the known Engine duration.
        start += run["jobs"]["engine"]["elapsed_ns"]//1000
        require(len(item["pcaps"])==6 and 0<start<finish,"wrong campaign")
        for case,(_,method) in CASES.items():
            require(method in run["jobs"]["app"]["passed"],"App method did not pass")
            for client in ("coap-rs","coaptic"):
                name = f"obs-{case}-{client}.pcap"
                raw = bytes.fromhex(item["pcaps"][name])
                result = inspect(raw,case,client,start,finish)
                require(result["sha256"] not in seen,"repeated receipt")
                seen.add(result["sha256"])
                rows.append(dict(core=item["core"],case="TD_COAP_OBS_"+case,client=client,
                                 status="PASS",evidence=f"{FILE}#/{campaign}/pcaps/{name}",**result))
    return dict(policy=POLICY,rows=rows)


def load(root):
    import plug_recovery_view as recovery
    import plug_q_view as compact
    import plug_window_view as current
    receipts = []
    for ref in (recovery,compact):
        raw = (root/ref.FILE).read_bytes().replace(b"\r\n",b"\n")
        require(sha256(raw).hexdigest()==ref.SHA,"changed job receipt")
        receipts.append((ref.SHA,json.loads(raw)))
    latest = read(root/current.FILE,current.PACKED)
    require(sha256(json.dumps(latest,sort_keys=True,separators=(",",":")).encode()).hexdigest()
            ==current.SHA,"different latest job")
    receipts.append((current.SHA,latest))
    return verify(read(root/FILE,PACKED),receipts)

def markdown(data):
    p = data["policy"]
    lines = ["## Independent Observe check on Plugtest packet captures", ""]
    for key in ("scope","procedure","expected","limits"):
        lines += [p[key],""]
    lines += ["RFC "+", RFC ".join(p["rfc"])+".","",
              "| Coaptic | TD | Client | Capture records | Datagrams | Notifications | Empty ACKs | Readbacks | Check |",
              "|---|---|---|---:|---:|---:|---:|---:|---|"]
    for r in data["rows"]:
        lines.append(f"| {r['core'][:7]} | {r['case']} | {r['client']} | {r['records']} | {r['datagrams']} | "
                     f"{r['notifications']} | {r['acks']} | {r['readbacks']} | [{r['status']}]({r['evidence']}) |")
    return lines+[""]
