"""Same source-verified builds, two existing client profiles, one loopback observer."""
import queue
import select
import subprocess
import threading

from replay import require
import roles_window as w
from roles_window import b, clock, NS
import tag_overlap as peers
import tagged_client as candidate

DETAIL = "Four digest receipts, four observed refusals and two reported empty rounds"
TRIALS = {**peers.TRIALS, "coaptic":"coaptic"}
IMAGES = {"coap-rs":"rs-tagged", "go-coap":"tagged-client", "libcoap":"tag-libcoap", "coaptic":"tagged-upload"}
MODES = {k:"watch-pair" if k=="pair" else "put" if k=="coaptic" else "watch" for k in TRIALS}
POLICY = dict(clients=peers.POLICY, coaptic={k:v for k,v in candidate.POLICY.items() if k not in ("compiler","flags")},
              trials=[[name,actor,MODES[name]] for name,actor in TRIALS.items()],
              distinction="Coaptic runs additional refusal and occupancy controls. Separate profile. "
              "Go defaults and two concurrent requests are separate slots. No rankings.",
              observation="Use the common terminal window after the scripted exchange or admission stop. "
              "Only the observed prefix and closing interval count. Stopped clients cannot demonstrate recovery.")


def check_output(trace):
    # The reader can run before recvfrom returns a request. A local
    # refusal can already be visible then. A digest or release cannot
    # predate the start of the response it acknowledges.
    previous=0
    issued=None
    ack=None
    for e in trace:
        if e["action"]=="tx":
            issued=e["start"]
            if e.get("value","").startswith("6000"):
                ack=issued
        elif e["action"] in ("app","exit"):
            received=e["observed_ns"]
            require(type(received) is int and previous<=received<=e["end"],"impossible reader time")
            fields=str(e["value"]).split()
            if fields[:1]==["REFUSED"] and fields[2:3]==["A"]:
                ack=None
            if fields[:1]==["REFUSED"] and fields[2:3]==["C"]:
                require(ack is not None and received>=ack,"capacity refusal before Empty ACK")
            if e["action"]=="exit" or not str(e["value"]).startswith("REFUSED "):
                require(issued is not None and received>=issued,"premature application receipt or EOF")
            previous=received


def validate(name,row,hashes):
    require("interruption" not in row,"interrupted slot cannot be graded")
    actor=TRIALS[name]
    require(row["actor"]==actor and row["binary"]==hashes[actor] and row["mode"]==MODES[name],
            "wrong client or mode")
    for e in row["trace"]:
        k=e["action"]
        fields={"action","start","end","value"}
        if k in ("app","exit"):
            fields.add("observed_ns")
        if name!="coaptic" and (k in ("tx","rx") or (k=="admission" and e["value"])):
            fields.add("peer")
        require(set(e)==fields,"unexplained event fields")
    check_output(row["trace"])
    if name=="coaptic":
        result=candidate.replay(row)
        result["reason"]=DETAIL
    else:
        result=peers.replay(row)
    require(result==row["result"] and row["window"]["ports"]["client"]==[row["port"],row["peer"]],
            "wrong transcript or window")
    return w.verdict(result,row["window"],["client"])


def capture(name,row,cmds,hashes):
    actor,mode=TRIALS[name],MODES[name]
    row.update(actor=actor,binary=hashes[actor],mode=mode,trace=[])
    with b.datagram_socket() as sock:
        row["port"]=port=sock.getsockname()[1]
        address=f"{b.LOOPBACK}:{port}" if name=="coaptic" else str(port)
        process=subprocess.Popen([*cmds[actor],mode,address],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL,text=True,encoding="ascii")
        lines=queue.Queue()
        base=clock()

        def read():
            for line in process.stdout:
                lines.put((clock()-base,line.rstrip("\r\n")))
            lines.put((clock()-base,None))
        reader=threading.Thread(target=read,daemon=True)
        reader.start()

        def step(action,expected=None):
            start=clock()
            event=dict(action=action,start=start-base)
            row["trace"].append(event)
            if action in ("rx","admission"):
                packet,addr=peers.o.receive_for(sock,2*NS)
                event.update(value=packet.hex(),end=clock()-base)
                if action=="admission" and addr is None:
                    return b""
                require(addr and addr==(b.LOOPBACK,row.setdefault("peer",addr[1])) and packet,"wrong UDP peer")
                if name!="coaptic":
                    event["peer"]=addr[1]
                return packet
            if action=="tx":
                require(sock.sendto(expected,(b.LOOPBACK,row["peer"]))==len(expected),"short write")
                if name!="coaptic":
                    event["peer"]=row["peer"]
                value=expected.hex()
            elif action=="quiet":
                while (left:=start+candidate.QUIET-clock())>0:
                    require(not select.select([sock],[],[],left/NS)[0],"unexpected refusal datagram")
                value=None
            elif action=="command":
                process.stdin.write(expected+"\n")
                process.stdin.flush()
                value=expected
            elif action=="app":
                event["observed_ns"],value=lines.get(timeout=2)
            else:
                require(action=="exit","unknown action")
                value=str(process.wait(timeout=2))
                reader.join(timeout=1)
                event["observed_ns"],extra=lines.get(timeout=1)
                require(not reader.is_alive() and extra is None,"unexpected output")
            event.update(value=value,end=clock()-base)
            require(value==(expected.hex() if action=="tx" else expected),"wrong application receipt")

        try:
            if name=="coaptic":
                row["result"]=candidate.lifecycle(step)
                row["result"]["reason"]=DETAIL
            else:
                row["result"]=peers.exercise(step)
        finally:
            b.stop(process)
            reader.join(timeout=1)
            process.stdin.close()
            process.stdout.close()
        row["window"]=w.observe({"client":(sock,row["peer"])})
    row["verdict"]=validate(name,row,hashes)
