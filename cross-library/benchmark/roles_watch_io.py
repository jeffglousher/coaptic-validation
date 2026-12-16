"""Recorded client I/O for the paired and fixture Observe profiles."""
from contextlib import ExitStack,suppress
from hashlib import sha256
import queue
import select
import subprocess
import tempfile
from threading import Thread
from time import perf_counter_ns as clock

from replay import require
from roles_observe_server import b,NS,window

LIMIT = 96
DEADLINE = 3*NS
EMPTY = sha256(b"").hexdigest()
READ = b"READ\n"


class CampaignMiss(Exception):
    """An actual response failed the service contract. Never swallow a malformed record."""


def expect(ok,reason):
    if not ok:
        raise CampaignMiss(reason)


def receive(sock,budget):
    end = clock()+budget
    while True:
        left = end-clock()
        if select.select([sock],[],[],max(0,left)/NS)[0]:
            return sock.recvfrom(65535)
        if left<=0:
            return None,None


def capture(row,client,script,server=None):
    diagnostics = {}
    with ExitStack() as stack:
        sockets = dict(client=stack.enter_context(b.datagram_socket()))
        peers = dict(client=None)
        if server:
            port = stack.enter_context(b.server(server,diagnostics,mode="serve"))
            for channel in ("origin","counter"):
                sockets[channel]=stack.enter_context(b.datagram_socket())
                peers[channel]=port
        stderr = stack.enter_context(tempfile.TemporaryFile())
        cmd = [*client,"watch",str(sockets["client"].getsockname()[1])]
        begin = clock()
        proc = stack.enter_context(subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=stderr))
        lines = queue.Queue(maxsize=LIMIT)
        broken = []
        def collect():
            try:
                for line in proc.stdout:
                    if len(line)>512 or not line.endswith(b"\n"):
                        broken.append("line framing")
                        break
                    lines.put_nowait((clock()-begin,line.removesuffix(b"\n").removesuffix(b"\r").decode("ascii")))
            except (UnicodeError,queue.Full):
                broken.append("unusable application stream")
        thread=Thread(target=collect,daemon=True)
        thread.start()

        def action(kind,arg=None,channel="client",budget=DEADLINE):
            require(len(row["events"])<LIMIT,"event budget")
            sock = sockets[channel]
            at = clock()-begin
            value = None
            produced = None
            if kind=="tx":
                value=arg
                require(sock.sendto(arg,(b.LOOPBACK,peers[channel]))==len(arg),"short datagram write")
            elif kind=="either":
                # A separate CON can elicit a client ACK before or after the
                # server's Empty ACK for registration. Forward the first ready.
                while True:
                    left=begin+at+budget-clock()
                    names={sockets[k]:k for k in ("client","origin")}
                    ready=select.select(list(names),[],[],max(0,left)/NS)[0]
                    if ready:
                        sock=ready[0]
                        channel=names[sock]
                        value,addr=sock.recvfrom(65535)
                        require(addr==(b.LOOPBACK,peers[channel]),"wrong control source")
                        break
                    if left<=0:
                        break
            elif kind in ("rx","quiet"):
                value,addr=receive(sock,budget)
                if addr:
                    if peers[channel] is None:
                        peers[channel]=addr[1]
                    require(addr==(b.LOOPBACK,peers[channel]),"unexpected sender")
            elif kind=="line":
                while (left:=begin+at+budget-clock())>0:
                    try:
                        produced,value=lines.get(timeout=left/NS)
                        break
                    except queue.Empty:
                        continue
            elif kind=="command":
                try:
                    require(proc.stdin.write(READ)==len(READ),"short READ")
                    proc.stdin.flush()
                    value="READ"
                except OSError:
                    # A process that already quit missed the service step.
                    # An unrelated pipe failure remains a collection error.
                    value=proc.wait(timeout=1)
                    with suppress(BrokenPipeError):
                        proc.stdin.close()
            elif kind=="exit":
                try:
                    value=proc.wait(timeout=budget/NS)
                except subprocess.TimeoutExpired:
                    pass
            else:
                raise ValueError("unexpected client step")
            end=clock()-begin
            row["events"].append(dict(kind=kind,channel=channel,at=at,end=end,port=sock.getsockname()[1],
                                      remote=peers[channel],produced=produced,
                                      value=value.hex() if isinstance(value,bytes) else value))
            return (channel,value) if kind=="either" else value
        try:
            row["observation"]=script(row,action)
        finally:
            row["killed"]=proc.poll() is None
            b.stop(proc)
            row["exit"]=proc.returncode
            thread.join(timeout=2)
            require(not thread.is_alive() and not broken,"unverified output")
            row["remaining"]=[]
            while not lines.empty():
                when,line=lines.get_nowait()
                row["remaining"].append([when,line])
            row["ns"]=clock()-begin
            stderr.seek(0)
            error=stderr.read(16385)
            require(len(error)<=16384,"unbounded client diagnostics")
            row["stderr"]=sha256(error).hexdigest()
            row["window"]=window.observe({k:(s,peers[k]) for k,s in sockets.items()})
    row["server_stderr"]=sha256(diagnostics.get("server_stderr","").encode()).hexdigest()


def replay(row,script,paired=False):
    require("error" not in row and 0<len(row["events"])<=LIMIT and type(row["ns"]) is int
            and 0<row["ns"]<=35*NS and type(row["exit"]) is int and type(row["killed"]) is bool,
            "interrupted observation or bad time")
    names = ["client","origin","counter"] if paired else ["client"]
    extra = window.verify_window(row["window"],names,missing_client=True)
    ports = row["window"]["ports"]
    steps = iter(row["events"])
    last=received=produced=0
    stopped=False
    deadlines=[]
    sends=[]
    requests={}
    peer=None
    def action(kind,arg=None,channel="client",budget=DEADLINE):
        nonlocal last,received,produced,stopped,peer
        e=next(steps,None)
        if kind=="either":
            require(paired and e and e["channel"] in ("client","origin"),"unexpected control direction")
            channel=e["channel"]
        require(e and (e["kind"],e["channel"])==(kind,channel) and not stopped,"missing or reordered action")
        a,z=e["at"],e["end"]
        value=e["value"]
        require(type(a) is type(z) is int and last<=a<z<=row["ns"] and
                a-last<=(2*NS if not last else 250_000_000) and z-a<=budget+NS,"invalid client event bounds")
        if value is None:
            require(kind in ("rx","quiet","either","line","exit") and z-a>=budget,"early timeout")
        elif z-a>budget:
            deadlines.append(kind)
        if kind=="rx" and channel=="client" and value is not None:
            peer=ports[channel][1]
            require(peer is not None,"unidentified client")
        require(e["port"]==ports[channel][0] and e["remote"]==(peer if channel=="client" else ports[channel][1]),
                "changed socket identity")
        if kind!="line" or value is None:
            require(e["produced"] is None,"misplaced receipt timestamp")
        if kind in ("rx","tx","quiet","either") and value is not None:
            raw=bytes.fromhex(value)
            require(len(raw)<=65507 and raw.hex()==value,"noncanonical packet")
            if kind=="tx":
                require(raw==arg and z-a<=250_000_000,"substituted or delayed packet")
                if channel=="client":
                    sends.append((a,raw))
                elif raw[0]>>4==4:
                    requests[channel]=a
            if paired and channel=="origin" and kind in ("either","quiet") and budget==2*NS:
                if z-requests["origin"]>3*NS:
                    deadlines.append("Empty ACK after three seconds")
            if paired and kind=="rx" and channel!="client":
                if channel=="origin" and budget==5*NS:
                    if z-requests["counter"]>5*NS:
                        deadlines.append("notification after five seconds")
                elif z-requests[channel]>3*NS:
                    deadlines.append("response after three seconds")
            if kind=="rx" and channel=="client":
                received=z
            value=raw
        if kind=="line" and value is not None:
            stamp=e["produced"]
            require(type(stamp) is int and 0<stamp<=z and stamp>=produced and isinstance(value,str)
                    and value.isascii() and len(value)<=512 and "\r" not in value and "\n" not in value,
                    "invalid output receipt")
            # Bind a matching application result to its stimulus. A queued
            # unexpected callback is service evidence, not a forged FINAL.
            if arg is not None and value==arg[1]:
                require(any(t<=stamp and packet==arg[0] for t,packet in sends),
                        "application receipt before the associated response")
            produced=stamp
        elif kind=="command":
            if paired:
                require(a-last<=20_000_000,"unbounded read command after client queue check")
            if type(value) is int:
                require(received and value==row["exit"] and not row["killed"],"unverified early exit")
                stopped=True
            else:
                require(value=="READ" and received and z-a<=250_000_000,"changed readback command")
        elif kind=="exit" and value is not None:
            require(type(value) is int and value==row["exit"] and not row["killed"],"inconsistent exit")
            stopped=True
        last=z
        return (channel,value) if kind=="either" else value
    result=script(row,action)
    require(result==row["observation"] and next(steps,None) is None and row["ns"]-last<=5*NS,
            "changed client verdict or extra action")
    for at,line in row["remaining"]:
        require(type(at) is int and produced<=at<=row["ns"] and isinstance(line,str) and len(line)<=512,
                "invalid remaining output")
        produced=at
    require(len(row["remaining"])<=LIMIT and all(len(bytes.fromhex(row[k]))==32 and
            bytes.fromhex(row[k]).hex()==row[k] for k in ("stderr","server_stderr")),"bad stream digest")
    if not paired:
        require(row["server_stderr"]==EMPTY,"no live server")
    if result["status"]=="PASS":
        require(stopped and not row["killed"] and row["exit"]==0,"missing successful exit")
        if extra or row["remaining"] or deadlines or row["stderr"]!=EMPTY or row["server_stderr"]!=EMPTY:
            result=dict(result,status="PARTIAL",reason="Trailing traffic, diagnostics, late step or extra output")
    return dict(result,late_steps=deadlines)
