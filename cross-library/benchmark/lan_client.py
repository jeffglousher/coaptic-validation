"""Capture a finite waveshare-peer unprotected client trial via an IPv4 loopback relay."""
import argparse
from hashlib import sha256
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
from select import select
import socket
import subprocess
import tempfile
import time


def capture(exe, destination, identity, expected):
    if not re.fullmatch("[0-9a-f]{32}", identity):
        raise ValueError("image identity")
    host, port = destination
    ip = IPv4Address(host)
    if not (ip.is_loopback or ip.is_private and not ip.is_unspecified and not ip.is_link_local):
        raise ValueError("expected authorized LAN or loopback endpoint")
    if sha256(exe.read_bytes()).hexdigest() != expected:
        raise ValueError("client executable")
    with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as front,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as back,
          tempfile.TemporaryDirectory() as tmp):
        front.bind(("127.0.0.1", 0))
        back.connect((host, port))
        report = Path(tmp) / "report.jsonl"
        cmd = [exe, "timing-unprotected", f"127.0.0.1:{front.getsockname()[1]}",
               "-", "-", report, identity]
        trace, client = [], None
        before = time.time_ns()
        start = time.perf_counter_ns()
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            while proc.poll() is None and time.perf_counter_ns() - start < 6_000_000_000:
                for sock in select([front, back], [], [], 0.01)[0]:
                    data, sender = sock.recvfrom(65535)
                    stamp = time.perf_counter_ns() - start
                    if len(data) > 1152 or len(trace) >= 128:
                        raise ValueError("relay bounds")
                    if sock == front:
                        if client is None:
                            client = sender
                            front.connect(sender)
                        if sender != client:
                            raise ValueError("client changed")
                        target = back
                    else:
                        if client is None:
                            raise ValueError("unsolicited reply")
                        target = front
                    trace.append([stamp, "send" if sock == front else "recv", data.hex()])
                    if target.send(data) != len(data):
                        raise IOError("partial send")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=2)
        finish = time.time_ns()
        if sha256(exe.read_bytes()).hexdigest() != expected:
            raise ValueError("client executable changed")
        return dict(start=before, finish=finish, sha256=expected, exit=proc.returncode, trace=trace,
                    rows=[json.loads(line) for line in report.read_bytes().splitlines()] if report.exists() else [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("host", type=IPv4Address)
    parser.add_argument("identity")
    parser.add_argument("output", type=Path)
    parser.add_argument("--port", type=int, default=5683)
    args = parser.parse_args()
    with args.output.open("x", encoding="utf8") as fp:
        group = capture(args.exe, (str(args.host), args.port), args.identity, args.sha256)
        json.dump(group, fp)
    print("client exit", group["exit"], "datagrams", len(group["trace"]))
    raise SystemExit(int(group["exit"] != 0))
