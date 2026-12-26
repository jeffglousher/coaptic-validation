"""Passive readiness for a single-socket, direct-child IPv4 UDP fixture."""
import math
import os
import socket
import time

import psutil


def wait_udp_owner(server, port, *, timeout=1.0):
    """Wait for server (a direct Popen child) to own its one loopback socket.

    Never bind a competing socket or send a packet. No setup sequence number or
    replay state is consumed. If the OS cannot attest ownership the trial must
    remain incomplete. This is a startup snapshot, not a proof of liveness or
    exclusive ownership over the entire trial.
    """
    if (type(port) is not int or not 1 <= port <= 65535 or
            type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0):
        raise ValueError("invalid UDP readiness target or timeout")
    deadline = time.monotonic() + timeout
    if server.poll() is not None:
        raise RuntimeError("server exited before readiness")
    try:
        worker = psutil.Process(server.pid)
        while True:
            if server.poll() is not None or not worker.is_running():
                raise RuntimeError("server exited before readiness")
            if worker.pid != server.pid or worker.ppid() != os.getpid():
                raise RuntimeError("UDP owner is not the launched child")
            rows = worker.net_connections(kind="udp4")
            if not worker.is_running() or server.poll() is not None:
                raise RuntimeError("server exited before readiness")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("server bind deadline")
            if len(rows) == 1:
                row = rows[0]
                if (row.family == socket.AF_INET and row.type == socket.SOCK_DGRAM
                        and row.laddr == ("127.0.0.1", port) and not row.raddr):
                    return
            time.sleep(min(remaining, .01))
    except psutil.NoSuchProcess as exc:
        raise RuntimeError("server exited before readiness") from exc
    except (psutil.AccessDenied, NotImplementedError) as exc:
        raise RuntimeError("cannot verify UDP socket owner") from exc
