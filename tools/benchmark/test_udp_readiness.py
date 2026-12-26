"""Run python -B -m unittest -v test_udp_readiness in the psutil environment.

The child waits for a line on stdin before its one bind. Deliberately holding
a successful old-style probe across that barrier forces one possible overlap.
No benchmark binaries, application traffic, credentials or real server trials.
"""
from contextlib import contextmanager
import errno
import os
import socket
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import udp_readiness as ready


HOST = "127.0.0.1"
IN_USE = 10048 if sys.platform == "win32" else errno.EADDRINUSE
CHILD = """
import socket, sys
if sys.stdin.readline().strip() != "bind":
    raise SystemExit(3)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    try:
        sock.bind(("127.0.0.1", int(sys.argv[1])))
    except OSError as exc:
        print("bind-error", getattr(exc, "winerror", None) or exc.errno)
    else:
        if sys.stdin.readline().strip() != "finish":
            raise SystemExit(4)
        sock.setblocking(False)
        try:
            sock.recvfrom(1)
        except BlockingIOError:
            print("bound-without-traffic")
        else:
            raise SystemExit(5)
"""


@contextmanager
def waiting_child(port):
    # A Windows virtual-environment launcher can itself spawn a Python child.
    # Select the base interpreter for one single, directly owned listener.
    command = [getattr(sys, "_base_executable", sys.executable), "-I", "-B",
               "-c", CHILD, str(port)]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=5)


def reserved_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def release_child(proc):
    proc.stdin.write("bind\n")
    proc.stdin.flush()


class Loopback(unittest.TestCase):
    def test_old_bind_can_block_launch(self):
        port = reserved_port()
        with waiting_child(port) as proc:
            # The old runner's probe has bound but has not yet closed.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind((HOST, port))
                out, err = proc.communicate("bind\nfinish\n", timeout=5)
            self.assertEqual((proc.returncode, err, out.strip()), (0, "", f"bind-error {IN_USE}"))

    def test_unrelated_owner_cannot_signal_readiness(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            other.bind((HOST, 0))
            port = other.getsockname()[1]
            with waiting_child(port) as proc:
                # The old loop treated any OSError from this probe as ready.
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    with self.assertRaises(OSError) as seen:
                        probe.bind((HOST, port))
                    self.assertEqual(getattr(seen.exception, "winerror", None) or
                                     seen.exception.errno, IN_USE)
                with self.assertRaisesRegex(TimeoutError, "bind deadline"):
                    ready.wait_udp_owner(proc, port, timeout=.1)
                self.assertIsNone(proc.poll())

    def test_passive_poll_allows_child_to_bind_without_a_datagram(self):
        port = reserved_port()
        with waiting_child(port) as proc:
            release_child(proc)
            ready.wait_udp_owner(proc, port, timeout=3)
            out, err = proc.communicate("finish\n", timeout=5)
            self.assertEqual((proc.returncode, err, out.strip()), (0, "", "bound-without-traffic"))


class Refusals(unittest.TestCase):
    def setUp(self):
        self.child = Mock(pid=1000)
        self.child.poll.return_value = None
        self.worker = Mock(pid=self.child.pid)
        self.worker.ppid.return_value = os.getpid()
        self.worker.is_running.return_value = True
        self.socket = dict(family=socket.AF_INET, type=socket.SOCK_DGRAM,
                           laddr=(HOST, 7777), raddr=())
        self.match = SimpleNamespace(**self.socket)
        self.worker.net_connections.return_value = [self.match]

    def wait(self):
        with patch.object(ready.psutil, "Process", return_value=self.worker):
            ready.wait_udp_owner(self.child, 7777, timeout=.01)

    def test_wrong_socket_shape_and_ambiguous_owners(self):
        for delta in (dict(family=socket.AF_INET6), dict(type=socket.SOCK_STREAM),
                      dict(laddr=("0.0.0.0", 7777)), dict(laddr=(HOST, 7778)),
                      dict(raddr=(HOST, 7778))):
            self.worker.net_connections.return_value = [SimpleNamespace(**(self.socket | delta))]
            with self.subTest(delta=delta), self.assertRaises(TimeoutError):
                self.wait()
        self.worker.net_connections.return_value = [self.match, self.match]
        with self.assertRaises(TimeoutError):
            self.wait()
        self.worker.net_connections.assert_called_with(kind="udp4")

    def test_dead_child_during_snapshot_and_wrong_parent(self):
        self.child.poll.side_effect = [None, None, 1]
        with self.assertRaisesRegex(RuntimeError, "exited"):
            self.wait()
        self.child.poll.side_effect = None
        self.worker.ppid.return_value = os.getpid()+1
        with self.assertRaisesRegex(RuntimeError, "launched child"):
            self.wait()

    def test_no_fallback_when_inspection_is_unsupported_or_denied(self):
        for error in (ready.psutil.AccessDenied(), NotImplementedError(), ready.psutil.NoSuchProcess(1000)):
            with self.subTest(error=type(error)), self.assertRaises(RuntimeError):
                self.worker.net_connections.side_effect = error
                self.wait()

    def test_late_snapshot_and_invalid_arguments(self):
        with patch.object(ready.time, "monotonic", side_effect=[0.0, 0.5]):
            with self.assertRaises(TimeoutError):
                self.wait()
        for port, timeout in ((0, 1), (65536, 1), (True, 1), (7777, -1), (7777, float("nan"))):
            with self.assertRaises(ValueError):
                ready.wait_udp_owner(self.child, port, timeout=timeout)


if __name__ == "__main__":
    unittest.main()
