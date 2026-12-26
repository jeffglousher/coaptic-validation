"""Offline replay supervision. These limits do not apply to traffic or grading."""
import os
import subprocess
import sys


def checked_output(command, *, cwd, env, timeout):
    # On Windows a venv's python.exe can be a redirector. Killing that PID can
    # leave the real interpreter writing in a tree about to be deleted.
    with subprocess.Popen(command, cwd=cwd, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, encoding="utf8") as worker:
        try:
            out, err = worker.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if os.name == "nt":
                print("Offline replay exceeded its budget. Waiting for the Windows worker "
                      "to close before releasing the export.", file=sys.stderr, flush=True)
            else:
                worker.kill()
            worker.communicate()
            raise
        return subprocess.CompletedProcess(command, worker.returncode, out, err)
