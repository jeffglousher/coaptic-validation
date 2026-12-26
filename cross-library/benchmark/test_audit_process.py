"""Do not let a late replay become a pass or orphan a Windows worker."""
import subprocess
import unittest
from unittest.mock import patch

import audit_process


class Supervision(unittest.TestCase):
    def test_late_windows_output_is_rejected_after_wait(self):
        with patch.object(audit_process.os, "name", "nt"), patch.object(subprocess, "Popen") as popen, \
                patch.object(audit_process.sys, "stderr"):
            worker = popen.return_value.__enter__.return_value
            worker.communicate.side_effect = [subprocess.TimeoutExpired("audit", 5), ("success", "")]
            with self.assertRaises(subprocess.TimeoutExpired):
                audit_process.checked_output(["audit"], cwd=".", env={}, timeout=5)
            self.assertEqual(worker.communicate.call_count, 2)
            worker.kill.assert_not_called()

    def test_preserve_exit_and_diagnostics(self):
        with patch.object(subprocess, "Popen") as popen:
            worker = popen.return_value.__enter__.return_value
            worker.communicate.return_value = ("partial", "details")
            worker.returncode = 3
            proc = audit_process.checked_output(["audit"], cwd=".", env={}, timeout=None)
            worker.communicate.assert_called_once_with(timeout=None)
            self.assertEqual((proc.stdout,proc.stderr,proc.returncode), ("partial", "details", 3))
