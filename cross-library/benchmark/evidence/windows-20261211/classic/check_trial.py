"""Regression checks for the historical verifier, with no endpoint execution."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent
original = (root / "results.json").read_text(encoding="utf-8")
with tempfile.TemporaryDirectory() as temp:
    path = Path(temp) / "results.json"
    for mutation in ("original", "duplicate", "failed", "source", "compiler", "stock"):
        data = json.loads(original)
        if mutation == "duplicate":
            data["observations"][5] = data["observations"][0]
        elif mutation == "failed":
            data["candidate"]["passed"] = False
        elif mutation == "source":
            data["candidate"]["sources"]["core"] = data["baseline"]["sources"]["core"]
        elif mutation == "compiler":
            data["candidate"]["compiler"] = "different"
        elif mutation == "stock":
            data["c_build"]["sha256"] = "0" * 64
        path.write_text(json.dumps(data), encoding="utf-8")
        proc = subprocess.run([sys.executable, "-B", str(root / "verify.py"), str(path)],
                              capture_output=True, text=True)
        if (proc.returncode == 0) != (mutation == "original") or (
                proc.returncode and "ValueError:" not in proc.stderr):
            raise RuntimeError((mutation, proc.stderr))
        print("checked", mutation)
