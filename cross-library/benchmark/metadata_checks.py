"""Recount standalone Rust regressions separately from the network measurements."""
from collections import Counter
from hashlib import sha256
import json
import re

from block1_meta_view import CORE, phase, require

FILE = "metadata-tests.json.gz"
PACKED = "e1acc62f63d1f49cadda3c257d443b41f3f655b21c0a2299f26fb21d83ecb69d"
DOCUMENT = "0f7828bc694548fe718e44bcdc4f6e5c26741ed485f00f5d65d292dc7d33f1ad"
LOCK = "e739dd4b7ea7588113c074e08209ff91f2ef46cb118f8279f52db0d06ec8687f"
BASE = "cargo test --locked --offline "
COMMANDS = dict(all=BASE+"--all-features",bare=BASE+"--no-default-features",
    idle="cargo test --release --locked --offline --test idle_poll_bench -- --ignored --nocapture")
IDLE = "bench_idle_progress_and_poll"
GUARDS = ["storage::block::tests::retained_body_metadata_budget",
          "storage::block::tests::outgoing_length_checked_before_notification_retention",
          "storage::block::tests::q_size_indications_still_require_exact_length",
          "app::tests::large_notification_metadata_is_repeated_through_the_final_block",
          "app::tests::retained_notification_survives_incomplete_followups_and_send_failure",
          "deferred_observe_block2_fixed_complete_snapshot_then_notification"]
PROTECTED = "deferred_observe_block2_protected_complete_snapshot_then_notification"


def check(lines):
    passed,ignored = [],[]
    n = count = None
    for line in lines:
        if line.startswith("running "):
            require(n is None,"unfinished unit")
            start = re.fullmatch(r"running (\d+) tests?",line)
            require(start,"wrong test count")
            n = int(start[1])
            count = Counter()
        elif line.startswith("test result:"):
            match = re.fullmatch(r"test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; "
                                 r"0 measured; 0 filtered out; finished in [0-9.]+s",line)
            require(match and n is not None and n==sum(count.values()) and int(match[1])==count["ok"]
                    and int(match[2])==count["ignored"],"wrong unit totals")
            n = None
        elif line.startswith("test "):
            match = re.fullmatch(r"test (.+) \.\.\. (ok|ignored)",line)
            require(n is not None and match,"unverified test")
            count[match[2]] += 1
            (ignored if match[2]=="ignored" else passed).append(match[1])
    require(n is None,"truncated log")
    return passed,ignored


def verify(doc):
    require(doc["platform"]=="Windows x86_64" and doc["probe"]["base"]=="08b200c0d8bdfb9a84fd6dc327a6804196e88d3f"
            and doc["core"]==CORE and doc["lock"]==LOCK and doc["commands"]==COMMANDS
            and set(doc["tests"])==set(COMMANDS) and doc["incremental"] is False and doc["jobs"]==2
            and doc["rust"].startswith("rustc 1.99.1 ") and "host: x86_64-pc-windows-msvc" in doc["rust"]
            and doc["cargo"].startswith("cargo 1.99.1 "),"different build")
    results = {}
    for key,n in (("all",1785),("bare",1106),("idle",1)):
        lines = doc["tests"][key]["lines"]
        passed,ignored = check(lines)
        expected = [IDLE] if key=="idle" else GUARDS+([PROTECTED] if key=="all" else [])
        require(len(set(passed))==len(passed)==n and ignored==([] if key=="idle" else [IDLE])
                and all(passed.count(g)==1 for g in expected),"missing metadata regression")
        results[key] = dict(passed=n,ignored=ignored,guards=expected)
    require("672 bytes per transfer" in doc["probe"]["lines"]
            and "test "+GUARDS[0]+" ... FAILED" in doc["probe"]["lines"],"absent development control")
    require(sha256(json.dumps(doc,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()
            ==DOCUMENT,"different standalone receipt")
    return dict(core=CORE,evidence=FILE,sha256=PACKED,jobs=results,commands=COMMANDS,
        limits="Standalone Rust checks. Includes integration tests and doctests. Both feature "
        "runs skip the idle test. The separate optimized NullIo run checks for nonzero elapsed "
        "time only. It cannot establish idle CPU, timing stability or peer rank.")


def load(root):
    return verify(phase.read(root/FILE,PACKED))


def markdown(doc):
    lines = ["## Standalone Rust regressions","",doc["limits"],"",
             f"[Test records]({doc['evidence']}) at {doc['core']}.",""]
    for key,job in doc["jobs"].items():
        lines.append(f"- `{doc['commands'][key]}` passed {job['passed']} and skipped {len(job['ignored'])}.")
    return "\n".join(lines)+"\n"
