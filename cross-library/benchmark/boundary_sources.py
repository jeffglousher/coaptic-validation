"""Compare the collecting suite revisions with source objects in local Git history."""
from hashlib import sha256

import audit_release
import boundary_archive as ev
from network_sources import original
from replay import require

# These two captures have runner revisions but no per-file receipts.
# Identify their historical sources separately from the later collector
# that did record individual digests and the current replay oracles.
OLDER={
    ev.SERVER:{
        "check_aiocoap_state.py":"e89063a0eecea7e7d469418f0ef45c0931ca0f203d19507dade32912b2e2e9ed",
        "process_audit.py":"f6b1b76038a74dbbb43d9aff075751710ca066a4444deb65a35283d8d6dd972d",
    },
    ev.CLIENT:{
        "check_aiocoap_client_state.py":"87514c0cf9dbcae0afc63824d976a42569fe2e381fe337bd14c4fd1230bf8f00",
    },
}


def source_path(name):
    if "/" in name:
        return name
    if name=="reverse_tokens":
        return "cross-library/benchmark/reverse_tokens.py"
    if name in ("run.py","profiles.py","protected_tokens.py","oscore_qblock1.py"):
        return "tools/interop/"+name
    return "cross-library/benchmark/"+name


def verify(data):
    inputs=data["inputs"]
    later=inputs[ev.FILE]["files"]
    receipts=references=0
    for key,src in inputs.items():
        paths={source_path(k):v for k,v in src["files"].items()}
        if key in OLDER:
            require(not paths,"review new collection provenance")
            for name in (key+".py","process_audit.py","run.py","oscore_qblock1.py",*OLDER[key]):
                path=source_path(name)
                paths[path]=OLDER[key][name] if name in OLDER[key] else later[path]
            references+=len(paths)
        else:
            receipts+=len(paths)
        for path,digest in paths.items():
            blob=original(src["runner"],path).replace(b"\r\n",b"\n")
            require(sha256(blob).hexdigest()==digest,"changed historical source "+key+"/"+path)
    require((receipts,references)==(17,10),"incomplete collecting source coverage")


if __name__=="__main__":
    base=audit_release.CAPTURE/"extended"
    extra=ev.release_progress.pinned("protected-1",(base/ev.FILE).read_bytes())
    verify(ev.collect(audit_release.load_archive(),extra))
    print("Matched 17 recorded file digests and 10 historical Git references across five runners.")
