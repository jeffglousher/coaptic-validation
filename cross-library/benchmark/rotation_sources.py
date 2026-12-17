"""Bind timing controls to the Git sources retained for the two builds and the later driver."""
from hashlib import sha256

import audit_release
import host_rotations as ev
from network_sources import original
from replay import require


def verify(archive):
    base,experiment=ev.replay(ev.collect(archive))
    def source(rev,name):
        return original(rev,"tools/benchmark/"+name).replace(b"\r\n",b"\n")
    for prep in (base["paired_host"]["build"],experiment["build"]):
        rev=prep["sources"]["suite"]["commit"]
        client=source(rev,"native/servers/src/bin/bench-native-client.rs")
        require(sha256(client).hexdigest()=="26413b310bbb49bebf7e60a079b600ca7fbc9004cb9ad0c02b4d2a72e8213e7d",
                "changed client measurement boundary")
        for name,digest in prep["harness"].items():
            data=source(rev,name)
            require(digest in {sha256(data).hexdigest(),sha256(data.replace(b"\n",b"\r\n")).hexdigest()},
                    "changed timing harness "+name)
    require(sha256(source(ev.DRIVER,"deadline_control.py")).hexdigest()==experiment["script"],
            "changed archived control driver")


if __name__=="__main__":
    verify(audit_release.load_archive())
    print("Both host harnesses, native timing boundaries and the later archived driver match")
