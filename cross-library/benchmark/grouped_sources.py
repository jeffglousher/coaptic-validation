"""Check the earlier native group acquisition sources against local Git objects."""
from hashlib import sha256

import audit_release
import grouped_replay as ev
from network_sources import original
from replay import require

CLIENTS={
    ev.OLD:"10d831cb10e65dd5b9fe231cb750cd1a0281115e307be237b625bf2209a72abc",
    ev.NEW:"26413b310bbb49bebf7e60a079b600ca7fbc9004cb9ad0c02b4d2a72e8213e7d",
}
ADAPTER="2595b40a2d4887939989bab648e26e1943a015ab46330eef0b9e17c68df45caa"
SERVER="3a257309fa8a52c51ea76470c77a548ed4ff65d8f5bafa4ecade64150a22c6a5"


def blob(rev,name):
    return original(rev,"tools/benchmark/"+name).replace(b"\r\n",b"\n")


def verify(data):
    for name,source in data["inputs"].items():
        rev=source["client_build"]
        raw=blob(source["runner"],"group_control.py")
        # The first script was recorded with just the final newline as
        # CRLF. Check the captured bytes, not a family of possible hashes.
        actual=(raw.removesuffix(b"\n")+b"\r\n" if name==ev.OLD else raw.replace(b"\n",b"\r\n"))
        require(sha256(actual).hexdigest()==source["script"],"different driver")
        require(len(source["harness"])==7,"missing harness sources")
        for path,digest in source["harness"].items():
            require(sha256(blob(rev,path).replace(b"\n",b"\r\n")).hexdigest()==digest,
                    "changed grouped build script "+path)
        require(sha256(blob(rev,"native/servers/src/bin/bench-native-client.rs")).hexdigest()==CLIENTS[name]
                and sha256(blob(rev,"native/servers/src/client_endpoint_udp.rs")).hexdigest()==ADAPTER
                and sha256(blob(rev,"native/servers/src/main.rs")).hexdigest()==SERVER,"changed native source")


if __name__=="__main__":
    verify(ev.collect(audit_release.load_archive()))
    print("Matched both group drivers, two seven-file harnesses, both native entry points and the UDP adapter")
