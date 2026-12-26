"""Exercise two existing OSCORE process clients against aiocoap on loopback."""
import argparse
import asyncio
from hashlib import sha256
import importlib.metadata
import json
from pathlib import Path

import aiocoap
from aiocoap.credentials import CredentialsMap
from aiocoap.oscore_sitewrapper import OscoreSiteWrapper
from aiocoap.resource import Resource, Site

from process_audit import STEPS
from oscore_qblock1 import FixtureContext, require
from run import Proxy, port, request

CLIENTS = ("coaptic", "libcoap")


class Value(Resource):
    def __init__(self, body, updates):
        super().__init__()
        self.body = body
        self.updates = updates

    async def render_get(self, request):
        if not request.remote.authenticated_claims:
            return aiocoap.Message(code=aiocoap.UNAUTHORIZED)
        return aiocoap.Message(code=aiocoap.CONTENT, payload=self.body)

    async def render_put(self, request):
        if not request.remote.authenticated_claims:
            return aiocoap.Message(code=aiocoap.UNAUTHORIZED)
        self.body = request.payload
        self.updates.append(self.body.hex())
        return aiocoap.Message(code=aiocoap.CREATED)


async def measure(exe, expected):
    require(sha256(exe.read_bytes()).hexdigest() == expected, "binary mismatch")
    version = importlib.metadata.version("aiocoap")
    require(version == "0.4.16", "unexpected aiocoap")
    site, updates = Site(), []
    site.add_resource(("test",), Value(b"core-test-payload", updates))
    site.add_resource(("methods",), Value(b"", updates))
    credentials = CredentialsMap()
    context = FixtureContext(server=True)
    context.authenticated_claims = ["public-fixture"]
    credentials["public-fixture"] = context
    number = port()
    server = await aiocoap.Context.create_server_context(
        OscoreSiteWrapper(site, credentials), bind=("127.0.0.1", number),
        transports=["simplesocketserver"])
    ready = dict(schema="coaptic-peer/2", event="ready", peer="aiocoap",
                 stack="aiocoap " + version, transport="oscore", port=number)
    traces, results = [], []
    try:
        for index, (method, path, payload, code, _) in enumerate(STEPS):
            if index == 4:
                with Proxy(number, "dtls-reconnect") as relay:
                    refusal = await asyncio.to_thread(request, exe, "udp", relay.number,
                                                      path="methods", method="PUT", payload=b"poison")
                plaintext = relay.trace
            kwargs = dict(path=path, method="GET" if method == 1 else "PUT", sequence=100 * index)
            if payload:
                kwargs["payload"] = payload
            if code is None:
                kwargs.update(key="incorrect", timeout=1500)
            with Proxy(number, "dtls-reconnect") as relay:
                results.append(await asyncio.to_thread(request, exe, "oscore", relay.number, **kwargs))
            traces.append(relay.trace)
    finally:
        await server.shutdown()
    require(sha256(exe.read_bytes()).hexdigest() == expected, "binary changed")
    return dict(server=ready, traces=traces, results=results, updates=updates,
                plaintext_refusal=refusal, plaintext=plaintext, sha256=expected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("output", type=Path)
    for name in CLIENTS:
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    hashes = json.loads(args.record.read_bytes())["process_campaign"]["build"]["binary_hashes"]
    rows = {name: asyncio.run(measure(getattr(args, name), hashes[name])) for name in CLIENTS}
    with args.output.open("x", encoding="utf8") as fp:
        json.dump(rows, fp, indent=2)
    from check_aiocoap_state import verify
    verify(rows, hashes)
    print("Verified aiocoap volatile state for both clients")
