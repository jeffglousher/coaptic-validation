"""Use aiocoap's OSCORE client transport against the two process servers."""
import argparse
import asyncio
from hashlib import sha256
import importlib.metadata
import json
from pathlib import Path
import time

import aiocoap
from process_audit import STEPS
from oscore_qblock1 import FixtureContext, require
from run import Proxy, Server


async def exchange(number, index):
    protected = index != -1
    if protected:
        method, path, payload, _, _ = STEPS[index]
    else:
        method, path, payload = 3, "methods", b"poison"
    uri = f"coap://127.0.0.1:{number}/"
    client = await aiocoap.Context.create_client_context(transports=["oscore", "simple6"])
    if protected:
        context = FixtureContext(server=False, wrong_key=index == 2, sequence=index * 100)
        context.authenticated_claims = ["public-fixture"]
        client.client_credentials[uri + "*"] = context
    request = aiocoap.Message(code=aiocoap.Code(method), uri=uri + path, payload=payload)
    if payload:
        request.opt.content_format = 42
    start = time.perf_counter_ns()
    future = client.request(request).response
    try:
        # Leave an outstanding request attached until shutdown delivers its final event.
        done, _ = await asyncio.wait({future}, timeout=1.5 if index == 2 else 5)
        if not done:
            raise TimeoutError
        reply = future.result()
        event = dict(event="response", code=int(reply.code), payload_hex=reply.payload.hex())
    except Exception as error:
        event = dict(event="error", message=type(error).__name__)
    finally:
        elapsed = time.perf_counter_ns() - start
        await client.shutdown()
    if event.get("message") == "TimeoutError":
        try:
            await asyncio.wait_for(future, 1)
        except aiocoap.error.LibraryShutdown:
            event["cleanup"] = "LibraryShutdown"
        else:
            raise AssertionError("late response")
    return dict(event, elapsed_ns=elapsed)


async def measure(exe, expected):
    require(sha256(exe.read_bytes()).hexdigest() == expected, "server binary")
    version = importlib.metadata.version("aiocoap")
    require(version == "0.4.16", "unexpected aiocoap")
    traces, results = [], []
    with Server(exe, "oscore") as server:
        for index in (0, 1, 2, 3, -1, 4):
            with Proxy(server.number, "dtls-reconnect") as relay:
                event = await exchange(relay.number, index)
            if index == -1:
                refusal, plaintext = event, relay.trace
            else:
                traces.append(relay.trace)
                results.append(event)
        require(server.proc.poll() is None, "server exited")
    require(sha256(exe.read_bytes()).hexdigest() == expected, "binary changed")
    return dict(server=server.ready, traces=traces, results=results, plaintext=plaintext,
                plaintext_refusal=refusal, sha256=expected, aiocoap=version)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("output", type=Path)
    for name in ("coaptic", "libcoap"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    hashes = json.loads(args.record.read_bytes())["process_campaign"]["build"]["binary_hashes"]
    rows = {name: asyncio.run(measure(getattr(args, name), hashes[name]))
            for name in ("coaptic", "libcoap")}
    with args.output.open("x", encoding="utf8") as fp:
        json.dump(rows, fp, indent=2)
    from check_aiocoap_client_state import verify
    verify(rows, hashes)
    print("Verified protected readbacks from both servers")
