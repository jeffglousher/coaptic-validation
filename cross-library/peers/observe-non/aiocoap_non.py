"""Isolated stock aiocoap peer for TD_COAP_OBS_02. No application retransmission or sorting."""
import asyncio
from hashlib import sha256
from importlib import metadata
import json
from pathlib import Path
import sys

from aiocoap import Context, Message, resource
from aiocoap.numbers.codes import Code
from aiocoap.numbers.constants import Unreliable


def identity():
    dist = metadata.distribution("aiocoap")
    root = Path(dist.locate_file("aiocoap")).resolve()
    if not (sys.flags.isolated and sys.dont_write_bytecode and dist.version == "0.4.16"):
        raise ValueError("isolated aiocoap 0.4.16 required")
    for name, module in tuple(sys.modules.items()):
        if name == "aiocoap" or name.startswith("aiocoap."):
            paths = [module.__file__] if module.__file__ else list(module.__path__)
            if not paths or any(not Path(p).resolve().is_relative_to(root) for p in paths):
                raise ValueError("unexpected aiocoap module")
    hashes = {p.relative_to(root).as_posix(): sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
              for p in sorted(root.rglob("*.py"))}
    return sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()


class Counter(resource.ObservableResource):
    value = 0

    def __init__(self):
        super().__init__()
        self.registered = asyncio.Event()

    async def render_get(self, request):
        self.registered.set()
        return Message(code=Code.CONTENT, payload=str(self.value).encode("ascii"), content_format=0,
                       transport_tuning=Unreliable())


async def serve():
    site = resource.Site()
    counter = Counter()
    site.add_resource(["obs-non"], counter)
    ctx = await Context.create_server_context(site, bind=("127.0.0.1", 0), transports=["simplesocketserver"])
    try:
        # 0.4.16 exposes no public bound port on its simple server transport.
        manager = ctx.request_interfaces[0].token_interface
        address = manager.message_interface._pool._transport.get_extra_info("sockname")
        print("READY", address[1], flush=True)
        await counter.registered.wait()
        for _ in range(2):
            await asyncio.sleep(5)
            counter.value += 1
            counter.updated_state()
        await asyncio.sleep(1)
    finally:
        await ctx.shutdown()


def received(msg):
    print("RECEIVED", int(msg.code), msg.mid, msg.token.hex(), msg.payload.hex(), flush=True)


async def watch(port):
    ctx = await Context.create_client_context(transports=["simple6"])
    try:
        req = Message(code=Code.GET, uri=f"coap://127.0.0.1:{port}/obs-non",
                      observe=0, transport_tuning=Unreliable())
        exchange = ctx.request(req)
        received(await exchange.response)
        deadline = asyncio.timeout(11)
        try:
            async with deadline:
                async for msg in exchange.observation:
                    received(msg)
        except TimeoutError:
            if not deadline.expired():
                raise
        finally:
            if not exchange.observation.cancelled:
                exchange.observation.cancel()
    finally:
        await ctx.shutdown()


if __name__ == "__main__":
    before = identity()
    if sys.argv[1:] == ["version"]:
        print("aiocoap 0.4.16", before)
    elif sys.argv[1:] == ["serve"]:
        asyncio.run(asyncio.wait_for(serve(), 16))
    elif len(sys.argv) == 3 and sys.argv[1] == "watch":
        asyncio.run(asyncio.wait_for(watch(int(sys.argv[2])), 16))
    else:
        raise SystemExit("version | serve | watch PORT")
    if identity() != before:
        raise ValueError("distribution changed")
