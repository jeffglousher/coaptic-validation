"""Stock aiocoap 0.4.16 with a 2,000-byte resource and a full-body client."""
import asyncio
from importlib.metadata import version
import sys

from aiocoap import Context, Message, Reliable, resource
from aiocoap.numbers.codes import Code
from aiocoap.numbers.optionnumbers import OptionNumber

BODY = bytes(i % 251 for i in range(2000))


class Upload(resource.Resource):
    calls = accepted = 0

    async def render_get(self, request):
        return Message(code=Code.CONTENT, payload=f"{self.accepted}:{self.calls}".encode(), content_format=0)

    async def render_post(self, request):
        self.calls += 1
        if request.payload != BODY or request.opt.content_format != 42:
            return Message(code=Code.BAD_REQUEST)
        self.accepted += 1
        return Message(code=Code.CREATED)


class Large(resource.Resource):
    async def render_get(self, request):
        return Message(code=Code.CONTENT, payload=BODY, content_format=42, etag=b"large")


async def serve():
    root = resource.Site()
    root.add_resource(["upload"], Upload())
    root.add_resource(["large"], Large())
    ctx = await Context.create_server_context(root, bind=("127.0.0.1", 0), transports=["simplesocketserver"])
    try:
        pool = ctx.request_interfaces[0].token_interface.message_interface._pool
        print("READY", pool._transport.get_extra_info("sockname")[1], flush=True)
        await asyncio.sleep(30)
    finally:
        await ctx.shutdown()


async def client(port, op):
    ctx = await Context.create_client_context(transports=["simple6"])
    try:
        base = f"coap://127.0.0.1:{int(port)}/"
        if op == "upload":
            msg = Message(code=Code.POST, uri=base+"upload", content_format=42, payload=BODY,
                          transport_tuning=Reliable())
        else:
            msg = Message(code=Code.GET, uri=base+"large", transport_tuning=Reliable())
            if op == "classic":
                msg.opt.block2 = (0, False, 6)
            elif op == "large":
                msg.opt.add_option(OptionNumber.Q_BLOCK2.create_option(value=b"\x0e"))
            else:
                raise ValueError("unexpected operation")
        response = await asyncio.wait_for(ctx.request(msg).response, timeout=12)
        print("RESULT", int(response.code), response.payload.hex())
    finally:
        await ctx.shutdown()


if __name__ == "__main__":
    if version("aiocoap") != "0.4.16":
        raise ValueError("different peer")
    if sys.argv[1:] == ["server"]:
        asyncio.run(serve())
    elif len(sys.argv) == 4 and sys.argv[1] == "client":
        asyncio.run(client(*sys.argv[2:]))
    else:
        raise ValueError("expected server or client")
