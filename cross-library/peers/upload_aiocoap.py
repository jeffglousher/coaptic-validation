"""Native aiocoap Block1 endpoint, restricted to the loopback application."""
import asyncio
from importlib.metadata import version
import sys

from aiocoap import Context, Message, resource
from aiocoap.numbers.codes import Code

BODY = bytes((i + 53 * (i // 256)) % 256 for i in range(1024))


class Sink(resource.Resource):
    effects = 0

    async def render_get(self, request):
        return Message(code=Code.CONTENT, payload=str(self.effects).encode("ascii"))

    async def render_put(self, request):
        if request.payload != BODY:
            return Message(code=Code.BAD_REQUEST)
        self.effects += 1
        return Message(code=Code.CHANGED, payload=b"stored")


async def serve():
    site = resource.Site()
    site.add_resource(["sink"], Sink())
    ctx = await Context.create_server_context(site, bind=("127.0.0.1", 0),
                                              transports=["simplesocketserver"])
    try:
        # The pinned transport exposes the ephemeral port through its UDP socket.
        manager = ctx.request_interfaces[0].token_interface
        transport = manager.message_interface._pool._transport
        port = transport.get_extra_info("sockname")[1]
        print(f"READY {port}", flush=True)
        await asyncio.Future()
    finally:
        await ctx.shutdown()


async def put(host):
    ctx = await Context.create_client_context(transports=["simple6"])
    try:
        req = Message(code=Code.PUT, uri=f"coap://{host}/sink", payload=BODY, content_format=42)
        await ctx.find_remote_and_interface(req)
        req.remote.maximum_block_size_exp = 2
        response = await asyncio.wait_for(ctx.request(req).response, 8)
        print(f"RESULT {int(response.code)} {response.payload.hex()}", flush=True)
    finally:
        await ctx.shutdown()


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["version"]:
            print(version("aiocoap"))
        case ["serve"]:
            asyncio.run(serve())
        case ["put", host] if host.startswith("127.0.0.1:") and host[10:].isdigit():
            asyncio.run(put(host))
        case _:
            raise SystemExit(2)
