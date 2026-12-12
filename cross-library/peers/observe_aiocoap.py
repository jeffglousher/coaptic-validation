"""IPv4-only aiocoap Observe adapter. All wire behavior belongs to aiocoap."""
import asyncio
from contextlib import suppress
from importlib.metadata import version
import sys

from aiocoap import Context, Message, resource
from aiocoap.numbers.codes import Code


class Counter(resource.ObservableResource):
    def __init__(self):
        super().__init__()
        self.value = 0

    async def render_get(self, request):
        return Message(code=Code.CONTENT, payload=str(self.value).encode("ascii"))

    async def render_post(self, request):
        self.value += 1
        self.updated_state()
        return Message(code=Code.CHANGED)


async def serve():
    site = resource.Site()
    site.add_resource(["counter"], Counter())
    context = await Context.create_server_context(
        site, bind=("127.0.0.1", 0), transports=["simplesocketserver"]
    )
    try:
        # Version 0.4.16 does not publicly expose the actual bound UDP port.
        manager = context.request_interfaces[0].token_interface
        transport = manager.message_interface._pool._transport
        print("READY", transport.get_extra_info("sockname")[1], flush=True)
        await asyncio.get_running_loop().create_future()
    finally:
        await context.shutdown()


def receipt(label, message):
    print(label, int(message.code), message.token.hex(), message.opt.observe,
          message.payload.hex(), flush=True)


async def watch(port):
    context = await Context.create_client_context(transports=["simple6"])
    uri = f"coap://127.0.0.1:{port}/counter"
    try:
        req = context.request(Message(code=Code.GET, uri=uri, observe=0))
        receipt("INITIAL", await req.response)
        count = 0
        delivered = asyncio.Event()

        async def updates():
            nonlocal count
            async for message in req.observation:
                count += 1
                receipt("UPDATE", message)
                if count == 2:
                    delivered.set()

        # Keep reading throughout the cancellation probes. No application
        # filtering of serials, payloads, or additional deliveries.
        observer = asyncio.create_task(updates())
        try:
            await delivered.wait()
            req.observation.cancel()
            if not req.observation.cancelled:
                raise RuntimeError("unconfirmed cancellation")
            print("CANCEL", count, flush=True)
            if await asyncio.to_thread(sys.stdin.readline) != "READ\n":
                raise RuntimeError("missing readback command")
            final = await context.request(Message(code=Code.GET, uri=uri)).response
            receipt("FINAL", final)
            print("COUNT", count, flush=True)
        finally:
            observer.cancel()
            with suppress(asyncio.CancelledError):
                await observer
    finally:
        await context.shutdown()


if __name__ == "__main__":
    if version("aiocoap") != "0.4.16":
        raise SystemExit("This adapter is pinned to aiocoap 0.4.16")
    if sys.argv[1:] == ["serve"]:
        asyncio.run(serve())
    elif len(sys.argv) == 3 and sys.argv[1] == "watch":
        asyncio.run(asyncio.wait_for(watch(int(sys.argv[2])), 30))
    else:
        raise SystemExit("serve | watch PORT")
