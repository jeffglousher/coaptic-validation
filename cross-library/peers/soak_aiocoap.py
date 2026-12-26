"""One native aiocoap context for a sequence of loopback CON reads."""
import asyncio
from importlib.metadata import version
import sys

from aiocoap import Context, Message
from aiocoap.numbers.codes import Code


async def read(port):
    ctx = await Context.create_client_context(transports=["simple6"])
    try:
        print("READY", flush=True)
        for n in range(1, 4098):
            line = await asyncio.to_thread(sys.stdin.readline)
            if line in ("", "STOP\n"):
                return
            if n > 4096 or line != f"GET {n}\n":
                raise ValueError("expected a sequential GET")
            request = Message(code=Code.GET, uri=f"coap://127.0.0.1:{port}/test")
            reply = await asyncio.wait_for(ctx.request(request).response, 8)
            print(f"RESULT {n} {int(reply.code)} {reply.payload.hex()}", flush=True)
    finally:
        await ctx.shutdown()


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["version"]:
            print(version("aiocoap"))
        case ["read", port] if port.isdecimal() and 0 < int(port) <= 65535:
            asyncio.run(read(int(port)))
        case _:
            raise SystemExit(2)
