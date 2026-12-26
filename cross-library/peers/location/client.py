"""Report the application result. aiocoap owns the request and message layers."""
import asyncio
import sys

from aiocoap import Context, Message, POST, error


async def main(port):
    ctx = await Context.create_client_context(transports=["simple6"])
    try:
        request = Message(code=POST, uri=f"coap://127.0.0.1:{port}/create")
        try:
            response = await asyncio.wait_for(ctx.request(request).response, 3)
        except (TimeoutError, error.Error):
            print("NO_RESULT")
        else:
            print("RESULT", int(response.code), response.payload.hex())
    finally:
        await ctx.shutdown()


if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1])))
